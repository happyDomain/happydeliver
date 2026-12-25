// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"git.happydns.org/happyDeliver/internal/attached"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/mailservers"
	"git.happydns.org/happyDeliver/internal/metrics"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/internal/version"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// EmailAnalyzer defines the interface for email analysis
// This interface breaks the circular dependency with pkg/analyzer
type EmailAnalyzer interface {
	AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource) (*model.Report, error)
	// ReanalyzeEmailBytes keeps the parent of previousJSON.
	ReanalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource, previousJSON []byte) (reportJSON []byte, err error)
	// AnalyzeAttached analyzes the message with this SHA-256 that rawEmail attaches directly,
	// or returns model.ErrNoSuchAttachedMessage.
	AnalyzeAttached(rawEmail []byte, parentID uuid.UUID, sha256 string) (*model.AttachedEmail, error)
	AnalyzeDomain(ctx context.Context, domain string) (dnsResults *model.DNSResults, mailPolicies *model.MailPolicies, score int, grade string)
	CheckBlacklistIP(ip string) (checks []model.BlacklistCheck, whitelists []model.BlacklistCheck, issues []model.Issue, listedCount int, score int, grade string, err error)
	CheckBIMI(domain, selector, localPart string) (bimiRecord *model.BIMIRecord, dmarcRecord *model.DMARCRecord, issues *model.DNSIssues)
}

// MailServersChecker probes the mail servers of a domain, for the Mail
// Servers section of the domain test.
type MailServersChecker interface {
	Check(ctx context.Context, client, domain string) (*model.MailServersResult, error)
}

// APIHandler implements the ServerInterface for handling API requests
type APIHandler struct {
	storage     storage.Storage
	config      *config.Config
	analyzer    EmailAnalyzer
	blacklist   *reputation.Checker
	mailServers MailServersChecker
	startTime   time.Time

	// components probes what this build ships along with, if anything
	components componentProbe

	// admission decides whether an upload, a reanalysis or a domain test may start
	admission analysisAdmission

	// attached analyzes in the background the messages attached to the uploads
	attached *attached.Queue

	metrics *metrics.Metrics // nil: nothing is counted
}

// WithAttached sets the queue analyzing the messages attached to the uploads.
// Left unset, they are only analyzed on request.
func (h *APIHandler) WithAttached(queue *attached.Queue) *APIHandler {
	h.attached = queue
	return h
}

// WithMailServers sets what probes the mail servers of tested domains. Left
// unset, POST /domain/mail-servers answers that the feature is disabled.
func (h *APIHandler) WithMailServers(checker MailServersChecker) *APIHandler {
	h.mailServers = checker
	return h
}

// WithMetrics counts the analyses in counters.
func (h *APIHandler) WithMetrics(counters *metrics.Metrics) *APIHandler {
	h.metrics = counters
	return h
}

// NewAPIHandler creates a new API handler. analysesPerIP is the allowance in
// analyses of each client IP, shared with the LMTP receiver; nil lifts it.
func NewAPIHandler(store storage.Storage, cfg *config.Config, analyzer EmailAnalyzer, blacklist *reputation.Checker, analysesPerIP *quota.Limiter) *APIHandler {
	return &APIHandler{
		storage:    store,
		config:     cfg,
		analyzer:   analyzer,
		blacklist:  blacklist,
		startTime:  time.Now(),
		components: componentProbe{addrs: bundledComponents},
		admission:  newAnalysisAdmission(cfg.MaxConcurrentAnalyses, analysesPerIP),
	}
}

// CreateTest creates a new deliverability test
// (POST /test)
func (h *APIHandler) CreateTest(c *gin.Context) {
	// Generate a unique test ID (no database record created)
	testID := uuid.New()

	// Convert UUID to base32 string for the API response
	base32ID := utils.UUIDToBase32(testID)

	// Generate test email address using Base32-encoded UUID
	email := fmt.Sprintf("%s%s@%s",
		h.config.Email.TestAddressPrefix,
		base32ID,
		h.config.Email.Domain,
	)

	// Return response
	c.JSON(http.StatusCreated, model.TestResponse{
		Id:      base32ID,
		Email:   openapi_types.Email(email),
		Status:  model.TestResponseStatusPending,
		Message: utils.PtrTo("Send your test email to the given address"),
	})
}

// reportSource reads back the provenance recorded in a stored report, defaulting to a
// received message when the report cannot be read.
func reportSource(reportJSON []byte) model.ReportSource {
	var stored struct {
		Source model.ReportSource `json:"source"`
	}

	if err := json.Unmarshal(reportJSON, &stored); err != nil || !stored.Source.Valid() {
		return model.ReportSourceReceived
	}

	return stored.Source
}

// UploadEml analyzes an email message uploaded by the user
// (POST /test/upload)
func (h *APIHandler) UploadEml(c *gin.Context) {
	if h.config.DisableEmlUpload {
		c.JSON(http.StatusForbidden, model.Error{
			Error:   "feature_disabled",
			Message: "EML upload is disabled on this instance",
		})
		return
	}

	// Cap the request body before Gin buffers the multipart payload
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, h.config.MaxMessageSize)

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_request",
			Message: fmt.Sprintf("Expected an email file in the \"file\" field, at most %d bytes", h.config.MaxMessageSize),
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	opened, err := file.Open()
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to read uploaded file",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}
	defer opened.Close()

	rawEmail, err := io.ReadAll(opened)
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to read uploaded file",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	release, ok := h.admission.admit(c)
	if !ok {
		return
	}
	defer release()

	// An upload gets its own test ID, exactly like an address handed out by CreateTest
	testID := uuid.New()

	report, err := h.analyzer.AnalyzeEmailBytes(rawEmail, testID, model.ReportSourceUploaded)
	if err != nil {
		h.metrics.AnalysisFailed(metrics.TriggerUploaded)
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "analysis_error",
			Message: "Failed to analyze the uploaded file: is it a raw email message?",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	h.attached.Plan(report)
	reportJSON, err := json.Marshal(report)
	if err == nil {
		_, err = h.storage.CreateReport(testID, rawEmail, reportJSON, nil)
	}
	if err != nil {
		h.metrics.AnalysisFailed(metrics.TriggerUploaded)
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to store report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}
	h.attached.Submit(testID, c.ClientIP(), report)

	h.metrics.AnalysisDone(metrics.TriggerUploaded, reportJSON)

	c.JSON(http.StatusCreated, model.EmlUploadResponse{
		Id:     utils.UUIDToBase32(testID),
		Status: model.EmlUploadResponseStatusAnalyzed,
		Source: model.EmlUploadResponseSourceUploaded,
	})
}

// GetTest retrieves test metadata
// (GET /test/{id})
func (h *APIHandler) GetTest(c *gin.Context, id string) {
	// Convert base32 ID to UUID
	testUUID, err := utils.Base32ToUUID(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_id",
			Message: "Invalid test ID format",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Check if a report exists for this test ID
	reportExists, err := h.storage.ReportExists(testUUID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to check test status",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Determine status based on report existence
	var apiStatus model.TestStatus
	if reportExists {
		apiStatus = model.TestStatusAnalyzed
	} else {
		apiStatus = model.TestStatusPending
	}

	// Generate test email address using Base32-encoded UUID
	email := fmt.Sprintf("%s%s@%s",
		h.config.Email.TestAddressPrefix,
		id,
		h.config.Email.Domain,
	)

	c.JSON(http.StatusOK, model.Test{
		Id:     id,
		Email:  openapi_types.Email(email),
		Status: apiStatus,
	})
}

// GetReport retrieves the detailed analysis report
// (GET /report/{id})
func (h *APIHandler) GetReport(c *gin.Context, id string) {
	// Convert base32 ID to UUID
	testUUID, err := utils.Base32ToUUID(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_id",
			Message: "Invalid test ID format",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	if c.Request.Method == http.MethodHead {
		h.headReport(c, testUUID, "application/json", "Report not found")
		return
	}

	reportJSON, err := h.storage.GetReportJSON(testUUID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, model.Error{
				Error:   "not_found",
				Message: "Report not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to retrieve report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Return raw JSON directly
	c.Data(http.StatusOK, "application/json", reportJSON)
}

// GetRawEmail retrieves the raw annotated email
// (GET /report/{id}/raw.eml)
func (h *APIHandler) GetRawEmail(c *gin.Context, id string) {
	// Convert base32 ID to UUID
	testUUID, err := utils.Base32ToUUID(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_id",
			Message: "Invalid test ID format",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	if c.Request.Method == http.MethodHead {
		h.headReport(c, testUUID, "text/plain", "Email not found")
		return
	}

	_, rawEmail, err := h.storage.GetReport(testUUID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, model.Error{
				Error:   "not_found",
				Message: "Email not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to retrieve raw email",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	c.Data(http.StatusOK, "text/plain", rawEmail)
}

// headReport answers a HEAD request on a report resource from ReportExists
// alone, so probing a report does not load its JSON and raw email from the
// database only for net/http to drop them. The status and Content-Type match
// what the GET would send; Content-Length is left out as it is not known.
func (h *APIHandler) headReport(c *gin.Context, testUUID uuid.UUID, contentType string, notFoundMsg string) {
	exists, err := h.storage.ReportExists(testUUID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to check report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}
	if !exists {
		c.JSON(http.StatusNotFound, model.Error{
			Error:   "not_found",
			Message: notFoundMsg,
		})
		return
	}

	c.Header("Content-Type", contentType)
	c.Status(http.StatusOK)
}

// ReanalyzeReport re-analyzes an existing email and regenerates the report
// (POST /report/{id}/reanalyze)
func (h *APIHandler) ReanalyzeReport(c *gin.Context, id string) {
	// Convert base32 ID to UUID
	testUUID, err := utils.Base32ToUUID(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_id",
			Message: "Invalid test ID format",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Retrieve the existing report (for the raw email and the original provenance)
	previousJSON, rawEmail, err := h.storage.GetReport(testUUID)
	if err != nil {
		if err == storage.ErrNotFound {
			c.JSON(http.StatusNotFound, model.Error{
				Error:   "not_found",
				Message: "Email not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to retrieve email",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	release, ok := h.admission.admit(c)
	if !ok {
		return
	}
	defer release()

	// Re-analyze the email using the current analyzer, keeping the provenance recorded when
	// the report was first generated: reanalyzing an upload as a received message would
	// discard the authserv-id detected in the file.
	reportJSON, err := h.analyzer.ReanalyzeEmailBytes(rawEmail, testUUID, reportSource(previousJSON), previousJSON)
	if err != nil {
		h.metrics.AnalysisFailed(metrics.TriggerReanalyzed)
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "analysis_error",
			Message: "Failed to re-analyze email",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Update the report in storage
	reportJSON, err = h.storage.ReplaceReport(testUUID, reportJSON)
	if err != nil {
		h.metrics.AnalysisFailed(metrics.TriggerReanalyzed)
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to update report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	h.metrics.AnalysisDone(metrics.TriggerReanalyzed, reportJSON)

	// Return the updated report JSON directly
	c.Data(http.StatusOK, "application/json", reportJSON)
}

// AnalyzeAttachedMessage analyzes on request a message attached to the one of a report
// (POST /report/{id}/attached/{sha256})
func (h *APIHandler) AnalyzeAttachedMessage(c *gin.Context, id string, sha256 string) {
	parentID, err := utils.Base32ToUUID(id)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_id",
			Message: "Invalid test ID format",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	fail := func(err error) {
		if errors.Is(err, model.ErrNoSuchAttachedMessage) {
			c.JSON(http.StatusNotFound, model.Error{
				Error:   "not_found",
				Message: "This report lists no such attached message; if it was made before attachments were analyzed, reanalyze it first",
			})
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			c.JSON(http.StatusNotFound, model.Error{
				Error:   "not_found",
				Message: "Report not found",
			})
			return
		}
		if errors.Is(err, storage.ErrUnreadableReport) {
			c.JSON(http.StatusInternalServerError, model.Error{
				Error:   "unreadable_report",
				Message: "This report was made by another version and can no longer be read; reanalyze it first",
				Details: utils.PtrTo(err.Error()),
			})
			return
		}
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to link the attached message's report",
			Details: utils.PtrTo(err.Error()),
		})
	}

	parentJSON, rawEmail, err := h.storage.GetReport(parentID)
	if err != nil {
		fail(err)
		return
	}
	var parent model.Report
	if err := json.Unmarshal(parentJSON, &parent); err != nil {
		fail(fmt.Errorf("%w: %w", storage.ErrUnreadableReport, err))
		return
	}
	if link := parent.AttachedReportOf(sha256); link != nil {
		c.JSON(http.StatusOK, link)
		return
	}
	// Without a check to link it from, each request would store another report
	if !parent.HasAttachment(sha256) {
		fail(model.ErrNoSuchAttachedMessage)
		return
	}

	release, ok := h.admission.admit(c)
	if !ok {
		return
	}
	defer release()

	attached, err := h.analyzer.AnalyzeAttached(rawEmail, parentID, sha256)
	if errors.Is(err, model.ErrNoSuchAttachedMessage) {
		c.JSON(http.StatusNotFound, model.Error{
			Error:   "not_found",
			Message: "This message does not attach the requested one",
		})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "analysis_error",
			Message: "Failed to analyze the attached message",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// A report it got meanwhile wins over this one
	link, err := h.storage.LinkAttached(parentID, sha256, attached)
	if err != nil {
		fail(err)
		return
	}
	c.JSON(http.StatusOK, link)
}

// GetStatus retrieves service health status
// (GET /status)
func (h *APIHandler) GetStatus(c *gin.Context) {
	// Calculate uptime
	uptime := int(time.Since(h.startTime).Seconds())

	components, allUp := h.components.Check()

	// Check database connectivity by trying to check if a report exists
	components.Database = utils.PtrTo(model.ComponentStatusUp)
	if _, err := h.storage.ReportExists(uuid.New()); err != nil {
		components.Database = utils.PtrTo(model.ComponentStatusDown)
	}

	// Without the MTA or its filters, uploads and domain tests still work,
	// if less thoroughly; without the database, nothing does.
	overallStatus := model.StatusStatusHealthy
	httpStatus := http.StatusOK
	if *components.Database == model.ComponentStatusDown {
		overallStatus = model.StatusStatusUnhealthy
		httpStatus = http.StatusServiceUnavailable
	} else if !allUp {
		overallStatus = model.StatusStatusDegraded
	}

	c.JSON(httpStatus, model.Status{
		Status:     overallStatus,
		Version:    version.Version,
		Components: &components,
		Uptime:     &uptime,
	})
}

// TestDomain performs synchronous domain analysis
// (POST /domain)
func (h *APIHandler) TestDomain(c *gin.Context) {
	var request model.DomainTestRequest

	// Bind and validate request
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_request",
			Message: "Invalid request body",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Binding does not enforce the schema pattern, and the domain ends up in
	// DNS queries and in the URL of the MTA-STS policy fetched over HTTPS:
	// only a plain hostname gets through, or "x@host/path?" would have this
	// instance fetch, and return, any page of any host.
	domain := domainname.Normalize(request.Domain)
	if !domainname.IsHostname(domain) || !strings.Contains(domain, ".") {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_domain",
			Message: "Invalid domain name",
			Details: utils.PtrTo("Expected a domain name such as example.com"),
		})
		return
	}

	release, ok := h.admission.admitSlot(c)
	if !ok {
		return
	}
	defer release()

	// The reputation check waits on other services than the DNS analysis
	// does, so the two run at once rather than one budget after the other.
	var domainReputation *model.DomainBlacklistResult
	var wg sync.WaitGroup
	wg.Go(func() {
		domainReputation = h.blacklist.Check(c.Request.Context(), domain)
	})

	// Perform domain analysis
	dnsResults, mailPolicies, score, grade := h.analyzer.AnalyzeDomain(c.Request.Context(), domain)
	wg.Wait()

	// Convert grade string to DomainTestResponseGrade enum
	var responseGrade model.DomainTestResponseGrade
	switch grade {
	case "A+":
		responseGrade = model.DomainTestResponseGradeA
	case "A":
		responseGrade = model.DomainTestResponseGradeA1
	case "B":
		responseGrade = model.DomainTestResponseGradeB
	case "C":
		responseGrade = model.DomainTestResponseGradeC
	case "D":
		responseGrade = model.DomainTestResponseGradeD
	case "E":
		responseGrade = model.DomainTestResponseGradeE
	case "F":
		responseGrade = model.DomainTestResponseGradeF
	default:
		responseGrade = model.DomainTestResponseGradeF
	}

	// Build response
	response := model.DomainTestResponse{
		Domain:           domain,
		Score:            score,
		Grade:            responseGrade,
		DnsResults:       *dnsResults,
		DomainReputation: domainReputation,
		MailPolicies:     mailPolicies,
	}

	c.JSON(http.StatusOK, response)
}

// TestMailServers probes the MX of a domain on port 25
// (POST /domain/mail-servers)
func (h *APIHandler) TestMailServers(c *gin.Context) {
	if h.mailServers == nil || h.config.DisableMXProbes {
		c.JSON(http.StatusForbidden, model.Error{
			Error:   "feature_disabled",
			Message: "Mail server probes are disabled on this instance",
		})
		return
	}

	var request model.DomainTestRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_request",
			Message: "Invalid request body",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// The domain ends up in SMTP commands and DNS queries: only a plain
	// hostname gets through.
	domain := domainname.Normalize(request.Domain)
	if !domainname.IsHostname(domain) || !strings.Contains(domain, ".") {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_domain",
			Message: "Invalid domain name",
			Details: utils.PtrTo("Expected a domain name such as example.com"),
		})
		return
	}

	result, err := h.mailServers.Check(c.Request.Context(), c.ClientIP(), domain)
	switch {
	case errors.Is(err, mailservers.ErrRateLimited):
		c.JSON(http.StatusTooManyRequests, model.Error{
			Error:   "rate_limit_exceeded",
			Message: "Too many mail server probes were requested from your address or for this domain; try again later",
		})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "probe_failed",
			Message: "The mail servers could not be probed",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	c.JSON(http.StatusOK, result)
}

// bimiSelectorPattern is the shape of a selector that can be prepended to
// _bimi.<domain>: a single DNS label.
var bimiSelectorPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$`)

// CheckBimi validates a domain's BIMI record on its own
// (POST /bimi)
func (h *APIHandler) CheckBimi(c *gin.Context) {
	var request model.BIMICheckRequest

	// Bind and validate request
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_request",
			Message: "Invalid request body",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Binding does not enforce the schema pattern, so an empty or malformed
	// domain would otherwise reach the resolver and come back as "No BIMI
	// record found", which reads as a verdict on the domain rather than on
	// the request.
	domain := domainname.Normalize(request.Domain)
	if !domainname.IsHostname(domain) {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_domain",
			Message: "Invalid domain name",
			Details: utils.PtrTo("Expected a domain name such as example.com"),
		})
		return
	}

	// The selector becomes a label of the queried name, so it is checked
	// here rather than left to produce a puzzling lookup failure. An
	// omitted selector means the default one, which is what a message
	// carrying no BIMI-Selector header is served.
	selector := utils.Deref(request.Selector)
	if selector == "" {
		selector = "default"
	} else if !bimiSelectorPattern.MatchString(selector) {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_selector",
			Message: "Invalid BIMI selector",
			Details: utils.PtrTo("A selector is a single DNS label: letters, digits, hyphens and underscores"),
		})
		return
	}

	localPart := utils.Deref(request.LocalPart)

	bimiRecord, dmarcRecord, issues := h.analyzer.CheckBIMI(domain, selector, localPart)

	// Build response
	response := model.BIMICheckResponse{
		Domain:      domain,
		Selector:    selector,
		BimiRecord:  *bimiRecord,
		DmarcRecord: dmarcRecord,
		Issues:      issues,
	}
	response.LocalPart = utils.PtrToNonZero(localPart)

	c.JSON(http.StatusOK, response)
}

// CheckBlacklist checks an IP address against DNS blacklists
// (POST /blacklist)
func (h *APIHandler) CheckBlacklist(c *gin.Context) {
	var request model.BlacklistCheckRequest

	// Bind and validate request
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_request",
			Message: "Invalid request body",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Perform blacklist check using analyzer
	checks, whitelists, issues, listedCount, score, grade, err := h.analyzer.CheckBlacklistIP(request.Ip)
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "invalid_ip",
			Message: "Invalid IP address",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Build response
	response := model.BlacklistCheckResponse{
		Ip:          request.Ip,
		Blacklists:  checks,
		Whitelists:  &whitelists,
		Issues:      &issues,
		ListedCount: listedCount,
		Score:       score,
		Grade:       model.BlacklistCheckResponseGrade(grade),
	}

	c.JSON(http.StatusOK, response)
}

// ListTests returns a paginated list of test summaries
// (GET /tests)
func (h *APIHandler) ListTests(c *gin.Context, params ListTestsParams) {
	if h.config.DisableTestList {
		c.JSON(http.StatusForbidden, model.Error{
			Error:   "feature_disabled",
			Message: "Test listing is disabled on this instance",
		})
		return
	}

	offset := 0
	limit := 20
	if params.Offset != nil {
		offset = *params.Offset
	}
	if params.Limit != nil {
		limit = *params.Limit
		if limit > 100 {
			limit = 100
		}
	}

	tests, total, err := h.storage.ListReportSummaries(offset, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to list tests",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	c.JSON(http.StatusOK, model.TestListResponse{
		Tests:  tests,
		Total:  int(total),
		Offset: offset,
		Limit:  limit,
	})
}
