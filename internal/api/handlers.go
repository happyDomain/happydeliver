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
	"encoding/json"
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

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/internal/version"
)

// EmailAnalyzer defines the interface for email analysis
// This interface breaks the circular dependency with pkg/analyzer
type EmailAnalyzer interface {
	AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource) (reportJSON []byte, err error)
	// AnalyzeEmailWithAttached analyzes as well each message the email attaches directly,
	// under the test ID idFor names for it, and hands its report to save before returning
	// the email's own.
	AnalyzeEmailWithAttached(rawEmail []byte, testID uuid.UUID, source model.ReportSource, idFor func(sha256 string) uuid.UUID, save func(id uuid.UUID, rawEmail, reportJSON []byte) error) (reportJSON []byte, err error)
	AnalyzeDomain(domain string) (dnsResults *model.DNSResults, score int, grade string)
	CheckBlacklistIP(ip string) (checks []model.BlacklistCheck, whitelists []model.BlacklistCheck, issues []model.Issue, listedCount int, score int, grade string, err error)
	CheckBIMI(domain, selector, localPart string) (bimiRecord *model.BIMIRecord, dmarcRecord *model.DMARCRecord, issues *model.DNSIssues)
}

// APIHandler implements the ServerInterface for handling API requests
type APIHandler struct {
	storage   storage.Storage
	config    *config.Config
	analyzer  EmailAnalyzer
	blacklist *reputation.Checker
	startTime time.Time
}

// NewAPIHandler creates a new API handler
func NewAPIHandler(store storage.Storage, cfg *config.Config, analyzer EmailAnalyzer, blacklist *reputation.Checker) *APIHandler {
	return &APIHandler{
		storage:   store,
		config:    cfg,
		analyzer:  analyzer,
		blacklist: blacklist,
		startTime: time.Now(),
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
// received message for reports generated before the field existed.
func reportSource(reportJSON []byte) model.ReportSource {
	var stored struct {
		Source model.ReportSource `json:"source"`
	}

	if err := json.Unmarshal(reportJSON, &stored); err != nil || !stored.Source.Valid() {
		return model.ReportSourceReceived
	}

	return stored.Source
}

// storedRelations reads back from a stored report the test ID of the report whose message
// attached it, if any, and the test IDs its attached messages were reported under, by the
// SHA-256 of each.
func storedRelations(reportJSON []byte) (parentID *string, attached map[string]uuid.UUID) {
	var stored model.Report
	if err := json.Unmarshal(reportJSON, &stored); err != nil {
		return nil, nil
	}

	attached = map[string]uuid.UUID{}
	if stored.AttachmentAnalysis != nil && stored.AttachmentAnalysis.Attachments != nil {
		for _, check := range *stored.AttachmentAnalysis.Attachments {
			if check.AttachedReport == nil {
				continue
			}
			if id, err := utils.Base32ToUUID(check.AttachedReport.Id); err == nil {
				attached[check.Sha256] = id
			}
		}
	}

	return stored.ParentId, attached
}

// withParent records in a report the test ID of the report whose message attached it.
func withParent(reportJSON []byte, parentID string) ([]byte, error) {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(parentID)
	if err != nil {
		return nil, err
	}
	report["parent_id"] = encoded

	return json.Marshal(report)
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

	// An upload gets its own test ID, exactly like an address handed out by CreateTest
	testID := uuid.New()

	// The reports of the messages it attaches are stored first, so the upload's report never
	// links to one not stored yet.
	reportJSON, err := h.analyzer.AnalyzeEmailWithAttached(rawEmail, testID, model.ReportSourceUploaded, func(string) uuid.UUID {
		return uuid.New()
	}, func(id uuid.UUID, raw, childJSON []byte) error {
		_, err := h.storage.CreateReport(id, raw, childJSON, &testID)
		return err
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, model.Error{
			Error:   "analysis_error",
			Message: "Failed to analyze the uploaded file: is it a raw email message?",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	if _, err := h.storage.CreateReport(testID, rawEmail, reportJSON, nil); err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to store report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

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

	reportJSON, _, err := h.storage.GetReport(testUUID)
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

	// Re-analyze the email using the current analyzer, keeping the provenance recorded when
	// the report was first generated: reanalyzing an upload as a received message would
	// discard the authserv-id detected in the file.
	source := reportSource(previousJSON)
	parentID, attachedIDs := storedRelations(previousJSON)

	var reportJSON []byte
	if parentID != nil {
		// A message attached to another one is analyzed on its own, not the messages it
		// attaches in turn, and stays tied to the report that links to it.
		reportJSON, err = h.analyzer.AnalyzeEmailBytes(rawEmail, testUUID, source)
		if err == nil {
			reportJSON, err = withParent(reportJSON, *parentID)
		}
	} else {
		// The messages it attaches are reanalyzed too, under the test IDs they were reported
		// under before, so the links to their reports stay put.
		reportJSON, err = h.analyzer.AnalyzeEmailWithAttached(rawEmail, testUUID, source, func(sum string) uuid.UUID {
			if id, ok := attachedIDs[sum]; ok {
				return id
			}
			return uuid.New()
		}, func(id uuid.UUID, raw, childJSON []byte) error {
			exists, err := h.storage.ReportExists(id)
			if err != nil {
				return err
			}
			if exists {
				return h.storage.UpdateReport(id, childJSON)
			}
			_, err = h.storage.CreateReport(id, raw, childJSON, &testUUID)
			return err
		})
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "analysis_error",
			Message: "Failed to re-analyze email",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Update the report in storage
	if err := h.storage.UpdateReport(testUUID, reportJSON); err != nil {
		c.JSON(http.StatusInternalServerError, model.Error{
			Error:   "internal_error",
			Message: "Failed to update report",
			Details: utils.PtrTo(err.Error()),
		})
		return
	}

	// Return the updated report JSON directly
	c.Data(http.StatusOK, "application/json", reportJSON)
}

// GetStatus retrieves service health status
// (GET /status)
func (h *APIHandler) GetStatus(c *gin.Context) {
	// Calculate uptime
	uptime := int(time.Since(h.startTime).Seconds())

	// Check database connectivity by trying to check if a report exists
	dbStatus := model.StatusComponentsDatabaseUp
	if _, err := h.storage.ReportExists(uuid.New()); err != nil {
		dbStatus = model.StatusComponentsDatabaseDown
	}

	// Determine overall status
	overallStatus := model.StatusStatusHealthy
	if dbStatus == model.StatusComponentsDatabaseDown {
		overallStatus = model.StatusStatusUnhealthy
	}

	mtaStatus := model.StatusComponentsMtaUp
	c.JSON(http.StatusOK, model.Status{
		Status:  overallStatus,
		Version: version.Version,
		Components: &struct {
			Database *model.StatusComponentsDatabase `json:"database,omitempty"`
			Mta      *model.StatusComponentsMta      `json:"mta,omitempty"`
		}{
			Database: &dbStatus,
			Mta:      &mtaStatus,
		},
		Uptime: &uptime,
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

	// The reputation check waits on other services than the DNS analysis
	// does, so the two run at once rather than one budget after the other.
	var domainReputation *model.DomainBlacklistResult
	var wg sync.WaitGroup
	wg.Go(func() {
		domainReputation = h.blacklist.Check(c.Request.Context(), request.Domain)
	})

	// Perform domain analysis
	dnsResults, score, grade := h.analyzer.AnalyzeDomain(request.Domain)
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
		Domain:           request.Domain,
		Score:            score,
		Grade:            responseGrade,
		DnsResults:       *dnsResults,
		DomainReputation: domainReputation,
	}

	c.JSON(http.StatusOK, response)
}

// bimiSelectorPattern is the shape of a selector that can be prepended to
// _bimi.<domain>: a single DNS label.
var bimiSelectorPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$`)

// bimiDomainPattern is the shape of the name the record is looked up under.
// Binding does not enforce the schema pattern, so an empty or malformed domain
// would otherwise reach the resolver and come back as "No BIMI record found",
// which reads as a verdict on the domain rather than on the request.
var bimiDomainPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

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

	domain := strings.TrimSuffix(strings.TrimSpace(request.Domain), ".")
	if !bimiDomainPattern.MatchString(domain) {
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
