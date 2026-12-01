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

package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"github.com/google/uuid"

	blacklist "git.happydns.org/checker-blacklist/checker"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/utils"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// EmailAnalyzer provides high-level email analysis functionality
// This is the main entry point for analyzing emails from both LMTP and CLI
type EmailAnalyzer struct {
	generator *ReportGenerator
}

// NewEmailAnalyzer creates a new email analyzer with the given configuration
func NewEmailAnalyzer(cfg *config.Config) *EmailAnalyzer {
	generator := NewReportGenerator(GeneratorOptions{
		ReceiverHostname:  cfg.Email.ReceiverHostname,
		DNSTimeout:        cfg.Analysis.DNSTimeout,
		HTTPTimeout:       cfg.Analysis.HTTPTimeout,
		RBLs:              cfg.Analysis.RBLs,
		DNSWLs:            cfg.Analysis.DNSWLs,
		CheckAllIPs:       cfg.Analysis.CheckAllIPs,
		RspamdAPIURL:      cfg.Analysis.RspamdAPIURL,
		RspamdScanURL:     cfg.Analysis.RspamdScanURL,
		VMCRoots:          cfg.Analysis.VMCRoots,
		ReputationChecker: reputation.NewChecker(blacklist.Provider(), cfg.Analysis.Blacklist),
	})

	return &EmailAnalyzer{
		generator: generator,
	}
}

// AnalysisResult contains the complete analysis result
type AnalysisResult struct {
	Email   *mailmsg.Message
	Results *AnalysisResults
	Report  *model.Report
}

// AnalyzeEmailBytes performs complete email analysis from raw bytes
func (a *EmailAnalyzer) AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, opts AnalysisOptions) (*AnalysisResult, error) {
	// Parse the email
	emailMsg, err := mailmsg.Parse(rawEmail)
	if err != nil {
		return nil, fmt.Errorf("failed to parse email: %w", err)
	}

	// Analyze the email
	results := a.generator.AnalyzeEmail(emailMsg, opts)

	// Generate the report
	report := a.generator.GenerateReport(testID, results)

	return &AnalysisResult{
		Email:   emailMsg,
		Results: results,
		Report:  report,
	}, nil
}

// maxAttachedMessages bounds how many attached messages of one message are
// analyzed: each one costs a whole analysis, DNS lookups and scans included.
const maxAttachedMessages = 5

// AttachedAnalysis is the analysis of a message attached to the analyzed one,
// carried out on its own under its own test ID.
type AttachedAnalysis struct {
	ID     uuid.UUID
	SHA256 string
	Raw    []byte
	Report *model.Report
}

// AnalyzeWithAttachedMessages analyzes a message, then each message it
// attaches directly (message/rfc822), as if that one had been uploaded. The
// messages those attach in turn are not analyzed on their own.
//
// idFor names the test ID an attached message is reported under, given the
// SHA-256 of its raw bytes: a reanalysis hands back the IDs it used before,
// so the links to these reports stay put. Each attached report names testID
// as its parent, and the parent's attachment check links to it with its
// score, once linkAttachedReports is called. An attached message that cannot be analyzed is left out, without
// failing the analysis of the message carrying it. Linking the reports
// together is left to linkAttachedReports, once they are stored.
func (a *EmailAnalyzer) AnalyzeWithAttachedMessages(rawEmail []byte, testID uuid.UUID, opts AnalysisOptions, idFor func(sha256 string) uuid.UUID) (*AnalysisResult, []AttachedAnalysis, error) {
	result, err := a.AnalyzeEmailBytes(rawEmail, testID, opts)
	if err != nil {
		return nil, nil, err
	}

	parentID := utils.UUIDToBase32(testID)

	var attached []AttachedAnalysis
	seen := map[string]bool{}
	for _, part := range result.Email.GetAttachedMessages() {
		if len(attached) >= maxAttachedMessages {
			log.Printf("Message %s attaches more than %d messages, the others are not analyzed", parentID, maxAttachedMessages)
			break
		}

		raw := part.DecodedBytes()
		checksum := sha256.Sum256(raw)
		sum := hex.EncodeToString(checksum[:])
		if seen[sum] {
			continue
		}
		seen[sum] = true

		id := idFor(sum)
		child, err := a.AnalyzeEmailBytes(raw, id, AnalysisOptions{Source: model.ReportSourceUploaded})
		if err != nil {
			log.Printf("Unable to analyze the message attached to %s (%s): %v", parentID, sum, err)
			continue
		}
		child.Report.ParentId = utils.PtrTo(parentID)

		attached = append(attached, AttachedAnalysis{
			ID:     id,
			SHA256: sum,
			Raw:    raw,
			Report: child.Report,
		})
	}

	return result, attached, nil
}

// AnalyzeEmailWithAttached runs AnalyzeWithAttachedMessages and hands each
// attached report to save before linking it from the email's report. A report
// save refuses is logged and left unlinked.
func (a *EmailAnalyzer) AnalyzeEmailWithAttached(rawEmail []byte, testID uuid.UUID, opts AnalysisOptions, idFor func(sha256 string) uuid.UUID, save func(id uuid.UUID, rawEmail, reportJSON []byte) error) (*AnalysisResult, error) {
	result, attached, err := a.AnalyzeWithAttachedMessages(rawEmail, testID, opts, idFor)
	if err != nil {
		return nil, err
	}

	saved := make([]AttachedAnalysis, 0, len(attached))
	for _, child := range attached {
		childJSON, err := json.Marshal(child.Report)
		if err == nil {
			err = save(child.ID, child.Raw, childJSON)
		}
		if err != nil {
			log.Printf("Unable to store the report of the message attached to %s (%s): %v", utils.UUIDToBase32(testID), child.SHA256, err)
			continue
		}
		saved = append(saved, child)
	}

	linkAttachedReports(result.Report, saved)

	return result, nil
}

// linkAttachedReports points each attachment check of the report at the
// report of the message it is, when that message was analyzed.
func linkAttachedReports(report *model.Report, attached []AttachedAnalysis) {
	if report == nil || report.AttachmentAnalysis == nil || report.AttachmentAnalysis.Attachments == nil {
		return
	}

	for i := range *report.AttachmentAnalysis.Attachments {
		check := &(*report.AttachmentAnalysis.Attachments)[i]
		for _, child := range attached {
			if child.SHA256 != check.Sha256 {
				continue
			}

			link := &model.AttachedReport{
				Id:    utils.UUIDToBase32(child.ID),
				Score: utils.PtrTo(child.Report.Score),
			}
			if child.Report.Grade != "" {
				link.Grade = utils.PtrTo(string(child.Report.Grade))
			}
			check.AttachedReport = link
			break
		}
	}
}

// APIAdapter adapts the EmailAnalyzer to work with the API package
// This adapter implements the interface expected by the API handler
type APIAdapter struct {
	analyzer *EmailAnalyzer
}

// NewAPIAdapter creates a new API adapter for the email analyzer
func NewAPIAdapter(cfg *config.Config) *APIAdapter {
	return &APIAdapter{
		analyzer: NewEmailAnalyzer(cfg),
	}
}

// AnalyzeEmailBytes performs analysis and returns JSON bytes directly
//
// The source is taken as a plain model value rather than an AnalysisOptions so that the API
// package does not have to depend on this one.
func (a *APIAdapter) AnalyzeEmailBytes(rawEmail []byte, testID uuid.UUID, source model.ReportSource) ([]byte, error) {
	result, err := a.analyzer.AnalyzeEmailBytes(rawEmail, testID, AnalysisOptions{Source: source})
	if err != nil {
		return nil, err
	}

	// Marshal report to JSON
	reportJSON, err := json.Marshal(result.Report)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal report: %w", err)
	}

	return reportJSON, nil
}

// AnalyzeEmailWithAttached is AnalyzeEmailBytes analyzing as well the
// messages the email attaches directly (see
// EmailAnalyzer.AnalyzeWithAttachedMessages). Each attached report is handed
// to save, before the email's own report is returned, so a caller storing
// them in that order never publishes a link to a report not stored yet. An
// attached report save refuses is left out of the email's report.
//
// The reports are handed as plain values rather than a type of this package
// so that the API package does not have to depend on it.
func (a *APIAdapter) AnalyzeEmailWithAttached(rawEmail []byte, testID uuid.UUID, source model.ReportSource, idFor func(sha256 string) uuid.UUID, save func(id uuid.UUID, rawEmail, reportJSON []byte) error) ([]byte, error) {
	result, err := a.analyzer.AnalyzeEmailWithAttached(rawEmail, testID, AnalysisOptions{Source: source}, idFor, save)
	if err != nil {
		return nil, err
	}

	reportJSON, err := json.Marshal(result.Report)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal report: %w", err)
	}

	return reportJSON, nil
}

// AnalyzeDomain performs DNS analysis for a domain and returns the results
func (a *APIAdapter) AnalyzeDomain(domain string) (*model.DNSResults, int, string) {
	// Perform DNS analysis
	dnsResults := a.analyzer.generator.dnsAnalyzer.AnalyzeDomainOnly(domain)

	// Calculate score
	score, grade := a.analyzer.generator.dnsAnalyzer.CalculateDomainOnlyScore(dnsResults)

	return dnsResults, score, grade
}

// CheckBIMI validates the BIMI record a domain publishes under the given
// selector, and returns the DMARC record its verdict depends on alongside,
// with what both records call for changing.
func (a *APIAdapter) CheckBIMI(domain, selector, localPart string) (*model.BIMIRecord, *model.DMARCRecord, *model.DNSIssues) {
	dnsAnalyzer := a.analyzer.generator.dnsAnalyzer
	bimiRecord, dmarcRecord := dnsAnalyzer.AnalyzeBIMIOnly(domain, selector, localPart)
	return bimiRecord, dmarcRecord, dnsAnalyzer.BIMIOnlyIssues(domain, bimiRecord, dmarcRecord)
}

// CheckBlacklistIP checks a single IP address against DNS blacklists and whitelists
func (a *APIAdapter) CheckBlacklistIP(ip string) ([]model.BlacklistCheck, []model.BlacklistCheck, []model.Issue, int, int, string, error) {
	// Check the IP against all configured RBLs
	checks, listedCount, err := a.analyzer.generator.rblChecker.CheckIP(ip)
	if err != nil {
		return nil, nil, nil, 0, 0, "", err
	}

	// Score it the way a report does, from the checks themselves
	results := &DNSListResults{
		Checks:      map[string][]model.BlacklistCheck{ip: checks},
		IPsChecked:  []string{ip},
		ListedCount: listedCount,
	}
	score, grade := a.analyzer.generator.rblChecker.CalculateScore(results, false)
	issues := a.analyzer.generator.rblChecker.ListingIssues(results)[ip]

	// Check the IP against all configured DNSWLs (informational only)
	whitelists, _, err := a.analyzer.generator.dnswlChecker.CheckIP(ip)
	if err != nil {
		whitelists = nil
	}

	return checks, whitelists, issues, listedCount, score, grade, nil
}
