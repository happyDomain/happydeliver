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
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"

	"github.com/google/uuid"

	blacklist "git.happydns.org/checker-blacklist/checker"

	"git.happydns.org/happyDeliver/internal/checkerhost"
	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/reputation"

	"git.happydns.org/happyDeliver/pkg/mailmsg"
	"git.happydns.org/happyDeliver/pkg/urlprobe"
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
		ProbeAnyPort:      cfg.Analysis.ProbeAnyPort,
		MaxProbeRequests:  cfg.Analysis.MaxProbeRequests,
		RBLs:              cfg.Analysis.RBLs,
		DNSWLs:            cfg.Analysis.DNSWLs,
		CheckAllIPs:       cfg.Analysis.CheckAllIPs,
		RspamdAPIURL:      cfg.Analysis.RspamdAPIURL,
		RspamdScanURL:     cfg.Analysis.RspamdScanURL,
		VMCRoots:          cfg.Analysis.VMCRoots,
		ReputationChecker: reputation.NewChecker(blacklist.Provider(), cfg.Analysis.Blacklist).WithHost(checkerhost.FromConfig(cfg)),
	})

	return &EmailAnalyzer{
		generator: generator,
	}
}

// LimitProbes holds the URL probes of every analysis to the bounds of gate,
// shared by the analyzers of the process. A server must set it; nil suits a
// process analysing a single message.
func (a *EmailAnalyzer) LimitProbes(gate *urlprobe.Gate) {
	a.generator.contentAnalyzer.LimitProbes(gate)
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

// APIAdapter adapts the EmailAnalyzer to work with the API package
// This adapter implements the interface expected by the API handler
type APIAdapter struct {
	analyzer *EmailAnalyzer
	// policies reads the mail policies of a tested domain. It belongs to
	// the adapter, not to the report generator: the analysis of a received
	// message has no way to reach it.
	policies *MailPolicyChecker
}

// NewAPIAdapter creates a new API adapter for the email analyzer
func NewAPIAdapter(cfg *config.Config) *APIAdapter {
	secure, err := NewValidatingResolver(cfg.Analysis.DNSResolver, cfg.Analysis.DNSTimeout)
	if err != nil {
		log.Printf("DNSSEC and DANE checks of the domain test disabled: %v", err)
		secure = nil
	}
	return &APIAdapter{
		analyzer: NewEmailAnalyzer(cfg),
		policies: NewMailPolicyChecker(cfg.Analysis.DNSTimeout, cfg.Analysis.HTTPTimeout, nil).WithSecureResolver(secure),
	}
}

// LimitProbes: see EmailAnalyzer.LimitProbes.
func (a *APIAdapter) LimitProbes(gate *urlprobe.Gate) {
	a.analyzer.LimitProbes(gate)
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

// AnalyzeDomain performs DNS analysis for a domain and returns the results,
// with the mail policies of the domain read alongside: they wait on other
// lookups, and an HTTPS fetch, so both run at once.
func (a *APIAdapter) AnalyzeDomain(ctx context.Context, domain string) (*model.DNSResults, *model.MailPolicies, int, string) {
	dnsAnalyzer := a.analyzer.generator.dnsAnalyzer

	var policies *model.MailPolicies
	var wg sync.WaitGroup
	if a.policies != nil {
		wg.Go(func() { policies = a.policies.Check(ctx, domain) })
	}

	dnsResults := dnsAnalyzer.AnalyzeDomainOnly(domain)
	wg.Wait()

	EvaluateMailPolicies(policies, domain, dnsResults.FromMxRecords)
	score, grade := dnsAnalyzer.CalculateDomainOnlyScoreWithPolicies(dnsResults, policies)

	return dnsResults, policies, score, grade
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
