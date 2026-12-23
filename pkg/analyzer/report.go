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
	"crypto/x509"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/reputation"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/rspamd"
	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/pkg/analyzer/attachment"
	"git.happydns.org/happyDeliver/pkg/analyzer/content"
	"git.happydns.org/happyDeliver/pkg/grade"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
	"git.happydns.org/happyDeliver/pkg/msgsign"
)

// ReportGenerator generates comprehensive deliverability reports
type ReportGenerator struct {
	authAnalyzer    *AuthenticationAnalyzer
	spamAnalyzer    *SpamAssassinAnalyzer
	rspamdAnalyzer  *RspamdAnalyzer
	dnsAnalyzer     *DNSAnalyzer
	rblChecker      *DNSListChecker
	dnswlChecker    *DNSListChecker
	contentAnalyzer *content.Analyzer
	headerAnalyzer  *HeaderAnalyzer

	// reputationChecker scores the sender domain's aggregate reputation
	// (checker-blacklist), independently of the per-IP RBL/DNSWL checks
	// above. Nil-receiver safe: Check returns nil when unset, so a
	// ReportGenerator built without one (every existing test) behaves
	// exactly as before.
	reputationChecker *reputation.Checker

	// attachmentAnalyzer reads what the message carries alongside its body.
	attachmentAnalyzer *attachment.Analyzer
	// rspamdScanner asks an rspamd instance about a message this one did not
	// receive itself. Nil unless an operator configured one, and usable nil.
	rspamdScanner *rspamd.Scanner
	// signatureVerifier checks the OpenPGP and S/MIME signatures of the content.
	signatureVerifier *msgsign.Verifier
}

// GeneratorOptions is what a ReportGenerator is built from. It is a struct
// rather than a parameter list because the list had grown to eight, where
// neither a caller nor a reader could tell which timeout or which list of
// servers a given argument was.
//
// Every field may be left at its zero value: each analyzer stands in its own
// default for what it was given nothing for.
type GeneratorOptions struct {
	// ReceiverHostname is the authserv-id whose Authentication-Results this
	// instance wrote itself, and therefore the only one trusted on a message
	// it received.
	ReceiverHostname string

	// DNSTimeout bounds every name lookup: the DNS analysis, and the RBL and
	// allow-list checks.
	DNSTimeout time.Duration

	// HTTPTimeout bounds fetching what the message points at.
	HTTPTimeout time.Duration

	// ProbeAnyPort lets the URL probes reach any port, not only 80 and 443.
	ProbeAnyPort bool

	// MaxProbeRequests caps the requests the URL probes of one message may
	// send; 0 lifts it.
	MaxProbeRequests uint

	// RBLs and DNSWLs are the block and allow lists to query. Empty means the
	// built-in sets.
	RBLs   []string
	DNSWLs []string

	// CheckAllIPs queries the lists for every IP found in the headers rather
	// than for the sending one alone.
	CheckAllIPs bool

	// RspamdAPIURL is the rspamd controller to read symbol descriptions from.
	// Empty uses the list embedded in the binary.
	RspamdAPIURL string

	// RspamdScanURL is the rspamd normal worker to submit an uploaded message
	// to, for want of a filter annotation of our own on it. That is the
	// scanning worker rather than the controller RspamdAPIURL names. Empty,
	// the default, leaves uploaded messages unscanned.
	RspamdScanURL string

	// VMCRoots is the trust anchor a BIMI Verified Mark Certificate must chain
	// back to. Nil uses the embedded bundle.
	VMCRoots *x509.CertPool

	// SMIMERoots are the authorities recognized for S/MIME signatures. Nil
	// leaves the issuers of the certificates unexamined.
	SMIMERoots *x509.CertPool

	// KeyDirectory looks for the OpenPGP key of the sender where it may be
	// published. Nil keeps to the keys the message carries.
	KeyDirectory *msgsign.Directory

	// ReputationChecker scores the sender domain's aggregate reputation. Nil
	// leaves it out of both the report and the blacklist score.
	ReputationChecker *reputation.Checker
}

// NewReportGenerator creates a new report generator
func NewReportGenerator(opts GeneratorOptions) *ReportGenerator {
	// Read once, and shared by the two things that describe a symbol: the
	// analyzer reading the headers, and the scanner reading a reply.
	symbols := rspamd.Symbols(opts.RspamdAPIURL)

	contentAnalyzer := content.NewAnalyzer(opts.HTTPTimeout)
	contentAnalyzer.ProbeAnyPort(opts.ProbeAnyPort)
	contentAnalyzer.LimitProbeRequests(opts.MaxProbeRequests)

	dnsAnalyzer := NewDNSAnalyzer(opts.DNSTimeout, opts.VMCRoots)
	dnsAnalyzer.BIMIAnyPort(opts.ProbeAnyPort)

	return &ReportGenerator{
		authAnalyzer:       NewAuthenticationAnalyzer(opts.ReceiverHostname),
		spamAnalyzer:       NewSpamAssassinAnalyzer(),
		rspamdAnalyzer:     NewRspamdAnalyzer(symbols),
		rspamdScanner:      rspamd.NewScanner(opts.RspamdScanURL, opts.HTTPTimeout, symbols),
		dnsAnalyzer:        dnsAnalyzer,
		rblChecker:         NewRBLChecker(opts.DNSTimeout, opts.RBLs, opts.CheckAllIPs),
		dnswlChecker:       NewDNSWLChecker(opts.DNSTimeout, opts.DNSWLs, opts.CheckAllIPs),
		contentAnalyzer:    contentAnalyzer,
		headerAnalyzer:     NewHeaderAnalyzer(),
		reputationChecker:  opts.ReputationChecker,
		attachmentAnalyzer: attachment.New(attachment.Settings),
		signatureVerifier:  &msgsign.Verifier{Roots: opts.SMIMERoots, Directory: opts.KeyDirectory},
	}
}

// AnalysisOptions describes where the message being analyzed comes from.
//
// It matters because every authentication verdict is read from Authentication-Results
// headers: for a message received by this instance those headers were written by our own
// milter, while for a message the user supplied they were written by whichever server
// originally handled it.
type AnalysisOptions struct {
	// Source is where the message comes from. The zero value is treated as
	// model.ReportSourceReceived.
	Source model.ReportSource
	// ParentID is the test ID of the report whose message attached this one,
	// nil for a message sent or uploaded on its own.
	ParentID *uuid.UUID
}

// sourceOrDefault returns the source to record, defaulting to a received message.
func (o AnalysisOptions) sourceOrDefault() model.ReportSource {
	if o.Source == "" {
		return model.ReportSourceReceived
	}

	return o.Source
}

// AnalysisResults contains all intermediate analysis results
type AnalysisResults struct {
	Email          *mailmsg.Message
	Source         model.ReportSource
	AuthservID     string
	AuthservIDs    []string
	Authentication *model.AuthenticationResults
	Content        *content.Results
	// ContentReading is what the content checks made of the above: the findings
	// the report shows and what they cost its score. It is read once, after
	// everything the checks look at has been observed, because a check may
	// fetch a URL or hand a file to a scanner.
	ContentReading       content.Reading
	DNS                  *model.DNSResults
	Headers              *model.HeaderAnalysis
	RBL                  *DNSListResults
	DNSWL                *DNSListResults
	DomainReputation     *model.DomainBlacklistResult
	SpamAssassin         *model.SpamAssassinResult
	Rspamd               *model.RspamdResult
	UpstreamSpamVerdicts []*UpstreamSpamVerdict
	Attachments          *attachment.Results
	// Signature is what the OpenPGP and S/MIME envelope of the content holds.
	Signature *msgsign.Result

	// AttachmentReadings is what the attachment checks made of the above, one
	// per attachment and in their order, and what the spam filter said of the
	// files without naming one, held beside the observations for the same
	// reason ContentReading is.
	AttachmentReadings attachment.Readings
}

// AnalyzeEmail performs complete email analysis
func (r *ReportGenerator) AnalyzeEmail(email *mailmsg.Message, opts AnalysisOptions) *AnalysisResults {
	results := &AnalysisResults{
		Email:       email,
		Source:      opts.sourceOrDefault(),
		AuthservIDs: email.AuthservIDs(),
	}

	// A message we received ourselves is only trusted through our own authserv-id; for any
	// other source, trust the topmost Authentication-Results header, written by the last
	// server that handled the message.
	if results.Source == model.ReportSourceReceived {
		results.AuthservID = r.authAnalyzer.receiverHostname
	} else if len(results.AuthservIDs) > 0 {
		results.AuthservID = results.AuthservIDs[0]
	}

	// Run all analyzers
	results.Authentication = r.authAnalyzer.AnalyzeAuthentication(email, results.AuthservID)
	results.Headers = r.headerAnalyzer.GenerateHeaderAnalysis(email, results.Authentication)
	// The hop the DNS analysis takes the sender IP and HELO name from, flagged
	// in the published chain so clients read the selection instead of
	// reconstructing it.
	var inboundHop *model.ReceivedHop
	if results.Headers != nil && results.Headers.ReceivedChain != nil {
		chain := *results.Headers.ReceivedChain
		if i := InboundHopIndex(chain, results.Source); i >= 0 {
			chain[i].Inbound = utils.PtrTo(true)
			inboundHop = &chain[i]
		}
	}
	// Fall back to the inbound hop's TLS when no x-tls header was present. Only for a
	// message we received ourselves: for an uploaded .eml, the inbound hop is a guess, which
	// is not enough to grade the sender on.
	if results.Source == model.ReportSourceReceived {
		r.authAnalyzer.ReconcileXTLS(results.Authentication, inboundHop)
	}
	results.DNS = r.dnsAnalyzer.AnalyzeDNS(email, results.Headers, inboundHop)
	if results.Headers != nil && results.Headers.Issues != nil {
		results.Headers.Issues.ReceivedChain = issueList(receivedReverseIssues(inboundHop, results.DNS, results.Source))
	}
	if results.DNS != nil && results.DNS.FromDomain != "" {
		results.DomainReputation = r.reputationChecker.Check(context.Background(), results.DNS.FromDomain)
	}
	results.RBL = r.rblChecker.CheckEmail(email)
	results.DNSWL = r.dnswlChecker.CheckEmail(email)

	spamHeaders := spamScannerHeaders(email)
	results.SpamAssassin = r.spamAnalyzer.AnalyzeSpamAssassin(spamHeaders.For(ScannerSpamAssassin))
	results.Rspamd = r.rspamdAnalyzer.AnalyzeRspamd(spamHeaders.For(ScannerRspamd))
	results.UpstreamSpamVerdicts = analyzeUpstreamSpamVerdicts(spamHeaders)

	// What the spam filter observed about the content and the files feeds
	// the content and attachment findings. A message this instance did not
	// receive carries no annotation of ours, so a filter is asked directly,
	// when the operator configured one. What comes back feeds those findings
	// only: it is a scan without an SMTP connection, so it says nothing worth
	// scoring about the sender, and results.Rspamd is left as it was found. A
	// .eml carrying some third party's X-Spamd-Result therefore keeps its spam
	// block, and the spam grade means the same thing as before.
	filter := results.Rspamd
	if results.Source != model.ReportSourceReceived {
		if scanned := r.rspamdScanner.Scan(email.Raw); scanned != nil {
			filter = scanned
		}
	}

	r.readContent(results, filter)

	return results
}

// readContent analyzes what the message carries: its signature envelope, its
// body and its files. filter is what a spam filter said of them, nil when none
// did.
func (r *ReportGenerator) readContent(results *AnalysisResults, filter *model.RspamdResult) {
	// The body and the files are judged as the recipient gets to see them,
	// once the signature envelopes are opened.
	results.Signature = r.signatureVerifier.Verify(context.Background(), results.Email)
	readable := results.Signature.View

	// An encrypted body is no empty one: it is left out rather than failed.
	if !results.Signature.Unreadable {
		results.Content = r.contentAnalyzer.Analyze(readable)
	}
	// It stays nil when no filter annotated the message.
	if results.Content != nil {
		results.Content.Rspamd = filter
		results.Content.SignatureBroken = results.Signature.Broken()

		// Everything the checks read has been observed by now, the filter's
		// verdict included.
		results.ContentReading = r.contentAnalyzer.Read(results.Content)
	}
	results.Attachments = r.attachmentAnalyzer.Analyze(readable)
	results.AttachmentReadings = r.attachmentAnalyzer.Read(results.Attachments, filter)
}

// GenerateReport creates a complete API report from analysis results
func (r *ReportGenerator) GenerateReport(testID uuid.UUID, results *AnalysisResults) *model.Report {
	reportID := uuid.New()
	now := time.Now()

	report := &model.Report{
		Id:        utils.UUIDToBase32(reportID),
		TestId:    utils.UUIDToBase32(testID),
		CreatedAt: now,
	}

	// Record where the message came from, and which authority produced the authentication
	// verdicts, so consumers can tell a sender problem from an unavailable measurement.
	report.Source = utils.PtrTo(results.Source)
	if results.AuthservID != "" {
		report.AuthservId = utils.PtrTo(results.AuthservID)
	}
	if len(results.AuthservIDs) > 0 {
		report.AuthservIdsFound = utils.PtrTo(results.AuthservIDs)
	}

	// Calculate scores directly from analyzers (no more checks array)
	dnsScore := 0
	var dnsGrade string
	if results.DNS != nil {
		// Sender IP used for FCrDNS verification: the one AnalyzeDNS actually
		// looked up, so the score and the reported sender_ip cannot diverge.
		var senderIP string
		if results.DNS.SenderIp != nil {
			senderIP = *results.DNS.SenderIp
		}
		dnsScore, dnsGrade = r.dnsAnalyzer.CalculateDNSScore(results.DNS, senderIP)
	}

	authScore := 0
	var authGrade string
	if results.Authentication != nil {
		authScore, authGrade = r.authAnalyzer.CalculateAuthenticationScore(results.Authentication, results.DNS)
		// Excluded from the overall grade, as when nothing was reported
		if r.authAnalyzer.Ungraded(results.Authentication, results.Source) {
			authGrade = ""
		}
		r.authAnalyzer.ReportIssues(results.Authentication, results.DNS, results.Source)
	}

	contentScore := 0
	var contentGrade string
	if results.Content != nil {
		contentScore, contentGrade = r.contentAnalyzer.Score(results.Content, results.ContentReading)
	}

	headerScore := 0
	var headerGrade rune
	if results.Headers != nil {
		var dmarc *model.DMARCRecord
		if results.DNS != nil {
			dmarc = results.DNS.DmarcRecord
		}
		headerScore, headerGrade = r.headerAnalyzer.CalculateHeaderScore(results.Headers, dmarc)
	}

	blacklistScore := 0
	var blacklistGrade string
	var whitelistGrade string
	if results.RBL != nil {
		blacklistScore, blacklistGrade = r.rblChecker.CalculateScore(results.RBL, false)
		_, whitelistGrade = r.dnswlChecker.CalculateScore(results.DNSWL, true)
	}

	// Fold the sender domain's aggregate reputation in as worst-case, the
	// same way whitelistGrade is folded in below: a domain flagged by
	// threat-intel feeds must not be diluted by a clean IP-level check.
	if dr := results.DomainReputation; dr != nil && dr.Score != nil {
		domainRepGrade := grade.Of(*dr.Score)
		if blacklistGrade == "" {
			blacklistScore = *dr.Score
			blacklistGrade = domainRepGrade
		} else {
			blacklistScore = min(blacklistScore, *dr.Score)
			// A clean domain grades A, but lets a clean RBL check keep A+.
			if *dr.Score < 100 {
				blacklistGrade = grade.Min(blacklistGrade, domainRepGrade)
			}
		}
	}

	// Without RBL data there is no DNSWL grade either: an empty grade
	// ranks lowest and would discard the domain reputation's.
	if whitelistGrade != "" {
		blacklistGrade = grade.Min(blacklistGrade, whitelistGrade)
	}

	attachmentsScore, attachmentsGrade := r.attachmentAnalyzer.Score(results.Attachments, results.AttachmentReadings)

	saScore, saGrade := r.spamAnalyzer.CalculateSpamAssassinScore(results.SpamAssassin)
	rspamdScore, rspamdGrade := r.rspamdAnalyzer.CalculateRspamdScore(results.Rspamd)

	// Combine SpamAssassin and rspamd scores 50/50.
	// If only one filter ran (the other returns "" grade), use that filter's score alone.
	var spamScore int
	var spamGrade string
	switch {
	case saGrade == "" && rspamdGrade == "":
		spamScore = 0
		spamGrade = ""
	case saGrade == "":
		spamScore = rspamdScore
		spamGrade = rspamdGrade
	case rspamdGrade == "":
		spamScore = saScore
		spamGrade = saGrade
	default:
		spamScore = (saScore + rspamdScore) / 2
		spamGrade = grade.Min(saGrade, rspamdGrade)
	}

	// The filters that judged the message before this instance saw it can
	// only lower the category: see capSpamGrade.
	spamScore, spamGrade = capSpamGradeByUpstreamSpamVerdicts(spamScore, spamGrade, results.UpstreamSpamVerdicts)

	report.Summary = &model.ScoreSummary{
		DnsScore:            dnsScore,
		DnsGrade:            model.ScoreSummaryDnsGrade(dnsGrade),
		AuthenticationScore: authScore,
		AuthenticationGrade: model.ScoreSummaryAuthenticationGrade(authGrade),
		BlacklistScore:      blacklistScore,
		BlacklistGrade:      model.ScoreSummaryBlacklistGrade(blacklistGrade),
		ContentScore:        contentScore,
		ContentGrade:        model.ScoreSummaryContentGrade(contentGrade),
		HeaderScore:         headerScore,
		HeaderGrade:         model.ScoreSummaryHeaderGrade(headerGrade),
		SpamScore:           spamScore,
		SpamGrade:           model.ScoreSummarySpamGrade(spamGrade),
		AttachmentsScore:    attachmentsScore,
		AttachmentsGrade:    model.ScoreSummaryAttachmentsGrade(attachmentsGrade),
	}

	// Add authentication results
	report.Authentication = results.Authentication

	// Add content analysis
	if results.Content != nil {
		contentAnalysis := r.contentAnalyzer.Analysis(results.Content, results.ContentReading)
		report.ContentAnalysis = contentAnalysis
	}

	// Add attachment analysis
	if results.Attachments != nil {
		report.AttachmentAnalysis = r.attachmentAnalyzer.Analysis(results.Attachments, results.AttachmentReadings)
	}

	report.MessageSignature = messageSignatureReport(results.Signature)

	// Add DNS records
	if results.DNS != nil {
		report.DnsResults = results.DNS
	}

	// Add domain reputation (sender-domain aggregate, distinct from the
	// per-IP blacklist/whitelist checks below).
	if results.DomainReputation != nil {
		report.DomainReputation = results.DomainReputation
	}

	// Add headers results
	report.HeaderAnalysis = results.Headers

	// Point the spam filters' reverse DNS rules at the issue explaining them,
	// once the DNS and header scores have listed their issues.
	corroborateReverseDNS(results.Headers, results.DNS, results.SpamAssassin, results.Rspamd)
	corroborateMessageIDHost(results.Headers, results.Rspamd)

	// Add blacklist checks as a map of IP -> array of BlacklistCheck
	if results.RBL != nil && len(results.RBL.Checks) > 0 {
		report.Blacklists = &results.RBL.Checks
		issues := r.rblChecker.ListingIssues(results.RBL)
		report.BlacklistIssues = &issues
	}

	// Add whitelist checks as a map of IP -> array of BlacklistCheck (informational only)
	if results.DNSWL != nil && len(results.DNSWL.Checks) > 0 {
		report.Whitelists = &results.DNSWL.Checks
	}

	// Add SpamAssassin result with individual deliverability score
	if results.SpamAssassin != nil {
		saGradeTyped := model.SpamAssassinResultDeliverabilityGrade(saGrade)
		results.SpamAssassin.DeliverabilityScore = utils.PtrTo(saScore)
		results.SpamAssassin.DeliverabilityGrade = &saGradeTyped
	}
	report.Spamassassin = results.SpamAssassin

	// Add rspamd result with individual deliverability score
	if results.Rspamd != nil {
		rspamdGradeTyped := model.RspamdResultDeliverabilityGrade(rspamdGrade)
		results.Rspamd.DeliverabilityScore = utils.PtrTo(rspamdScore)
		results.Rspamd.DeliverabilityGrade = &rspamdGradeTyped
	}
	report.Rspamd = results.Rspamd
	report.UpstreamSpamVerdicts = upstreamSpamVerdictsReport(results.UpstreamSpamVerdicts)

	// Add raw headers
	if results.Email != nil && results.Email.RawHeaders != "" {
		report.RawHeaders = &results.Email.RawHeaders
	}

	// Authentication is what receivers decide on first: without its grade,
	// the other categories cannot tell how the message will be received, so
	// the report gets neither a score nor a grade. Averaging the others alone
	// would flatter the message, and counting a partial authentication score
	// would blame the sender for verdicts that were never reported.
	if report.Summary.AuthenticationGrade == "" {
		return report
	}

	// Calculate overall score as mean of the category scores that actually
	// ran. A category reports an empty (or NUL, for the header rune-based
	// grade) grade when it did not run at all, in which case its score is
	// just a placeholder 0 that must not be averaged in as if it were the
	// worst possible result.
	categoryResults := []struct {
		score int
		grade string
	}{
		{report.Summary.DnsScore, string(report.Summary.DnsGrade)},
		{report.Summary.AuthenticationScore, string(report.Summary.AuthenticationGrade)},
		{report.Summary.BlacklistScore, string(report.Summary.BlacklistGrade)},
		{report.Summary.ContentScore, string(report.Summary.ContentGrade)},
		{report.Summary.HeaderScore, string(report.Summary.HeaderGrade)},
		{report.Summary.SpamScore, string(report.Summary.SpamGrade)},
		{report.Summary.AttachmentsScore, string(report.Summary.AttachmentsGrade)},
	}

	var totalScore int
	var categoryCount int
	var categoryGrades []string
	for _, c := range categoryResults {
		if c.grade == "" || c.grade[0] == 0 {
			continue
		}
		totalScore += c.score
		categoryCount++
		categoryGrades = append(categoryGrades, c.grade)
	}

	// Authentication was graded, so at least one category ran.
	score := totalScore / categoryCount

	overall := grade.Report(score)
	if score >= 100 {
		hasLessThanA := false

		for _, grade := range categoryGrades {
			if grade[0] != 'A' {
				hasLessThanA = true
			}
		}

		if !hasLessThanA {
			overall = "A+"
		}
	} else {
		var minusGrade byte = 0
		for _, grade := range categoryGrades {
			if grade[0]-'A' > minusGrade {
				minusGrade = grade[0] - 'A'
			}
		}

		overall = model.ReportGrade(string([]byte{'A' + minusGrade}))
	}

	report.Score = utils.PtrTo(score)
	report.Grade = utils.PtrTo(overall)

	return report
}
