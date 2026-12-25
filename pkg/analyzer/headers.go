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
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/domainname"

	"git.happydns.org/happyDeliver/pkg/maildate"
	"git.happydns.org/happyDeliver/pkg/mailmsg"

	gomail "github.com/emersion/go-message/mail"
)

// HeaderAnalyzer analyzes email header quality and structure
type HeaderAnalyzer struct {
	// resolver finds the reverse names of the Received chain.
	resolver DNSResolver
}

// NewHeaderAnalyzer creates a new header analyzer
func NewHeaderAnalyzer() *HeaderAnalyzer {
	return &HeaderAnalyzer{resolver: NewStandardDNSResolver()}
}

// CalculateHeaderScore evaluates email structural quality from header analysis.
// dmarc is the DMARC record of the From domain, whose alignment modes decide
// which authenticating domains count as aligned; nil when it publishes none.
func (h *HeaderAnalyzer) CalculateHeaderScore(analysis *model.HeaderAnalysis, dmarc *model.DMARCRecord) (int, rune) {
	if analysis == nil || analysis.Headers == nil {
		return 0, ' '
	}

	score := 0
	maxGrade := 6
	headers := *analysis.Headers

	// RP and From alignment (25 points)
	alignmentScore, alignmentIssues := calculateAlignmentScore(analysis.DomainAlignment, dmarc)
	score += alignmentScore
	if alignmentScore == 0 {
		// Bad domain alignment, cap grade to C
		maxGrade -= 2
	}
	if analysis.Issues == nil {
		analysis.Issues = &model.HeaderIssues{}
	}
	analysis.Issues.DomainAlignment = issueList(alignmentIssues)

	// Check required headers (RFC 5322) - 30 points
	requiredHeaders := []string{"from", "date", "message-id"}
	requiredCount := len(requiredHeaders)
	presentRequired := 0

	for _, headerName := range requiredHeaders {
		if check, exists := headers[headerName]; exists && check.Present {
			presentRequired++
		}
	}

	if presentRequired == requiredCount {
		score += 30
	} else {
		score += int(30 * (float32(presentRequired) / float32(requiredCount)))
		maxGrade = 1
	}

	// Check recommended headers (15 points)
	recommendedHeaders := []string{"subject", "to"}

	// Add reply-to when from is a no-reply address: GenerateHeaderAnalysis
	// then checked it as recommended, any other Reply-To being optional.
	if check, exists := headers["reply-to"]; exists && check.Importance != nil && *check.Importance == model.HeaderCheckImportanceRecommended {
		recommendedHeaders = append(recommendedHeaders, "reply-to")
	}

	recommendedCount := len(recommendedHeaders)
	presentRecommended := 0

	for _, headerName := range recommendedHeaders {
		if check, exists := headers[headerName]; exists && check.Present {
			presentRecommended++
		}
	}
	score += presentRecommended * 15 / recommendedCount

	// Subject and To are expected of any message; the Reply-To a no-reply
	// From calls for is only recommended, and costs points but not grade.
	if !headers["subject"].Present || !headers["to"].Present {
		maxGrade -= 1
	}

	// Check for proper MIME structure (20 points)
	if analysis.HasMimeStructure != nil && *analysis.HasMimeStructure {
		score += 20
	} else {
		maxGrade -= 1
	}

	// Check MIME-Version header (-5 points if present but not "1.0")
	if check, exists := headers["mime-version"]; exists && check.Present {
		if check.Valid != nil && !*check.Valid {
			score -= 5
		}
	}

	// Check Message-ID format (10 points)
	if check, exists := headers["message-id"]; exists && check.Present {
		// If Valid is set and true, award points
		if check.Valid != nil && *check.Valid {
			score += 10
		} else {
			maxGrade -= 1
		}
	} else {
		maxGrade -= 1
	}

	// Ensure score doesn't exceed 100
	if score > 100 {
		score = 100
	}
	// The deductions add up past F, the last grade of the scale
	grade := 'A' + min(max(6-maxGrade, 0), 'F'-'A')

	return score, rune(grade)
}

// stripCFWS removes the comments and the whitespace RFC 2045 section 4 allows
// between the tokens of a structured field such as MIME-Version, where mailers
// commonly name themselves: "1.0 (Mac OS X Mail 16.0 \(3864.700.51.1.1\))".
// Comments nest, and a backslash quotes the character that follows it.
func stripCFWS(value string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case depth > 0 && c == '\\':
			i++
		case c == '(':
			depth++
		case depth > 0 && c == ')':
			depth--
		case depth == 0 && c != ' ' && c != '\t' && c != '\r' && c != '\n':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// isValidMessageID checks if a Message-ID has proper format
func (h *HeaderAnalyzer) isValidMessageID(messageID string) bool {
	// Basic check: should be in format <...@...>
	if !strings.HasPrefix(messageID, "<") || !strings.HasSuffix(messageID, ">") {
		return false
	}

	// Remove angle brackets
	messageID = strings.TrimPrefix(messageID, "<")
	messageID = strings.TrimSuffix(messageID, ">")

	// Should contain @ symbol
	if !strings.Contains(messageID, "@") {
		return false
	}

	parts := strings.Split(messageID, "@")
	if len(parts) != 2 {
		return false
	}

	// Both parts should be non-empty
	return len(parts[0]) > 0 && len(parts[1]) > 0
}

// messageIDShortHost returns the right-hand side of a well-formed Message-ID
// when it is a bare host name ("groupware", "localhost") rather than a domain.
// RFC 5322 section 3.6.4 accepts any dot-atom there but recommends a domain
// identifier, which is what guarantees the identifier is unique beyond the
// generating host. A domain literal ("[192.0.2.1]") is left alone. Empty
// when the right-hand side is a domain.
func messageIDShortHost(messageID string) string {
	id := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(messageID), "<"), ">")
	at := strings.LastIndex(id, "@")
	if at < 0 {
		return ""
	}
	host := strings.TrimSuffix(id[at+1:], ".")
	if strings.HasPrefix(host, "[") {
		return ""
	}
	if !strings.Contains(host, ".") || strings.HasSuffix(strings.ToLower(host), ".localdomain") {
		return host
	}
	return ""
}

// corroborateMessageIDHost names rspamd's MID_RHS_NOT_FQDN on the issue
// explaining it, so a reader of the filter's verdict is sent to the
// Message-ID line of the header analysis.
func corroborateMessageIDHost(headers *model.HeaderAnalysis, rspamd *model.RspamdResult) {
	raised := raisedRules(nil, rspamd, "MID_RHS_NOT_FQDN")
	if len(raised) == 0 || headers == nil || headers.Issues == nil {
		return
	}
	if issue := findIssue(headers.Issues.Headers, model.IssueTypeMessageIdNotFqdn); issue != nil {
		issue.Corroborate(raised...)
	}
}

// parseHopDate reads the date of a Received hop. Unlike the Date header, it is
// not judged: an approximate time is better than none, so what the RFC refuses
// is left to the more lenient net/mail.
func parseHopDate(value string) (time.Time, error) {
	if date, err := maildate.Parse(value); err == nil {
		return date.Time, nil
	}
	return mail.ParseDate(value)
}

// noReplyWords spell the mailbox names that say they take no replies, once
// their words are run together: noreply, no-reply, do_not_reply,
// ne.pas.repondre...
var noReplyWords = map[string]bool{"noreply": true, "donotreply": true, "nepasrepondre": true}

// isNoReplyLocalPart says whether a mailbox name says it takes no replies.
// The name is cut into words at "-", "_", "." and "+", and some run of whole
// words must spell one of noReplyWords: "newsletter-noreply" does, but
// "bruno.reply" or "techno-reply" do not, though they read "noreply" once
// the separators are gone.
func isNoReplyLocalPart(local string) bool {
	words := strings.FieldsFunc(strings.ToLower(local), func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '+'
	})
	for i := range words {
		run := ""
		for _, word := range words[i:] {
			run += word
			if noReplyWords[run] {
				return true
			}
		}
	}
	return false
}

// isNoReplyFrom says whether the From header holds an address whose
// mailbox says it takes no replies. Only the local part counts: a display
// name may mention "no-reply" for an address that accepts replies. The header
// is parsed as it was received, not as checkHeader shows it, whose display
// names are no longer quoted.
func (h *HeaderAnalyzer) isNoReplyFrom(email *mailmsg.Message) bool {
	// go-message's parser, unlike net/mail's, decodes display names in any
	// charset: one it cannot read would hide the mailbox behind an error.
	addrs, err := gomail.ParseAddressList(email.Header.Get("From"))
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		at := strings.LastIndexByte(addr.Address, '@')
		if at >= 0 && isNoReplyLocalPart(addr.Address[:at]) {
			return true
		}
	}
	return false
}

// validateAddressHeader validates email address header using go-message's
// parser, which decodes display names in any charset where net/mail's only
// knows UTF-8, ISO-8859-1 and US-ASCII, and returns the normalized address
// string in "Name <email>" format
func (h *HeaderAnalyzer) validateAddressHeader(value string) (string, error) {
	// Try to parse as a single address first
	if addr, err := gomail.ParseAddress(value); err == nil {
		return h.formatAddress(addr), nil
	}

	// If single address parsing fails, try parsing as an address list
	// (for headers like To, Cc that can contain multiple addresses)
	if addrs, err := gomail.ParseAddressList(value); err != nil {
		return "", err
	} else {
		// Join multiple addresses with ", "
		result := ""
		for i, addr := range addrs {
			if i > 0 {
				result += ", "
			}
			result += h.formatAddress(addr)
		}
		return result, nil
	}
}

// formatAddress formats a mail.Address as "Name <email>" or just "email" if no name
func (h *HeaderAnalyzer) formatAddress(addr *mail.Address) string {
	if addr.Name != "" {
		return fmt.Sprintf("%s <%s>", addr.Name, addr.Address)
	}
	return addr.Address
}

// GenerateHeaderAnalysis creates structured header analysis from email
func (h *HeaderAnalyzer) GenerateHeaderAnalysis(email *mailmsg.Message, authResults *model.AuthenticationResults) *model.HeaderAnalysis {
	if email == nil {
		return nil
	}

	analysis := &model.HeaderAnalysis{}

	// Check for proper MIME structure
	analysis.HasMimeStructure = utils.PtrTo(len(email.Parts) > 0)

	// Initialize headers map, along with what is wrong with them
	headers := make(map[string]model.HeaderCheck)
	var issues []model.Issue
	addCheck := func(headerName, importance string) {
		check, headerIssues := h.checkHeader(email, headerName, importance)
		headers[strings.ToLower(headerName)] = *check
		issues = append(issues, headerIssues...)
	}

	// Check required headers
	requiredHeaders := []string{"From", "To", "Date", "Message-ID", "Subject"}
	for _, headerName := range requiredHeaders {
		addCheck(headerName, "required")
	}

	// A no-reply From leaves recipients no way to answer unless a Reply-To
	// gives them one: Outlook.com asks high-volume senders that the From or
	// the Reply-To receive replies.
	if h.isNoReplyFrom(email) {
		addCheck("Reply-To", "recommended")
		if !headers["reply-to"].Present {
			issues = append(issues, newIssue(model.IssueTypeReplyToMissingNoreply, model.IssueSeverityLow, "Reply-To",
				"The From address says it takes no replies and no Reply-To offers another, so recipients cannot answer: a reader with a question, or wanting to stop receiving these messages, is left with the spam button.",
				"Add a Reply-To header pointing to a mailbox someone reads, or send from an address that accepts replies."))
		}
	}

	// Whatever the From, a Reply-To or Cc that is there must be a valid
	// address, or replies go nowhere; absent, neither is expected.
	for _, headerName := range []string{"Reply-To", "Cc"} {
		if _, checked := headers[strings.ToLower(headerName)]; !checked && email.GetHeaderValue(headerName) != "" {
			addCheck(headerName, "optional")
		}
	}

	// Check MIME-Version header (recommended but absence is not penalized)
	addCheck("MIME-Version", "recommended")

	// Check optional headers
	optionalHeaders := []string{"List-Unsubscribe", "List-Unsubscribe-Post"}
	for _, headerName := range optionalHeaders {
		addCheck(headerName, "newsletter")
	}

	analysis.Headers = &headers

	// Received chain
	receivedChain := h.parseReceivedChain(email)
	if len(receivedChain) > 0 {
		analysis.ReceivedChain = &receivedChain
	}

	// Domain alignment
	domainAlignment := h.analyzeDomainAlignment(email, authResults)
	if domainAlignment != nil {
		analysis.DomainAlignment = domainAlignment
	}

	// Header issues
	analysis.Issues = &model.HeaderIssues{
		Headers: issueList(append(issues, h.findHeaderIssues(email)...)),
	}

	return analysis
}

// rfc5322Required are the headers RFC 5322 makes mandatory, whose absence
// receivers hold against the message most.
var rfc5322Required = map[string]bool{"From": true, "Date": true, "Message-ID": true}

// checkHeader checks if a header is present and valid, and says what is
// wrong with it, located at the header.
func (h *HeaderAnalyzer) checkHeader(email *mailmsg.Message, headerName string, importance string) (*model.HeaderCheck, []model.Issue) {
	value := email.GetHeaderValue(headerName)
	present := email.HasHeader(headerName) && value != ""

	importanceEnum := model.HeaderCheckImportance(importance)
	check := &model.HeaderCheck{
		Present:    present,
		Importance: &importanceEnum,
	}

	var issues []model.Issue
	report := func(issueType model.IssueType, severity model.IssueSeverity, message, advice string) {
		issues = append(issues, newIssue(issueType, severity, headerName, message, advice))
	}

	if !present {
		check.Valid = utils.PtrTo(false)
		if importance == "required" {
			if rfc5322Required[headerName] {
				report(model.IssueTypeMissingHeader, model.IssueSeverityCritical,
					fmt.Sprintf("Required header '%s' is missing", headerName),
					fmt.Sprintf("Add the %s header to ensure RFC 5322 compliance", headerName))
			} else {
				report(model.IssueTypeMissingHeader, model.IssueSeverityMedium,
					fmt.Sprintf("The %s header is missing; filters distrust messages without one.", headerName),
					fmt.Sprintf("Add a %s header.", headerName))
			}
		}
		return check, issues
	}

	check.Value = &value

	switch headerName {
	case "Message-ID":
		if !h.isValidMessageID(value) {
			report(model.IssueTypeInvalidMessageId, model.IssueSeverityMedium,
				"Message-ID format is invalid",
				"Use proper Message-ID format: <unique-id@domain.com>")
		} else if host := messageIDShortHost(value); host != "" {
			report(model.IssueTypeMessageIdNotFqdn, model.IssueSeverityInfo,
				fmt.Sprintf("The Message-ID ends in %q, a short host name rather than a domain. RFC 5322 allows it but recommends a domain, which keeps the identifier unique across all senders; some filters score its absence.", host),
				"Have the server that composes the message name itself by its fully qualified domain name (for instance mail.example.com), so the Message-ID ends in a domain you own.")
		}
		if n := len(email.Header["Message-Id"]); n > 1 {
			report(model.IssueTypeDuplicateHeader, model.IssueSeverityMedium,
				fmt.Sprintf("The message carries %d Message-ID headers; only one is allowed.", n),
				"Have only one Message-ID header written, by the program that composes the message.")
		}
	case "Date":
		if date, err := maildate.Parse(value); err != nil {
			report(model.IssueTypeInvalidDate, model.IssueSeverityMedium,
				fmt.Sprintf("The Date header cannot be read: %v", err),
				`Write the date in the RFC 5322 format, for instance "Mon, 2 Jan 2006 15:04:05 +0000".`)
		} else if _, offset := date.Zone(); offset < -12*3600 || offset > 14*3600 {
			report(model.IssueTypeInvalidDate, model.IssueSeverityLow,
				"The Date header has a time zone that exists nowhere: real ones go from -1200 to +1400. RFC 5322 allows it, but the message is read as sent many hours away from its real time.",
				`Write the offset from UTC as hours and minutes, for instance "+0100" for one hour ahead.`)
		} else if date.Obsolete {
			report(model.IssueTypeInvalidDate, model.IssueSeverityLow,
				"The Date header uses an obsolete syntax, that RFC 5322 requires receivers to read but forbids senders to write.",
				`Write the date in the RFC 5322 format, for instance "Mon, 2 Jan 2006 15:04:05 +0000".`)
		}
	case "Subject":
		// Report the text a mail client would show rather than the raw
		// "=?UTF-8?B?...?=" encoded words.
		if email.Subject != "" {
			check.Value = &email.Subject
		}
	case "MIME-Version":
		if stripCFWS(value) != "1.0" {
			report(model.IssueTypeInvalidMimeVersion, model.IssueSeverityLow,
				fmt.Sprintf("MIME-Version should be '1.0', got '%s'", value),
				"Set MIME-Version: 1.0, the only version there is.")
		}
	case "From", "To", "Cc", "Bcc", "Reply-To", "Sender", "Resent-From", "Resent-To", "Return-Path":
		// Parse address header using net/mail and get normalized address
		if normalizedAddr, err := h.validateAddressHeader(value); err != nil {
			report(model.IssueTypeInvalidAddress, model.IssueSeverityMedium,
				fmt.Sprintf("The %s header is not a valid address: %v", headerName, err),
				`Write each address as "Name <user@example.com>" or user@example.com, quoting a name that holds special characters.`)
		} else {
			// Use the normalized address as the value
			check.Value = &normalizedAddr
		}
	}

	// A note on a well-formed header leaves it valid.
	check.Valid = utils.PtrTo(!slices.ContainsFunc(issues, func(i model.Issue) bool {
		return i.Severity != model.IssueSeverityInfo
	}))
	return check, issues
}

// returnPathAddress reads the address out of a Return-Path header, which
// wraps it in angle brackets: "<>" is the null sender of a bounce, and reads
// as an empty address.
func returnPathAddress(value string) string {
	if addr, err := mail.ParseAddress(value); err == nil {
		return addr.Address
	}
	return strings.Trim(value, "<> \t")
}

// analyzeDomainAlignment checks domain alignment between headers and DKIM signatures
func (h *HeaderAnalyzer) analyzeDomainAlignment(email *mailmsg.Message, authResults *model.AuthenticationResults) *model.DomainAlignment {
	alignment := &model.DomainAlignment{}

	// Extract From domain
	fromAddr := email.GetHeaderValue("From")
	if fromAddr != "" {
		domain := mailmsg.AddressDomain(fromAddr)
		if domain != "" {
			alignment.FromDomain = &domain
			// Extract organizational domain
			orgDomain := domainname.Organizational(domain)
			alignment.FromOrgDomain = &orgDomain
		}
	}

	// Extract Return-Path domain
	returnPath := email.GetHeaderValue("Return-Path")
	if returnPath != "" {
		alignment.ReturnPath = utils.PtrTo(returnPathAddress(returnPath))
		domain := mailmsg.AddressDomain(returnPath)
		if domain != "" {
			alignment.ReturnPathDomain = &domain
			// Extract organizational domain
			orgDomain := domainname.Organizational(domain)
			alignment.ReturnPathOrgDomain = &orgDomain
		}
	}

	// Extract DKIM domains from authentication results
	var dkimDomains []model.DKIMDomainInfo
	if authResults != nil && authResults.Dkim != nil {
		for _, dkim := range *authResults.Dkim {
			if dkim.Domain != nil && *dkim.Domain != "" {
				domain := *dkim.Domain
				orgDomain := domainname.Organizational(domain)
				dkimDomains = append(dkimDomains, model.DKIMDomainInfo{
					Domain:    domain,
					OrgDomain: orgDomain,
				})
			}
		}
	}
	if len(dkimDomains) > 0 {
		alignment.DkimDomains = &dkimDomains
	}

	computeDomainAlignment(alignment)

	return alignment
}

// sameDomain reports whether two domains are the same, whatever their case and
// whether each is written in U-labels or A-labels: the From domain may be
// either, the domains of DKIM and of the DNS Tree Walk are A-labels.
func sameDomain(a, b string) bool {
	return domainname.ASCII(a) == domainname.ASCII(b)
}

// computeDomainAlignment sets whether the domains authenticating the message
// align with the From domain, strictly and by their organizational domains,
// from the domains alignment holds.
func computeDomainAlignment(alignment *model.DomainAlignment) {
	// Check alignment (strict and relaxed)
	// hasReturnPath and hasDKIM track whether we have these fields to check
	hasReturnPath := alignment.FromDomain != nil && alignment.ReturnPathDomain != nil
	dkimDomains := utils.Deref(alignment.DkimDomains)
	hasDKIM := alignment.FromDomain != nil && len(dkimDomains) > 0

	// If neither Return-Path nor DKIM is present, keep default alignment (true)
	// Otherwise, at least one must be aligned for overall alignment to be true
	strictAligned := !hasReturnPath && !hasDKIM
	relaxedAligned := !hasReturnPath && !hasDKIM

	// Check Return-Path alignment
	rpStrictAligned := false
	rpRelaxedAligned := false
	if hasReturnPath {
		fromDomain := *alignment.FromDomain
		rpDomain := *alignment.ReturnPathDomain

		// Strict alignment: exact match
		rpStrictAligned = sameDomain(fromDomain, rpDomain)

		// Relaxed alignment: organizational domain match
		var fromOrgDomain, rpOrgDomain string
		if alignment.FromOrgDomain != nil {
			fromOrgDomain = *alignment.FromOrgDomain
		}
		if alignment.ReturnPathOrgDomain != nil {
			rpOrgDomain = *alignment.ReturnPathOrgDomain
		}
		rpRelaxedAligned = sameDomain(fromOrgDomain, rpOrgDomain)

		strictAligned = rpStrictAligned
		relaxedAligned = rpRelaxedAligned
	}

	// Check DKIM alignment
	dkimStrictAligned := false
	dkimRelaxedAligned := false
	if hasDKIM {
		fromDomain := *alignment.FromDomain
		var fromOrgDomain string
		if alignment.FromOrgDomain != nil {
			fromOrgDomain = *alignment.FromOrgDomain
		}

		for _, dkimDomain := range dkimDomains {
			// Check strict alignment for this DKIM signature
			if sameDomain(fromDomain, dkimDomain.Domain) {
				dkimStrictAligned = true
			}

			// Check relaxed alignment for this DKIM signature
			if sameDomain(fromOrgDomain, dkimDomain.OrgDomain) {
				dkimRelaxedAligned = true
			}
		}

		// Overall alignment requires at least one method (Return-Path OR DKIM) to be aligned
		// For DMARC compliance, at least one of SPF or DKIM must be aligned
		if dkimStrictAligned {
			strictAligned = true
		}
		if dkimRelaxedAligned {
			relaxedAligned = true
		}
	}

	alignment.Aligned = utils.PtrTo(strictAligned)
	alignment.RelaxedAligned = utils.PtrTo(relaxedAligned)
}

// alignedIdentity is a domain authenticating the message, as DMARC aligns it
// with the From domain.
type alignedIdentity struct {
	domain string
	// relation is "same", "organizational" or "unrelated".
	relation string
	// strict is whether the DMARC policy asks this identity for the same domain.
	strict bool
	// tag is the DMARC tag setting its mode: aspf or adkim.
	tag string
}

func strictPlace(tag, from string) string {
	return fmt.Sprintf("%s itself, as your DMARC policy sets %s=s and a subdomain would not align", from, tag)
}

func returnPathPlace(strict bool, from, fromOrg string) string {
	if strict {
		return strictPlace("aspf", from)
	}
	return fmt.Sprintf("a subdomain of %s, such as bounce.%s", fromOrg, from)
}

func dkimPlace(strict bool, from, fromOrg string) string {
	if strict {
		return strictPlace("adkim", from)
	}
	return fmt.Sprintf("%s or another domain under %s", from, fromOrg)
}

// counts tells whether DMARC accepts the identity as aligned.
func (i alignedIdentity) counts() bool {
	return i.relation == "same" || (i.relation == "organizational" && !i.strict)
}

// calculateAlignmentScore scores, out of 25 points of the header score,
// whether the domains authenticating the message align with the From domain
// as its DMARC policy wants them to, which DMARC needs of one of them at
// least: the same domain, or by default one sharing its organizational
// domain. Short of the same domain, a few points go: it is what alignment can
// still gain. A method that does not align while the other does costs
// nothing, but leaves DMARC resting on one leg.
func calculateAlignmentScore(alignment *model.DomainAlignment, dmarc *model.DMARCRecord) (int, []model.Issue) {
	c := checkScore{score: 25}

	if alignment == nil {
		c.cap(0, newIssue(model.IssueTypeDomainMisaligned, model.IssueSeverityHigh, "",
			"The domains authenticating the message could not be compared with the From domain, so DMARC alignment is unknown.",
			""))
		return c.score, c.issues
	}

	// Without a usable record, DMARC aligns in relaxed mode.
	spfStrict, dkimStrict := false, false
	if dmarc != nil && dmarc.Valid {
		spfStrict = dmarc.SpfAlignment != nil && *dmarc.SpfAlignment == model.DMARCRecordSpfAlignmentStrict
		dkimStrict = dmarc.DkimAlignment != nil && *dmarc.DkimAlignment == model.DMARCRecordDkimAlignmentStrict
	}

	// RFC 9989 finds organizational domains by the DNS Tree Walk, where
	// receivers still following RFC 7489 use the Public Suffix List: where
	// the two disagree, so may receivers (appendix C.3). Domains sharing both
	// organizational domains share the issue.
	divergences := utils.Deref(alignment.OrgDomainDivergences)
	for i, divergence := range divergences {
		same := func(d model.OrgDomainDivergence) bool {
			return sameDomain(d.TreeWalk, divergence.TreeWalk) && sameDomain(d.PublicSuffixList, divergence.PublicSuffixList)
		}
		if slices.ContainsFunc(divergences[:i], same) {
			continue
		}
		var domains []string
		for _, d := range divergences[i:] {
			if same(d) {
				domains = append(domains, d.Domain)
			}
		}
		c.note(newIssue(model.IssueTypeDmarcOrgDomainDivergence, model.IssueSeverityInfo, divergence.Domain,
			fmt.Sprintf("The organizational domain of %s is %s by the DNS Tree Walk of RFC 9989, but %s by the Public Suffix List receivers still following RFC 7489 use: they may judge alignment differently.",
				strings.Join(domains, " and "), divergence.TreeWalk, divergence.PublicSuffixList),
			"Publish a DMARC record for each domain you send from, or align strictly, which needs no organizational domain."))
	}

	from := utils.Deref(alignment.FromDomain)
	fromOrg := utils.Deref(alignment.FromOrgDomain)
	relationOf := func(domain, orgDomain string) string {
		switch {
		case sameDomain(domain, from):
			return "same"
		case orgDomain != "" && sameDomain(orgDomain, fromOrg):
			return "organizational"
		}
		return "unrelated"
	}

	var rp *alignedIdentity
	if domain := utils.Deref(alignment.ReturnPathDomain); domain != "" && from != "" {
		rp = &alignedIdentity{domain, relationOf(domain, utils.Deref(alignment.ReturnPathOrgDomain)), spfStrict, "aspf"}
	}
	var dkim []alignedIdentity
	if alignment.DkimDomains != nil && from != "" {
		for _, d := range *alignment.DkimDomains {
			dkim = append(dkim, alignedIdentity{d.Domain, relationOf(d.Domain, d.OrgDomain), dkimStrict, "adkim"})
		}
	}

	// Nothing to align: no Return-Path nor DKIM signature to hold against the message
	if rp == nil && len(dkim) == 0 {
		return c.score, c.issues
	}

	rpCounts := rp != nil && rp.counts()
	dkimCounts, dkimSame := false, false
	var dkimDomains []string
	for _, d := range dkim {
		dkimCounts = dkimCounts || d.counts()
		dkimSame = dkimSame || d.relation == "same"
		dkimDomains = append(dkimDomains, d.domain)
	}

	// Why an identity sharing the organizational domain does not count
	strictNote := func(identities ...alignedIdentity) string {
		for _, i := range identities {
			if i.relation == "organizational" && i.strict {
				return fmt.Sprintf(" Your DMARC policy sets %s=s, so only %s itself counts.", i.tag, from)
			}
		}
		return ""
	}
	var all []alignedIdentity
	if rp != nil {
		all = append(all, *rp)
	}
	all = append(all, dkim...)

	switch {
	case !rpCounts && !dkimCounts:
		var neither []string
		if rp != nil {
			neither = append(neither, fmt.Sprintf("the Return-Path domain (%s)", rp.domain))
		}
		if len(dkim) > 0 {
			neither = append(neither, fmt.Sprintf("the DKIM signing domains (%s)", strings.Join(dkimDomains, ", ")))
		}
		c.cap(0, newIssue(model.IssueTypeDomainMisaligned, model.IssueSeverityHigh, from,
			fmt.Sprintf("Neither %s aligns with the From domain (%s), so DMARC cannot pass.%s", strings.Join(neither, " nor "), from, strictNote(all...)),
			fmt.Sprintf("Have your email provider sign with DKIM for %s (a CNAME or TXT record they give you), or set up with them a custom bounce (MAIL FROM) domain on %s.", dkimPlace(dkimStrict, from, fromOrg), returnPathPlace(spfStrict, from, fromOrg))))
		return c.score, c.issues

	case !(rp != nil && rp.relation == "same") && !dkimSame:
		c.cap(20, newIssue(model.IssueTypeDomainRelaxedAligned, model.IssueSeverityLow, from,
			fmt.Sprintf("No authenticating domain is exactly %s, only within its organizational domain (%s): DMARC accepts it in relaxed mode, but a policy requiring strict alignment (aspf=s, adkim=s) would fail.", from, fromOrg),
			fmt.Sprintf("Sign with DKIM for %s itself, or use it as the Return-Path domain.", from)))
	}

	// One method aligns: the other does not have to, but DMARC then rests on it alone.
	if rp != nil && !rpCounts {
		c.note(newIssue(model.IssueTypeReturnPathMisaligned, model.IssueSeverityInfo, rp.domain,
			fmt.Sprintf("The Return-Path domain (%s) does not align with %s: SPF does not count toward DMARC, which rests on DKIM alone.%s", rp.domain, from, strictNote(*rp)),
			fmt.Sprintf("Set up a custom bounce (MAIL FROM) domain with your email provider on %s: SPF then counts toward DMARC too, so that it does not rest on DKIM alone, and the bounces come back to you.", returnPathPlace(rp.strict, from, fromOrg))))
	}
	if len(dkim) > 0 && !dkimCounts {
		c.note(newIssue(model.IssueTypeDkimMisaligned, model.IssueSeverityInfo, strings.Join(dkimDomains, ", "),
			fmt.Sprintf("No DKIM signature is made for a domain aligned with %s: DMARC rests on SPF alone, which breaks when the message is forwarded.%s", from, strictNote(dkim...)),
			fmt.Sprintf("Have your email provider sign with DKIM for %s (a CNAME or TXT record they give you).", dkimPlace(dkimStrict, from, fromOrg))))
	}

	return c.score, c.issues
}

// findHeaderIssues identifies what is wrong with the headers taken together,
// beyond what checkHeader finds in each. Header issues are not charged one by
// one: the header score weighs what is present rather than what is wrong.
func (h *HeaderAnalyzer) findHeaderIssues(email *mailmsg.Message) []model.Issue {
	var issues []model.Issue

	// Check for fake reply/forward: Subject has Re:/Fwd: prefix but no thread headers
	// email.Subject is the RFC 2047 decoded form: a "Re:" written inside an
	// encoded word is invisible in the raw header value.
	subject := email.Subject
	if subject == "" {
		subject = email.GetHeaderValue("Subject")
	}
	if h.hasReplyPrefix(subject) && !email.HasHeader("References") && !email.HasHeader("In-Reply-To") {
		issues = append(issues, newIssue(model.IssueTypeReplyWithoutReferences, model.IssueSeverityHigh, "Subject",
			"Subject indicates a reply or forward but no References or In-Reply-To header is present",
			"Remove the Re:/Fwd: prefix from the subject, or add References/In-Reply-To headers if this is a genuine reply"))
	}

	return issues
}

// hasReplyPrefix reports whether a subject line starts with a reply or forward prefix.
func (h *HeaderAnalyzer) hasReplyPrefix(subject string) bool {
	// Normalize: collapse leading whitespace and make comparison case-insensitive
	s := strings.ToLower(strings.TrimSpace(subject))

	prefixes := []string{
		"re:",   // English / universal
		"fwd:",  // English forward
		"fw:",   // English forward (short)
		"aw:",   // German Antwort
		"wg:",   // German Weitergeleitet
		"sv:",   // Scandinavian Svar
		"vs:",   // Finnish Vastaus / Norwegian
		"ref:",  // Some clients
		"rép:",  // French Réponse
		"tr:",   // French Transfert
		"odp:",  // Polish Odpowiedź
		"ynt:",  // Turkish Yanıt
		"res:",  // Portuguese/Spanish Resposta/Respuesta
		"enc:",  // Spanish Enviado/Reenviado
		"vl:",   // Dutch Verwijzing
		"antw:", // Dutch Antwoord
		"rv:",   // Norwegian/Swedish
	}

	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// parseReceivedChain extracts the chain of Received headers from an email
func (h *HeaderAnalyzer) parseReceivedChain(email *mailmsg.Message) []model.ReceivedHop {
	if email == nil || email.Header == nil {
		return nil
	}

	receivedHeaders := email.Header["Received"]
	if len(receivedHeaders) == 0 {
		return nil
	}

	// A budget apart from the one of the DNS analysis: a message with
	// hundreds of Received headers would leave nothing to the PTR check.
	budget, cancel := newDNSBudget(context.Background())
	defer cancel()
	resolver := &budgetResolver{resolver: h.resolver, budget: budget}

	var chain []model.ReceivedHop

	for _, receivedValue := range receivedHeaders {
		hop := h.parseReceivedHeader(receivedValue)
		if hop != nil {
			if hop.Ip != nil {
				if names, err := resolver.LookupAddr(budget.ctx, *hop.Ip); err == nil && len(names) > 0 {
					hop.Reverse = utils.PtrTo(strings.TrimSuffix(names[0], "."))
				}
			}
			chain = append(chain, *hop)
		}
	}

	return chain
}

// receivedReverseRegex matches the "(name [ip])" parenthetical following the
// HELO name in a from-first Received header.
var receivedReverseRegex = regexp.MustCompile(`(?i)^from\s+[^\s(]+\s+\(([^\s()\[\]]+)\s+\[[^\]]+\]`)

// isReceivedHost tells whether a Received from/by value is a host name, an
// address literal or a bare IP (Gmail omits the brackets).
func isReceivedHost(s string) bool {
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' && !strings.ContainsAny(s[1:len(s)-1], "[]") {
		return true
	}
	return net.ParseIP(s) != nil || domainname.IsMailHostname(s)
}

// stripReceivedComments replaces each parenthesized comment of a Received
// header value, nested ones included, with a space. A backslash in a comment
// quotes the next character, as RFC 5322 allows: an escaped parenthesis
// neither opens nor closes one.
func stripReceivedComments(s string) string {
	var b strings.Builder
	depth := 0
	quoted := false
	for _, r := range s {
		switch {
		case quoted:
			quoted = false
		case depth > 0 && r == '\\':
			quoted = true
		case r == '(':
			if depth == 0 {
				b.WriteByte(' ')
			}
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parseReceivedHeader parses a single Received header value
func (h *HeaderAnalyzer) parseReceivedHeader(receivedValue string) *model.ReceivedHop {
	hop := &model.ReceivedHop{}

	// Normalize whitespace - Received headers can span multiple lines
	normalized := strings.Join(strings.Fields(receivedValue), " ")

	// Check if this is a "by-first" header (e.g., "by hostname (Postfix, from userid...)")
	// vs standard "from-first" header (e.g., "from hostname ... by hostname")
	isByFirst := regexp.MustCompile(`^by\s+`).MatchString(strings.TrimSpace(normalized))

	// Extract "from" field - only if not in "by-first" format
	// Avoid matching "from" inside parentheses after "by"
	if !isByFirst {
		fromRegex := regexp.MustCompile(`(?i)^from\s+([^\s(;]+)`)
		if matches := fromRegex.FindStringSubmatch(normalized); len(matches) > 1 {
			from := matches[1]
			if isReceivedHost(from) {
				hop.From = &from
			} else {
				// Kept for the HELO check: a sender announcing such a
				// name is what receivers penalise.
				hop.FromInvalid = &from
			}
		}
	}

	// Extract the reverse name the receiving server wrote when the message
	// arrived: "from helo (name [ip])", the form Postfix and Sendmail use. It
	// is kept apart from Reverse, looked up again at analysis time, so the
	// two can be compared.
	if !isByFirst {
		if matches := receivedReverseRegex.FindStringSubmatch(normalized); len(matches) > 1 {
			reverse := strings.TrimSuffix(matches[1], ".")
			hop.ReverseAtReceipt = &reverse
		}
	}

	// The by, with and id fields are read with comments skipped: qmail
	// writes "(qmail 4466 invoked by uid 1004)", whose "by" introduces no
	// host, and an authentication note such as "(authenticated by alice
	// with PLAIN)" names no transport.
	uncommented := stripReceivedComments(normalized)

	// Extract "by" field
	byRegex := regexp.MustCompile(`(?i)\bby\s+([^\s(;]+)`)
	if matches := byRegex.FindStringSubmatch(uncommented); len(matches) > 1 && isReceivedHost(matches[1]) {
		by := matches[1]
		hop.By = &by
	}

	// Extract "with" field (protocol) - must come after "by" and before "id" or "for"
	// This ensures we get the mail transfer protocol, not other "with" occurrences
	withRegex := regexp.MustCompile(`(?i)by\s+[^\s(]+[^;]*?\s+with\s+([A-Z0-9]+)(?:\s|;)`)
	if matches := withRegex.FindStringSubmatch(uncommented); len(matches) > 1 {
		with := matches[1]
		hop.With = &with
	}

	// Extract "id" field - should come after "with" or "by"
	// Match pattern: "id <value>" where value doesn't contain parentheses or semicolons
	idRegex := regexp.MustCompile(`(?i)\s+id\s+([^\s;()]+)`)
	if matches := idRegex.FindStringSubmatch(uncommented); len(matches) > 1 {
		id := matches[1]
		hop.Id = &id
	}

	// Extract the address of the client the receiving MTA recorded
	if ipStr := receivedIP(normalized); ipStr != "" {
		hop.Ip = &ipStr
	}

	// Extract timestamp - usually at the end after semicolon
	// Common formats: "for <...>; Tue, 15 Oct 2024 12:34:56 +0000 (UTC)"
	timestampRegex := regexp.MustCompile(`;\s*(.+)$`)
	if matches := timestampRegex.FindStringSubmatch(normalized); len(matches) > 1 {
		timestampStr := strings.TrimSpace(matches[1])

		if parsedTime, err := parseHopDate(timestampStr); err == nil {
			// RFC 5322 allows zones that RFC 3339 cannot write, "+9959" for
			// one: keeping it would prevent the report from being encoded.
			if _, err := parsedTime.MarshalText(); err == nil {
				hop.Timestamp = &parsedTime
			}
		}
	}

	// Extract TLS details from the Received header parentheticals
	// (e.g. "(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits) ...)")
	hop.Tls = parseReceivedTLS(normalized)

	return hop
}

// receivedAddrRegex finds the bracketed addresses in a Received comment.
var receivedAddrRegex = regexp.MustCompile(`\[([^\]]+)\]`)

// receivedIP returns the address of the client a Received header value
// records, or "" when it records none that parses.
//
// The name after "from" is the HELO, the client's to choose. The address the
// MTA saw is in the comments after it: "from <helo> (<rdns> [<ip>])" for
// Postfix and Sendmail, "from <rdns> ([<ip>] helo=<helo>)" for Exim, hence
// skipping what "helo=" or "HELO" introduces. The announced name is only a
// fallback for the MTAs that write no comment.
func receivedIP(value string) string {
	name, comments, ok := receivedFromClause(value)
	if !ok {
		return ""
	}

	for _, comment := range comments {
		for _, m := range receivedAddrRegex.FindAllStringSubmatchIndex(comment, -1) {
			before := strings.ToLower(strings.TrimRight(comment[:m[0]], " "))
			if strings.HasSuffix(before, "helo=") || strings.HasSuffix(before, "helo") {
				continue
			}

			if ip := parseReceivedAddr(comment[m[2]:m[3]]); ip != "" {
				return ip
			}
		}
	}

	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		return parseReceivedAddr(name[1 : len(name)-1])
	}

	return ""
}

// receivedFromClause splits the from clause of a Received header value into
// the name announced by the client and the top-level comments that follow it,
// up to the "by" clause. It reports false when the value has no from clause.
func receivedFromClause(value string) (name string, comments []string, ok bool) {
	normalized := strings.Join(strings.Fields(value), " ")
	if len(normalized) < 5 || !strings.EqualFold(normalized[:5], "from ") {
		return "", nil, false
	}

	// The announced name runs to the first space, whatever it holds: a
	// parenthesis in it must not open a comment.
	rest := normalized[5:]
	name, rest, _ = strings.Cut(rest, " ")

	depth, start := 0, 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case ')':
			if depth > 0 {
				depth--
				if depth == 0 {
					comments = append(comments, rest[start:i])
				}
			}
		case ';':
			if depth == 0 {
				return name, comments, true
			}
		default:
			if depth == 0 && (i == 0 || rest[i-1] == ' ') && len(rest)-i >= 3 && strings.EqualFold(rest[i:i+3], "by ") {
				return name, comments, true
			}
		}
	}

	return name, comments, true
}

// parseReceivedAddr returns the IP address s gives, in its canonical form so
// that it compares as a string with what the resolver returns, or "" when s
// is not one. The "IPv6:" prefix some MTAs write is dropped.
func parseReceivedAddr(s string) string {
	ip := net.ParseIP(strings.TrimPrefix(s, "IPv6:"))
	if ip == nil {
		return ""
	}

	return ip.String()
}

// ReceivedClientIPs returns the address of the client each of the first max
// Received headers records, topmost first, "" for a header recording none.
// Each header below the topmost one is only as trustworthy as the client the
// header above it names.
func ReceivedClientIPs(header mail.Header, max int) []string {
	received := header["Received"]
	if len(received) > max {
		received = received[:max]
	}

	ips := make([]string, len(received))
	for i, value := range received {
		ips[i] = receivedIP(value)
	}

	return ips
}

// parseReceivedTLS extracts TLS connection details from a normalized Received header value.
// Returns nil when the hop was not encrypted (no TLS version/cipher found).
func parseReceivedTLS(normalized string) *model.TLSInfo {
	tls := &model.TLSInfo{}
	found := false

	// TLS protocol version, e.g. "using TLSv1.3"
	if matches := regexp.MustCompile(`(?i)using\s+(TLSv[0-9.]+|SSLv[0-9.]+)`).FindStringSubmatch(normalized); len(matches) > 1 {
		tls.Version = &matches[1]
		found = true
	}

	// Cipher suite, e.g. "with cipher TLS_AES_256_GCM_SHA384"
	if matches := regexp.MustCompile(`(?i)with cipher\s+([A-Za-z0-9_-]+)`).FindStringSubmatch(normalized); len(matches) > 1 {
		tls.Cipher = &matches[1]
		found = true
	}

	// Cipher strength, e.g. "(256/256 bits)"
	if matches := regexp.MustCompile(`\((\d+)/\d+ bits\)`).FindStringSubmatch(normalized); len(matches) > 1 {
		if bits, err := strconv.Atoi(matches[1]); err == nil {
			tls.Bits = &bits
		}
	}

	if !found {
		return nil
	}

	// Certificate verification status. Postfix emits "(verified OK)" when the peer
	// certificate was trusted, "(not verified)" otherwise. "No client certificate
	// requested" leaves the field unset (trust is simply not applicable).
	if regexp.MustCompile(`(?i)verified OK`).MatchString(normalized) {
		tls.Verified = utils.PtrTo(true)
	} else if regexp.MustCompile(`(?i)not verified`).MatchString(normalized) {
		tls.Verified = utils.PtrTo(false)
	}

	return tls
}
