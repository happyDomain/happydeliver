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
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/dmarc"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// dmarcMultipleRecordsError is what a record reports when the walk found
// nothing but records discarded for being several at one name (RFC 9989
// section 4.10, steps 2 and 6).
const dmarcMultipleRecordsError = "Multiple DMARC records found, so receivers discard all of them, and no other record applies"

// dmarcLookupFailure starts the error of a record that could not be looked
// up, which leaves DMARC undecided (RFC 9989 section 5.3.6).
const dmarcLookupFailure = "Failed to lookup DMARC record: "

// dmarcResolver gives pkg/dmarc the TXT lookups of the analyzer, each within
// its timeout, a name without records being no error to it.
type dmarcResolver struct {
	d *DNSAnalyzer
}

func (r dmarcResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, r.d.Timeout)
	defer cancel()

	txts, err := r.d.resolver.LookupTXT(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return txts, err
}

// dmarcWalker returns a walker for one analysis, which its DNS Tree Walks
// share.
func (d *DNSAnalyzer) dmarcWalker() *dmarc.Walker {
	return dmarc.NewWalker(dmarcResolver{d})
}

// checkDMARCRecord discovers the DMARC record applying to a domain, and the
// policy it applies to it (RFC 9989 section 4.10.1), which depends on whether
// a subdomain exists.
func (d *DNSAnalyzer) checkDMARCRecord(domain string, existence dmarc.Existence) *model.DMARCRecord {
	return d.checkDMARCRecordWith(d.dmarcWalker(), domain, existence)
}

// checkDMARCRecordWith is checkDMARCRecord with a walker the caller shares, so
// that the alignment of the same analysis reuses its queries.
func (d *DNSAnalyzer) checkDMARCRecordWith(walker *dmarc.Walker, domain string, existence dmarc.Existence) *model.DMARCRecord {
	rec, discovery := discoverDMARCRecord(walker, domain, existence)
	verifyDMARCReportURIs(walker, rec, discovery)
	return rec
}

// discoverDMARCRecord is checkDMARCRecordWith short of the report URIs, which
// verifyDMARCReportURIs adds.
func discoverDMARCRecord(walker *dmarc.Walker, domain string, existence dmarc.Existence) (*model.DMARCRecord, dmarc.Discovery) {
	discovery := walker.Discover(context.Background(), domain)
	rec := dmarcRecordModel(discovery)
	rec.TreeWalk = dmarcTreeWalkModel(discovery.Walk)
	if discovery.Record != nil {
		rec.PolicySource = utils.PtrTo(model.DMARCRecordPolicySource(discovery.Source))
		rec.OrganizationalDomain = utils.PtrTo(discovery.OrganizationalDomain)
		if assessment := discovery.Assess(existence); assessment.Applies {
			rec.AppliedPolicy = utils.PtrTo(model.DMARCRecordAppliedPolicy(assessment.Policy))
			rec.AppliedTag = utils.PtrTo(model.DMARCRecordAppliedTag(assessment.Tag))
			if alternative := assessment.IfNonexistent; alternative != nil {
				rec.AppliedPolicyIfNonexistent = utils.PtrTo(model.DMARCRecordAppliedPolicyIfNonexistent(alternative.Policy))
			}
		}
	}
	return rec, discovery
}

// verifyDMARCReportURIs lists in rec the report URIs of the record discovered,
// each with its verification. That takes lookups for each external
// destination, as many as the record names.
func verifyDMARCReportURIs(walker *dmarc.Walker, rec *model.DMARCRecord, discovery dmarc.Discovery) {
	if discovery.Record != nil {
		rec.ReportUris = dmarcReportURIsModel(discovery.Record, walker.VerifyExternalDestinations(context.Background(), discovery))
	}
}

// alignByTreeWalk replaces the organizational domains of alignment, which the
// header analysis reads off the Public Suffix List, with the ones the DNS Tree
// Walk finds (RFC 9989 section 4.10.2), and computes alignment again. A domain
// whose walk cannot complete keeps the one of the list. Where the two differ,
// the alignment says so, as receivers still following RFC 7489 use the list.
func alignByTreeWalk(walker *dmarc.Walker, alignment *model.DomainAlignment) {
	if alignment == nil {
		return
	}

	var divergences []model.OrgDomainDivergence
	walk := func(domain, psl string) string {
		org, w := walker.OrganizationalDomain(context.Background(), domain)
		if w.Err() != nil || org == "" {
			return psl
		}
		if org != domainname.ASCII(psl) && !slices.ContainsFunc(divergences, func(d model.OrgDomainDivergence) bool { return d.Domain == domain }) {
			divergences = append(divergences, model.OrgDomainDivergence{Domain: domain, TreeWalk: org, PublicSuffixList: psl})
		}
		return org
	}

	if alignment.FromDomain != nil {
		alignment.FromOrgDomain = utils.PtrTo(walk(*alignment.FromDomain, utils.Deref(alignment.FromOrgDomain)))
	}
	if alignment.ReturnPathDomain != nil {
		alignment.ReturnPathOrgDomain = utils.PtrTo(walk(*alignment.ReturnPathDomain, utils.Deref(alignment.ReturnPathOrgDomain)))
	}
	for i, dkim := range utils.Deref(alignment.DkimDomains) {
		(*alignment.DkimDomains)[i].OrgDomain = walk(dkim.Domain, dkim.OrgDomain)
	}

	if len(divergences) > 0 {
		alignment.OrgDomainDivergences = &divergences
	}
	computeDomainAlignment(alignment)
}

// dmarcReportURIsModel lists the rua and ruf entries of r, each with its
// verification, which only valid entries get.
func dmarcReportURIsModel(r *dmarc.Record, destinations []dmarc.ExternalDestination) *[]model.DMARCReportURI {
	var uris []model.DMARCReportURI
	for _, list := range []struct {
		tag     string
		entries []dmarc.ReportURI
	}{{"rua", r.AggregateReportURIs}, {"ruf", r.FailureReportURIs}} {
		for _, entry := range list.entries {
			uri := model.DMARCReportURI{
				Tag:    model.DMARCReportURITag(list.tag),
				Uri:    entry.Raw,
				Valid:  entry.Valid,
				Usable: entry.Usable(),
			}
			for _, dest := range destinations {
				if dest.Tag != list.tag || dest.URI.Raw != entry.Raw {
					continue
				}
				uri.Verification = utils.PtrTo(model.DMARCReportURIVerification(dest.Status))
				if dest.Name != "" {
					uri.VerificationName = utils.PtrTo(dest.Name)
				}
				for _, o := range dest.Override {
					uri.Override = utils.PtrTo(append(utils.Deref(uri.Override), o.Raw))
				}
				if dest.Err != nil {
					uri.Error = utils.PtrTo(dest.Err.Error())
				}
			}
			uris = append(uris, uri)
		}
	}
	if uris == nil {
		return nil
	}
	return &uris
}

func dmarcTreeWalkModel(walk dmarc.Walk) *[]model.DMARCTreeWalkStep {
	if len(walk.Lookups) == 0 {
		return nil
	}
	steps := make([]model.DMARCTreeWalkStep, 0, len(walk.Lookups))
	for _, lookup := range walk.Lookups {
		step := model.DMARCTreeWalkStep{
			Domain:  lookup.Domain,
			Outcome: model.DMARCTreeWalkStepOutcome(lookup.Outcome),
		}
		if len(lookup.Candidates) > 0 {
			step.Records = utils.PtrTo(lookup.Candidates)
		}
		if lookup.Err != nil {
			step.Error = utils.PtrTo(lookup.Err.Error())
		}
		steps = append(steps, step)
	}
	return &steps
}

// domainExistence is what the ReturnOK check of a domain proves of its
// existence: records of its own, MX or address, prove it exists. Finding none
// proves nothing, as the standard resolver does not tell a name that does not
// exist (NXDOMAIN, RFC 8020) from one without records, and neither do records
// found at the organizational domain instead.
func domainExistence(reach *model.ReturnOKDomain) dmarc.Existence {
	if reach != nil && reach.OrgDomain == nil && (utils.Deref(reach.HasMx) || utils.Deref(reach.HasAddress)) {
		return dmarc.DomainExists
	}
	return dmarc.ExistenceUnknown
}

// dmarcRecordModel turns a policy discovery into the model. Without a record,
// a record the walk could not use is shown instead, as the reason there is
// none.
func dmarcRecordModel(discovery dmarc.Discovery) *model.DMARCRecord {
	switch {
	case discovery.Record != nil:
		return dmarcModel(discovery.PolicyDomain, discovery.Record.Raw, discovery.Record, nil)
	case errors.Is(discovery.Err, dmarc.ErrNoRecord):
		for _, lookup := range discovery.Walk.Lookups {
			switch lookup.Outcome {
			case dmarc.OutcomeDiscarded:
				return &model.DMARCRecord{
					Domain: utils.PtrTo(lookup.Domain),
					Record: utils.PtrTo(lookup.Candidates[0]),
					Error:  utils.PtrTo(dmarcMultipleRecordsError),
				}
			case dmarc.OutcomeInvalid:
				return dmarcModel(lookup.Domain, lookup.Candidates[0], nil, lookup.Err)
			}
		}
		return &model.DMARCRecord{Error: utils.PtrTo("No DMARC record found")}
	default:
		return &model.DMARCRecord{Error: utils.PtrTo(dmarcLookupFailure + formatDNSError(discovery.Err))}
	}
}

// parseDMARCRecord reads a record into the model without walking the DNS tree.
func (d *DNSAnalyzer) parseDMARCRecord(foundDomain, rawRecord string) *model.DMARCRecord {
	r, err := dmarc.Parse(rawRecord)
	return dmarcModel(foundDomain, rawRecord, r, err)
}

// dmarcModel builds the model from what dmarc.Parse made of raw: err, when
// set, is why raw is no valid record.
func dmarcModel(domain, raw string, r *dmarc.Record, err error) *model.DMARCRecord {
	rec := &model.DMARCRecord{
		Domain: &domain,
		Record: &raw,
		Policy: utils.PtrTo(model.DMARCRecordPolicy("unknown")),
	}

	var duplicate *dmarc.DuplicateTagError
	switch {
	case errors.As(err, &duplicate):
		rec.Error = utils.PtrTo(fmt.Sprintf("The %s= tag appears more than once, so receivers ignore the record", duplicate.Name))
		return rec
	case err != nil:
		rec.Error = utils.PtrTo("DMARC record appears malformed")
		return rec
	}

	if r.Policy != nil {
		rec.Policy = utils.PtrTo(model.DMARCRecordPolicy(*r.Policy))
	}
	if r.SubdomainPolicy != nil {
		rec.SubdomainPolicy = utils.PtrTo(model.DMARCRecordSubdomainPolicy(*r.SubdomainPolicy))
	}
	if r.NonexistentSubdomainPolicy != nil {
		rec.NonexistentSubdomainPolicy = utils.PtrTo(model.DMARCRecordNonexistentSubdomainPolicy(*r.NonexistentSubdomainPolicy))
	}
	if r.Has("t") {
		rec.TestMode = utils.PtrTo(r.TestMode)
	}
	if r.Has("psd") && !hasDMARCDiagnostic(r, "psd") {
		rec.Psd = utils.PtrTo(model.DMARCRecordPsd(r.PSD))
	}
	rec.SpfAlignment = utils.PtrTo(model.DMARCRecordSpfAlignment(map[dmarc.Alignment]string{dmarc.AlignmentRelaxed: "relaxed", dmarc.AlignmentStrict: "strict"}[r.SPFAlignment]))
	rec.DkimAlignment = utils.PtrTo(model.DMARCRecordDkimAlignment(map[dmarc.Alignment]string{dmarc.AlignmentRelaxed: "relaxed", dmarc.AlignmentStrict: "strict"}[r.DKIMAlignment]))

	for _, list := range []struct {
		field   **[]string
		entries []dmarc.ReportURI
		present bool
	}{{&rec.Rua, r.AggregateReportURIs, r.Has("rua")}, {&rec.Ruf, r.FailureReportURIs, r.Has("ruf")}} {
		if !list.present {
			continue
		}
		uris := []string{}
		for _, entry := range list.entries {
			uris = append(uris, entry.Raw)
		}
		*list.field = &uris
	}

	for _, tag := range r.Historic {
		switch tag.Name {
		case "pct":
			if pct, err := strconv.Atoi(tag.Value); err == nil && pct >= 0 && pct <= 100 {
				rec.Percentage = &pct
			}
		case "rf":
			rec.DeprecatedRf = utils.PtrTo(true)
		case "ri":
			rec.DeprecatedRi = utils.PtrTo(true)
		}
	}

	if options := r.EffectiveFailureOptions(); options != nil {
		fo := make([]model.DMARCRecordFailureOptions, 0, len(options))
		for _, option := range options {
			fo = append(fo, model.DMARCRecordFailureOptions(option))
		}
		rec.FailureOptions = &fo
	}
	for _, tag := range r.Unknown {
		unknown := model.DMARCUnknownTag{Name: tag.Name, Value: tag.Value}
		if resembles := tag.Resembles(); resembles != "" {
			unknown.Resembles = &resembles
		}
		rec.UnknownTags = utils.PtrTo(append(utils.Deref(rec.UnknownTags), unknown))
	}

	var invalid []string
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Tag == "rua" || diagnostic.Tag == "ruf" {
			invalid = append(invalid, diagnostic.Value)
		}
	}
	if len(invalid) > 0 {
		rec.InvalidReportUris = &invalid
	}
	// Tags RFC 7489 read whatever their case, which RFC 9989 no longer does
	for _, tag := range r.Unknown {
		if tag.Resembles() != "" {
			rec.MiscasedTags = utils.PtrTo(append(utils.Deref(rec.MiscasedTags), tag.Name))
		}
	}

	// A record without a valid policy, or with an invalid sp or np, only
	// stands on a valid rua URI, as a p=none one (RFC 9989 section 4.10.1)
	if r.HasValidPolicy() {
		rec.Valid = true
		return rec
	}
	problem := dmarcPolicyProblem(r)
	if r.HasValidAggregateReportURI() {
		rec.Valid = true
		rec.Policy = utils.PtrTo(model.DMARCRecordPolicy("none"))
		if problem != "" {
			rec.Error = utils.PtrTo(problem + ", so receivers treat the record as p=none")
		}
		return rec
	}
	rec.Error = utils.PtrTo("DMARC record appears malformed")
	if problem != "" {
		rec.Error = utils.PtrTo(problem + " and rua= holds no valid address, so receivers ignore the record")
	}
	return rec
}

// dmarcPolicyProblem says which policy tag of r is invalid, or "".
func dmarcPolicyProblem(r *dmarc.Record) string {
	for _, diagnostic := range r.Diagnostics {
		for _, tag := range r.InvalidPolicyTags() {
			if diagnostic.Tag == tag {
				return fmt.Sprintf("%s=%s is not a DMARC policy", tag, diagnostic.Value)
			}
		}
	}
	return ""
}

// hasDMARCDiagnostic reports whether the value of a tag of r is invalid.
func hasDMARCDiagnostic(r *dmarc.Record, tag string) bool {
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Tag == tag {
			return true
		}
	}
	return false
}

// appliedDMARCPolicy returns the policy of a valid record applying to the From
// domain, and its tag: p for the domain publishing the record, sp or np for a
// subdomain. One read without discovering which applies only has p.
func appliedDMARCPolicy(rec *model.DMARCRecord) (policy, tag string) {
	if rec.AppliedPolicy != nil {
		return string(*rec.AppliedPolicy), string(utils.Deref(rec.AppliedTag))
	}
	if rec.Policy != nil {
		return string(*rec.Policy), "p"
	}
	return "none", "p"
}

// policyStrength orders the policies, from none to reject; any other value
// counts as none.
func policyStrength(policy string) int {
	return dmarc.Policy(policy).Strength()
}

// calculateDMARCScore scores the DMARC policy of the From domain. A sound
// policy earns bonuses taking it above 100, which the issues are not charged
// for: each costs what it takes from the check's 100 points.
func (d *DNSAnalyzer) calculateDMARCScore(results *model.DNSResults) (int, []model.Issue) {
	dmarc := results.DmarcRecord
	domain := results.FromDomain
	if dmarc != nil && dmarc.Domain != nil && *dmarc.Domain != "" {
		domain = *dmarc.Domain
	}

	if dmarc == nil || !dmarc.Valid {
		c := checkScore{score: 100}
		if dmarc != nil && strings.HasPrefix(utils.Deref(dmarc.Error), dmarcLookupFailure) {
			// As for SPF: the record may well be there, but no receiver
			// failing to read it either can apply it
			c.cap(0, newIssue(model.IssueTypeDmarcMissing, model.IssueSeverityHigh, domain,
				fmt.Sprintf("The DMARC record of %s could not be looked up (%s): receivers in the same situation can neither pass nor fail its mail.", domain, strings.TrimPrefix(*dmarc.Error, dmarcLookupFailure)),
				fmt.Sprintf("Check that the DNS servers of %s answer for _dmarc.%s and the names above it, then test again.", domain, domain)))
		} else if dmarc == nil || dmarc.Record == nil {
			c.cap(0, newIssue(model.IssueTypeDmarcMissing, model.IssueSeverityHigh, domain,
				fmt.Sprintf("%s publishes no DMARC policy. Gmail and Yahoo require one from bulk senders.", domain),
				fmt.Sprintf(`Publish a TXT record at _dmarc.%s, starting with "v=DMARC1; p=none; rua=mailto:<address>" to collect reports, then move to p=quarantine and p=reject once all your mail passes.`, domain)))
		} else {
			// Partial credit if a DMARC record exists but has issues
			message := "Receivers cannot parse the DMARC record and ignore it."
			if dmarc.Error != nil {
				message = *dmarc.Error + "."
			}
			advice := "Fix the syntax of the record: it must start with v=DMARC1, and give each tag once."
			if utils.Deref(dmarc.Error) == dmarcMultipleRecordsError {
				advice = fmt.Sprintf("Keep a single DMARC record at _dmarc.%s.", domain)
			}
			c.cap(20, newIssue(model.IssueTypeDmarcInvalid, model.IssueSeverityHigh, domain, message, advice))
		}
		return c.score, c.issues
	}

	// The best policy is worth 105, then strict alignment modes add 5 each.
	c := checkScore{score: 105}
	if dmarc.SpfAlignment != nil && *dmarc.SpfAlignment == model.DMARCRecordSpfAlignmentStrict {
		c.score += 5
	}
	if dmarc.DkimAlignment != nil && *dmarc.DkimAlignment == model.DMARCRecordDkimAlignmentStrict {
		c.score += 5
	}

	// Against the 105 of reject, quarantine costs 25 and none 50.
	policy, tag := appliedDMARCPolicy(dmarc)

	// A subdomain without a record of its own falls under the record of its
	// organizational domain, or of its PSD. The record is found under the
	// A-labels of the From domain, which may be written in U-labels.
	if results.FromDomain != "" && dmarc.Domain != nil &&
		domainname.ASCII(*dmarc.Domain) != domainname.ASCII(results.FromDomain) {
		c.note(newIssue(model.IssueTypeDmarcInherited, model.IssueSeverityInfo, results.FromDomain,
			fmt.Sprintf("%s publishes no DMARC record of its own: receivers apply the one of %s, and its %s=%s.", results.FromDomain, *dmarc.Domain, tag, policy),
			fmt.Sprintf("Nothing to do if this policy suits %s; publish a record at _dmarc.%s to give it another.", results.FromDomain, results.FromDomain)))
	}
	switch policy {
	case "quarantine":
		c.deduct(25, newIssue(model.IssueTypeDmarcPolicyQuarantine, model.IssueSeverityLow, domain,
			fmt.Sprintf("%s=quarantine sends failing mail to spam; %s=reject is the strongest protection.", tag, tag),
			fmt.Sprintf("Move to %s=reject once you are confident all your legitimate mail passes.", tag)))
	case "none":
		c.deduct(50, newIssue(model.IssueTypeDmarcPolicyNone, model.IssueSeverityLow, domain,
			"Mail failing DMARC is delivered as usual, so your domain is not protected from spoofing.",
			fmt.Sprintf("Once the aggregate reports show all your legitimate mail passing, move to %s=quarantine, then %s=reject.", tag, tag)))
	}

	// DMARCbis t=y downgrades the policy one level, which costs what that
	// level is worth on top. p=none has no level below: t=y changes nothing
	// there, and removing it would bring nothing back.
	effectivePolicy := policy
	if dmarc.TestMode != nil && *dmarc.TestMode {
		points := 0
		switch policy {
		case "reject":
			effectivePolicy, points = "quarantine", 25
		case "quarantine":
			effectivePolicy, points = "none", 25
		}
		if points > 0 {
			c.deduct(points, newIssue(model.IssueTypeDmarcTestMode, model.IssueSeverityMedium, domain,
				"Receivers apply your policy one level softer than published.",
				"Remove t=y once you are confident all your legitimate mail passes."))
		}
	}

	// Subdomain policy (sp tag): one weaker than the policy in effect costs
	// 30. When sp is what applies to the From domain, what it costs is
	// already charged above.
	effectiveSubPolicy := effectivePolicy
	if dmarc.SubdomainPolicy != nil && tag == "p" {
		effectiveSubPolicy = string(*dmarc.SubdomainPolicy)
		if policyStrength(effectiveSubPolicy) < policyStrength(effectivePolicy) {
			c.deduct(30, newIssue(model.IssueTypeDmarcSpWeaker, model.IssueSeverityLow, domain,
				fmt.Sprintf("sp=%s is weaker than the %s policy applied to the domain.", effectiveSubPolicy, effectivePolicy),
				fmt.Sprintf("Set sp=%s, or remove sp= so subdomains inherit the main policy.", policy)))
		}
	}

	// Non-existent subdomain policy (np tag, DMARCbis): same, against the
	// subdomain policy, unless np is what applies
	if dmarc.SubdomainPolicy != nil && tag == "sp" {
		effectiveSubPolicy = string(*dmarc.SubdomainPolicy)
	}
	if dmarc.NonexistentSubdomainPolicy != nil && tag != "np" {
		np := string(*dmarc.NonexistentSubdomainPolicy)
		if policyStrength(np) < policyStrength(effectiveSubPolicy) {
			c.deduct(30, newIssue(model.IssueTypeDmarcNpWeaker, model.IssueSeverityLow, domain,
				fmt.Sprintf("np=%s is weaker than the %s policy applied to existing subdomains, though spoofing a subdomain that does not exist is the easier attack.", np, effectiveSubPolicy),
				fmt.Sprintf("Set np=%s, or remove np= so they inherit it.", effectiveSubPolicy)))
		}
	}

	// pct= is a tag RFC 9989 removes, which receivers following it ignore
	// like any other they do not know (sections 4.7 and 9.3): it costs
	// nothing, but receivers still following RFC 7489 apply it.
	if dmarc.Percentage != nil {
		pct := *dmarc.Percentage
		severity := model.IssueSeverityInfo
		message := "pct=100 is the default of RFC 7489, and RFC 9989 removes the tag."
		advice := "Remove pct= from the record."
		if pct < 100 {
			severity = model.IssueSeverityLow
			message = fmt.Sprintf("RFC 9989 removes pct=: receivers following it apply the policy to all failing mail, while those still following RFC 7489 apply it to %d%% of it only, and treat the rest as if the policy were one level softer.", pct)
			advice = "Remove pct=, and use t=y instead while testing, which RFC 9989 introduces in its place (appendix A.6)."
		}
		c.note(newIssue(model.IssueTypeDmarcPctIgnored, severity, domain, message, advice))
	}

	// A policy that does not exist, which rua= saved from being ignored: on
	// top of what p=none costs, the record itself is invalid.
	if dmarc.Error != nil {
		c.deduct(25, newIssue(model.IssueTypeDmarcInvalid, model.IssueSeverityMedium, domain,
			fmt.Sprintf("%s.", *dmarc.Error),
			"Set p=, sp= and np= to none, quarantine or reject."))
	}

	// Records discarded on the way to the one applying: a domain may think
	// its own record applies, while receivers go on above it (RFC 9989
	// section 4.10, steps 2 and 6)
	if dmarc.TreeWalk != nil {
		for _, step := range *dmarc.TreeWalk {
			if step.Domain == domain {
				break
			}
			var message string
			switch step.Outcome {
			case model.DMARCTreeWalkStepOutcomeDiscarded:
				message = fmt.Sprintf("_dmarc.%s publishes %d DMARC records, which receivers all discard: the record of %s applies instead.", step.Domain, len(utils.Deref(step.Records)), domain)
			case model.DMARCTreeWalkStepOutcomeInvalid:
				message = fmt.Sprintf("The DMARC record of %s is invalid (%s), so receivers discard it: the record of %s applies instead.", step.Domain, utils.Deref(step.Error), domain)
			default:
				continue
			}
			c.note(newIssue(model.IssueTypeDmarcRecordsDiscarded, model.IssueSeverityMedium, step.Domain, message,
				fmt.Sprintf("Keep a single, valid DMARC record at _dmarc.%s, or remove it to rely on the one of %s.", step.Domain, domain)))
		}
	}

	if dmarc.InvalidReportUris != nil && len(*dmarc.InvalidReportUris) > 0 {
		c.deduct(10, newIssue(model.IssueTypeDmarcReportUriInvalid, model.IssueSeverityLow, domain,
			fmt.Sprintf("Receivers cannot send reports to %s: it is not a valid reporting URI.", strings.Join(*dmarc.InvalidReportUris, ", ")),
			"Write each address as a URI, such as rua=mailto:dmarc@example.com, and separate them with commas."))
	}

	// Tags receivers ignore. One that only differs from a known tag by case
	// gets a dmarc_tag_case issue instead.
	for _, tag := range utils.Deref(dmarc.UnknownTags) {
		if tag.Resembles == nil {
			c.note(newIssue(model.IssueTypeDmarcUnknownTag, model.IssueSeverityInfo, domain,
				fmt.Sprintf("%s= is no DMARC tag, so receivers ignore it.", tag.Name),
				fmt.Sprintf("Remove %s= from the record, unless a tag of that name is meant for a later version of DMARC.", tag.Name)))
		}
	}

	dmarcReportIssues(&c, dmarc, domain)

	// Valid URIs that not every receiver supports, such as https or a mailto
	// naming no address
	var unusable []string
	for _, uri := range utils.Deref(dmarc.ReportUris) {
		if uri.Valid && !uri.Usable {
			unusable = append(unusable, uri.Uri)
		}
	}
	if len(unusable) > 0 {
		c.note(newIssue(model.IssueTypeDmarcReportUriUnsupported, model.IssueSeverityLow, domain,
			fmt.Sprintf("Receivers may send no report to %s: the only reporting URIs they all support are mailto ones naming an address.", strings.Join(unusable, ", ")),
			"List a mailto address in the same tag, such as mailto:dmarc@example.com, to get the reports of every receiver."))
	}

	// What the record says is already scored as receivers following RFC 9989
	// read it, so this costs nothing more.
	if dmarc.MiscasedTags != nil && len(*dmarc.MiscasedTags) > 0 {
		var written, meant []string
		for _, name := range *dmarc.MiscasedTags {
			written = append(written, name+"=")
			meant = append(meant, strings.ToLower(name)+"=")
		}
		c.note(newIssue(model.IssueTypeDmarcTagCase, model.IssueSeverityMedium, domain,
			fmt.Sprintf("The record writes %s, which RFC 7489 read as %s. DMARCbis (RFC 9989) makes tag names case-sensitive, so receivers following it ignore the tag.", strings.Join(written, ", "), strings.Join(meant, ", ")),
			fmt.Sprintf("Write the tag names in lower case: %s.", strings.Join(meant, ", "))))
	}

	var deprecated []string
	if dmarc.DeprecatedRf != nil && *dmarc.DeprecatedRf {
		deprecated = append(deprecated, "rf=")
	}
	if dmarc.DeprecatedRi != nil && *dmarc.DeprecatedRi {
		deprecated = append(deprecated, "ri=")
	}
	if len(deprecated) > 0 {
		tags := strings.Join(deprecated, " and ")
		c.note(newIssue(model.IssueTypeDmarcDeprecatedTags, model.IssueSeverityInfo, domain,
			fmt.Sprintf("The record uses %s, which DMARCbis removes and receivers ignore.", tags),
			fmt.Sprintf("Remove %s from the record.", tags)))
	}

	return c.score, c.issues
}
