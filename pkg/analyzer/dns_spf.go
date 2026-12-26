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
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// checkSPFRecords looks up and validates SPF records for a domain, including
// resolving include: directives. session gives the macros of their targets a
// value; it is zero without a message.
func (d *DNSAnalyzer) checkSPFRecords(domain string, session spfSession) *[]model.SPFRecord {
	walk := &spfWalk{session: session, byDomain: make(map[string]*spfNode)}
	d.resolveSPFRecord(domain, walk, 0)

	records := make([]model.SPFRecord, len(walk.nodes))
	for i, node := range walk.nodes {
		records[i] = node.record
	}
	return &records
}

// spfWalk is what one resolution of an SPF policy carries from record to
// record.
type spfWalk struct {
	session spfSession
	// nodes are the records to report, in the order they were reached.
	nodes []*spfNode
	// byDomain holds every domain looked up, lowercased: one included twice
	// is only fetched once.
	byDomain map[string]*spfNode
}

// spfNode is a domain the resolution went through.
type spfNode struct {
	record model.SPFRecord
	// void tells that the TXT lookup came back with no answer.
	void bool
	cost spfCost
}

// spfCost is how many DNS lookups a receiver goes through to evaluate a record
// when nothing matches, those it leads to included: the worst case, the one
// the limits are about.
type spfCost struct {
	lookups int
	voids   int
	// partial tells that some target could not be followed.
	partial bool
}

// spfLookupLimit is how many DNS-querying terms one SPF evaluation may go
// through before receivers give up with a permerror (RFC 7208 section 4.6.4).
const spfLookupLimit = 10

// spfVoidLookupLimit is how many lookups returning nothing receivers put up
// with before failing the evaluation with a permerror (RFC 7208 section
// 4.6.4).
const spfVoidLookupLimit = 2

// isVoidAnswer tells whether a lookup came back with no answer at all, as
// RFC 7208 section 4.6.4 counts it: NXDOMAIN, or no record of the type asked.
// A lookup that failed otherwise is not void, merely unanswered.
func isVoidAnswer(err error, answers int) bool {
	if err != nil {
		return utils.IsDNSNotFound(err)
	}
	return answers == 0
}

// add counts a lookup leading to the record of node, nil when it could not be
// followed.
func (c *spfCost) add(node *spfNode) {
	c.lookups++
	if node == nil {
		c.partial = true
		return
	}
	if node.void {
		c.voids++
	}
	c.lookups += node.cost.lookups
	c.voids += node.cost.voids
	c.partial = c.partial || node.cost.partial
}

// countVoidHosts counts the a, mx and exists mechanisms of the record of
// domain whose lookup returns nothing. Those holding macros are left out,
// even when their value is known: an exists: naming the client is made to
// return nothing for those not listed, which leaves nothing to fix.
func (d *DNSAnalyzer) countVoidHosts(domain string, policy spfPolicy) (voids int) {
	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	for _, term := range policy.evaluated() {
		if hasSPFMacro(term.value) {
			continue
		}
		target := term.value
		if term.separator != ':' || target == "" {
			target = domain
		}

		void := false
		switch term.name {
		case "a", "exists":
			addrs, err := d.resolver.LookupHost(ctx, target)
			void = isVoidAnswer(err, len(addrs))
		case "mx":
			mxs, err := d.resolver.LookupMX(ctx, target)
			void = isVoidAnswer(err, len(mxs))
		}
		if void {
			voids++
		}
	}
	return voids
}

// resolveSPFRecord looks up the SPF record of domain and adds it to walk, then
// those it redirects to and includes. A depth of 0 is the primary domain's
// record, not an included one. A domain already gone through is returned as it
// stands.
func (d *DNSAnalyzer) resolveSPFRecord(domain string, walk *spfWalk, depth int) *spfNode {
	const maxDepth = 10 // Prevent infinite recursion

	// Until it is resolved, what a record costs is unknown: one leading back
	// to itself finds it so.
	node := &spfNode{record: model.SPFRecord{Domain: &domain}, cost: spfCost{partial: true}}

	if depth > maxDepth {
		node.record.Error = utils.PtrTo("Maximum SPF include depth exceeded")
		walk.nodes = append(walk.nodes, node)
		return node
	}

	// Prevent circular references
	key := strings.ToLower(domain)
	if seen := walk.byDomain[key]; seen != nil {
		return seen
	}
	walk.byDomain[key] = node

	ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
	defer cancel()

	txtRecords, err := d.resolver.LookupTXT(ctx, domain)
	node.void = isVoidAnswer(err, len(txtRecords))
	if errors.Is(err, errDNSBudget) && depth > 0 {
		// Left out of the report: an entry would have the record charged for
		// it, and there may be thousands of them.
		return node
	}
	walk.nodes = append(walk.nodes, node)
	if err != nil {
		node.record.Error = utils.PtrTo(fmt.Sprintf("Failed to lookup TXT records: %s", formatDNSError(err)))
		return node
	}

	// Find SPF record (starts with "v=spf1")
	spfCount := 0
	for _, txt := range txtRecords {
		if isSPFRecord(txt) {
			node.record.Record = &txt
			spfCount++
		}
	}
	if spfCount == 0 {
		node.record.Error = utils.PtrTo(noSPFRecordError(txtRecords))
		return node
	}

	if spfCount > 1 {
		node.record.Error = utils.PtrTo("Multiple SPF records found (RFC violation)")
		return node
	}

	policy := parseSPF(*node.record.Record)
	if err := policy.validate(depth == 0); err != nil {
		node.record.Error = utils.PtrTo(err.Error())
	} else {
		node.record.Valid = true
		node.record.AllQualifier = policy.allQualifier()
	}

	// redirect= only applies once every mechanism failed to match (RFC 7208
	// section 6.1), so the includes are evaluated all the same.
	var cost spfCost
	follow := func(target string) {
		// A target whose macros have no known value names no domain: looked
		// up as written, it would be taken for a missing record.
		name, known := walk.session.expand(target, domain)
		if !known || name == "" {
			cost.add(nil)
			return
		}
		if hasSPFMacro(target) {
			if node.record.MacroTargets == nil {
				node.record.MacroTargets = &map[string]string{}
			}
			(*node.record.MacroTargets)[target] = name
		}
		cost.add(d.resolveSPFRecord(name, walk, depth+1))
	}
	if target := policy.redirect(); target != "" {
		follow(target)
	}
	for _, term := range policy.evaluated() {
		switch term.name {
		case "include":
			follow(term.value)
		case "a", "mx", "ptr", "exists":
			cost.lookups++
		}
	}
	cost.voids += d.countVoidHosts(domain, policy)

	node.setCost(cost)
	return node
}

// setCost records what evaluating the record of the node takes.
func (n *spfNode) setCost(cost spfCost) {
	n.cost = cost
	n.record.DnsLookups = &n.cost.lookups
	n.record.VoidLookups = &n.cost.voids
	if cost.partial {
		n.record.DnsLookupsPartial = utils.PtrTo(true)
	}
}

// heloLookupName normalizes the hostname announced at HELO/EHLO into a name that
// could carry a policy of its own, or returns "" when the announcement is not
// one.
//
// That name is taken verbatim from the Received header and is not always a
// hostname: Postfix writes "unknown" when the reverse lookup fails, RFC 5321
// section 4.1.3 allows an address literal, a single label can never hold a
// policy, and what is left is not even always well formed. Recommending a record
// for any of those would be nonsense, and the announcement being bogus is
// already reported by the HELO/PTR check.
func heloLookupName(helo string) string {
	// In A-labels, the form queried and published
	name := domainname.ASCII(helo)

	switch {
	case name == "" || name == "unknown":
		// Postfix's placeholder for a client it could not resolve
		return ""
	case strings.HasPrefix(name, "["):
		// Address literal: [192.0.2.1] or [IPv6:2001:db8::1]
		return ""
	case net.ParseIP(name) != nil:
		// Bare address, as announced by some clients
		return ""
	case !strings.Contains(name, "."):
		// Single label (localhost, a LAN name): nothing publishable under it
		return ""
	case !domainname.IsHostname(name):
		// Malformed announcement (an empty label, an underscore, a stray
		// character): no such name could be queried, let alone published
		return ""
	}

	return name
}

// noSPFRecordError explains the absence of an SPF record, hinting at the likely
// misconfiguration (or misbehaving resolver) when a record of another known
// type was served at the SPF location instead.
func noSPFRecordError(txtRecords []string) string {
	for _, txt := range txtRecords {
		if desc := describeMisplacedRecord(leadingVersion(txt), "SPF"); desc != "" {
			return fmt.Sprintf("No SPF record found (%s is published at this location instead; this is a misconfiguration)", desc)
		}
	}
	return "No SPF record found"
}

// spfPolicyIndex returns the position of the record whose all mechanism
// decides for the domain.
//
// The report is all the scoring has, and it does not tell which record a
// redirect= leads to: only the record itself does. When the target is not in
// the report, the search stops there, as any other record, such as an include,
// is no policy for the domain.
func spfPolicyIndex(records []model.SPFRecord) int {
	index := 0
	for records[index].Valid && records[index].Record != nil {
		target := parseSPF(*records[index].Record).redirect()
		if target == "" {
			break
		}
		if name, expanded := utils.Deref(records[index].MacroTargets)[target]; expanded {
			target = name
		}
		// Targets come after the record naming them
		next := slices.IndexFunc(records[index+1:], func(r model.SPFRecord) bool {
			return r.Domain != nil && strings.EqualFold(*r.Domain, target)
		})
		if next < 0 {
			break
		}
		index += 1 + next
	}
	return index
}

func (d *DNSAnalyzer) calculateSPFScore(results *model.DNSResults) (int, []model.Issue) {
	domain := results.FromDomain
	if results.RpDomain != nil && *results.RpDomain != "" {
		domain = *results.RpDomain
	}
	publish := fmt.Sprintf(`Publish a TXT record on %s listing your sending servers, ending with -all: for instance "v=spf1 include:<your provider> -all".`, domain)

	c := checkScore{score: 100}

	// SPF is essential for email authentication
	if results.SpfRecords == nil || len(*results.SpfRecords) == 0 {
		c.cap(0, newIssue(model.IssueTypeSpfMissing, model.IssueSeverityHigh, domain,
			fmt.Sprintf("%s publishes no SPF record, so receivers cannot tell which servers may send its mail.", domain),
			publish))
		return c.score, c.issues
	}

	mainSPFIndex := spfPolicyIndex(*results.SpfRecords)
	mainSPF := (*results.SpfRecords)[mainSPFIndex]
	if mainSPF.Domain != nil {
		domain = *mainSPF.Domain
	}

	if !mainSPF.Valid {
		reason := "invalid record"
		if mainSPF.Error != nil {
			reason = *mainSPF.Error
		}
		if mainSPF.Record == nil {
			message := fmt.Sprintf("%s publishes no SPF record, so receivers cannot tell which servers may send its mail.", domain)
			if mainSPF.Error != nil && !strings.HasPrefix(*mainSPF.Error, "No SPF record") {
				message = fmt.Sprintf("The SPF record of %s cannot be read: %s.", domain, reason)
			}
			c.cap(0, newIssue(model.IssueTypeSpfMissing, model.IssueSeverityHigh, domain, message, publish))
		} else {
			// Partial credit if SPF record exists but has issues
			c.cap(25, newIssue(model.IssueTypeSpfInvalid, model.IssueSeverityHigh, domain,
				fmt.Sprintf("The SPF record of %s is invalid: %s.", domain, reason),
				"Fix the record so that receivers can evaluate it; until then they treat it as a permanent error."))
		}
		return c.score, c.issues
	}

	// Past the lookup limit, receivers stop evaluating with a permerror,
	// whichever server sent the message: the sender's record is what counts,
	// every include and redirect it leads to included.
	if root := (*results.SpfRecords)[0]; root.DnsLookups != nil && *root.DnsLookups > spfLookupLimit {
		rootDomain := domain
		if root.Domain != nil {
			rootDomain = *root.Domain
		}
		c.cap(25, newIssue(model.IssueTypeSpfTooManyLookups, model.IssueSeverityHigh, rootDomain,
			fmt.Sprintf("Evaluating the SPF record of %s takes %d DNS lookups, more than the %d receivers allow: they stop with a permanent error, so SPF fails for every message.", rootDomain, *root.DnsLookups, spfLookupLimit),
			"Remove the include: of services that no longer send your mail, replace a, mx and ptr with the ip4: and ip6: addresses they stand for, or ask a provider for a lighter include."))
	}

	// Lookups answering nothing are counted apart: past two, receivers stop
	// with a permerror as surely as past the lookup limit.
	if root := (*results.SpfRecords)[0]; root.VoidLookups != nil && *root.VoidLookups > 0 {
		rootDomain := domain
		if root.Domain != nil {
			rootDomain = *root.Domain
		}
		advice := "Remove the mechanisms pointing to names that no longer exist: an include: of a former provider, an a: or mx: of a decommissioned host."
		if *root.VoidLookups > spfVoidLookupLimit {
			c.cap(25, newIssue(model.IssueTypeSpfVoidLookups, model.IssueSeverityHigh, rootDomain,
				fmt.Sprintf("Evaluating the SPF record of %s runs into %d lookups returning nothing, more than the %d receivers allow (RFC 7208 section 4.6.4): most of them stop with a permanent error.", rootDomain, *root.VoidLookups, spfVoidLookupLimit),
				advice))
		} else {
			c.note(newIssue(model.IssueTypeSpfVoidLookups, model.IssueSeverityMedium, rootDomain,
				fmt.Sprintf("Evaluating the SPF record of %s runs into %d lookup(s) returning nothing. Receivers tolerate up to %d before failing with a permanent error.", rootDomain, *root.VoidLookups, spfVoidLookupLimit),
				advice))
		}
	}

	// The ptr mechanism is slow, unreliable, and ignored by some receivers
	// (RFC 7208 section 5.5): wherever it hides in the policy, it is worth
	// replacing.
	for _, r := range *results.SpfRecords {
		if r.Record == nil || !parseSPF(*r.Record).hasMechanism("ptr") {
			continue
		}
		where := domain
		if r.Domain != nil {
			where = *r.Domain
		}
		c.deduct(10, newIssue(model.IssueTypeSpfPtr, model.IssueSeverityMedium, where,
			fmt.Sprintf("The SPF record of %s uses the ptr mechanism, which RFC 7208 section 5.5 says not to use: it is slow, costs extra lookups, and some receivers ignore it.", where),
			"Replace ptr with the ip4: and ip6: ranges, or the a: hostnames, of the servers it was meant to authorize."))
		break
	}

	// Check if DMARC is configured with strict policy as all mechanism is less significant
	dmarcStrict := false
	if results.DmarcRecord != nil && results.DmarcRecord.Valid {
		policy, _ := appliedDMARCPolicy(results.DmarcRecord)
		dmarcStrict = policy == "quarantine" || policy == "reject"
	}

	// Deduct points based on the all mechanism qualifier
	endStrict := "End the record with -all."
	// A record without an all mechanism ends neutral, as ?all does
	// (RFC 7208, 4.7): it is read the same.
	qualifier := "?"
	if mainSPF.AllQualifier != nil {
		qualifier = string(*mainSPF.AllQualifier)
	} else if mainSPF.Record != nil {
		target := parseSPF(*mainSPF.Record).redirect()
		name := utils.Deref(mainSPF.MacroTargets)[target]
		reported := slices.ContainsFunc(*results.SpfRecords, func(r model.SPFRecord) bool {
			return r.Domain != nil && strings.EqualFold(*r.Domain, name)
		})
		if hasSPFMacro(target) && !reported {
			// The record it redirects to decides, and was not found out. One
			// in the report would have been the main one, if it did not lead
			// back here: such a loop decides nothing.
			qualifier = ""
		}
	}
	switch qualifier {
	case "-":
		// Strict fail - no deduction, this is the recommended policy
	case "~":
		// Softfail - if DMARC is quarantine or reject, treat it mostly like strict fail
		advice := "End the record with -all once you are sure it lists every server that sends your mail."
		if dmarcStrict {
			c.cap(95, newIssue(model.IssueTypeSpfAllSoftfail, model.IssueSeverityLow, domain,
				"Mail from unlisted servers only soft-fails; your enforced DMARC policy does most of the rejecting.", advice))
		} else {
			c.cap(75, newIssue(model.IssueTypeSpfAllSoftfail, model.IssueSeverityLow, domain,
				"Mail from unlisted servers only soft-fails, and no enforcing DMARC policy backs it up.", advice))
		}
	case "+":
		// Pass - severe penalty, unless DMARC catches what it lets through
		message := fmt.Sprintf("The SPF record of %s ends with +all: anyone on the Internet may send mail in its name.", domain)
		advice := "End the record with -all, after listing the servers that actually send your mail."
		if dmarcStrict {
			c.cap(75, newIssue(model.IssueTypeSpfAllPass, model.IssueSeverityHigh, domain,
				message+" Your enforced DMARC policy limits the damage.", advice))
		} else {
			c.cap(50, newIssue(model.IssueTypeSpfAllPass, model.IssueSeverityHigh, domain, message, advice))
		}
	case "?":
		// Neutral - severe penalty, unless DMARC catches what it lets through
		message := fmt.Sprintf("The SPF record of %s ends with ?all, so unlisted servers are neither accepted nor rejected.", domain)
		if mainSPF.AllQualifier == nil {
			message = fmt.Sprintf("The SPF record of %s ends with no all mechanism, so unlisted servers are neither accepted nor rejected.", domain)
		}
		if dmarcStrict {
			c.cap(75, newIssue(model.IssueTypeSpfAllNeutral, model.IssueSeverityLow, domain,
				message+" Your enforced DMARC policy does the rejecting instead.", endStrict))
		} else {
			c.cap(50, newIssue(model.IssueTypeSpfAllNeutral, model.IssueSeverityMedium, domain, message, endStrict))
		}
	}

	// An included record that cannot be fetched or parsed makes receivers
	// fail the whole evaluation with a permerror. The score does not count
	// it yet; the issue says so rather than staying silent.
	for i, r := range *results.SpfRecords {
		if i == mainSPFIndex || r.Valid || (r.Record != nil && parseSPF(*r.Record).writtenRedirect() != "") {
			continue
		}
		included := ""
		if r.Domain != nil {
			included = *r.Domain
		}
		reason := ""
		if r.Error != nil {
			reason = ": " + *r.Error
		}
		// The whole record then fails to evaluate, as an invalid one does.
		c.cap(25, newIssue(model.IssueTypeSpfIncludeInvalid, model.IssueSeverityHigh, included,
			fmt.Sprintf("The SPF record included from %s cannot be evaluated%s. Receivers that cannot follow an include: treat the whole record as a permanent error.", included, reason),
			fmt.Sprintf("Fix the record of %s, or remove the include: pointing to it.", included)))
	}

	return c.score, c.issues
}

// heloSPFIssues is what the policy of the HELO hostname calls for, which
// costs nothing: it is never scored, it only keeps the section from A+ (see
// heloSPFLacking). Most relays publish no policy for their own hostname,
// which is not a misconfiguration; publishing one lets receivers
// authenticate the HELO identity too, which matters for bounces, where the
// envelope sender is empty and HELO is all SPF can check. Who can publish it
// depends on whose hostname it is.
func heloSPFIssues(results *model.DNSResults) (issues []model.Issue) {
	if results.HeloSpfRecords == nil || len(*results.HeloSpfRecords) == 0 {
		return nil
	}
	helo := &(*results.HeloSpfRecords)[0]
	if helo.Domain == nil || *helo.Domain == "" {
		return nil
	}
	if helo.Valid {
		return []model.Issue{}
	}
	host := domainname.ASCII(*helo.Domain)

	sender := results.FromDomain
	if results.RpDomain != nil && *results.RpDomain != "" {
		sender = *results.RpDomain
	}
	own := false
	for _, domain := range []string{domainname.ASCII(sender), domainname.Organizational(sender)} {
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			own = true
		}
	}

	c := checkScore{score: 100}
	if helo.Record != nil {
		reason := ""
		if helo.Error != nil {
			reason = ": " + *helo.Error
		}
		advice := fmt.Sprintf("Fix the policy published for %s.", host)
		if !own {
			advice = fmt.Sprintf("Report it to your email provider: %s belongs to the infrastructure that relayed your message, so only its operator can fix it.", host)
		}
		c.note(newIssue(model.IssueTypeHeloSpfInvalid, model.IssueSeverityInfo, host,
			fmt.Sprintf("%s publishes a policy that cannot be evaluated%s.", host, reason), advice))
	} else {
		suggested := fmt.Sprintf(`%s. IN TXT "v=spf1 a -all"`, host)
		advice := fmt.Sprintf("Publish %s. The a mechanism authorizes the address the hostname resolves to, so the record survives a change of IP.", suggested)
		if !own {
			advice = fmt.Sprintf("Ask your email provider to publish %s: the hostname belongs to their infrastructure, not to your domain.", suggested)
		}
		c.note(newIssue(model.IssueTypeHeloSpfMissing, model.IssueSeverityInfo, host,
			fmt.Sprintf("Receivers could authenticate %s on top of the envelope sender, and it is the only identity SPF can check on a bounce. Optional: it does not affect the score, but the DNS section only grades A+ with it.", host),
			advice))
	}
	return c.issues
}

// heloSPFLacking tells whether the HELO hostname was checked and publishes no
// valid SPF policy. A HELO that could not be checked, as for an uploaded
// message, lacks nothing: it was never testable.
func heloSPFLacking(results *model.DNSResults) bool {
	if results.HeloSpfRecords == nil || len(*results.HeloSpfRecords) == 0 {
		return false
	}
	helo := (*results.HeloSpfRecords)[0]
	return helo.Domain != nil && *helo.Domain != "" && !helo.Valid
}
