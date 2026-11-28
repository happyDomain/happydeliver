// This file is part of the happyDeliver (R) project.
// Copyright (c) 2026-2026 happyDomain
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
	"fmt"
	"slices"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// receivedReverseIssues compares the reverse name the receiving server wrote
// in the inbound Received header, when the message arrived, with what the DNS
// analysis resolves for the same address a moment later.
//
// Only a message this instance received is compared: the header was written by
// our own MTA seconds before the analysis, so a difference says the sender's DNS
// does not answer the same way every time. For an uploaded EML, the header may
// be months old and was written by someone else's resolver: a different answer
// tells nothing worth fixing.
//
// What is wrong right now is the PTR and FCrDNS checks' to report, and scored
// there; these issues cost nothing.
func receivedReverseIssues(hop *model.ReceivedHop, dns *model.DNSResults, source model.ReportSource) []model.Issue {
	if source != model.ReportSourceReceived || hop == nil || hop.ReverseAtReceipt == nil || dns == nil || dns.SenderIp == nil {
		return nil
	}
	ip := *dns.SenderIp
	if hop.Ip == nil || *hop.Ip != ip {
		return nil
	}

	var ptrs []string
	if dns.PtrRecords != nil {
		for _, ptr := range *dns.PtrRecords {
			ptrs = append(ptrs, domainname.ASCII(ptr))
		}
	}
	confirmed := dns.PtrForwardRecords != nil && slices.Contains(*dns.PtrForwardRecords, ip)

	atReceipt := domainname.ASCII(*hop.ReverseAtReceipt)

	var issue model.Issue
	switch {
	case atReceipt == "unknown":
		// Still unresolved: the PTR and FCrDNS checks say it already
		if len(ptrs) == 0 || !confirmed {
			return nil
		}
		issue = newIssue(model.IssueTypePtrUnresolvedAtReceipt, model.IssueSeverityMedium, ip,
			fmt.Sprintf("When the message arrived, the receiving server could not confirm a hostname for %s and wrote \"unknown\" in the Received header, yet %s resolves back to it now. Spam filters reading that header, like SpamAssassin's RDNS_NONE, hold the missing name against the message.", ip, ptrs[0]),
			fmt.Sprintf("A single failure can be a passing glitch on either side. If it comes back, make sure every name server of the reverse zone of %s, and of the zone holding %s, answers reliably and quickly: a lookup that fails or times out even now and then leaves receivers without a name for your server.", ip, ptrs[0]))

	case atReceipt == "" || slices.Contains(ptrs, atReceipt):
		return nil

	case len(ptrs) == 0:
		issue = newIssue(model.IssueTypePtrChangedSinceReceipt, model.IssueSeverityMedium, ip,
			fmt.Sprintf("When the message arrived, the receiving server confirmed %s as the name of %s, but no PTR record is found for it now.", atReceipt, ip),
			fmt.Sprintf("Make sure every name server of the reverse zone of %s answers reliably and returns the same PTR record: receivers asking at the wrong moment find none.", ip))

	default:
		issue = newIssue(model.IssueTypePtrChangedSinceReceipt, model.IssueSeverityMedium, ip,
			fmt.Sprintf("When the message arrived, the receiving server confirmed %s as the name of %s, but its PTR record now names %s.", atReceipt, ip, strings.Join(ptrs, ", ")),
			fmt.Sprintf("Make every name server of the reverse zone of %s return the same single PTR record: receivers seeing a different name each time cannot rely on any of them.", ip))
	}

	issue.Penalty = utils.PtrTo(0)
	return []model.Issue{issue}
}

// reverseDNSSymbols are the spam filter rules that score a client whose reverse
// name the receiving server could not confirm, as written in the Received
// header. SpamAssassin and rspamd both name theirs RDNS_NONE.
var reverseDNSSymbols = []string{"RDNS_NONE", "RDNS_DNSFAIL"}

// corroborateReverseDNS names the reverse DNS rules the spam filters raised on
// the issue explaining them, so a reader of the filter's verdict is sent to it.
//
// A filter reads the name the receiving server wrote when the message arrived:
// when the address resolves now, the Email Path explains the difference; when
// it still does not, the PTR or the FCrDNS check of the DNS section does.
func corroborateReverseDNS(headers *model.HeaderAnalysis, dns *model.DNSResults, sa *model.SpamAssassinResult, rspamd *model.RspamdResult) {
	raised := raisedRules(sa, rspamd, reverseDNSSymbols...)
	if len(raised) == 0 {
		return
	}
	var candidates []*model.Issue
	if headers != nil && headers.Issues != nil {
		candidates = append(candidates, findIssue(headers.Issues.ReceivedChain, model.IssueTypePtrUnresolvedAtReceipt))
	}
	if dns != nil && dns.Issues != nil {
		candidates = append(candidates,
			findIssue(dns.Issues.Ptr, model.IssueTypePtrMissing),
			findIssue(dns.Issues.Fcrdns, model.IssueTypeFcrdnsMismatch))
	}
	for _, issue := range candidates {
		if issue != nil {
			issue.Corroborate(raised...)
			return
		}
	}
}
