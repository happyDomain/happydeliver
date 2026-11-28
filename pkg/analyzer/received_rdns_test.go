// This file is part of the happyDeliver (R) project.
// Copyright (c) 2026 happyDomain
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
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

func TestParseReceivedReverseAtReceipt(t *testing.T) {
	h := NewHeaderAnalyzer()
	tests := []struct {
		name     string
		received string
		expect   *string
	}{
		{"Postfix confirmed", "from mail.example.com (mail.example.com [192.0.2.1]) by mx.example.net (Postfix) with ESMTPS id A1; Mon, 23 Nov 2026 22:35:13 +0000", utils.PtrTo("mail.example.com")},
		{"Postfix unknown", "from mail.example.com (unknown [192.0.2.1]) (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)) by mx.example.net (Postfix) with ESMTPS id A1; Mon, 23 Nov 2026 22:35:13 +0000", utils.PtrTo("unknown")},
		{"Trailing dot", "from helo.example.com (Mail.Example.com. [192.0.2.1]) by mx.example.net with ESMTP", utils.PtrTo("Mail.Example.com")},
		{"IPv6", "from mail.example.com (mail.example.com [IPv6:2001:db8::1]) by mx.example.net with ESMTP", utils.PtrTo("mail.example.com")},
		{"Exim, no reverse", "from mail.example.com ([192.0.2.1] helo=mail.example.com) by mx.example.net with esmtps", nil},
		{"No parenthetical", "from mail.example.com by mx.example.net with SMTP", nil},
		{"By first", "by mx.example.net (Postfix, from userid 1000) id A1; Mon, 23 Nov 2026 22:35:13 +0000", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hop := h.parseReceivedHeader(tt.received)
			got := hop.ReverseAtReceipt
			if (got == nil) != (tt.expect == nil) || (got != nil && *got != *tt.expect) {
				t.Errorf("ReverseAtReceipt = %q (nil: %v), want %q (nil: %v)", deref(got), got == nil, deref(tt.expect), tt.expect == nil)
			}
		})
	}
}

func TestReceivedReverseIssues(t *testing.T) {
	const ip = "192.0.2.1"
	dns := func(ptrs []string, forward []string) *model.DNSResults {
		return &model.DNSResults{SenderIp: utils.PtrTo(ip), PtrRecords: &ptrs, PtrForwardRecords: &forward}
	}
	hop := func(reverse string) *model.ReceivedHop {
		return &model.ReceivedHop{Ip: utils.PtrTo(ip), ReverseAtReceipt: utils.PtrTo(reverse)}
	}
	confirmed := dns([]string{"mail.example.com."}, []string{ip})

	tests := []struct {
		name   string
		hop    *model.ReceivedHop
		dns    *model.DNSResults
		source model.ReportSource
		expect model.IssueType
	}{
		{"unknown then confirmed", hop("unknown"), confirmed, model.ReportSourceReceived, model.IssueTypePtrUnresolvedAtReceipt},
		{"unknown and still unconfirmed", hop("unknown"), dns([]string{"mail.example.com."}, []string{"198.51.100.1"}), model.ReportSourceReceived, ""},
		{"unknown and no PTR", hop("unknown"), dns(nil, nil), model.ReportSourceReceived, ""},
		{"same name", hop("Mail.Example.com"), confirmed, model.ReportSourceReceived, ""},
		{"one of several names", hop("other.example.com"), dns([]string{"mail.example.com.", "other.example.com."}, []string{ip}), model.ReportSourceReceived, ""},
		{"same name in U-labels", hop("mail.exämple.de"), dns([]string{"mail.xn--exmple-cua.de."}, []string{ip}), model.ReportSourceReceived, ""},
		{"different name", hop("old.example.com"), confirmed, model.ReportSourceReceived, model.IssueTypePtrChangedSinceReceipt},
		{"name then no PTR", hop("mail.example.com"), dns(nil, nil), model.ReportSourceReceived, model.IssueTypePtrChangedSinceReceipt},
		{"uploaded EML", hop("unknown"), confirmed, model.ReportSourceUploaded, ""},
		{"other hop than the checked IP", &model.ReceivedHop{Ip: utils.PtrTo("198.51.100.1"), ReverseAtReceipt: utils.PtrTo("unknown")}, confirmed, model.ReportSourceReceived, ""},
		{"header says nothing", &model.ReceivedHop{Ip: utils.PtrTo(ip)}, confirmed, model.ReportSourceReceived, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := receivedReverseIssues(tt.hop, tt.dns, tt.source)
			if tt.expect == "" {
				if len(issues) != 0 {
					t.Fatalf("expected no issue, got %v", issues[0].Type)
				}
				return
			}
			if len(issues) != 1 || issues[0].Type != tt.expect {
				t.Fatalf("expected one %s issue, got %v", tt.expect, issues)
			}
			if issues[0].Severity != model.IssueSeverityMedium || issues[0].Penalty == nil || *issues[0].Penalty != 0 {
				t.Errorf("expected a medium issue costing nothing, got %v / %v", issues[0].Severity, issues[0].Penalty)
			}
			if issues[0].Location == nil || *issues[0].Location != ip {
				t.Errorf("expected the issue located at %s", ip)
			}
		})
	}
}

func TestCorroborateReverseDNS(t *testing.T) {
	issue := func(issueType model.IssueType) *[]model.Issue {
		return &[]model.Issue{{Type: issueType}}
	}
	sa := &model.SpamAssassinResult{Tests: &[]string{"DKIM_VALID", "RDNS_NONE"}}
	rspamd := &model.RspamdResult{Symbols: map[string]model.SpamTestDetail{"RDNS_DNSFAIL": {}, "RDNS_NONE": {}}}

	t.Run("the path explains it when the address resolves now", func(t *testing.T) {
		headers := &model.HeaderAnalysis{Issues: &model.HeaderIssues{ReceivedChain: issue(model.IssueTypePtrUnresolvedAtReceipt)}}
		dns := &model.DNSResults{Issues: &model.DNSIssues{Fcrdns: issue(model.IssueTypeFcrdnsMismatch)}}
		corroborateReverseDNS(headers, dns, sa, rspamd)

		got := (*headers.Issues.ReceivedChain)[0].CorroboratedBy
		if got == nil || len(*got) != 2 || (*got)[0] != "RDNS_NONE" || (*got)[1] != "RDNS_DNSFAIL" {
			t.Errorf("CorroboratedBy = %v, want [RDNS_NONE RDNS_DNSFAIL]", got)
		}
		if (*dns.Issues.Fcrdns)[0].CorroboratedBy != nil {
			t.Error("the FCrDNS issue should be left alone")
		}
	})

	t.Run("the PTR check explains it when there is no PTR", func(t *testing.T) {
		dns := &model.DNSResults{Issues: &model.DNSIssues{Ptr: issue(model.IssueTypePtrMissing)}}
		corroborateReverseDNS(&model.HeaderAnalysis{Issues: &model.HeaderIssues{}}, dns, sa, nil)

		got := (*dns.Issues.Ptr)[0].CorroboratedBy
		if got == nil || len(*got) != 1 || (*got)[0] != "RDNS_NONE" {
			t.Errorf("CorroboratedBy = %v, want [RDNS_NONE]", got)
		}
	})

	t.Run("the FCrDNS check explains it otherwise", func(t *testing.T) {
		dns := &model.DNSResults{Issues: &model.DNSIssues{Fcrdns: issue(model.IssueTypeFcrdnsMismatch)}}
		corroborateReverseDNS(nil, dns, sa, nil)

		if (*dns.Issues.Fcrdns)[0].CorroboratedBy == nil {
			t.Error("expected the FCrDNS issue to name RDNS_NONE")
		}
	})

	t.Run("nothing when no filter raised the rule", func(t *testing.T) {
		dns := &model.DNSResults{Issues: &model.DNSIssues{Fcrdns: issue(model.IssueTypeFcrdnsMismatch)}}
		corroborateReverseDNS(nil, dns, &model.SpamAssassinResult{Tests: &[]string{"DKIM_VALID"}}, nil)

		if (*dns.Issues.Fcrdns)[0].CorroboratedBy != nil {
			t.Error("expected no corroboration")
		}
	})
}
