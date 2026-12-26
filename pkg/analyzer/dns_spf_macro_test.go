// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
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
	"strings"
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// TestSPFMacroExpansion holds the examples of RFC 7208 section 7.4, made into
// names where the RFC expands a lone macro.
func TestSPFMacroExpansion(t *testing.T) {
	v4 := newSPFSession("192.0.2.3", "mx.example.org", "strong-bad", "email.example.com")
	v6 := newSPFSession("2001:db8::cb01", "mx.example.org", "strong-bad", "email.example.com")

	tests := []struct {
		name    string
		session spfSession
		target  string
		want    string // "" when it cannot be expanded
	}{
		{"no macro", spfSession{}, "_spf.example.com", "_spf.example.com"},
		{"o", v4, "%{o}", "email.example.com"},
		{"d", v4, "%{d}", "email.example.com"},
		{"d4", v4, "%{d4}", "email.example.com"},
		{"d2", v4, "%{d2}", "example.com"},
		{"d1", v4, "%{d1}", "com"},
		{"dr", v4, "%{dr}", "com.example.email"},
		{"d2r", v4, "%{d2r}", "example.email"},
		{"l", v4, "%{l}", "strong-bad"},
		{"l-", v4, "%{l-}", "strong.bad"},
		{"lr-", v4, "%{lr-}", "bad.strong"},
		{"l1r-", v4, "%{l1r-}", "strong"},
		{"ir v4", v4, "%{ir}.%{v}._spf.%{d2}", "3.2.0.192.in-addr._spf.example.com"},
		{"lr- lp", v4, "%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.com"},
		{"lr- ir", v4, "%{lr-}.lp.%{ir}.%{v}._spf.%{d2}", "bad.strong.lp.3.2.0.192.in-addr._spf.example.com"},
		{"d2 trusted", v4, "%{d2}.trusted-domains.example.net", "example.com.trusted-domains.example.net"},
		{"ir v6", v6, "%{ir}.%{v}._spf.%{d2}", "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"},
		{"h", v4, "%{i}._ip.%{h}._ehlo.%{d}._spf.example.net", "192.0.2.3._ip.mx.example.org._ehlo.email.example.com._spf.example.net"},
		{"upper case", v4, "%{IR}.%{D2}", "3.2.0.192.example.com"},
		{"mapped address", newSPFSession("::ffff:192.0.2.3", "", "", ""), "%{i}.%{v}", "192.0.2.3.in-addr"},
		{"no local part", newSPFSession("", "", "", "example.com"), "%{l}.%{o}", "postmaster.example.com"},

		{"d alone needs no message", spfSession{}, "%{d}._spf.example.net", "email.example.com._spf.example.net"},
		{"unknown address", spfSession{}, "%{i}.example.com", ""},
		{"unknown sender", newSPFSession("192.0.2.3", "", "", ""), "%{l}.example.com", ""},
		{"validated name", v4, "%{p}.example.com", ""},
		{"reserved to exp=", v4, "%{t}.example.com", ""},
		{"no label kept", v4, "%{d0}.example.com", ""},
		{"malformed", v4, "%{d.example.com", ""},
		{"lone percent", v4, "%d.example.com", ""},
		{"one malformed among others", v4, "%{d}.%{z}.example.com", ""},
		{"escapes", v4, "a%_b.example.com", ""},
		{"a name the resolver would not ask", newSPFSession("", "", "bounce+tag", "example.com"), "%{l}.example.com", ""},
		{"a label ending with a hyphen", newSPFSession("", "", "news-", "example.com"), "%{l}._spf.%{o}", ""},
		{"a label starting with a hyphen", newSPFSession("", "", "-news", "example.com"), "%{l}._spf.%{o}", ""},
		{"digits alone", v4, "%{i}", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, known := tt.session.expand(tt.target, "email.example.com")
			if got != tt.want || known != (tt.want != "") {
				t.Errorf("expand(%q) = %q, %v, want %q", tt.target, got, known, tt.want)
			}
		})
	}
}

func TestSPFMacroExpansionTooLong(t *testing.T) {
	long := strings.Repeat("a23456789.", 25) + "example.com"
	got, known := spfSession{}.expand("%{d}._spf.example.net", long)
	if !known || len(got) > maxDNSNameLength || !strings.HasSuffix(got, ".example.com._spf.example.net") || !strings.HasPrefix(got, "a23456789.") {
		t.Errorf("expand = %q (%d), %v, want whole labels dropped from the left", got, len(got), known)
	}
}

func TestParseSPFTermWithASlashInAMacro(t *testing.T) {
	if got := parseSPFTerm("a:%{l/r}.example.com/24").value; got != "%{l/r}.example.com" {
		t.Errorf("value = %q, want the prefix length alone left out", got)
	}
}

// TestAnalyzeDNSFollowsSPFMacros checks that the targets holding macros are
// followed for a message this instance received, and only then.
func TestAnalyzeDNSFollowsSPFMacros(t *testing.T) {
	const include = "%{i}._ip.%{h}._ehlo.%{d}._spf.example.net"
	const expanded = "192.0.2.10._ip.mx.example.com._ehlo.bounces.example.com._spf.example.net"

	email, err := mailmsg.Parse([]byte("Return-Path: <news@bounces.example.com>\r\nFrom: alice@example.com\r\nSubject: hi\r\n\r\nHello\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	analyze := func(record string, txt map[string][]string, source model.ReportSource) (*model.DNSResults, int, []model.Issue) {
		all := map[string][]string{"bounces.example.com": {record}}
		for name, txts := range txt {
			all[name] = txts
		}
		d := newFakeAnalyzer(&fakeResolver{txt: all})
		results := d.AnalyzeDNS(email, &model.HeaderAnalysis{DomainAlignment: &model.DomainAlignment{
			FromDomain:       utils.PtrTo("example.com"),
			ReturnPathDomain: utils.PtrTo("bounces.example.com"),
		}}, &model.ReceivedHop{Ip: utils.PtrTo("192.0.2.10"), From: utils.PtrTo("mx.example.com")}, source)
		score, issues := d.calculateSPFScore(results)
		return results, score, issues
	}

	t.Run("include", func(t *testing.T) {
		results, score, issues := analyze("v=spf1 include:"+include+" -all", map[string][]string{expanded: {"v=spf1 ip4:192.0.2.10 -all"}}, model.ReportSourceReceived)
		records := *results.SpfRecords
		if len(records) != 2 || *records[1].Domain != expanded {
			t.Fatalf("records = %+v, want the include followed to %s", records, expanded)
		}
		if got := utils.Deref(records[0].MacroTargets)[include]; got != expanded {
			t.Errorf("MacroTargets[%s] = %q, want %q", include, got, expanded)
		}
		if utils.Deref(records[0].DnsLookupsPartial) || utils.Deref(records[0].DnsLookups) != 1 {
			t.Errorf("DnsLookups = %d, partial = %v, want 1, complete", utils.Deref(records[0].DnsLookups), utils.Deref(records[0].DnsLookupsPartial))
		}
		if score != 100 || len(issues) != 0 {
			t.Errorf("score = %d, issues = %v, want 100 and none", score, issueTypes(issues))
		}
	})

	t.Run("include of nothing", func(t *testing.T) {
		_, score, issues := analyze("v=spf1 include:"+include+" -all", nil, model.ReportSourceReceived)
		if score != 25 || hasIssue(issues, model.IssueTypeSpfIncludeInvalid) == nil {
			t.Errorf("score = %d, issues = %v, want 25 and spf_include_invalid", score, issueTypes(issues))
		}
	})

	t.Run("redirect", func(t *testing.T) {
		_, score, issues := analyze("v=spf1 redirect=%{l}._spf.%{o}", map[string][]string{"news._spf.bounces.example.com": {"v=spf1 ip4:192.0.2.10 ~all"}}, model.ReportSourceReceived)
		if issue := hasIssue(issues, model.IssueTypeSpfAllSoftfail); score != 75 || issue == nil || *issue.Location != "news._spf.bounces.example.com" {
			t.Errorf("score = %d, issues = %v, want the policy redirected to scored", score, issueTypes(issues))
		}
	})

	t.Run("uploaded", func(t *testing.T) {
		results, score, _ := analyze("v=spf1 include:"+include+" -all", nil, model.ReportSourceUploaded)
		if len(*results.SpfRecords) != 1 || score != 100 {
			t.Errorf("records = %+v, score = %d, want the include left alone", *results.SpfRecords, score)
		}
	})
}

func TestValidateSPFMacros(t *testing.T) {
	tests := []struct {
		term  string
		valid bool
	}{
		{"include:%{d}._spf.example.net", true},
		{"include:%{ir}.%{v}._spf.%{d2}", true},
		{"include:%{L1R-}.%{D10r}.example.net", true},
		{"exists:%{l/}.%{p}.%{h}.%{s}.%{o}.example.net", true},
		{"exists:a%%b%_c%-d.example.net", true},
		{"a:%{d}/24", true},
		{"exp=%{i}.explain.example.net", true},
		// Receivers ignore the modifiers they do not know
		{"foo=100%", true},

		{"include:%d._spf.example.net", false},
		{"include:%{z}.example.net", false},
		{"include:%{d.example.net", false},
		{"include:%{d}.%{z}.example.net", false},
		{"include:%{d0}.example.net", false},
		{"include:%{dr2}.example.net", false},
		{"include:%%{d}%.example.net", false},
		{"exists:%{t}.example.net", false},
		{"a:%d.example.net/24", false},
		{"mx:%d.example.net", false},
		{"ptr:%d.example.net", false},
		{"redirect=%{z}.example.net", false},
		{"exp=%{c}.example.net", false},
	}
	for _, tt := range tests {
		t.Run(tt.term, func(t *testing.T) {
			if err := parseSPFTerm(tt.term).validate(); (err == nil) != tt.valid {
				t.Errorf("validate(%q) = %v, want valid: %v", tt.term, err, tt.valid)
			}
		})
	}
}

// Receivers fail every message on a malformed macro: it must not be taken for
// one whose value is merely unknown.
func TestSPFScoreOfAMalformedMacro(t *testing.T) {
	for _, record := range []string{
		"v=spf1 include:%d._spf.example.net -all",
		"v=spf1 redirect=%{z}.example.net",
	} {
		t.Run(record, func(t *testing.T) {
			analyzer := newFakeAnalyzer(&fakeResolver{txt: map[string][]string{"example.com": {record}}})

			records := analyzer.checkSPFRecords("example.com", spfSession{})
			score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
			if score != 25 || len(issues) != 1 || issues[0].Type != model.IssueTypeSpfInvalid {
				t.Errorf("score = %d, issues = %v, want 25 and %s", score, issueTypes(issues), model.IssueTypeSpfInvalid)
			}
		})
	}
}

// Receivers do not evaluate the policy of the From domain for a bounce: what
// it would lead to for this client is not to be looked up.
func TestAnalyzeDNSExpandsNoClientMacroForABounce(t *testing.T) {
	email, err := mailmsg.Parse([]byte("Return-Path: <>\r\nFrom: alice@example.com\r\nSubject: hi\r\n\r\nHello\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := newFakeAnalyzer(&fakeResolver{txt: map[string][]string{
		"example.com":                  {"v=spf1 include:%{ir}._spf.example.net include:%{d}._spf.example.net -all"},
		"example.com._spf.example.net": {"v=spf1 ip4:192.0.2.10 -all"},
	}})
	results := d.AnalyzeDNS(email, &model.HeaderAnalysis{DomainAlignment: &model.DomainAlignment{
		FromDomain: utils.PtrTo("example.com"),
	}}, &model.ReceivedHop{Ip: utils.PtrTo("192.0.2.10"), From: utils.PtrTo("mx.example.com")}, model.ReportSourceReceived)

	if records := *results.SpfRecords; len(records) != 2 || *records[1].Domain != "example.com._spf.example.net" {
		t.Errorf("records = %+v, want only the include naming the domain followed", records)
	}
	if score, issues := d.calculateSPFScore(results); score != 100 || len(issues) != 0 {
		t.Errorf("score = %d, issues = %v, want 100 and none", score, issueTypes(issues))
	}
}

// A redirect= leading back to its own record decides nothing, whether or not
// a macro hides the loop.
func TestSPFScoreOfARedirectLoop(t *testing.T) {
	for name, txt := range map[string]map[string][]string{
		"no macro": {"example.com": {"v=spf1 redirect=example.com"}},
		"itself":   {"example.com": {"v=spf1 redirect=%{d}"}},
		"each other": {
			"example.com":      {"v=spf1 redirect=_spf.%{d}"},
			"_spf.example.com": {"v=spf1 redirect=%{d2}"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			analyzer := newFakeAnalyzer(&fakeResolver{txt: txt})

			records := analyzer.checkSPFRecords("example.com", spfSession{})
			score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
			if score != 50 || hasIssue(issues, model.IssueTypeSpfAllNeutral) == nil {
				t.Errorf("score = %d, issues = %v, want 50 and %s", score, issueTypes(issues), model.IssueTypeSpfAllNeutral)
			}
		})
	}
}
