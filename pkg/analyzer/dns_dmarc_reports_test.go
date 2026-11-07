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
	"net"
	"strings"
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/dmarc"
)

func TestParseDMARCReportURI(t *testing.T) {
	for uri, want := range map[string]string{
		"mailto:dmarc@example.com":         "example.com",
		"MAILTO:dmarc@Example.COM!10m":     "example.com",
		"mailto:d%2Bx@reports.example.net": "reports.example.net",
		"https://example.com/report":       "",
		"dmarc@example.com":                "",
		"mailto:example.com":               "",
		"mailto:dmarc@localhost":           "",
		"mailto:dmarc@exa mple.com":        "",
	} {
		got, err := parseDMARCReportURI(uri)
		if want == "" && err == nil {
			t.Errorf("%q: accepted as %q, want an error", uri, got)
		}
		if want != "" && got != want {
			t.Errorf("%q: domain = %q (%v), want %q", uri, got, err, want)
		}
	}
}

func TestDMARCReportDestinationsCharged(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"_dmarc.example.com":                        {"v=DMARC1; p=reject; rua=mailto:agg@example.com,mailto:agg@ok.example.net; ruf=mailto:fail@nope.example.org,bad.example,https://reports.example.org/dmarc"},
		"example.com._report._dmarc.ok.example.net": {"v=DMARC1"},
	}}
	d := newFakeAnalyzer(f)
	rec := d.checkDMARCRecord("example.com", dmarc.ExistenceUnknown)
	if len(deref(rec.Rua)) != 2 || len(deref(rec.Ruf)) != 3 {
		t.Fatalf("rua = %v, ruf = %v", deref(rec.Rua), deref(rec.Ruf))
	}
	byURI := map[string]model.DMARCReportURI{}
	for _, uri := range deref(rec.ReportUris) {
		byURI[uri.Uri] = uri
	}
	verification := func(uri model.DMARCReportURI) string { return string(utils.Deref(uri.Verification)) }
	if uri := byURI["mailto:agg@example.com"]; !uri.Valid || verification(uri) != "internal" {
		t.Errorf("own destination = %+v, want valid, internal, needing no authorization", uri)
	}
	if uri := byURI["mailto:agg@ok.example.net"]; verification(uri) != "authorized" {
		t.Errorf("authorized destination = %+v", uri)
	}
	if uri := byURI["mailto:fail@nope.example.org"]; verification(uri) != "unauthorized" || utils.Deref(uri.VerificationName) != "example.com._report._dmarc.nope.example.org" {
		t.Errorf("unauthorized destination = %+v", uri)
	}
	if uri := byURI["bad.example"]; uri.Valid || uri.Verification != nil {
		t.Errorf("destination without scheme = %+v, want invalid, not verified", uri)
	}
	if uri := byURI["https://reports.example.org/dmarc"]; !uri.Valid || uri.Usable {
		t.Errorf("https destination = %+v, want valid, not usable by every receiver", uri)
	}

	score, issues := d.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	if hasIssue(issues, model.IssueTypeDmarcReportUriInvalid) == nil || hasIssue(issues, model.IssueTypeDmarcReportUnauthorized) == nil || hasIssue(issues, model.IssueTypeDmarcNoRua) != nil {
		t.Errorf("issues = %v", issueTypes(issues))
	}
	if score != 105-5-10 {
		t.Errorf("score = %d, want %d: the unauthorized destination and the invalid URI cost", score, 105-5-10)
	}
}

func TestDMARCNoRua(t *testing.T) {
	d := newFakeAnalyzer(&fakeResolver{txt: map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}})
	rec := d.checkDMARCRecord("example.com", dmarc.ExistenceUnknown)
	_, issues := d.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	issue := hasIssue(issues, model.IssueTypeDmarcNoRua)
	if issue == nil || issue.Severity != model.IssueSeverityLow || *issue.Penalty != 0 {
		t.Errorf("issues = %+v, want a free low dmarc_no_rua", issues)
	}
}

func TestDMARCInheritedAppliesSp(t *testing.T) {
	d := newFakeAnalyzer(&fakeResolver{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com"},
	}})
	rec := d.checkDMARCRecord("news.example.com", dmarc.ExistenceUnknown)
	if utils.Deref(rec.Domain) != "example.com" {
		t.Fatalf("record found at %v, want example.com", rec.Domain)
	}
	score, issues := d.calculateDMARCScore(&model.DNSResults{FromDomain: "news.example.com", DmarcRecord: rec})
	if hasIssue(issues, model.IssueTypeDmarcInherited) == nil || hasIssue(issues, model.IssueTypeDmarcPolicyNone) == nil || hasIssue(issues, model.IssueTypeDmarcSpWeaker) != nil {
		t.Errorf("issues = %v, want dmarc_inherited and dmarc_policy_none, no dmarc_sp_weaker", issueTypes(issues))
	}
	if score != 55 {
		t.Errorf("score = %d, want 55 (sp=none applied)", score)
	}
	if issue := hasIssue(issues, model.IssueTypeDmarcPolicyNone); issue == nil || !strings.Contains(utils.Deref(issue.Advice), "sp=quarantine") || strings.Contains(utils.Deref(issue.Advice), "p=quarantine, then p=") {
		t.Errorf("dmarc_policy_none = %+v, want advice naming sp=", issue)
	}

	// The messages name sp=, the tag to change, not p=
	d = newFakeAnalyzer(&fakeResolver{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"},
	}})
	_, issues = d.calculateDMARCScore(&model.DNSResults{FromDomain: "news.example.com", DmarcRecord: d.checkDMARCRecord("news.example.com", dmarc.ExistenceUnknown)})
	if issue := hasIssue(issues, model.IssueTypeDmarcPolicyQuarantine); issue == nil || !strings.HasPrefix(issue.Message, "sp=quarantine") || !strings.Contains(utils.Deref(issue.Advice), "sp=reject") {
		t.Errorf("dmarc_policy_quarantine = %+v, want sp= named", issue)
	}

	// The organizational domain itself is judged on p=
	_, issues = d.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: d.checkDMARCRecord("example.com", dmarc.ExistenceUnknown)})
	if hasIssue(issues, model.IssueTypeDmarcInherited) != nil || hasIssue(issues, model.IssueTypeDmarcSpWeaker) == nil {
		t.Errorf("issues = %v, want dmarc_sp_weaker only", issueTypes(issues))
	}
}

// A destination whose consent could not be looked up is not charged: only a
// name found missing says it has not agreed.
func TestDMARCReportDestinationLookupFailure(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:agg@vendor.example.net"}},
		err: map[string]error{"example.com._report._dmarc.vendor.example.net": &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
	}
	d := newFakeAnalyzer(f)
	rec := d.checkDMARCRecord("example.com", dmarc.ExistenceUnknown)
	uris := deref(rec.ReportUris)
	if len(uris) != 1 || utils.Deref(uris[0].Verification) != model.DMARCReportURIVerificationUndetermined {
		t.Fatalf("destinations = %+v, want one external, its consent unknown", uris)
	}
	score, issues := d.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	if hasIssue(issues, model.IssueTypeDmarcReportUnauthorized) != nil || score != 105 {
		t.Errorf("score = %d, issues = %v, want nothing charged", score, issueTypes(issues))
	}
}
