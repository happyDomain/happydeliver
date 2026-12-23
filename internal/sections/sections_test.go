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

package sections

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// These tests mirror web/src/lib/sections.test.ts: both sides must read a
// report the same way.

// passingReport is a report where every check passes, to be spoiled one
// field at a time by each test.
const passingReport = `{
	"id": "r", "test_id": "t", "score": 100, "grade": "A+",
	"created_at": "2026-01-01T00:00:00Z", "source": "received",
	"summary": {
		"dns_score": 100, "dns_grade": "A+",
		"authentication_score": 100, "authentication_grade": "A+",
		"spam_score": 100, "spam_grade": "A+",
		"blacklist_score": 100, "blacklist_grade": "A+",
		"header_score": 100, "header_grade": "A+",
		"content_score": 100, "content_grade": "A+",
		"attachments_score": 0, "attachments_grade": ""
	},
	"authentication": {
		"spf": {"result": "pass", "domain": "example.com"},
		"dkim": [{"result": "pass", "domain": "example.com", "selector": "s1"}],
		"dmarc": {"result": "pass", "domain": "example.com"}
	},
	"dns_results": {"from_domain": "example.com"},
	"blacklists": {"192.0.2.1": [{"rbl": "zen.spamhaus.org", "listed": false}]}
}`

func report(t *testing.T) *model.Report {
	t.Helper()
	var r model.Report
	if err := json.Unmarshal([]byte(passingReport), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

type issueOpt func(*model.Issue)

func severity(s model.IssueSeverity) issueOpt { return func(i *model.Issue) { i.Severity = s } }
func advice(a string) issueOpt                { return func(i *model.Issue) { i.Advice = utils.PtrTo(a) } }
func location(l string) issueOpt              { return func(i *model.Issue) { i.Location = utils.PtrTo(l) } }

func analyserIssue(typ string, opts ...issueOpt) model.Issue {
	i := model.Issue{
		Type:     model.IssueType(typ),
		Category: "deliverability",
		Severity: model.IssueSeverityMedium,
		Message:  typ + " found",
		Location: utils.PtrTo("example.com"),
		Penalty:  utils.PtrTo(0),
	}
	for _, opt := range opts {
		opt(&i)
	}
	return i
}

func list(issues ...model.Issue) *[]model.Issue { return &issues }

func types(issues []model.Issue) []string {
	var out []string
	for _, i := range issues {
		out = append(out, string(i.Type))
	}
	slices.Sort(out)
	return out
}

func TestIssuesOfPassingReport(t *testing.T) {
	r := report(t)
	for _, key := range []Key{DNS, Authentication, Blacklist, Headers, Content} {
		if got := Issues(r, key); len(got) != 0 {
			t.Errorf("Issues(%s) = %v, want none", key, types(got))
		}
	}
}

func TestIssuesGatherEveryCheck(t *testing.T) {
	r := report(t)
	r.BlacklistIssues = &map[string][]model.Issue{"192.0.2.1": {analyserIssue("rbl_listed")}}
	r.DomainReputation = &model.DomainBlacklistResult{Issues: &model.DomainBlacklistIssues{Sources: list(analyserIssue("domain_listed"))}}
	r.ContentAnalysis = &model.ContentAnalysis{
		Issues: &model.ContentIssues{Images: list(analyserIssue("excessive_images"))},
		Links:  &[]model.LinkCheck{{Url: "https://example.com", Issues: list(analyserIssue("unreachable_link"))}},
	}
	r.DnsResults.Issues = &model.DNSIssues{
		Spf:   list(analyserIssue("spf_missing")),
		Dmarc: list(analyserIssue("dmarc_missing")),
	}

	for key, want := range map[Key][]string{
		DNS:       {"dmarc_missing", "spf_missing"},
		Blacklist: {"domain_listed", "rbl_listed"},
		Content:   {"excessive_images", "unreachable_link"},
	} {
		if got := types(Issues(r, key)); !reflect.DeepEqual(got, want) {
			t.Errorf("Issues(%s) = %v, want %v", key, got, want)
		}
	}
}

func TestSectionStatusBelowFullScore(t *testing.T) {
	if got := SectionStatus(nil, false, 90).Label; got != "No issue found" {
		t.Errorf("score 90: %q", got)
	}
	if got := SectionStatus(nil, false, 100).Label; got != "All checks passed" {
		t.Errorf("score 100: %q", got)
	}
	if got := SectionStatus(nil, true, 100).Label; got != "Not checked" {
		t.Errorf("unavailable: %q", got)
	}
}

func TestSectionStatusOfHighIssue(t *testing.T) {
	got := SectionStatus([]model.Issue{analyserIssue("domain_young", severity(model.IssueSeverityHigh))}, false, -1)
	if got != (Status{Label: "1 to fix", Tone: ToneDanger}) {
		t.Errorf("a high issue: %+v", got)
	}
}

func TestSectionStatusCountsChanges(t *testing.T) {
	dead := func(url string) model.Issue {
		return analyserIssue("unreachable_link", location(url), advice("Fix the link"))
	}
	got := SectionStatus([]model.Issue{
		dead("https://example.com/a"),
		dead("https://example.com/b"),
		analyserIssue("missing_alt", advice("Add alt text")),
	}, false, -1)
	if got.Label != "2 to fix" || got.Tone != ToneWarning {
		t.Errorf("got %+v", got)
	}

	got = SectionStatus([]model.Issue{
		analyserIssue("bimi_missing", severity(model.IssueSeverityLow)),
		analyserIssue("domain_young", severity(model.IssueSeverityInfo)),
	}, false, -1)
	if got.Label != "2 suggestions" || got.Tone != ToneInfo {
		t.Errorf("got %+v", got)
	}
}

func TestSpamStatus(t *testing.T) {
	r := report(t)
	r.Rspamd = &model.RspamdResult{DeliverabilityScore: utils.PtrTo(100)}
	r.UpstreamSpamVerdicts = &[]model.UpstreamSpamVerdict{{Filter: "example", Name: "Example", Verdict: "Not spam"}}
	if got := SpamStatus(r); got != nil {
		t.Errorf("clean upstream verdict: %+v", got)
	}

	(*r.UpstreamSpamVerdicts)[0].IsSpam = true
	(*r.UpstreamSpamVerdicts)[0].DeliverabilityScore = utils.PtrTo(64)
	if got := SpamStatus(r); got == nil || got.Label != "Classified as spam" {
		t.Errorf("spam upstream verdict: %+v", got)
	}

	r = report(t)
	r.Spamassassin = &model.SpamAssassinResult{DeliverabilityScore: utils.PtrTo(100), RequiredScore: 5}
	r.Rspamd = &model.RspamdResult{DeliverabilityScore: utils.PtrTo(100)}
	if got := SpamStatus(r); got != nil {
		t.Errorf("both filters let it through: %+v", got)
	}

	r.Rspamd = &model.RspamdResult{IsSpam: true, DeliverabilityScore: utils.PtrTo(0)}
	if got := SpamStatus(r); got == nil || *got != (Status{Label: "Classified as spam", Tone: ToneDanger}) {
		t.Errorf("one filter says spam: %+v", got)
	}

	r = report(t)
	r.Spamassassin = &model.SpamAssassinResult{DeliverabilityScore: utils.PtrTo(80)}
	if got := SpamStatus(r); got == nil || got.Tone != ToneWarning {
		t.Errorf("score 80: %+v", got)
	}

	r = report(t)
	r.Rspamd = &model.RspamdResult{DeliverabilityScore: utils.PtrTo(30)}
	if got := SpamStatus(r); got == nil || got.Tone != ToneDanger {
		t.Errorf("score 30: %+v", got)
	}
}

func TestHasNoSpamResults(t *testing.T) {
	r := report(t)
	if !hasNoSpamResults(r) {
		t.Error("no filter: got false")
	}

	r.UpstreamSpamVerdicts = &[]model.UpstreamSpamVerdict{{Filter: "example", Name: "Example", DeliverabilityGrade: utils.PtrTo(model.UpstreamSpamVerdictDeliverabilityGrade(""))}}
	if !hasNoSpamResults(r) {
		t.Error("empty upstream grade: got false, as spam.ts reads it")
	}

	(*r.UpstreamSpamVerdicts)[0].DeliverabilityGrade = utils.PtrTo(model.UpstreamSpamVerdictDeliverabilityGrade("E"))
	if hasNoSpamResults(r) {
		t.Error("upstream grade: got true")
	}
}

func TestStatusesReadSpamOffFilters(t *testing.T) {
	r := report(t)
	r.Rspamd = &model.RspamdResult{IsSpam: true, DeliverabilityScore: utils.PtrTo(0)}
	if got := Statuses(r)[Spam].Label; got != "Classified as spam" {
		t.Errorf("spam: %q", got)
	}

	r = report(t)
	r.Rspamd = &model.RspamdResult{DeliverabilityScore: utils.PtrTo(100)}
	if got := Statuses(r)[Spam].Label; got != "All checks passed" {
		t.Errorf("clean: %q", got)
	}
}

func TestSummaries(t *testing.T) {
	r := report(t)
	r.Blacklists = nil
	got := Summaries(r)
	if len(got) != 6 {
		t.Fatalf("got %d sections, want 6 without attachments", len(got))
	}
	if !got[2].Unavailable || got[2].Key != Blacklist {
		t.Errorf("blacklists without results: %+v", got[2])
	}
	if !got[4].Unavailable || got[4].Key != Spam {
		t.Errorf("spam without filters: %+v", got[4])
	}

	r.Summary.AttachmentsGrade = "A"
	if got := Summaries(r); len(got) != 7 || got[6].Key != Attachments {
		t.Errorf("attachments graded: %+v", got)
	}
}

// An encrypted body is not judged: the section says so rather than failing.
func TestUnreadableContent(t *testing.T) {
	r := report(t)
	r.Summary.ContentScore, r.Summary.ContentGrade = 0, ""
	r.MessageSignature = &model.MessageSignatureAnalysis{ContentUnreadable: utils.PtrTo(true)}
	if got := Statuses(r)[Content]; got.Label != "Not checked" || got.Tone != ToneMuted {
		t.Errorf("got %+v", got)
	}
}
