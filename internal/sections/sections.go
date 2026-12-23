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

// Package sections reads a report the way its result page shows it: the
// sections in order, with the grade of each and what it says before it is
// opened ("All checks passed", "2 to fix", "1 suggestion"...).
//
// It is a port of web/src/lib/sections.ts, so that what the server draws of a
// report (its share image) says the same as the page. The two must change
// together.
package sections

import (
	"reflect"
	"strconv"

	"git.happydns.org/happyDeliver/internal/model"
)

// Key names a section of a report.
type Key string

const (
	DNS            Key = "dns"
	Authentication Key = "authentication"
	Blacklist      Key = "blacklist"
	Headers        Key = "headers"
	Spam           Key = "spam"
	Content        Key = "content"
	Attachments    Key = "attachments"
)

// Summary is one section of a report, as its score strip shows it.
type Summary struct {
	Key   Key
	Label string
	Grade string
	Score int
	// Unavailable is set when no result could be produced: the grade is not
	// the sender's to improve.
	Unavailable bool
}

// Summaries returns the sections of a report in the order the report shows
// them. Attachments come last, and only when the report graded them.
func Summaries(r *model.Report) []Summary {
	// -1: no score, see SectionStatus.
	s := model.ScoreSummary{DnsScore: -1, AuthenticationScore: -1, BlacklistScore: -1, HeaderScore: -1, SpamScore: -1, ContentScore: -1}
	if r.Summary != nil {
		s = *r.Summary
	}

	sections := []Summary{
		{Key: DNS, Label: "DNS", Grade: string(s.DnsGrade), Score: s.DnsScore},
		{Key: Authentication, Label: "Authentication", Grade: string(s.AuthenticationGrade), Score: s.AuthenticationScore, Unavailable: hasNoAuthenticationResults(r.Authentication)},
		{Key: Blacklist, Label: "Blacklists", Grade: string(s.BlacklistGrade), Score: s.BlacklistScore, Unavailable: hasNoBlacklistResults(r)},
		{Key: Headers, Label: "Headers", Grade: string(s.HeaderGrade), Score: s.HeaderScore},
		{Key: Spam, Label: "Spam filters", Grade: string(s.SpamGrade), Score: s.SpamScore, Unavailable: hasNoSpamResults(r)},
		{Key: Content, Label: "Content", Grade: string(s.ContentGrade), Score: s.ContentScore, Unavailable: hasUnreadableContent(r)},
	}

	if s.AttachmentsGrade != "" {
		sections = append(sections, Summary{Key: Attachments, Label: "Attachments", Grade: string(s.AttachmentsGrade), Score: s.AttachmentsScore})
	}

	return sections
}

// hasNoAuthenticationResults reports whether the receiver reported none of
// SPF, DKIM and DMARC (authentication.ts).
func hasNoAuthenticationResults(a *model.AuthenticationResults) bool {
	if a == nil {
		return true
	}
	return a.Spf == nil && a.SpfHelo == nil && (a.Dkim == nil || len(*a.Dkim) == 0) && a.Dmarc == nil
}

// hasNoBlacklistResults reports whether no address could be checked against
// the blacklists (blacklist.ts).
func hasNoBlacklistResults(r *model.Report) bool {
	return r.Blacklists == nil || len(*r.Blacklists) == 0
}

// hasNoSpamResults reports whether no spam filter graded the message
// (spam.ts).
func hasNoSpamResults(r *model.Report) bool {
	if r.Spamassassin != nil || r.Rspamd != nil {
		return false
	}
	if r.UpstreamSpamVerdicts != nil {
		for _, v := range *r.UpstreamSpamVerdicts {
			if v.DeliverabilityGrade != nil && *v.DeliverabilityGrade != "" {
				return false
			}
		}
	}
	return true
}

// hasUnreadableContent reports whether the body is encrypted, which leaves it
// unjudged.
func hasUnreadableContent(r *model.Report) bool {
	return r.MessageSignature != nil && r.MessageSignature.ContentUnreadable != nil && *r.MessageSignature.ContentUnreadable
}

// flatten gathers the issues of every check of a section.
func flatten(byCheck any) []model.Issue {
	v := reflect.ValueOf(byCheck)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}

	var issues []model.Issue
	for i := 0; i < v.NumField(); i++ {
		if list, ok := v.Field(i).Interface().(*[]model.Issue); ok && list != nil {
			issues = append(issues, *list...)
		}
	}
	return issues
}

func deref(list *[]model.Issue) []model.Issue {
	if list == nil {
		return nil
	}
	return *list
}

// contentIssues gathers the issues of the content analysis (issues.ts).
func contentIssues(c *model.ContentAnalysis) []model.Issue {
	if c == nil {
		return nil
	}

	issues := flatten(c.Issues)
	if c.Links != nil {
		for _, l := range *c.Links {
			issues = append(issues, deref(l.Issues)...)
		}
	}
	if c.Images != nil {
		for _, img := range *c.Images {
			issues = append(issues, deref(img.Issues)...)
		}
	}
	return issues
}

// Issues returns everything the analyser found to change in one section. The
// spam filters report none: their verdicts are what they found, which
// SpamStatus reads.
func Issues(r *model.Report, key Key) []model.Issue {
	switch key {
	case DNS:
		if r.DnsResults != nil {
			return flatten(r.DnsResults.Issues)
		}
	case Authentication:
		if r.Authentication != nil {
			return flatten(r.Authentication.Issues)
		}
	case Blacklist:
		var issues []model.Issue
		if r.BlacklistIssues != nil {
			for _, ipIssues := range *r.BlacklistIssues {
				issues = append(issues, ipIssues...)
			}
		}
		if r.DomainReputation != nil && r.DomainReputation.Issues != nil {
			issues = append(issues, deref(r.DomainReputation.Issues.Sources)...)
		}
		return issues
	case Headers:
		if r.HeaderAnalysis != nil {
			return flatten(r.HeaderAnalysis.Issues)
		}
	case Content:
		return contentIssues(r.ContentAnalysis)
	case Attachments:
		if r.AttachmentAnalysis != nil {
			issues := deref(r.AttachmentAnalysis.Issues)
			if r.AttachmentAnalysis.Attachments != nil {
				for _, a := range *r.AttachmentAnalysis.Attachments {
					issues = append(issues, deref(a.Issues)...)
				}
			}
			return issues
		}
	}
	return nil
}

// Tone is the colour a status is shown in.
type Tone string

const (
	ToneSuccess Tone = "success"
	ToneInfo    Tone = "info"
	ToneWarning Tone = "warning"
	ToneDanger  Tone = "danger"
	ToneMuted   Tone = "muted"
)

// Status is what a section says before it is opened.
type Status struct {
	Label string
	Tone  Tone
}

// isActionable reports whether an issue is to be fixed rather than a
// suggestion (issues.ts).
func isActionable(i model.Issue) bool {
	return i.Severity == model.IssueSeverityCritical || i.Severity == model.IssueSeverityHigh || i.Severity == model.IssueSeverityMedium
}

// changes counts how many changes the issues call for: the same defect with
// the same advice is one change, however many records, links or lists it is
// found on (groupByChange in issues.ts).
func changes(issues []model.Issue) int {
	seen := map[string]bool{}
	for _, i := range issues {
		advice := ""
		if i.Advice != nil {
			advice = *i.Advice
		}
		seen[string(i.Type)+"\n"+advice] = true
	}
	return len(seen)
}

// SectionStatus is what a section says before it is opened: that it passed,
// or how many changes it calls for. score is ignored when negative.
func SectionStatus(issues []model.Issue, unavailable bool, score int) Status {
	if unavailable {
		return Status{Label: "Not checked", Tone: ToneMuted}
	}

	var actionable []model.Issue
	grave := false
	for _, i := range issues {
		if isActionable(i) {
			actionable = append(actionable, i)
			grave = grave || i.Severity == model.IssueSeverityCritical || i.Severity == model.IssueSeverityHigh
		}
	}
	if len(actionable) > 0 {
		tone := ToneWarning
		if grave {
			tone = ToneDanger
		}
		return Status{Label: strconv.Itoa(changes(actionable)) + " to fix", Tone: tone}
	}

	if len(issues) > 0 {
		n := changes(issues)
		label := strconv.Itoa(n) + " suggestion"
		if n > 1 {
			label += "s"
		}
		return Status{Label: label, Tone: ToneInfo}
	}

	// Points can go to a check that has nothing to suggest about it (a
	// verdict the receiver did not explain): claiming that everything passed
	// would contradict the score next to it.
	if score >= 0 && score < 100 {
		return Status{Label: "No issue found", Tone: ToneSuccess}
	}

	return Status{Label: "All checks passed", Tone: ToneSuccess}
}

// SpamStatus is what the spam section says before it is opened, read off the
// verdicts of the filters: a filter classifying the message as spam, or one
// whose score cost points. It returns nil when every filter let the message
// through untouched, which leaves the section to the general rule.
func SpamStatus(r *model.Report) *Status {
	type verdict struct {
		isSpam bool
		score  *int
	}

	var verdicts []verdict
	if r.Spamassassin != nil {
		verdicts = append(verdicts, verdict{r.Spamassassin.IsSpam, r.Spamassassin.DeliverabilityScore})
	}
	if r.Rspamd != nil {
		verdicts = append(verdicts, verdict{r.Rspamd.IsSpam, r.Rspamd.DeliverabilityScore})
	}
	if r.UpstreamSpamVerdicts != nil {
		for _, v := range *r.UpstreamSpamVerdicts {
			verdicts = append(verdicts, verdict{v.IsSpam, v.DeliverabilityScore})
		}
	}

	lowest := 100
	for _, v := range verdicts {
		if v.isSpam {
			return &Status{Label: "Classified as spam", Tone: ToneDanger}
		}
		if v.score != nil && *v.score < lowest {
			lowest = *v.score
		}
	}

	if lowest < 100 {
		tone := ToneWarning
		if lowest < 50 {
			tone = ToneDanger
		}
		return &Status{Label: "Spam score raised", Tone: tone}
	}

	return nil
}

// Statuses returns how each section of a report reads once folded.
func Statuses(r *model.Report) map[Key]Status {
	statuses := map[Key]Status{}

	for _, section := range Summaries(r) {
		issues := Issues(r, section.Key)

		var status *Status
		if section.Key == Spam && !section.Unavailable {
			status = SpamStatus(r)
		}
		if status == nil {
			s := SectionStatus(issues, section.Unavailable, section.Score)
			status = &s
		}
		statuses[section.Key] = *status
	}

	return statuses
}

// GradeLabel says what an overall grade means, as the score card of the
// result page does (ScoreCard.svelte).
func GradeLabel(grade string) string {
	switch grade {
	case "A+":
		return "Excellent Deliverability"
	case "A":
		return "Good Deliverability"
	case "B":
		return "Fair Deliverability"
	case "C":
		return "Moderate Issues"
	case "D":
		return "Poor Deliverability"
	case "E":
		return "Critical Issues"
	case "F":
		return "Severe Problems"
	case "":
		return "Not Graded"
	default:
		return "Unknown Status"
	}
}
