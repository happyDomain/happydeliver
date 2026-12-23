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
	"encoding/json"
	"net/mail"
	"strings"
	"testing"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/pkg/maildate"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// A hop whose zone is allowed by RFC 5322 but not by RFC 3339 must not prevent
// the report from being encoded.
func TestParseReceivedHeader_ZoneBeyondRFC3339(t *testing.T) {
	for date, kept := range map[string]bool{
		"Mon, 2 Jan 2006 15:04 +0000":    true,
		"Mon, 2 Jan 2006 15:04:05 +9959": false,
	} {
		hop := NewHeaderAnalyzer().parseReceivedHeader("from a.example.com by b.example.com; " + date)
		if hop == nil {
			t.Fatalf("%q: no hop", date)
		}
		if (hop.Timestamp != nil) != kept {
			t.Errorf("%q: timestamp = %v, want kept = %v", date, hop.Timestamp, kept)
		}
		if _, err := json.Marshal(hop); err != nil {
			t.Errorf("%q: %v", date, err)
		}
	}
}

// A hop keeps its time despite the deviations relays make, while the Date
// header is still refused for them.
func TestParseReceivedHeader_LenientDate(t *testing.T) {
	for date, want := range map[string]string{
		"Tue, 23 Dec 2026 19:03:19 +0000":      "2026-12-23T19:03:19Z",
		"Wed, 23 Dec 2026 9:04:05 +0100 (CET)": "2026-12-23T09:04:05+01:00",
		"Wed, 23 Dec 2026 19:03:19.123 +0000":  "2026-12-23T19:03:19Z",
		"Wed, 23 Dec 2026 19:03:19 EST":        "2026-12-23T19:03:19-05:00",
		"Wed, 23 Dec 2026 19:03:19 GMT+2":      "2026-12-23T21:03:19+02:00", // approximate
		"not a date":                           "",
	} {
		h := NewHeaderAnalyzer()
		hop := h.parseReceivedHeader("from a.example.com by b.example.com; " + date)
		if hop == nil {
			t.Fatalf("%q: no hop", date)
		}
		got := ""
		if hop.Timestamp != nil {
			got = hop.Timestamp.Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("%q: timestamp = %q, want %q", date, got, want)
		}
		if _, err := maildate.Parse(date); err == nil && !strings.HasSuffix(date, "EST") {
			t.Errorf("%q: the Date header should refuse it", date)
		}
	}
}

// RFC 5322 only bounds the minutes of a zone, but a Date header has to use one
// that exists.
func TestCheckHeader_DateZoneRange(t *testing.T) {
	for zone, valid := range map[string]bool{
		"+0000": true, "-1200": true, "+1400": true, "EST": false,
		"-1201": false, "+1401": false, "+3600": false, "-9959": false,
	} {
		email := &mailmsg.Message{Header: mail.Header{"Date": {"Mon, 2 Jan 2006 15:04:05 " + zone}}}
		check, issues := NewHeaderAnalyzer().checkHeader(email, "Date", "required")
		if check.Valid == nil || *check.Valid != valid {
			t.Errorf("%s: valid = %v, want %v", zone, check.Valid, valid)
		}
		if valid {
			if len(issues) != 0 {
				t.Errorf("%s: unexpected issues %v", zone, issues)
			}
		} else if len(issues) != 1 || issues[0].Type != model.IssueTypeInvalidDate || issues[0].Severity != model.IssueSeverityLow {
			t.Errorf("%s: issues = %v, want one low invalid_date", zone, issues)
		}
	}
}

func TestCheckHeader_ObsoleteDate(t *testing.T) {
	for date, valid := range map[string]bool{
		"Mon, 02 Jan 2006 15:04:05 +0000": true,
		"Mon, 2 Jan 2006 15:04:05 GMT":    false,
	} {
		email := &mailmsg.Message{Header: mail.Header{"Date": {date}}}
		check, issues := NewHeaderAnalyzer().checkHeader(email, "Date", "required")
		if check.Valid == nil || *check.Valid != valid {
			t.Errorf("%q: valid = %v, want %v", date, check.Valid, valid)
		}
		if valid {
			if len(issues) != 0 {
				t.Errorf("%q: unexpected issues %v", date, issues)
			}
		} else if len(issues) != 1 || issues[0].Severity != model.IssueSeverityLow || !strings.Contains(issues[0].Message, "obsolete") {
			t.Errorf("%q: issues = %v, want one low issue on the obsolete syntax", date, issues)
		}
	}
}
