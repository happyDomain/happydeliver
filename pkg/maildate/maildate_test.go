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

package maildate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// checkDate expects value to read as want, a time in RFC 3339 format: the
// comparison covers the offset as well as the instant.
func checkDate(t *testing.T, value, want string) {
	t.Helper()
	got, err := Parse(value)
	if err != nil {
		t.Errorf("Parse(%q) unexpected error: %v", value, err)
	} else if s := got.Format(time.RFC3339); s != want {
		t.Errorf("Parse(%q) = %s, want %s", value, s, want)
	}
}

// Each case names the rule of RFC 5322 it illustrates.
func TestParse_RFC5322(t *testing.T) {
	const ref = "2006-01-02T15:04:05Z"

	tests := []struct{ name, value, want string }{
		// Section 3.3, current syntax
		{"date-time: complete", "Mon, 02 Jan 2006 15:04:05 +0000", ref},
		{"date-time: no day-of-week", "02 Jan 2006 15:04:05 +0000", ref},
		{"time-of-day: no second", "Mon, 02 Jan 2006 15:04 +0000", "2006-01-02T15:04:00Z"},
		{"date-time: no day-of-week, no second", "02 Jan 2006 15:04 +0000", "2006-01-02T15:04:00Z"},
		{"day: one digit", "Mon, 2 Jan 2006 15:04:05 +0000", ref},
		{"day: FWS before it is optional", "Mon,2 Jan 2006 15:04:05 +0000", ref},
		{"day-of-week: leading FWS", " Mon, 2 Jan 2006 15:04:05 +0000", ref},
		{"day: leading FWS", " 2 Jan 2006 15:04:05 +0000", ref},
		{"year: 1900 is the first one", "Mon, 1 Jan 1900 00:00:00 +0000", "1900-01-01T00:00:00Z"},
		{"year: 9999 is the last one", "Fri, 31 Dec 9999 23:59:59 +0000", "9999-12-31T23:59:59Z"},
		{"zone: -0000", "Mon, 02 Jan 2006 15:04:05 -0000", ref},
		{"CFWS: trailing whitespace", "Mon, 02 Jan 2006 15:04:05 +0000 ", ref},
		{"CFWS: trailing comment", "Mon, 02 Jan 2006 15:04:05 +0000 (UTC)", ref},
		{"CFWS: trailing comment without FWS", "Mon, 02 Jan 2006 15:04:05 +0000(UTC)", ref},
		{"CFWS: several trailing comments", "Mon, 02 Jan 2006 15:04:05 +0000 (a) (b)(c) ", ref},
		{"leap second", "Sat, 31 Dec 2016 23:59:60 +0000", "2017-01-01T00:00:00Z"},
		{"leap second in a local time", "Sun, 01 Jan 2017 00:59:60 +0100", "2017-01-01T01:00:00+01:00"},
		{"last second of a day", "Mon, 02 Jan 2006 23:59:59 +0000", "2006-01-02T23:59:59Z"},
		{"29 February, year divisible by 4", "Thu, 29 Feb 2024 00:00:00 +0000", "2024-02-29T00:00:00Z"},
		{"29 February, year divisible by 400", "Tue, 29 Feb 2000 00:00:00 +0000", "2000-02-29T00:00:00Z"},

		// ABNF literal strings are case-insensitive (RFC 5234 section 2.3)
		{"case: lower", "mon, 02 jan 2006 15:04:05 gmt", ref},
		{"case: upper", "MON, 02 JAN 2006 15:04:05 GMT", ref},

		// Section 4.3, obsolete syntax
		{"obs-year: 00", "1 Jan 00 00:00:00 +0000", "2000-01-01T00:00:00Z"},
		{"obs-year: 49", "1 Jan 49 00:00:00 +0000", "2049-01-01T00:00:00Z"},
		{"obs-year: 50", "1 Jan 50 00:00:00 +0000", "1950-01-01T00:00:00Z"},
		{"obs-year: 99", "1 Jan 99 00:00:00 +0000", "1999-01-01T00:00:00Z"},
		{"obs-year: 000", "1 Jan 000 00:00:00 +0000", "1900-01-01T00:00:00Z"},
		{"obs-year: 049", "1 Jan 049 00:00:00 +0000", "1949-01-01T00:00:00Z"},
		{"obs-year: 106", "2 Jan 106 15:04:05 +0000", ref},
		{"obs-year: 999", "1 Jan 999 00:00:00 +0000", "2899-01-01T00:00:00Z"},
		{"obs-day, obs-year, obs-second: no whitespace", "Mon,02Jan200615:04:05GMT", ref},
		{"obs-minute: no second, no whitespace", "02Jan200615:04GMT", "2006-01-02T15:04:00Z"},
		{"obs-second: comment before a numeric zone", "Mon, 02 Jan 2006 15:04:05(c) +0000", ref},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { checkDate(t, tt.value, tt.want) })
	}
}

// Every day-name, month and day of month, over a leap year, a common one and
// a century that is not leap.
func TestParse_EveryDay(t *testing.T) {
	for _, year := range []int{2024, 2025, 2100} {
		for d := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC); d.Year() == year; d = d.AddDate(0, 0, 1) {
			for _, layout := range []string{"Mon, 02 Jan 2006", "Mon, 2 Jan 2006", "02 Jan 2006", "2 Jan 2006"} {
				checkDate(t, d.Format(layout)+" 00:00:00 +0000", d.Format(time.RFC3339))
			}
		}
	}
}

func TestParse_EveryTimeOfDay(t *testing.T) {
	day := time.Date(2006, 1, 2, 0, 0, 0, 0, time.UTC)
	for hour := range 24 {
		for minute := range 60 {
			at := day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
			checkDate(t, at.Format("Mon, 2 Jan 2006 15:04 +0000"), at.Format(time.RFC3339))
		}
	}
	for second := range 61 {
		want := day.Add(time.Duration(second) * time.Second)
		checkDate(t, fmt.Sprintf("Mon, 2 Jan 2006 00:00:%02d +0000", second), want.Format(time.RFC3339))
	}
}

// Only the minutes of a zone are bounded, to 59: its hours go up to 99.
func TestParse_EveryNumericZone(t *testing.T) {
	for _, sign := range []string{"+", "-"} {
		for hours := range 100 {
			for minutes := range 60 {
				value := fmt.Sprintf("Mon, 2 Jan 2006 15:04:05 %s%02d%02d", sign, hours, minutes)
				got, err := Parse(value)
				if err != nil {
					t.Errorf("Parse(%q) unexpected error: %v", value, err)
					continue
				}
				want := hours*3600 + minutes*60
				if sign == "-" {
					want = -want
				}
				if _, offset := got.Zone(); offset != want {
					t.Errorf("Parse(%q) has offset %d, want %d", value, offset, want)
				}
				if clock := got.Format(time.DateTime); clock != "2006-01-02 15:04:05" {
					t.Errorf("Parse(%q) reads %s", value, clock)
				}
			}
		}
	}
}

func TestParse_EveryAlphabeticZone(t *testing.T) {
	zones := map[string]string{
		"UT": "Z", "GMT": "Z",
		"EST": "-05:00", "EDT": "-04:00",
		"CST": "-06:00", "CDT": "-05:00",
		"MST": "-07:00", "MDT": "-06:00",
		"PST": "-08:00", "PDT": "-07:00",
		// Unknown to the RFC, which has them read as "-0000"
		"UTC": "Z", "CET": "Z", "CEST": "Z", "AKST": "Z", "ACWST": "Z",
	}
	// Military zones: every letter but J, all read as "-0000"
	for letter := 'A'; letter <= 'Z'; letter++ {
		if letter != 'J' {
			zones[string(letter)] = "Z"
		}
	}
	for zone, offset := range zones {
		for _, z := range []string{zone, strings.ToLower(zone)} {
			checkDate(t, "Mon, 2 Jan 2006 15:04:05 "+z, "2006-01-02T15:04:05"+offset)
			checkDate(t, "2 Jan 2006 15:04 "+z, "2006-01-02T15:04:00"+offset)
		}
	}
}

// Whitespace and comments may surround every token.
func TestParse_EveryCFWSPlace(t *testing.T) {
	forms := map[string]string{
		"space":                       " ",
		"tab":                         "\t",
		"run of whitespace":           " \t  ",
		"fold":                        "\r\n ",
		"fold after whitespace":       " \r\n\t",
		"obs-FWS, two folds":          " \r\n \r\n ",
		"leading fold (erratum 1908)": "\r\n \r\n\t",
		"comment":                     "(c)",
		"empty comment":               "()",
		"spaced comment":              " ( a b ) ",
		"nested comments":             "(a (b (c)) d)",
		"adjacent comments":           "(a)(b) (c)",
		"folded comment":              "(a\r\n b)",
		"quoted parentheses":          `(\) \( \\)`,
		"quoted space":                `(a\ b)`,
		"every ctext":                 "(" + ctext() + ")",
		"obs-ctext":                   "(\x01\x08\x0b\x0c\x0e\x1f\x7f)",
		"obs-qp":                      "(\\\x00\\\x01\\\n\\\r)",
		"date in a comment":           "(Tue, 3 Feb 2007 16:05:06 -0100)",
		"UTF-8 (RFC 6532)":            "(heure d’été)",
	}

	for _, date := range []struct {
		tokens []string
		want   string
	}{
		{[]string{"Mon", ",", "02", "Jan", "2006", "15", ":", "04", ":", "05", "GMT"}, "2006-01-02T15:04:05Z"},
		{[]string{"Mon", ",", "02", "Jan", "2006", "15", ":", "04", ":", "05", " +0000"}, "2006-01-02T15:04:05Z"},
		{[]string{"02", "Jan", "06", "15", ":", "04", "EST"}, "2006-01-02T15:04:00-05:00"},
	} {
		// Bit i of places puts cfws before token i, the last one at the end
		build := func(cfws string, places int) string {
			var b strings.Builder
			for i := 0; i <= len(date.tokens); i++ {
				if places&(1<<i) != 0 {
					b.WriteString(cfws)
				}
				if i < len(date.tokens) {
					b.WriteString(date.tokens[i])
				}
			}
			return b.String()
		}
		all := 1<<(len(date.tokens)+1) - 1

		for places := 0; places <= all; places++ {
			checkDate(t, build("(c)", places), date.want)
		}
		for name, cfws := range forms {
			t.Run(name, func(t *testing.T) {
				for i := 0; i <= len(date.tokens); i++ {
					checkDate(t, build(cfws, 1<<i), date.want)
				}
				checkDate(t, build(cfws, all), date.want)
			})
		}
	}
}

// ctext returns every printable character a comment holds without quoting.
func ctext() string {
	var b strings.Builder
	for c := byte(33); c <= 126; c++ {
		if c != '(' && c != ')' && c != '\\' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func TestParse_Refused(t *testing.T) {
	tests := []struct{ name, value string }{
		{"empty", ""},
		{"only whitespace", " "},
		{"free text", "not a date"},
		{"only a comment", "(Mon, 02 Jan 2006 15:04:05 +0000)"},
		{"ISO 8601", "2006-01-02T15:04:05Z"},
		{"asctime", "Mon Jan  2 15:04:05 2006"},
		{"text after a numeric zone", "Mon, 02 Jan 2006 15:04:05 +0000 junk"},
		{"text after an alphabetic zone", "Mon, 02 Jan 2006 15:04:05 GMT junk"},
		{"text before the date", "junk Mon, 02 Jan 2006 15:04:05 +0000"},
		{"day of week of another date", "Tue, 02 Jan 2006 15:04:05 +0000"},
		{"unknown day of week", "Xyz, 02 Jan 2006 15:04:05 +0000"},
		{"full day of week", "Monday, 02 Jan 2006 15:04:05 +0000"},
		{"day of week without comma", "Mon 02 Jan 2006 15:04:05 +0000"},
		{"comma without day of week", ", 02 Jan 2006 15:04:05 +0000"},
		{"full month", "02 January 2006 15:04:05 +0000"},
		{"numeric month", "02 01 2006 15:04:05 +0000"},
		{"dashes in the date", "02-Jan-2006 15:04:05 +0000"},
		{"no day", "Jan 2006 15:04:05 +0000"},
		{"no year", "02 Jan 15:04:05 +0000"},
		{"no time", "02 Jan 2006 +0000"},
		{"no zone", "Mon, 02 Jan 2006 15:04:05"},
		{"day 0", "0 Jan 2006 15:04:05 +0000"},
		{"day 32", "32 Jan 2006 15:04:05 +0000"},
		{"three-digit day", "002 Jan 2006 15:04:05 +0000"},
		{"31 April", "31 Apr 2006 15:04:05 +0000"},
		{"29 February, common year", "29 Feb 2025 15:04:05 +0000"},
		{"29 February, century", "29 Feb 2100 15:04:05 +0000"},
		{"one-digit year", "02 Jan 6 15:04:05 +0000"},
		{"five-digit year, though the RFC allows it", "1 Jan 12006 15:04:05 +0000"},
		{"year before 1900", "31 Dec 1899 15:04:05 +0000"},
		{"hour 24", "02 Jan 2006 24:00:00 +0000"},
		{"minute 60", "02 Jan 2006 15:60:00 +0000"},
		{"second 61", "02 Jan 2006 15:04:61 +0000"},
		{"one-digit hour", "02 Jan 2006 5:04:05 +0000"},
		{"one-digit minute", "02 Jan 2006 15:4:05 +0000"},
		{"one-digit second", "02 Jan 2006 15:04:5 +0000"},
		{"fraction of a second", "02 Jan 2006 15:04:05.123 +0000"},
		{"12-hour clock", "02 Jan 2006 03:04:05 PM +0000"},
		{"numeric zone without whitespace", "02 Jan 2006 15:04:05+0000"},
		{"numeric zone right after a comment", "02 Jan 2006 15:04:05 (c)+0000"},
		{"zone minutes 60", "02 Jan 2006 15:04:05 +0060"},
		{"zone with a colon", "02 Jan 2006 15:04:05 +00:00"},
		{"zone without sign", "02 Jan 2006 15:04:05 0000"},
		{"three-digit zone", "02 Jan 2006 15:04:05 +000"},
		{"five-digit zone", "02 Jan 2006 15:04:05 +00000"},
		{"alphabetic zone with an offset", "02 Jan 2006 15:04:05 GMT+2"},
		{"two zones", "02 Jan 2006 15:04:05 GMT +0000"},
		{"military zone J", "02 Jan 2006 15:04:05 J"},
		{"comment inside a token", "02 Jan 20(c)06 15:04:05 +0000"},
		{"unterminated comment", "02 Jan 2006 15:04:05 +0000 (UTC"},
		{"unterminated nested comment", "02 Jan 2006 15:04:05 +0000 (a (b)"},
		{"comment closed by a quoted parenthesis", `02 Jan 2006 15:04:05 +0000 (a\)`},
		{"parenthesis never opened", "02 Jan 2006 15:04:05 +0000 UTC)"},
		{"line break that is not a fold", "02 Jan 2006\r\n15:04:05 +0000"},
		{"bare LF", "02 Jan 2006\n 15:04:05 +0000"},
		{"bare CR", "02 Jan 2006\r 15:04:05 +0000"},
		{"bare LF in a comment", "02 Jan 2006 15:04:05 +0000 (a\nb)"},
		{"no-break space", "02 Jan 2006\u00a015:04:05 +0000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Parse(tt.value); err == nil {
				t.Errorf("Parse(%q) = %s, want an error", tt.value, got)
			}
		})
	}
}

func TestParse_ErrorKind(t *testing.T) {
	for value, want := range map[string]error{
		"not a date":                      ErrSyntax,
		"2 Jan 2006 15:04:05 +0000 (UTC":  ErrSyntax,
		"31 Dec 1899 15:04:05 +0000":      ErrOutOfRange,
		"31 Apr 2006 15:04:05 +0000":      ErrOutOfRange,
		"2 Jan 2006 24:00:00 +0000":       ErrOutOfRange,
		"2 Jan 2006 15:04:05 +0060":       ErrOutOfRange,
		"Tue, 02 Jan 2006 15:04:05 +0000": ErrDayOfWeek,
	} {
		if _, err := Parse(value); !errors.Is(err, want) {
			t.Errorf("Parse(%q) error = %v, want %v", value, err, want)
		}
	}
}

func TestParse_Obsolete(t *testing.T) {
	for value, want := range map[string]bool{
		"Mon, 02 Jan 2006 15:04:05 +0000":          false,
		"Mon, 2 Jan 2006 15:04:05 +0100 (CET)":     false,
		"Mon,  2 Jan 2006 15:04:05 -0000 (a (b)) ": false,
		"Mon,2 Jan 2006 15:04:05 +0000":            false,
		"2 Jan 2006 15:04 +0000":                   false,
		"Mon, 2 Jan 2006\r\n 15:04:05 +0000":       false,
		"Mon, 2 Jan 06 15:04:05 +0000":             true,
		"Mon, 2 Jan 106 15:04:05 +0000":            true,
		"Mon, 2 Jan 2006 15:04:05 GMT":             true,
		"Mon, 2 Jan 2006 15:04:05 EST":             true,
		"Mon, 2 Jan 2006 15:04:05 Z":               true,
		"Mon, 2 (x) Jan 2006 15:04:05 +0000":       true,
		"Mon, 2 Jan 2006 15 : 04 : 05 +0000":       true,
		"Mon,2Jan200615:04:05Z":                    true,
	} {
		if got, err := Parse(value); err != nil {
			t.Errorf("Parse(%q) unexpected error: %v", value, err)
		} else if got.Obsolete != want {
			t.Errorf("Parse(%q).Obsolete = %v, want %v", value, got.Obsolete, want)
		}
	}
}
