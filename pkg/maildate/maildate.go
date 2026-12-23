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

// Package maildate reads the dates of an email as RFC 5322 defines them, and
// refuses the ones it does not allow.
//
// It departs from the RFC on one point: a year has at most four digits, as
// RFC 3339 cannot write more.
package maildate

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Parse returns an error that wraps one of these, according to what is wrong.
var (
	// ErrSyntax is for a string that does not follow the grammar.
	ErrSyntax = errors.New("unable to parse date string")
	// ErrOutOfRange is for a date, a time or a zone that cannot exist.
	ErrOutOfRange = errors.New("value out of range")
	// ErrDayOfWeek is for a day of week that is not the one of the date.
	ErrDayOfWeek = errors.New("wrong day of week")
)

// Date is a date-time read from a message.
type Date struct {
	time.Time

	// Obsolete tells that the date uses the obsolete syntax of RFC 5322
	// section 4.3, that receivers must read but senders must not write.
	Obsolete bool
}

// foldRegex finds the line breaks folding inserts, always before whitespace.
var foldRegex = regexp.MustCompile(`\r\n([ \t])`)

// dateTimeRegex is the date-time rule of RFC 5322, current (section 3.3) and
// obsolete (section 4.3), with the verified errata 1908 and 6639. Unlike the
// other tokens, a numeric zone always needs whitespace before it.
var dateTimeRegex = func() *regexp.Regexp {
	const cfws = `(?:[ \t]|\(\))*`
	return regexp.MustCompile(`(?i)^` +
		`(?:` + cfws + `(Mon|Tue|Wed|Thu|Fri|Sat|Sun)` + cfws + `,)?` +
		cfws + `(\d{1,2})` +
		cfws + `(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)` +
		cfws + `(\d{2,4})` +
		cfws + `(\d{2})` +
		cfws + `:` + cfws + `(\d{2})` +
		`(?:` + cfws + `:` + cfws + `(\d{2}))?` +
		`(?:` + cfws + `[ \t]([+-]\d{4})|` + cfws + `([a-ik-z]|UT|[a-z]{3,5}))` +
		cfws + `$`)
}()

// currentDateRegex tells the current syntax from the obsolete one. It can be
// loose, as it only sees what dateTimeRegex matched.
var currentDateRegex = regexp.MustCompile(`(?i)^(?:[ \t]*[a-z]{3},)?` +
	`[ \t]*\d{1,2}[ \t]+[a-z]{3}[ \t]+\d{4}` +
	`[ \t]+\d{2}:\d{2}(?::\d{2})?` +
	`[ \t]+[+-]\d{4}(?:[ \t]|\(\))*$`)

// obsoleteZones gives the offset from UTC, in hours, of the alphabetic zones
// RFC 5322 section 4.3 defines. It has every other one, military letters
// included, read as "-0000".
var obsoleteZones = map[string]int{
	"EDT": -4, "EST": -5,
	"CDT": -5, "CST": -6,
	"MDT": -6, "MST": -7,
	"PDT": -7, "PST": -8,
}

// Parse reads a date-time, obsolete syntax included.
//
// Zones go up to 99 hours, as the RFC allows: beyond 23, the result cannot be
// encoded in RFC 3339.
func Parse(value string) (Date, error) {
	bare, err := reduceComments(foldRegex.ReplaceAllString(value, "$1"))
	if err != nil {
		return Date{}, fmt.Errorf("%w: %s: %w", ErrSyntax, value, err)
	}

	m := dateTimeRegex.FindStringSubmatch(bare)
	if m == nil {
		return Date{}, fmt.Errorf("%w: %s", ErrSyntax, value)
	}

	// Atoi cannot fail but on an absent second, which counts as 0.
	number := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	day, hour, minute, second := number(m[2]), number(m[5]), number(m[6]), number(m[7])

	monthName, err := time.Parse("Jan", m[3])
	if err != nil {
		return Date{}, err
	}
	month := monthName.Month()

	year := number(m[4])
	switch {
	case len(m[4]) == 2 && year < 50:
		year += 2000
	case len(m[4]) <= 3:
		year += 1900
	}
	if year < 1900 {
		return Date{}, fmt.Errorf("%w: the year %d is before 1900", ErrOutOfRange, year)
	}

	// 60 is a leap second, that time.Date carries over to the next minute.
	if hour > 23 || minute > 59 || second > 60 {
		return Date{}, fmt.Errorf("%w: there is no such time of day in %s", ErrOutOfRange, value)
	}

	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	if date.Day() != day {
		return Date{}, fmt.Errorf("%w: there is no day %d in %s %d", ErrOutOfRange, day, month, year)
	}
	if m[1] != "" && !strings.EqualFold(m[1], date.Format("Mon")) {
		return Date{}, fmt.Errorf("%w: %d %s %d is a %s, not a %s", ErrDayOfWeek, day, month, year, date.Format("Mon"), m[1])
	}

	offset := obsoleteZones[strings.ToUpper(m[9])] * 3600
	if zone := m[8]; zone != "" {
		zoneMinutes := number(zone[3:])
		if zoneMinutes > 59 {
			return Date{}, fmt.Errorf("%w: the minutes of the time zone %s go beyond 59", ErrOutOfRange, zone)
		}
		offset = number(zone[1:3])*3600 + zoneMinutes*60
		if zone[0] == '-' {
			offset = -offset
		}
	}

	location := time.UTC
	if offset != 0 {
		location = time.FixedZone("", offset)
	}
	return Date{
		Time:     time.Date(year, month, day, hour, minute, second, 0, location),
		Obsolete: !currentDateRegex.MatchString(bare),
	}, nil
}

// reduceComments replaces each comment with "()", since they nest and a regular
// expression cannot match that.
func reduceComments(value string) (string, error) {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '(':
			if depth == 0 {
				b.WriteString("()")
			}
			depth++
		case depth == 0 && c == ')':
			return "", errors.New("unbalanced parenthesis")
		case depth == 0:
			b.WriteByte(c)
		case c == ')':
			depth--
		case c == '\\':
			i++
		case c == '\r' || c == '\n' || c == 0:
			return "", errors.New("forbidden control character in a comment")
		}
	}
	if depth > 0 {
		return "", errors.New("unterminated comment")
	}
	return b.String(), nil
}
