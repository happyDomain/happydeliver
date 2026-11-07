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

package dmarc

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestRFC9989_4_8_DMARCTag(t *testing.T) {
	tests := []struct {
		part  string
		name  string
		value string
		ok    bool
	}{
		{"p=reject", "p", "reject", true},
		{" p = reject ", "p", "reject", true},
		{"\tp\t=\treject\t", "p", "reject", true},
		{"rua=mailto:a@example.com, mailto:b@example.com", "rua", "mailto:a@example.com, mailto:b@example.com", true},
		{"x=a b", "x", "a b", true},
		{"=reject", "", "", false},
		{"p", "", "", false},
		{"p=", "", "", false},
		{"p= ", "", "", false},
		{"p1=reject", "", "", false},
		{"p=re\tject", "", "", false},
		{"p=réject", "", "", false},
		{"p=\x7f", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.part, func(t *testing.T) {
			name, value, ok := matchDMARCTag(tt.part)
			if name != tt.name || value != tt.value || ok != tt.ok {
				t.Errorf("matchDMARCTag(%q) = %q, %q, %v, want %q, %q, %v", tt.part, name, value, ok, tt.name, tt.value, tt.ok)
			}
		})
	}
}

func TestRFC9989_4_8_DMARCVersion(t *testing.T) {
	tests := []struct {
		part string
		want bool
	}{
		{"v=DMARC1", true},
		{"v = DMARC1", true},
		{"v=DMARC1 ", true},
		{"V=DMARC1", true},
		{"v=dmarc1", false},
		{"v=DMARC1x", false},
		{"v=DMARC2", false},
		{" v=DMARC1", false},
		{"p=reject", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.part, func(t *testing.T) {
			if got := matchDMARCVersion(tt.part); got != tt.want {
				t.Errorf("matchDMARCVersion(%q) = %v, want %v", tt.part, got, tt.want)
			}
		})
	}
}

func TestRFC9989_4_8_SplitDMARCRecord(t *testing.T) {
	got := splitDMARCRecord("v=DMARC1; p=reject ;sp=none;")
	want := []string{"v=DMARC1", " p=reject ", "sp=none", ""}
	if !slices.Equal(got, want) {
		t.Errorf("splitDMARCRecord = %q, want %q", got, want)
	}
}

func TestRFC9989_4_8_Keywords(t *testing.T) {
	tests := []struct {
		match func(string) (string, bool)
		value string
		want  string
		ok    bool
	}{
		{matchDMARCRequest, "none", "none", true},
		{matchDMARCRequest, "Quarantine", "quarantine", true},
		{matchDMARCRequest, "REJECT", "reject", true},
		{matchDMARCRequest, "rejet", "", false},
		{matchDMARCYorn, "Y", "y", true},
		{matchDMARCYorn, "u", "", false},
		{matchDMARCPSD, "u", "u", true},
		{matchDMARCPSD, "yes", "", false},
		{matchDMARCRors, "S", "s", true},
		{matchDMARCRors, "relaxed", "", false},
	}

	for _, tt := range tests {
		got, ok := tt.match(tt.value)
		if got != tt.want || ok != tt.ok {
			t.Errorf("match(%q) = %q, %v, want %q, %v", tt.value, got, ok, tt.want, tt.ok)
		}
	}
}

// dmarcFoABNF is the dmarc-fo rule written out as a regular expression,
// alternative by alternative, to check matchDMARCFo against the grammar
// itself rather than against its reading of it.
var dmarcFoABNF = regexp.MustCompile(`^(?i:` +
	`[01](:[ds])*` +
	`|[ds](:[01])?(:[ds])?` +
	`|([ds]:)*[01]` +
	`)$`)

// TestRFC9989_4_8_DMARCFo compares matchDMARCFo with the grammar on every
// list of up to four options, the afrf comment included: each may appear at
// most once.
func TestRFC9989_4_8_DMARCFo(t *testing.T) {
	symbols := []string{"0", "1", "d", "s", "D", "x", ""}

	var lists [][]string
	var grow func(list []string)
	grow = func(list []string) {
		if len(list) > 0 {
			lists = append(lists, slices.Clone(list))
		}
		if len(list) == 4 {
			return
		}
		for _, symbol := range symbols {
			grow(append(list, symbol))
		}
	}
	grow(nil)

	for _, list := range lists {
		value := strings.Join(list, ":")
		lower := strings.ToLower(value)
		want := dmarcFoABNF.MatchString(value) &&
			strings.Count(lower, "d") <= 1 && strings.Count(lower, "s") <= 1

		_, got := matchDMARCFo(value)
		if got != want {
			t.Errorf("matchDMARCFo(%q) = %v, the grammar says %v", value, got, want)
		}
	}
}

func TestRFC9989_4_8_DMARCFoOptions(t *testing.T) {
	got, ok := matchDMARCFo("D:1")
	if !ok || !slices.Equal(got, []string{"d", "1"}) {
		t.Errorf("matchDMARCFo(\"D:1\") = %q, %v", got, ok)
	}
}
