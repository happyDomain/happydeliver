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
	"context"
	"testing"
)

func orgDomainOf(t *testing.T, txt map[string][]string, domain string) string {
	t.Helper()
	org, walk := NewWalker(&fakeResolver{txt: txt}).OrganizationalDomain(context.Background(), domain)
	if walk.Err() != nil {
		t.Fatalf("walk from %s: %v", domain, walk.Err())
	}
	return org
}

// TestRFC9989_B4_1_SimpleExample: example.com and signing.example.com both
// publish a record, com does not.
func TestRFC9989_B4_1_SimpleExample(t *testing.T) {
	txt := map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=reject"},
	}
	for _, domain := range []string{"example.com", "signing.example.com"} {
		if org := orgDomainOf(t, txt, domain); org != "example.com" {
			t.Errorf("Organizational Domain of %s = %s, want example.com", domain, org)
		}
	}
}

// TestRFC9989_B4_2_DeepExample: the author domain of 13 labels has
// example.com for Organizational Domain.
func TestRFC9989_B4_2_DeepExample(t *testing.T) {
	txt := map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=reject"},
	}
	if org := orgDomainOf(t, txt, "a.b.c.d.e.f.g.h.i.j.k.example.com"); org != "example.com" {
		t.Errorf("Organizational Domain = %s, want example.com", org)
	}
}

// TestRFC9989_B4_3_PSDExample: bank.example publishes psd=y, giant.bank.example
// a record without psd, mega.bank.example nothing.
func TestRFC9989_B4_3_PSDExample(t *testing.T) {
	txt := map[string][]string{
		"_dmarc.bank.example":       {"v=DMARC1; p=reject; psd=y"},
		"_dmarc.giant.bank.example": {"v=DMARC1; p=quarantine"},
	}
	tests := map[string]string{
		"giant.bank.example":      "giant.bank.example",
		"mail.giant.bank.example": "giant.bank.example",
		"mail.mega.bank.example":  "mega.bank.example",
	}
	for domain, want := range tests {
		if org := orgDomainOf(t, txt, domain); org != want {
			t.Errorf("Organizational Domain of %s = %s, want %s", domain, org, want)
		}
	}
}

// TestRFC9989_4_10_2_Examples are the three examples closing section 4.10.2,
// from a.mail.example.com.
func TestRFC9989_4_10_2_Examples(t *testing.T) {
	tests := []struct {
		name string
		txt  map[string][]string
		want string
	}{
		{"records at mail.example.com and example.com", map[string][]string{
			"_dmarc.mail.example.com": {"v=DMARC1; p=reject"},
			"_dmarc.example.com":      {"v=DMARC1; p=reject"},
		}, "example.com"},
		{"psd=n at mail.example.com", map[string][]string{
			"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=n"},
			"_dmarc.example.com":      {"v=DMARC1; p=reject"},
		}, "mail.example.com"},
		{"psd=y at com alone", map[string][]string{
			"_dmarc.com": {"v=DMARC1; p=reject; psd=y"},
		}, "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if org := orgDomainOf(t, tt.txt, "a.mail.example.com"); org != tt.want {
				t.Errorf("Organizational Domain = %s, want %s", org, tt.want)
			}
		})
	}
}

func TestRFC9989_4_10_2_Rules(t *testing.T) {
	tests := []struct {
		name   string
		txt    map[string][]string
		domain string
		want   string
	}{
		{"no record: the domain itself", nil, "mail.example.com", "mail.example.com"},
		{"psd=y at the starting domain is not rule 2", map[string][]string{
			"_dmarc.bank.example": {"v=DMARC1; p=reject; psd=y"},
		}, "bank.example", "bank.example"},
		{"psd=n at the starting domain", map[string][]string{
			"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=n"},
			"_dmarc.example.com":      {"v=DMARC1; p=reject"},
		}, "mail.example.com", "mail.example.com"},
		{"a record at the top-level domain, without psd", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
			"_dmarc.com":         {"v=DMARC1; p=none"},
		}, "mail.example.com", "com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if org := orgDomainOf(t, tt.txt, tt.domain); org != tt.want {
				t.Errorf("Organizational Domain = %s, want %s", org, tt.want)
			}
		})
	}
}

func TestLabelBelow(t *testing.T) {
	if got := labelBelow("a.mail.example.com", "example.com"); got != "mail.example.com" {
		t.Errorf("labelBelow = %s", got)
	}
	if got := labelBelow("example.com", "example.com"); got != "example.com" {
		t.Errorf("labelBelow of the ancestor itself = %s", got)
	}
}
