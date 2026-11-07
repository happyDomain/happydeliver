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
	"errors"
	"testing"
)

func discover(txt map[string][]string, errs map[string]error, domain string) Discovery {
	return NewWalker(&fakeResolver{txt: txt, errs: errs}).Discover(context.Background(), domain)
}

func TestRFC9989_4_10_1_Discovery(t *testing.T) {
	bank := map[string][]string{
		"_dmarc.bank.example":       {"v=DMARC1; p=reject; psd=y"},
		"_dmarc.giant.bank.example": {"v=DMARC1; p=quarantine"},
	}
	simple := map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=none"},
	}

	tests := []struct {
		name         string
		txt          map[string][]string
		domain       string
		source       Source
		policyDomain string
		org          string
	}{
		// Appendix B.4.1: the Author Domain has a record of its own
		{"B.4.1", simple, "example.com", SourceAuthor, "example.com", "example.com"},
		// Appendix B.4.2: the highest record of the tree applies
		{"B.4.2", simple, "a.b.c.d.e.f.g.h.i.j.k.example.com", SourceOrganizational, "example.com", "example.com"},
		// Appendix B.4.3: the Author Domain is its Organizational Domain
		{"B.4.3", bank, "giant.bank.example", SourceAuthor, "giant.bank.example", "giant.bank.example"},
		{"a record at the author domain, its parent the Organizational Domain", simple, "signing.example.com", SourceAuthor, "signing.example.com", "example.com"},
		{"the Organizational Domain has a record", bank, "mail.giant.bank.example", SourceOrganizational, "giant.bank.example", "giant.bank.example"},
		{"only the PSD has one", bank, "mail.mega.bank.example", SourcePSD, "bank.example", "mega.bank.example"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := discover(tt.txt, nil, tt.domain)
			if d.Err != nil {
				t.Fatalf("Err = %v", d.Err)
			}
			if d.Source != tt.source || d.PolicyDomain != tt.policyDomain || d.OrganizationalDomain != tt.org || d.Record == nil {
				t.Errorf("source %q at %q, Organizational Domain %q, want %q at %q, %q",
					d.Source, d.PolicyDomain, d.OrganizationalDomain, tt.source, tt.policyDomain, tt.org)
			}
		})
	}
}

func TestRFC9989_4_10_1_NoRecord(t *testing.T) {
	d := discover(nil, nil, "mail.example.com")
	if !errors.Is(d.Err, ErrNoRecord) || d.Record != nil {
		t.Errorf("Err = %v, Record = %+v, want ErrNoRecord", d.Err, d.Record)
	}

	// Records discarded or invalid are no record either
	d = discover(map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject", "v=DMARC1; p=none"},
		"_dmarc.example.com":      {"v=DMARC1; p=reject; p=none"},
	}, nil, "mail.example.com")
	if !errors.Is(d.Err, ErrNoRecord) {
		t.Errorf("Err = %v, want ErrNoRecord", d.Err)
	}
}

func TestRFC9989_5_3_6_UndecidedDiscovery(t *testing.T) {
	failure := errors.New("timeout")

	d := discover(map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
		map[string]error{"_dmarc.example.com": failure}, "mail.example.com")
	if !errors.Is(d.Err, failure) || d.Record != nil {
		t.Errorf("Err = %v, Record = %+v, want the failure and no record", d.Err, d.Record)
	}

	// The record of the Author Domain stands whatever the names above give
	d = discover(map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=reject"}},
		map[string]error{"_dmarc.example.com": failure}, "mail.example.com")
	if d.Err != nil || d.Source != SourceAuthor {
		t.Errorf("Err = %v, Source = %q, want the record of the Author Domain", d.Err, d.Source)
	}
	if !errors.Is(d.Walk.Err(), failure) {
		t.Errorf("Walk.Err = %v, want the failure, which leaves the Organizational Domain undecided", d.Walk.Err())
	}
}
