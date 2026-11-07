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

func TestRFC9989_B4_Alignment(t *testing.T) {
	simple := map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=reject"},
	}
	bank := map[string][]string{
		"_dmarc.bank.example":       {"v=DMARC1; p=reject; psd=y"},
		"_dmarc.giant.bank.example": {"v=DMARC1; p=quarantine"},
	}

	tests := []struct {
		section    string
		txt        map[string][]string
		author     string
		identifier string
		mode       Alignment
		want       bool
	}{
		{"B.4.1 SPF", simple, "example.com", "example.com", AlignmentRelaxed, true},
		{"B.4.1 DKIM", simple, "example.com", "signing.example.com", AlignmentRelaxed, true},
		{"B.4.1 DKIM, strict", simple, "example.com", "signing.example.com", AlignmentStrict, false},
		{"B.4.2 SPF", simple, "a.b.c.d.e.f.g.h.i.j.k.example.com", "example.com", AlignmentRelaxed, true},
		{"B.4.2 DKIM", simple, "a.b.c.d.e.f.g.h.i.j.k.example.com", "signing.example.com", AlignmentRelaxed, true},
		{"B.4.3 SPF", bank, "giant.bank.example", "mail.giant.bank.example", AlignmentRelaxed, true},
		{"B.4.3 DKIM", bank, "giant.bank.example", "mail.mega.bank.example", AlignmentRelaxed, false},
		{"case and A-labels", nil, "Éxample.COM", "xn--xample-9ua.com.", AlignmentStrict, true},
		{"no identifier", nil, "example.com", "", AlignmentRelaxed, false},
	}

	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			got, err := NewWalker(&fakeResolver{txt: tt.txt}).Aligned(context.Background(), tt.author, tt.identifier, tt.mode)
			if err != nil || got != tt.want {
				t.Errorf("Aligned(%s, %s, %s) = %v, %v, want %v", tt.author, tt.identifier, tt.mode, got, err, tt.want)
			}
		})
	}
}

func TestRFC9989_5_3_6_UndecidedAlignment(t *testing.T) {
	failure := errors.New("timeout")
	walker := NewWalker(&fakeResolver{errs: map[string]error{"_dmarc.example.org": failure}})

	if _, err := walker.Aligned(context.Background(), "example.com", "mail.example.org", AlignmentRelaxed); !errors.Is(err, failure) {
		t.Errorf("err = %v, want the failure", err)
	}
	// Strict alignment is a comparison, which needs no walk
	if got, err := walker.Aligned(context.Background(), "example.com", "mail.example.org", AlignmentStrict); got || err != nil {
		t.Errorf("strict = %v, %v, want false and no error", got, err)
	}
}
