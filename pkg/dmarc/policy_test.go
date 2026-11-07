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
	"errors"
	"testing"
)

func TestRFC9989_4_10_1_Assess(t *testing.T) {
	const parent = "v=DMARC1; p=reject; sp=quarantine; np=none"

	tests := []struct {
		name      string
		txt       map[string][]string
		domain    string
		existence Existence
		policy    Policy
		tag       string
		effective Policy
	}{
		{"the author domain applies p, whatever sp says", map[string][]string{
			"_dmarc.example.com": {parent},
		}, "example.com", ExistenceUnknown, PolicyReject, "p", PolicyReject},
		{"an existing subdomain falls under sp", map[string][]string{
			"_dmarc.example.com": {parent},
		}, "mail.example.com", DomainExists, PolicyQuarantine, "sp", PolicyQuarantine},
		{"a subdomain that does not exist falls under np", map[string][]string{
			"_dmarc.example.com": {parent},
		}, "nowhere.example.com", DomainDoesNotExist, PolicyNone, "np", PolicyNone},
		{"np absent: sp for a subdomain that does not exist", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; sp=quarantine"},
		}, "nowhere.example.com", DomainDoesNotExist, PolicyQuarantine, "sp", PolicyQuarantine},
		{"sp and np absent: p for every subdomain", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		}, "nowhere.example.com", DomainDoesNotExist, PolicyReject, "p", PolicyReject},
		{"existence unknown, sp and np agreeing", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=none; sp=reject; np=reject"},
		}, "mail.example.com", ExistenceUnknown, PolicyReject, "sp", PolicyReject},
		{"the record of a subdomain ignores its own sp", map[string][]string{
			"_dmarc.mail.example.com": {"v=DMARC1; p=quarantine; sp=none"},
			"_dmarc.example.com":      {parent},
		}, "mail.example.com", DomainExists, PolicyQuarantine, "p", PolicyQuarantine},
		{"t=y lowers reject to quarantine", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; t=y"},
		}, "example.com", ExistenceUnknown, PolicyReject, "p", PolicyQuarantine},
		{"t=y lowers quarantine to none", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=quarantine; t=y"},
		}, "example.com", ExistenceUnknown, PolicyQuarantine, "p", PolicyNone},
		{"t=y has no effect on none", map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=none; t=y"},
		}, "example.com", ExistenceUnknown, PolicyNone, "p", PolicyNone},
		{"the PSD policy for a subdomain of its own", map[string][]string{
			"_dmarc.bank.example": {"v=DMARC1; p=none; sp=reject; psd=y"},
		}, "mega.bank.example", DomainExists, PolicyReject, "sp", PolicyReject},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := discover(tt.txt, nil, tt.domain).Assess(tt.existence)
			if !a.Applies || !a.Determined || a.Policy != tt.policy || a.Tag != tt.tag || a.Effective != tt.effective || a.Fallback {
				t.Errorf("Assess = %+v, want %s from %s, applied as %s", a, tt.policy, tt.tag, tt.effective)
			}
		})
	}
}

func TestRFC9989_4_10_1_UndeterminedExistence(t *testing.T) {
	a := discover(map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; sp=quarantine; np=none"},
	}, nil, "mail.example.com").Assess(ExistenceUnknown)

	if a.Determined || a.Policy != PolicyQuarantine || a.Tag != "sp" {
		t.Fatalf("Assess = %+v, want the sp policy, undetermined", a)
	}
	if alt := a.IfNonexistent; alt == nil || alt.Policy != PolicyNone || alt.Tag != "np" {
		t.Errorf("IfNonexistent = %+v, want the np policy", alt)
	}
}

func TestRFC9989_4_10_1_InvalidPolicy(t *testing.T) {
	tests := []struct {
		record   string
		applies  bool
		fallback bool
	}{
		{"v=DMARC1; p=rejet", false, false},
		{"v=DMARC1", false, false},
		{"v=DMARC1; p=reject; sp=foo", false, false},
		{"v=DMARC1; p=reject; np=foo", false, false},
		{"v=DMARC1; p=rejet; rua=mailto:dmarc@example.com", true, true},
		{"v=DMARC1; rua=mailto:dmarc@example.com", true, true},
		{"v=DMARC1; p=reject; sp=foo; rua=mailto:dmarc@example.com", true, true},
		{"v=DMARC1; p=rejet; rua=dmarc@example.com", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.record, func(t *testing.T) {
			a := discover(map[string][]string{"_dmarc.example.com": {tt.record}}, nil, "mail.example.com").Assess(DomainExists)
			if a.Applies != tt.applies || a.Fallback != tt.fallback || !a.Determined {
				t.Fatalf("Assess = %+v, want applies %v, fallback %v", a, tt.applies, tt.fallback)
			}
			if a.Applies && (a.Policy != PolicyNone || a.Tag != "p") {
				t.Errorf("Assess = %+v, want p=none", a)
			}
		})
	}
}

func TestAssessWithoutRecord(t *testing.T) {
	if a := discover(nil, nil, "example.com").Assess(ExistenceUnknown); a.Applies || !a.Determined {
		t.Errorf("no record: %+v, want DMARC not to apply, which is settled", a)
	}

	failure := errors.New("timeout")
	if a := discover(nil, map[string]error{"_dmarc.example.com": failure}, "example.com").Assess(ExistenceUnknown); a.Applies || a.Determined {
		t.Errorf("failed query: %+v, want an undetermined assessment", a)
	}
}
