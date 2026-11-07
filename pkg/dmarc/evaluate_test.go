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

func evaluate(txt map[string][]string, errs map[string]error, msg Message) Evaluation {
	return NewWalker(&fakeResolver{txt: txt, errs: errs}).Evaluate(context.Background(), msg)
}

// TestRFC9989_B4_Evaluation evaluates the messages of appendix B.4, each with
// its SPF and DKIM identifiers passing.
func TestRFC9989_B4_Evaluation(t *testing.T) {
	simple := map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=reject"},
	}
	bank := map[string][]string{
		"_dmarc.bank.example":       {"v=DMARC1; p=reject; psd=y"},
		"_dmarc.giant.bank.example": {"v=DMARC1; p=quarantine"},
	}

	tests := []struct {
		section      string
		txt          map[string][]string
		author, from string
		dkim         string
		spfAligned   bool
		dkimAligned  bool
		policyDomain string
	}{
		{"B.4.1", simple, "example.com", "example.com", "signing.example.com", true, true, "example.com"},
		{"B.4.2", simple, "a.b.c.d.e.f.g.h.i.j.k.example.com", "example.com", "signing.example.com", true, true, "example.com"},
		{"B.4.3", bank, "giant.bank.example", "mail.giant.bank.example", "mail.mega.bank.example", true, false, "giant.bank.example"},
	}

	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			e := evaluate(tt.txt, nil, Message{
				AuthorDomains: []string{tt.author},
				SPF:           &SPFResult{Domain: tt.from, Pass: true},
				DKIM:          []DKIMResult{{Domain: tt.dkim, Selector: "sel", Pass: true}},
			})
			if e.Verdict != VerdictPass || e.SPFAligned != tt.spfAligned || (len(e.DKIMAligned) > 0) != tt.dkimAligned {
				t.Errorf("Evaluate = %s, SPF aligned %v, DKIM aligned %v, want pass, %v, %v",
					e.Verdict, e.SPFAligned, e.DKIMAligned, tt.spfAligned, tt.dkimAligned)
			}
			if e.Discovery.PolicyDomain != tt.policyDomain {
				t.Errorf("policy domain = %s, want %s", e.Discovery.PolicyDomain, tt.policyDomain)
			}
		})
	}
}

func TestRFC9989_5_3_Evaluate(t *testing.T) {
	strict := map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; adkim=s; aspf=s"}}
	relaxed := map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}

	tests := []struct {
		name    string
		txt     map[string][]string
		msg     Message
		verdict Verdict
	}{
		{"no SPF nor DKIM", relaxed, Message{AuthorDomains: []string{"example.com"}}, VerdictFail},
		{"failing results do not align", relaxed, Message{AuthorDomains: []string{"example.com"},
			SPF: &SPFResult{Domain: "example.com"}, DKIM: []DKIMResult{{Domain: "example.com"}}}, VerdictFail},
		{"an unrelated passing signature", relaxed, Message{AuthorDomains: []string{"example.com"},
			DKIM: []DKIMResult{{Domain: "example.org", Pass: true}}}, VerdictFail},
		{"a subdomain signature, relaxed", relaxed, Message{AuthorDomains: []string{"example.com"},
			DKIM: []DKIMResult{{Domain: "mail.example.com", Pass: true}}}, VerdictPass},
		{"a subdomain signature, strict", strict, Message{AuthorDomains: []string{"example.com"},
			DKIM: []DKIMResult{{Domain: "mail.example.com", Pass: true}}}, VerdictFail},
		{"a subdomain envelope, strict", strict, Message{AuthorDomains: []string{"example.com"},
			SPF: &SPFResult{Domain: "bounce.example.com", Pass: true}}, VerdictFail},
		{"no record", nil, Message{AuthorDomains: []string{"example.com"},
			DKIM: []DKIMResult{{Domain: "example.com", Pass: true}}}, VerdictNone},
		{"no valid policy nor rua", map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=rejet"}},
			Message{AuthorDomains: []string{"example.com"}}, VerdictNone},
		{"no author domain", relaxed, Message{}, VerdictNone},
		{"two author domains", relaxed, Message{AuthorDomains: []string{"example.com", "example.org"}}, VerdictNone},
		{"one author domain written twice", relaxed, Message{AuthorDomains: []string{"example.com", "Example.COM"},
			DKIM: []DKIMResult{{Domain: "example.com", Pass: true}}}, VerdictPass},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if e := evaluate(tt.txt, nil, tt.msg); e.Verdict != tt.verdict {
				t.Errorf("Evaluate = %s (%v), want %s", e.Verdict, e.Err, tt.verdict)
			}
		})
	}
}

func TestRFC9989_5_3_6_TempError(t *testing.T) {
	failure := errors.New("timeout")
	txt := map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}

	// Discovery fails
	e := evaluate(nil, map[string]error{"_dmarc.example.com": failure}, Message{AuthorDomains: []string{"example.com"}})
	if e.Verdict != VerdictTempError || !errors.Is(e.Err, failure) {
		t.Errorf("Evaluate = %s, %v, want temperror", e.Verdict, e.Err)
	}

	// The alignment of the only passing identifier cannot be decided
	e = evaluate(txt, map[string]error{"_dmarc.example.org": failure}, Message{AuthorDomains: []string{"example.com"},
		DKIM: []DKIMResult{{Domain: "example.org", Pass: true}}})
	if e.Verdict != VerdictTempError {
		t.Errorf("Evaluate = %s, want temperror", e.Verdict)
	}

	// Another identifier aligning settles it
	e = evaluate(txt, map[string]error{"_dmarc.example.org": failure}, Message{AuthorDomains: []string{"example.com"},
		SPF: &SPFResult{Domain: "example.com", Pass: true}, DKIM: []DKIMResult{{Domain: "example.org", Pass: true}}})
	if e.Verdict != VerdictPass {
		t.Errorf("Evaluate = %s, want pass", e.Verdict)
	}
}
