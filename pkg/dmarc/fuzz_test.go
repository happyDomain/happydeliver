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
	"strings"
	"testing"
)

// FuzzParse checks that no record makes Parse fail other than as documented,
// and that what it returns holds together.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com",
		"v=DMARC1; p=quarantine; rua=mailto:dmarc-feedback@example.com,mailto:tld-test@thirdparty.example.net; t=y",
		"v=DMARC1; p=reject; sp=none; np=quarantine; psd=n; adkim=s; aspf=r; fo=0:d:s; ruf=mailto:f@example.com!10m",
		"v=DMARC1; p=rejet; P=reject; pct=50; x=1;;",
		"v = DMARC1 ; p = reject ;",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, txt string) {
		r, err := Parse(txt)
		var duplicate *DuplicateTagError
		switch {
		case errors.Is(err, ErrNotDMARC):
			if matchDMARCVersion(splitDMARCRecord(txt)[0]) {
				t.Fatalf("%q starts with the version, yet is no DMARC record", txt)
			}
			return
		case errors.As(err, &duplicate):
			return
		case err != nil:
			t.Fatalf("Parse(%q): undocumented error %v", txt, err)
		}

		if r.Raw != txt {
			t.Fatalf("Raw = %q, want %q", r.Raw, txt)
		}
		for _, p := range []*Policy{r.Policy, r.SubdomainPolicy, r.NonexistentSubdomainPolicy} {
			if p != nil && *p != PolicyNone && *p != PolicyQuarantine && *p != PolicyReject {
				t.Fatalf("policy %q", *p)
			}
		}
		if r.HasValidPolicy() && len(r.InvalidPolicyTags()) != 0 {
			t.Fatal("a valid policy with invalid policy tags")
		}
		if r.DKIMAlignment != AlignmentRelaxed && r.DKIMAlignment != AlignmentStrict ||
			r.SPFAlignment != AlignmentRelaxed && r.SPFAlignment != AlignmentStrict {
			t.Fatalf("alignment %q, %q", r.DKIMAlignment, r.SPFAlignment)
		}
		if _, ok := matchDMARCFo(strings.Join(r.FailureOptions, ":")); !ok {
			t.Fatalf("failure options %q", r.FailureOptions)
		}
		for _, uri := range append(r.AggregateReportURIs, r.FailureReportURIs...) {
			if uri.Usable() && (!uri.Valid || uri.Host == "") {
				t.Fatalf("usable URI %+v", uri)
			}
		}

		again, err := Parse(txt)
		if err != nil || again.Raw != r.Raw || len(again.Diagnostics) != len(r.Diagnostics) {
			t.Fatal("Parse is not deterministic")
		}
	})
}

// FuzzURI compares matchURI with the URI rule of RFC 3986 as published, on
// whatever the fuzzer comes up with.
func FuzzURI(f *testing.F) {
	g := dmarcGrammar(f)
	for _, seed := range []string{
		"mailto:dmarc@example.com",
		"ldap://[2001:db8::7]/c=GB?objectClass?one",
		"telnet://192.0.2.16:80/",
		"http://[v1.fe]/a%20b?c#d",
		"urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 200 {
			return // the interpreter is no fast matcher
		}
		if want, got := g.match("uri", s), matchURI(s); got != want {
			t.Fatalf("%q: matchURI says %v, RFC 3986 %v", s, got, want)
		}
	})
}
