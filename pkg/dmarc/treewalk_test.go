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
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeResolver serves TXT records from a map, keyed on the queried name, and
// counts the queries.
type fakeResolver struct {
	txt  map[string][]string
	errs map[string]error

	mu      sync.Mutex
	queries []string
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	f.queries = append(f.queries, name)
	f.mu.Unlock()
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	return f.txt[name], nil
}

func domainsOf(walk Walk) (domains []string) {
	for _, l := range walk.Lookups {
		domains = append(domains, l.Domain)
	}
	return domains
}

// TestRFC9989_B4_2_DeepTreeWalk queries the names appendix B.4.2 lists, and
// only them.
func TestRFC9989_B4_2_DeepTreeWalk(t *testing.T) {
	resolver := &fakeResolver{txt: map[string][]string{
		"_dmarc.example.com":         {"v=DMARC1; p=reject"},
		"_dmarc.signing.example.com": {"v=DMARC1; p=reject"},
	}}

	walk := NewWalker(resolver).Walk(context.Background(), "a.b.c.d.e.f.g.h.i.j.k.example.com")

	want := []string{
		"a.b.c.d.e.f.g.h.i.j.k.example.com",
		"g.h.i.j.k.example.com",
		"h.i.j.k.example.com",
		"i.j.k.example.com",
		"j.k.example.com",
		"k.example.com",
		"example.com",
		"com",
	}
	if got := domainsOf(walk); !slices.Equal(got, want) {
		t.Errorf("queried %q, want %q", got, want)
	}
	if records := walk.Records(); len(records) != 1 || records[0].Domain != "example.com" {
		t.Errorf("Records = %+v, want the one of example.com", records)
	}
}

func TestRFC9989_4_10_Step4_EightLabels(t *testing.T) {
	tests := []struct {
		domain string
		second string
	}{
		{"a.b.c.d.e.f.example.com", "b.c.d.e.f.example.com"},     // 8 labels: shortened to 7
		{"a.b.c.d.e.example.com", "b.c.d.e.example.com"},         // 7 labels: one removed
		{"x.a.b.c.d.e.f.example.com", "b.c.d.e.f.example.com"},   // 9 labels: shortened to 7
		{"y.x.a.b.c.d.e.f.example.com", "b.c.d.e.f.example.com"}, // 10 labels
	}

	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			walk := NewWalker(&fakeResolver{}).Walk(context.Background(), tt.domain)
			domains := domainsOf(walk)
			if len(domains) < 2 || domains[1] != tt.second || len(domains) > maxTreeWalkQueries {
				t.Errorf("queried %q, want %q second and at most 8 queries", domains, tt.second)
			}
		})
	}
}

func TestRFC9989_4_10_Step2_StopOnPSD(t *testing.T) {
	for _, psd := range []string{"y", "n"} {
		resolver := &fakeResolver{txt: map[string][]string{
			"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=" + psd},
			"_dmarc.example.com":      {"v=DMARC1; p=none"},
		}}
		walk := NewWalker(resolver).Walk(context.Background(), "a.mail.example.com")
		if got := domainsOf(walk); !slices.Equal(got, []string{"a.mail.example.com", "mail.example.com"}) {
			t.Errorf("psd=%s: queried %q, want the walk to stop at mail.example.com", psd, got)
		}
	}

	// psd=u is the default, which stops nothing
	resolver := &fakeResolver{txt: map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=u"}}}
	if got := domainsOf(NewWalker(resolver).Walk(context.Background(), "mail.example.com")); len(got) != 3 {
		t.Errorf("psd=u: queried %q, want the walk to go on", got)
	}
}

func TestRFC9989_4_10_Step2_MultipleRecordsDiscarded(t *testing.T) {
	resolver := &fakeResolver{txt: map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=n", "v=DMARC1; p=none"},
		"_dmarc.example.com":      {"v=DMARC1; p=quarantine", "v=spf1 -all"},
	}}

	walk := NewWalker(resolver).Walk(context.Background(), "mail.example.com")
	if len(walk.Lookups) != 3 {
		t.Fatalf("Lookups = %+v, want the walk to go on past the discarded records and their psd=n", walk.Lookups)
	}
	if l := walk.Lookups[0]; l.Outcome != OutcomeDiscarded || len(l.Candidates) != 2 {
		t.Errorf("mail.example.com: %+v, want both records discarded", l)
	}
	if l := walk.Lookups[1]; l.Outcome != OutcomeRecord || policyOf(l.Record.Policy) != "quarantine" {
		t.Errorf("example.com: %+v, want its single DMARC record, the SPF one left out", l)
	}
}

func TestRFC9989_4_10_InvalidRecordIsNoRecord(t *testing.T) {
	resolver := &fakeResolver{txt: map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject; p=none; psd=n"},
		"_dmarc.example.com":      {"v=DMARC1; p=quarantine"},
	}}

	walk := NewWalker(resolver).Walk(context.Background(), "mail.example.com")
	if l := walk.Lookups[0]; l.Outcome != OutcomeInvalid || l.Err == nil || len(l.Candidates) != 1 {
		t.Errorf("mail.example.com: %+v, want an invalid record", l)
	}
	if records := walk.Records(); len(records) != 1 || records[0].Domain != "example.com" {
		t.Errorf("Records = %+v, want the walk to go on to example.com", records)
	}
}

func TestRFC9989_5_3_6_QueryFailureEndsTheWalk(t *testing.T) {
	failure := errors.New("timeout")
	resolver := &fakeResolver{errs: map[string]error{"_dmarc.example.com": failure}}

	walker := NewWalker(resolver)
	walk := walker.Walk(context.Background(), "mail.example.com")
	if got := domainsOf(walk); !slices.Equal(got, []string{"mail.example.com", "example.com"}) || !errors.Is(walk.Err(), failure) {
		t.Errorf("queried %q, Err = %v, want the walk to end on the failure", got, walk.Err())
	}

	// A failure is remembered like an answer: the next walk of the same
	// message ends on it without waiting on the name again
	again := walker.Walk(context.Background(), "signing.mail.example.com")
	if !errors.Is(again.Err(), failure) {
		t.Errorf("Err = %v, want the failure again", again.Err())
	}
	if got := strings.Join(resolver.queries, " "); got != "_dmarc.mail.example.com _dmarc.example.com _dmarc.signing.mail.example.com" {
		t.Errorf("queries = %s", got)
	}
}

// TestWalkerForgetsCallerCancellation: a query failing because the caller
// ended its context says nothing of the name, which a later walk asks again.
func TestWalkerForgetsCallerCancellation(t *testing.T) {
	resolver := &fakeResolver{errs: map[string]error{"_dmarc.example.com": context.Canceled}}
	walker := NewWalker(resolver)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	walker.Walk(ctx, "example.com")

	resolver.errs = nil
	if walk := walker.Walk(context.Background(), "example.com"); walk.Err() != nil {
		t.Errorf("Err = %v, want the name asked again", walk.Err())
	}
	if got := strings.Join(resolver.queries, " "); got != "_dmarc.example.com _dmarc.example.com _dmarc.com" {
		t.Errorf("queries = %s", got)
	}
}

func TestRFC9989_5_3_1_ALabels(t *testing.T) {
	walk := NewWalker(&fakeResolver{}).Walk(context.Background(), "Mail.Éxample.COM.")
	if got := domainsOf(walk); !slices.Equal(got, []string{"mail.xn--xample-9ua.com", "xn--xample-9ua.com", "com"}) {
		t.Errorf("queried %q, want the A-labels, lowercased and without the root", got)
	}
}

func TestWalkerSharesLookups(t *testing.T) {
	resolver := &fakeResolver{}
	walker := NewWalker(resolver)
	walker.Walk(context.Background(), "mail.example.com")
	walker.Walk(context.Background(), "signing.example.com")

	if len(resolver.queries) != 4 {
		t.Errorf("queries = %q, want example.com and com asked once", resolver.queries)
	}
}

func TestWalkOfNothing(t *testing.T) {
	if walk := NewWalker(&fakeResolver{}).Walk(context.Background(), ""); len(walk.Lookups) != 0 {
		t.Errorf("Lookups = %+v, want none", walk.Lookups)
	}
}
