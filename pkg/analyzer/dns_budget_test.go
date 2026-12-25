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

package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// greedyResolver publishes for example.com as much as is asked to follow.
type greedyResolver struct {
	*fakeResolver
	// spfWidth is how many includes each SPF record holds, on 4 levels.
	spfWidth int
}

func (g *greedyResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	key := strings.TrimSuffix(name, ".")
	if g.spfWidth == 0 || !strings.HasSuffix(key, "example.com") || strings.Contains(key, "_") {
		return g.fakeResolver.LookupTXT(ctx, name)
	}
	g.record("TXT", name)
	if strings.Count(key, ".") > 3 {
		return []string{"v=spf1 a:a." + key + " mx:b." + key + " -all"}, nil
	}
	var terms strings.Builder
	for i := range g.spfWidth {
		fmt.Fprintf(&terms, " include:s%d.%s", i, key)
	}
	return []string{"v=spf1" + terms.String() + " -all"}, nil
}

func manyMX(n int) (mxs []*net.MX) {
	for i := range n {
		mxs = append(mxs, &net.MX{Host: fmt.Sprintf("mx%d.example.net.", i), Pref: 10})
	}
	return
}

func manyRUA(n int) string {
	uris := make([]string, n)
	for i := range uris {
		uris[i] = fmt.Sprintf("mailto:dmarc@a.b.c.d.e.f.g.h%d.example", i)
	}
	return "v=DMARC1; p=reject; rua=" + strings.Join(uris, ",")
}

// analyzeOnBudget is the DNS analysis of example.com as a domain test makes it.
func analyzeOnBudget(d *DNSAnalyzer) *model.DNSResults {
	budget, cancel := newDNSBudget(context.Background())
	defer cancel()

	results := d.within(budget).AnalyzeDomainOnly("example.com")
	budget.report(results)
	return results
}

// TestDNSBudgetBoundsAnalysis checks that no record leads an analysis past its
// budget, that the report tells it once, and stays of a reasonable size.
func TestDNSBudgetBoundsAnalysis(t *testing.T) {
	tests := map[string]*greedyResolver{
		"mx":  {fakeResolver: &fakeResolver{mx: map[string][]*net.MX{"example.com": manyMX(500)}}},
		"rua": {fakeResolver: &fakeResolver{txt: map[string][]string{"_dmarc.example.com": {manyRUA(500)}}}},
		"spf": {fakeResolver: &fakeResolver{}, spfWidth: 20},
	}
	for name, resolver := range tests {
		t.Run(name, func(t *testing.T) {
			d := newFakeAnalyzer(resolver.fakeResolver)
			d.resolver = resolver
			results := analyzeOnBudget(d)
			d.CalculateDomainOnlyScore(results)

			if n := len(resolver.queries); n != maxDNSLookups {
				t.Errorf("%d lookups made, want the %d of the budget", n, maxDNSLookups)
			}
			if results.Errors == nil || len(*results.Errors) != 1 || !strings.Contains((*results.Errors)[0], "incomplete") {
				t.Errorf("Errors = %v, want the budget told once", utils.Deref(results.Errors))
			}
			if results.SpfRecords != nil && len(*results.SpfRecords) > maxDNSLookups {
				t.Errorf("%d SPF records reported", len(*results.SpfRecords))
			}
			if out, err := json.Marshal(results); err != nil || len(out) > 1<<20 {
				t.Errorf("the results take %d bytes (%v)", len(out), err)
			}
		})
	}
}

// TestDNSBudgetClaimsNothing checks that what was not looked up is not told
// missing.
func TestDNSBudgetClaimsNothing(t *testing.T) {
	t.Run("mx", func(t *testing.T) {
		d := newFakeAnalyzer(&fakeResolver{mx: map[string][]*net.MX{"example.com": manyMX(500)}})
		results := analyzeOnBudget(d)
		d.CalculateDomainOnlyScore(results)
		if results.ReturnOk.From != nil {
			t.Errorf("ReturnOk.From = %+v, want none", results.ReturnOk.From)
		}
		if issue := hasIssue(utils.Deref(results.Issues.MxFrom), model.IssueTypeDomainUnreachable); issue != nil {
			t.Errorf("unexpected issue %+v", issue)
		}
	})
	t.Run("spf", func(t *testing.T) {
		resolver := &greedyResolver{fakeResolver: &fakeResolver{}, spfWidth: 20}
		d := newFakeAnalyzer(resolver.fakeResolver)
		d.resolver = resolver
		results := analyzeOnBudget(d)
		d.CalculateDomainOnlyScore(results)
		if !utils.Deref((*results.SpfRecords)[0].DnsLookupsPartial) {
			t.Error("the lookups of the SPF record are not told partial")
		}
		issues := utils.Deref(results.Issues.Spf)
		if issue := hasIssue(issues, model.IssueTypeSpfIncludeInvalid); issue != nil {
			t.Errorf("unexpected issue %+v", issue)
		}
		if hasIssue(issues, model.IssueTypeSpfTooManyLookups) == nil {
			t.Error("the lookups past the limit of RFC 7208 are not told")
		}
	})
}

// manyPTRResolver gives every address n PTR names.
type manyPTRResolver struct {
	*fakeResolver
	n int
}

func (r *manyPTRResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	r.record("PTR", addr)
	names := make([]string, r.n)
	for i := range names {
		names[i] = fmt.Sprintf("host%d.example.net.", i)
	}
	return names, nil
}

// TestPTRForwardBounded checks that an address with many names leaves lookups
// to the other checks.
func TestPTRForwardBounded(t *testing.T) {
	resolver := &manyPTRResolver{n: 120, fakeResolver: &fakeResolver{hosts: map[string][]string{
		fmt.Sprintf("host%d.example.net", maxPTRForward-1): {"192.0.2.1"},
	}}}
	d := newFakeAnalyzer(resolver.fakeResolver)
	d.resolver = resolver
	names, forward := d.checkPTRAndForward("192.0.2.1")
	if len(names) != 120 {
		t.Errorf("%d names, want them all", len(names))
	}
	if len(forward) != 1 {
		t.Errorf("forward = %v, want the address", forward)
	}
	if n := len(resolver.queries); n != 1+maxPTRForward {
		t.Errorf("%d lookups made, want %d", n, 1+maxPTRForward)
	}
}

// TestDNSBudgetImplicitMX checks that a domain without MX whose address was
// not looked up is not told unreachable, nor charged as such.
func TestDNSBudgetImplicitMX(t *testing.T) {
	resolver := &greedyResolver{spfWidth: 20, fakeResolver: &fakeResolver{hosts: map[string][]string{"example.com": {"192.0.2.1"}}}}
	d := newFakeAnalyzer(resolver.fakeResolver)
	d.resolver = resolver
	results := analyzeOnBudget(d)
	if results.ReturnOk.From != nil {
		t.Fatalf("ReturnOk.From = %+v, want none", results.ReturnOk.From)
	}
	score, issues, _ := d.calculateMXScore(results)
	if score != 75 {
		t.Errorf("score = %d, want 75", score)
	}
	issue := hasIssue(issues, model.IssueTypeMxMissing)
	if issue == nil || strings.Contains(issue.Message, "nowhere to go") {
		t.Errorf("issue = %+v, want the MX told missing, no more", issue)
	}
}

// TestDNSBudgetBIMI checks that many report destinations do not have a BIMI
// record told missing.
func TestDNSBudgetBIMI(t *testing.T) {
	resolver := &fakeResolver{txt: map[string][]string{
		"_dmarc.example.com":        {manyRUA(500)},
		"default._bimi.example.com": {"v=BIMI1; l=; a="},
	}}
	d := newFakeAnalyzer(resolver)

	// On its own, the record is looked up first
	rec, dmarc := d.AnalyzeBIMIOnly("example.com", "", "")
	if rec.Record == nil {
		t.Errorf("BIMI record not found: %s", utils.Deref(rec.Error))
	}
	if n := len(utils.Deref(dmarc.ReportUris)); n != 500 {
		t.Errorf("%d report URIs, want 500", n)
	}

	// Within a domain test, it is refused
	results := analyzeOnBudget(d)
	if results.BimiRecord.Record != nil {
		t.Fatal("the BIMI record was looked up, want it refused")
	}
	if issue := hasIssue(bimiIssues(results.BimiRecord, results.DmarcRecord, "example.com"), model.IssueTypeBimiMissing); issue != nil {
		t.Errorf("unexpected issue %+v", issue)
	}
}

// TestDNSBudgetLeavesOrdinaryDomains checks that an ordinary domain gets the
// same results with and without a budget.
func TestDNSBudgetLeavesOrdinaryDomains(t *testing.T) {
	d := newFakeAnalyzer(&fakeResolver{
		mx:    map[string][]*net.MX{"example.com": {{Host: "mx.example.com.", Pref: 10}}},
		hosts: map[string][]string{"mx.example.com": {"192.0.2.1", "2001:db8::1"}},
		txt: map[string][]string{
			"example.com":        {"v=spf1 mx include:spf.example.net -all"},
			"spf.example.net":    {"v=spf1 ip4:192.0.2.0/24 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
		},
	})
	bounded, unbounded := analyzeOnBudget(d), d.AnalyzeDomainOnly("example.com")
	score, _ := d.CalculateDomainOnlyScore(bounded)
	want, _ := d.CalculateDomainOnlyScore(unbounded)
	if score != want {
		t.Errorf("score = %d, want %d", score, want)
	}
	got, _ := json.Marshal(bounded)
	expected, _ := json.Marshal(unbounded)
	if string(got) != string(expected) {
		t.Errorf("results = %s\nwant %s", got, expected)
	}
}

// TestDNSBudgetSharedByDomainTest checks that the DNS analysis and the mail
// policies of a domain test share one budget.
func TestDNSBudgetSharedByDomainTest(t *testing.T) {
	resolver := &fakeResolver{mx: map[string][]*net.MX{"example.com": manyMX(500)}}
	secure := &fakeSecureResolver{answer: func(name string, _ uint16, _ bool) (*dns.Msg, error) {
		resolver.record("SECURE", name)
		return reply(dns.RcodeNameError, true), nil
	}}
	a := &APIAdapter{
		analyzer: &EmailAnalyzer{generator: &ReportGenerator{dnsAnalyzer: newFakeAnalyzer(resolver)}},
		policies: NewMailPolicyChecker(time.Second, time.Second, resolver).WithSecureResolver(secure),
	}
	results, _, _, _ := a.AnalyzeDomain(context.Background(), "example.com")
	if n := len(resolver.queries); n != maxDNSLookups {
		t.Errorf("%d lookups made, want the %d of the budget", n, maxDNSLookups)
	}
	if n := len(utils.Deref(results.Errors)); n != 1 {
		t.Errorf("%d errors, want the budget told once", n)
	}
}

// TestDNSBudgetEndsWithContext checks that the end of the budget stops the
// lookup in flight, and refuses the next.
func TestDNSBudgetEndsWithContext(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	budget, cancel := newDNSBudget(ctx)
	defer cancel()
	fake := &fakeResolver{delay: time.Minute}
	resolver := &budgetResolver{resolver: fake, budget: budget}

	time.AfterFunc(20*time.Millisecond, stop)
	start := time.Now()
	for range 2 {
		if _, err := resolver.LookupHost(context.Background(), "example.com"); err != errDNSBudget {
			t.Errorf("err = %v, want errDNSBudget", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("stopped after %s", elapsed)
	}
	if len(fake.queries) != 1 {
		t.Errorf("%d lookups made, want 1", len(fake.queries))
	}
}

// TestDNSBudgetReceivedChain checks that the Received headers of a message are
// bounded too, all of them staying in the chain.
func TestDNSBudgetReceivedChain(t *testing.T) {
	fake := &fakeResolver{}
	h := &HeaderAnalyzer{resolver: fake}
	header := mail.Header{}
	for i := range 300 {
		header["Received"] = append(header["Received"], fmt.Sprintf("from a.example.com (a.example.com [192.0.2.%d]) by mx.example.com with ESMTP id x%d; Tue, 15 Oct 2024 12:34:56 +0000", i%250+1, i))
	}
	if chain := h.parseReceivedChain(&mailmsg.Message{Header: header}); len(chain) != 300 {
		t.Errorf("%d hops, want 300", len(chain))
	}
	if n := len(fake.queries); n != maxDNSLookups {
		t.Errorf("%d lookups made, want %d", n, maxDNSLookups)
	}
}
