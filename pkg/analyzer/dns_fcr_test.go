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
	"net"
	"strings"
	"testing"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

func TestCheckHeloPtrMatch(t *testing.T) {
	tests := []struct {
		name       string
		helo       string
		ptrRecords []string
		want       bool
	}{
		{"exact match", "mail.example.com", []string{"mail.example.com"}, true},
		{"case insensitive", "Mail.Example.COM", []string{"mail.example.com"}, true},
		{"trailing dot ignored", "mail.example.com.", []string{"mail.example.com"}, true},
		{"U-label HELO, A-label PTR", "mail.exämple.de", []string{"mail.xn--exmple-cua.de."}, true},
		{"mismatch", "relay.example.org", []string{"mail.example.com"}, false},
		{"match among several", "smtp.example.com", []string{"mail.example.com", "smtp.example.com"}, true},
		{"empty helo", "", []string{"mail.example.com"}, false},
		{"no ptr records", "mail.example.com", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkHeloPtrMatch(tt.helo, tt.ptrRecords); got != tt.want {
				t.Errorf("checkHeloPtrMatch(%q, %v) = %v, want %v", tt.helo, tt.ptrRecords, got, tt.want)
			}
		})
	}
}

func TestCalculatePTRScoreHeloMismatch(t *testing.T) {
	d := NewDNSAnalyzer(0, nil)
	senderIP := "80.67.179.207"
	ptr := []string{"mail.example.com"}
	forward := []string{senderIP}

	matchTrue := true
	matchFalse := false

	tests := []struct {
		name    string
		results *model.DNSResults
		want    int
	}{
		{
			name: "helo matches ptr - no penalty (PTR+FCrDNS)",
			results: &model.DNSResults{
				PtrRecords:        &ptr,
				PtrForwardRecords: &forward,
				HeloPtrMatch:      &matchTrue,
			},
			want: 100,
		},
		{
			name: "helo mismatch - 15 point penalty",
			results: &model.DNSResults{
				PtrRecords:        &ptr,
				PtrForwardRecords: &forward,
				HeloPtrMatch:      &matchFalse,
			},
			want: 85,
		},
		{
			name: "no helo info - no penalty",
			results: &model.DNSResults{
				PtrRecords:        &ptr,
				PtrForwardRecords: &forward,
			},
			want: 100,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := d.calculatePTRScore(tt.results, senderIP); got != tt.want {
				t.Errorf("calculatePTRScore() = %d, want %d", got, tt.want)
			}
		})
	}
}

// A HELO that is no host name costs the same as a mismatch, and is flagged
// even when the address has no PTR record.
func TestCalculatePTRScoreHeloInvalid(t *testing.T) {
	d := NewDNSAnalyzer(0, nil)
	senderIP := "192.0.2.1"
	ptr := []string{"mail.example.com"}
	forward := []string{senderIP}
	helo := "mail.example.com:25"

	hasIssue := func(issues []model.Issue) bool {
		for _, issue := range issues {
			if issue.Type == model.IssueTypeHeloInvalid {
				return true
			}
		}
		return false
	}

	score, issues := d.calculatePTRScore(&model.DNSResults{
		PtrRecords:        &ptr,
		PtrForwardRecords: &forward,
		HeloHostname:      &helo,
	}, senderIP)
	if score != 85 {
		t.Errorf("calculatePTRScore() = %d, want 85", score)
	}
	if !hasIssue(issues) {
		t.Errorf("calculatePTRScore() issues = %+v, want a helo_invalid one", issues)
	}

	if _, issues := d.calculatePTRScore(&model.DNSResults{HeloHostname: &helo}, senderIP); !hasIssue(issues) {
		t.Errorf("calculatePTRScore() without PTR issues = %+v, want a helo_invalid one", issues)
	}

	valid := "mail.example.com"
	if _, issues := d.calculatePTRScore(&model.DNSResults{
		PtrRecords:        &ptr,
		PtrForwardRecords: &forward,
		HeloHostname:      &valid,
	}, senderIP); hasIssue(issues) {
		t.Errorf("calculatePTRScore() with a valid HELO issues = %+v, want no helo_invalid", issues)
	}
}

// heloForwardMockResolver serves A/AAAA lookups for the HELO forward check;
// a name listed in servfail answers with a temporary error.
type heloForwardMockResolver struct {
	returnOKMockResolver
	servfail map[string]bool
	ptr      map[string][]string
	lookups  []string
}

func (m *heloForwardMockResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return m.ptr[addr], nil
}

func (m *heloForwardMockResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	m.lookups = append(m.lookups, host)
	if m.servfail[host] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	return m.returnOKMockResolver.LookupHost(ctx, host)
}

func TestCheckHeloForward(t *testing.T) {
	resolver := &heloForwardMockResolver{
		returnOKMockResolver: returnOKMockResolver{hosts: map[string][]string{
			"mail.example.com":  {"192.0.2.10", "2001:db8::10"},
			"empty.example.com": {},
		}},
		servfail: map[string]bool{"broken.example.com": true},
	}
	d := NewDNSAnalyzerWithResolver(time.Second, nil, resolver)

	tests := []struct {
		helo         string
		wantResolved *bool
		wantAddrs    int
	}{
		{"mail.example.com", utils.PtrTo(true), 2},
		{"nohost.example.com", utils.PtrTo(false), 0},
		{"empty.example.com", utils.PtrTo(false), 0},
		{"broken.example.com", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.helo, func(t *testing.T) {
			addrs, resolved := d.checkHeloForward(tt.helo)
			if (resolved == nil) != (tt.wantResolved == nil) || (resolved != nil && *resolved != *tt.wantResolved) {
				t.Errorf("resolved = %v, want %v", resolved, tt.wantResolved)
			}
			if len(addrs) != tt.wantAddrs {
				t.Errorf("addrs = %v, want %d of them", addrs, tt.wantAddrs)
			}
		})
	}
}

func TestCalculatePTRScoreHeloForward(t *testing.T) {
	d := NewDNSAnalyzer(0, nil)
	senderIP := "192.0.2.10"
	base := func() *model.DNSResults {
		return &model.DNSResults{
			PtrRecords:        &[]string{"mail.example.com"},
			PtrForwardRecords: &[]string{senderIP},
			HeloHostname:      utils.PtrTo("relay.example.com"),
			HeloPtrMatch:      utils.PtrTo(false),
		}
	}

	tests := []struct {
		name      string
		resolved  *bool
		forward   *[]string
		want      int
		wantIssue model.IssueType
	}{
		{"helo does not resolve", utils.PtrTo(false), nil, 60, model.IssueTypeHeloUnresolvable},
		{"helo resolves elsewhere", utils.PtrTo(true), &[]string{"198.51.100.7"}, 75, model.IssueTypeHeloForwardMismatch},
		{"helo resolves to the sender", utils.PtrTo(true), &[]string{"198.51.100.7", senderIP}, 85, ""},
		{"lookup failed temporarily", nil, nil, 85, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := base()
			results.HeloResolved = tt.resolved
			results.HeloForwardRecords = tt.forward
			got, issues := d.calculatePTRScore(results, senderIP)
			if got != tt.want {
				t.Errorf("calculatePTRScore() = %d, want %d", got, tt.want)
			}
			found := false
			for _, issue := range issues {
				switch issue.Type {
				case model.IssueTypeHeloUnresolvable, model.IssueTypeHeloForwardMismatch:
					if issue.Type != tt.wantIssue {
						t.Errorf("unexpected issue %s", issue.Type)
					}
					found = true
				}
			}
			if tt.wantIssue != "" && !found {
				t.Errorf("issues = %v, want %s", issues, tt.wantIssue)
			}
		})
	}
}

func TestPopulateInboundHopHeloForward(t *testing.T) {
	senderIP := "192.0.2.10"
	tests := []struct {
		name         string
		helo         string
		wantLookup   bool
		wantResolved *bool
	}{
		{"helo is the PTR hostname", "Mail.Example.com.", false, nil},
		{"helo differs and resolves", "relay.example.com", true, utils.PtrTo(true)},
		{"helo differs and does not resolve", "nohost.example.com", true, utils.PtrTo(false)},
		{"address literal", "[192.0.2.10]", false, nil},
		{"single label", "localhost", false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := &heloForwardMockResolver{
				returnOKMockResolver: returnOKMockResolver{hosts: map[string][]string{
					"mail.example.com":  {senderIP},
					"relay.example.com": {"198.51.100.7"},
				}},
				ptr: map[string][]string{senderIP: {"mail.example.com."}},
			}
			d := NewDNSAnalyzerWithResolver(time.Second, nil, resolver)
			results := &model.DNSResults{}
			d.populateInboundHopResults(results, &model.ReceivedHop{From: utils.PtrTo(tt.helo), Ip: utils.PtrTo(senderIP)})

			looked := false
			for _, host := range resolver.lookups {
				if host != "mail.example.com." {
					looked = true
				}
			}
			if looked != tt.wantLookup {
				t.Errorf("HELO looked up = %v (lookups %v), want %v", looked, resolver.lookups, tt.wantLookup)
			}
			if (results.HeloResolved == nil) != (tt.wantResolved == nil) ||
				(results.HeloResolved != nil && *results.HeloResolved != *tt.wantResolved) {
				t.Errorf("HeloResolved = %v, want %v", results.HeloResolved, tt.wantResolved)
			}
			// An address literal is not compared with the PTR
			if strings.HasPrefix(tt.helo, "[") && results.HeloPtrMatch != nil {
				t.Errorf("HeloPtrMatch = %v for an address literal, want none", *results.HeloPtrMatch)
			}
		})
	}
}

func TestHeloLiteralIP(t *testing.T) {
	for helo, want := range map[string]string{
		"[192.0.2.1]":            "192.0.2.1",
		"[IPv6:2001:DB8:0:0::1]": "2001:db8::1",
		"[mail.example.com]":     "",
		"[]":                     "",
		"192.0.2.1":              "",
		"mail.example.com":       "",
	} {
		if got := heloLiteralIP(helo); got != want {
			t.Errorf("heloLiteralIP(%q) = %q, want %q", helo, got, want)
		}
	}
}

func TestCalculatePTRScoreHeloLiteral(t *testing.T) {
	d := NewDNSAnalyzer(0, nil)
	senderIP := "192.0.2.10"
	for helo, want := range map[string]bool{
		"[192.0.2.10]": false,
		"[192.0.2.99]": true,
	} {
		results := &model.DNSResults{
			PtrRecords:        &[]string{"mail.example.com"},
			PtrForwardRecords: &[]string{senderIP},
			HeloHostname:      utils.PtrTo(helo),
		}
		_, issues := d.calculatePTRScore(results, senderIP)
		got := false
		for _, issue := range issues {
			switch issue.Type {
			case model.IssueTypeHeloLiteralMismatch:
				got = true
			case model.IssueTypeHeloPtrMismatch, model.IssueTypeHeloInvalid:
				t.Errorf("%s: unexpected %s", helo, issue.Type)
			}
		}
		if got != want {
			t.Errorf("%s: helo_literal_mismatch raised = %v, want %v", helo, got, want)
		}
	}
}

func TestHeloForwardAdviceSuggestsPtrOnlyWhenConfirmed(t *testing.T) {
	d := NewDNSAnalyzer(0, nil)
	senderIP := "192.0.2.10"
	for _, confirmed := range []bool{true, false} {
		forward := []string{senderIP}
		if !confirmed {
			forward = []string{"198.51.100.9"}
		}
		results := &model.DNSResults{
			PtrRecords:         &[]string{"mail.example.com."},
			PtrForwardRecords:  &forward,
			HeloHostname:       utils.PtrTo("relay.example.com"),
			HeloPtrMatch:       utils.PtrTo(false),
			HeloResolved:       utils.PtrTo(true),
			HeloForwardRecords: &[]string{"198.51.100.7"},
		}
		_, issues := d.calculatePTRScore(results, senderIP)
		for _, issue := range issues {
			if issue.Type != model.IssueTypeHeloForwardMismatch {
				continue
			}
			if got := strings.Contains(*issue.Advice, "announce mail.example.com,"); got != confirmed {
				t.Errorf("FCrDNS %v: advice = %q, suggests the PTR hostname: %v", confirmed, *issue.Advice, got)
			}
		}
	}
}
