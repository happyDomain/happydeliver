// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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
	"fmt"
	"net/mail"
	"slices"
	"testing"
	"time"

	"git.happydns.org/happyDeliver/internal/model"

	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

func TestNewRBLChecker(t *testing.T) {
	tests := []struct {
		name            string
		timeout         time.Duration
		rbls            []string
		expectedTimeout time.Duration
		expectedRBLs    int
	}{
		{
			name:            "Default timeout and RBLs",
			timeout:         0,
			rbls:            nil,
			expectedTimeout: 5 * time.Second,
			expectedRBLs:    len(DefaultRBLs),
		},
		{
			name:            "Custom timeout and RBLs",
			timeout:         10 * time.Second,
			rbls:            []string{"test.rbl.org"},
			expectedTimeout: 10 * time.Second,
			expectedRBLs:    1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := NewRBLChecker(tt.timeout, tt.rbls, false)
			if checker.Timeout != tt.expectedTimeout {
				t.Errorf("Timeout = %v, want %v", checker.Timeout, tt.expectedTimeout)
			}
			if len(checker.Lists) != tt.expectedRBLs {
				t.Errorf("RBLs count = %d, want %d", len(checker.Lists), tt.expectedRBLs)
			}
			if checker.resolver == nil {
				t.Error("Resolver should not be nil")
			}
		})
	}
}

// TestReverseIP exercises reverseIP; see its doc comment in rbl.go for the
// DNSBL/DNSWL query-name convention it implements: an IPv4 address reverses
// its 4 octets ("192.0.2.1" -> "1.2.0.192"), an IPv6 address reverses all 32
// nibbles least-significant-first ("2001:db8::1" -> "1.0.0...8.b.d.0.1.0.0.2").
// Anything net.ParseIP can't parse, including the empty string, returns "".
func TestReverseIP(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected string
	}{
		{
			name:     "Valid IPv4",
			ip:       "192.0.2.1",
			expected: "1.2.0.192",
		},
		{
			name:     "Another valid IPv4",
			ip:       "198.51.100.42",
			expected: "42.100.51.198",
		},
		{
			name:     "Valid IPv6",
			ip:       "2001:db8::1",
			expected: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2",
		},
		{
			name:     "Valid IPv6 (mixed groups)",
			ip:       "2602:f964:2:8:1a00::a",
			expected: "a.0.0.0.0.0.0.0.0.0.0.0.0.0.a.1.8.0.0.0.2.0.0.0.4.6.9.f.2.0.6.2",
		},
		{
			name:     "Invalid IP",
			ip:       "not-an-ip",
			expected: "",
		},
		{
			name:     "Empty string",
			ip:       "",
			expected: "",
		},
	}

	checker := NewRBLChecker(5*time.Second, nil, false)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := checker.reverseIP(tt.ip)
			if result != tt.expected {
				t.Errorf("reverseIP(%q) = %q, want %q", tt.ip, result, tt.expected)
			}
		})
	}
}

// TestIsPublicIP exercises isPublicIPAddr. An address is public if it parses
// (via net.ParseIP) and is none of: private-range, loopback, link-local
// unicast/multicast, or unspecified ("0.0.0.0"/"::") — e.g. "8.8.8.8" is
// public but "10.0.0.1", "127.0.0.1", and "169.254.1.1" are not. An
// unparseable string is treated as not public.
func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		{
			name:     "Public IP",
			ip:       "8.8.8.8",
			expected: true,
		},
		{
			name:     "Private IP - 192.168.x.x",
			ip:       "192.168.1.1",
			expected: false,
		},
		{
			name:     "Private IP - 10.x.x.x",
			ip:       "10.0.0.1",
			expected: false,
		},
		{
			name:     "Private IP - 172.16.x.x",
			ip:       "172.16.0.1",
			expected: false,
		},
		{
			name:     "Loopback",
			ip:       "127.0.0.1",
			expected: false,
		},
		{
			name:     "Link-local",
			ip:       "169.254.1.1",
			expected: false,
		},
		{
			name:     "Unspecified",
			ip:       "0.0.0.0",
			expected: false,
		},
		{
			name:     "Carrier-grade NAT",
			ip:       "100.64.0.1",
			expected: false,
		},
		{
			name:     "Invalid IP",
			ip:       "not-an-ip",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := utils.IsPublicIPAddr(tt.ip)
			if result != tt.expected {
				t.Errorf("utils.IsPublicIPAddr(%q) = %v, want %v", tt.ip, result, tt.expected)
			}
		})
	}
}

// TestExtractIPs exercises extractIPs, which scans "Received" headers (and
// falls back to "X-Originating-IP") for candidate addresses in brackets,
// e.g. "[198.51.100.1]" or "[IPv6:2001:db8::1]" (the "IPv6:" label is
// stripped before parsing). A candidate is kept only if it parses as an IP
// and isPublicIP accepts it — a private address like "[192.168.1.10]" is
// silently dropped rather than erroring — and duplicates are deduped on the
// canonical form net.IP.String() produces, so equivalent spellings (e.g. an
// IPv4-mapped IPv6 address and its plain IPv4 form) collapse to one entry.
func TestExtractIPs(t *testing.T) {
	tests := []struct {
		name        string
		headers     map[string][]string
		expectedIPs []string
	}{
		{
			name: "Single Received header with public IP",
			headers: map[string][]string{
				"Received": {
					"from mail.example.com (mail.example.com [198.51.100.1]) by mx.test.com",
				},
			},
			expectedIPs: []string{"198.51.100.1"},
		},
		{
			name: "Multiple Received headers",
			headers: map[string][]string{
				"Received": {
					"from mail.example.com (mail.example.com [198.51.100.1]) by mx.test.com",
					"from relay.test.com (relay.test.com [203.0.113.5]) by mail.test.com",
				},
			},
			expectedIPs: []string{"198.51.100.1", "203.0.113.5"},
		},
		{
			name: "Received header with private IP (filtered out)",
			headers: map[string][]string{
				"Received": {
					"from internal.example.com (internal.example.com [192.168.1.10]) by mx.test.com",
				},
			},
			expectedIPs: nil,
		},
		{
			name: "Mixed public and private IPs",
			headers: map[string][]string{
				"Received": {
					"from mail.example.com [198.51.100.1] (helo=mail.example.com) by mx.test.com",
					"from internal.local [192.168.1.5] by mail.example.com",
				},
			},
			expectedIPs: []string{"198.51.100.1"},
		},
		{
			name: "X-Originating-IP fallback",
			headers: map[string][]string{
				"X-Originating-Ip": {"[8.8.8.8]"},
			},
			expectedIPs: []string{"8.8.8.8"},
		},
		{
			name: "IPv6 Received header",
			headers: map[string][]string{
				"Received": {
					"from zest.camelvega.com (zest.camelvega.com [IPv6:2602:f964:2:8:1a00::a]) by happydeliver.org",
				},
			},
			expectedIPs: []string{"2602:f964:2:8:1a00::a"},
		},
		{
			name: "IPv6 link-local (filtered out)",
			headers: map[string][]string{
				"Received": {
					"from host (host [IPv6:fe80::1]) by mx.test.com",
				},
			},
			expectedIPs: nil,
		},
		{
			name: "IPv4-mapped IPv6 dedups with plain IPv4",
			headers: map[string][]string{
				"Received": {
					"from host (host [IPv6:::ffff:8.8.8.8]) by mx.test.com",
				},
			},
			expectedIPs: []string{"8.8.8.8"},
		},
		{
			name: "IPv6 label is case-insensitive",
			headers: map[string][]string{
				"Received": {
					"from host (host [IPV6:2602:f964:2:8:1a00::a]) by mx.test.com",
				},
			},
			expectedIPs: []string{"2602:f964:2:8:1a00::a"},
		},
		{
			name: "Hex token is not mistaken for an IPv6 address",
			headers: map[string][]string{
				"Received": {
					"from mx (mx [203.0.113.7]) by host with id deadbeef:cafe:1::2",
				},
			},
			expectedIPs: []string{"203.0.113.7"},
		},
		/*{
			name: "Duplicate IPs (deduplicated)",
			headers: map[string][]string{
				"Received": {
					"from mail.example.com [198.51.100.1] by mx1.test.com",
					"from mail.example.com [198.51.100.1] by mx2.test.com",
				},
			},
			expectedIPs: []string{"198.51.100.1"},
		},
		{
			name:        "No IPs in headers",
			headers:     map[string][]string{},
			expectedIPs: nil,
		},*/
	}

	checker := NewRBLChecker(5*time.Second, nil, false)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			email := &mailmsg.Message{
				Header: mail.Header(tt.headers),
			}

			ips := checker.extractIPs(email)

			if len(ips) != len(tt.expectedIPs) {
				t.Errorf("extractIPs() returned %d IPs, want %d", len(ips), len(tt.expectedIPs))
				t.Errorf("Got: %v, Want: %v", ips, tt.expectedIPs)
				return
			}

			for i, ip := range ips {
				if ip != tt.expectedIPs[i] {
					t.Errorf("IP at index %d = %q, want %q", i, ip, tt.expectedIPs[i])
				}
			}
		})
	}
}

// listedOn has the address listed on the first n lists of DefaultRBLs.
func listedOn(ip string, n int) map[string][]model.BlacklistCheck {
	checks := []model.BlacklistCheck{}
	for i, rbl := range DefaultRBLs {
		checks = append(checks, model.BlacklistCheck{Rbl: rbl, Listed: i < n})
	}
	return map[string][]model.BlacklistCheck{ip: checks}
}

func TestGetBlacklistScore(t *testing.T) {
	tests := []struct {
		name          string
		results       *DNSListResults
		expectedScore int
	}{
		{
			name:          "Nil results",
			results:       nil,
			expectedScore: 100,
		},
		{
			name: "No IPs checked",
			results: &DNSListResults{
				IPsChecked: []string{},
			},
			expectedScore: 100,
		},
		{
			name: "Not listed on any RBL",
			results: &DNSListResults{
				IPsChecked:  []string{"198.51.100.1"},
				ListedCount: 0,
			},
			expectedScore: 100,
		},
		{
			name: "Listed on 1 RBL",
			results: &DNSListResults{
				IPsChecked:  []string{"198.51.100.1"},
				Checks:      listedOn("198.51.100.1", 1),
				ListedCount: 1,
			},
			expectedScore: 88, // 100 - 1*100/8 = 87.5, rounded to 88 (8 scoring lists = 10 default - 2 informational)
		},
		{
			name: "Listed on 2 RBLs",
			results: &DNSListResults{
				IPsChecked:  []string{"198.51.100.1"},
				Checks:      listedOn("198.51.100.1", 2),
				ListedCount: 2,
			},
			expectedScore: 75, // 100 - 2*100/8 = 75
		},
		{
			name: "Listed on 3 RBLs",
			results: &DNSListResults{
				IPsChecked:  []string{"198.51.100.1"},
				Checks:      listedOn("198.51.100.1", 3),
				ListedCount: 3,
			},
			expectedScore: 63, // 100 - 3*100/8 = 62.5, rounded to 63
		},
		{
			name: "Listed on 4+ RBLs",
			results: &DNSListResults{
				IPsChecked:  []string{"198.51.100.1"},
				Checks:      listedOn("198.51.100.1", 4),
				ListedCount: 4,
			},
			expectedScore: 50, // 100 - 4*100/8 = 50
		},
	}

	checker := NewRBLChecker(5*time.Second, nil, false)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, _ := checker.CalculateScore(tt.results, false)
			if score != tt.expectedScore {
				t.Errorf("GetBlacklistScore() = %v, want %v", score, tt.expectedScore)
			}
		})
	}
}

func TestGetUniqueListedIPs(t *testing.T) {
	results := &DNSListResults{
		Checks: map[string][]model.BlacklistCheck{
			"198.51.100.1": {
				{Rbl: "zen.spamhaus.org", Listed: true},
				{Rbl: "bl.spamcop.net", Listed: true},
			},
			"198.51.100.2": {
				{Rbl: "zen.spamhaus.org", Listed: true},
				{Rbl: "bl.spamcop.net", Listed: false},
			},
			"198.51.100.3": {
				{Rbl: "zen.spamhaus.org", Listed: false},
			},
		},
	}

	checker := NewRBLChecker(5*time.Second, nil, false)
	listedIPs := checker.GetUniqueListedIPs(results)

	expectedIPs := []string{"198.51.100.1", "198.51.100.2"}

	if len(listedIPs) != len(expectedIPs) {
		t.Errorf("Got %d unique listed IPs, want %d", len(listedIPs), len(expectedIPs))
		t.Errorf("Got: %v, Want: %v", listedIPs, expectedIPs)
	}
}

func TestGetRBLsForIP(t *testing.T) {
	results := &DNSListResults{
		Checks: map[string][]model.BlacklistCheck{
			"198.51.100.1": {
				{Rbl: "zen.spamhaus.org", Listed: true},
				{Rbl: "bl.spamcop.net", Listed: true},
				{Rbl: "bl.mailspike.net", Listed: false},
			},
			"198.51.100.2": {
				{Rbl: "zen.spamhaus.org", Listed: true},
			},
		},
	}

	checker := NewRBLChecker(5*time.Second, nil, false)

	tests := []struct {
		name         string
		ip           string
		expectedRBLs []string
	}{
		{
			name:         "IP listed on 2 RBLs",
			ip:           "198.51.100.1",
			expectedRBLs: []string{"zen.spamhaus.org", "bl.spamcop.net"},
		},
		{
			name:         "IP listed on 1 RBL",
			ip:           "198.51.100.2",
			expectedRBLs: []string{"zen.spamhaus.org"},
		},
		{
			name:         "IP not found",
			ip:           "198.51.100.3",
			expectedRBLs: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rbls := checker.GetListsForIP(results, tt.ip)

			if len(rbls) != len(tt.expectedRBLs) {
				t.Errorf("Got %d RBLs, want %d", len(rbls), len(tt.expectedRBLs))
				t.Errorf("Got: %v, Want: %v", rbls, tt.expectedRBLs)
				return
			}

			for i, rbl := range rbls {
				if rbl != tt.expectedRBLs[i] {
					t.Errorf("RBL at index %d = %q, want %q", i, rbl, tt.expectedRBLs[i])
				}
			}
		})
	}
}

func TestDefaultRBLs(t *testing.T) {
	if len(DefaultRBLs) == 0 {
		t.Error("DefaultRBLs should not be empty")
	}

	// Verify some well-known RBLs are present
	expectedRBLs := []string{"zen.spamhaus.org", "bl.spamcop.net"}
	for _, expected := range expectedRBLs {
		found := false
		for _, rbl := range DefaultRBLs {
			if rbl == expected {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("DefaultRBLs should contain %s", expected)
		}
	}
}

// Each listing is an issue of the address listed, charged its share of the
// score; network-wide lists cost their flat penalty once between them.
func TestListingIssues(t *testing.T) {
	checker := NewRBLChecker(0, []string{"zen.spamhaus.org", "bl.mailspike.net", "psbl.surriel.com", "dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net"}, true)
	results := &DNSListResults{
		IPsChecked: []string{"192.0.2.1", "198.51.100.2"},
		Checks: map[string][]model.BlacklistCheck{
			"192.0.2.1": {
				{Rbl: "zen.spamhaus.org", Listed: true},
				{Rbl: "bl.mailspike.net", Listed: true},
				{Rbl: "dnsbl-2.uceprotect.net", Listed: true},
			},
			"198.51.100.2": {
				{Rbl: "psbl.surriel.com"},
				{Rbl: "dnsbl-3.uceprotect.net", Listed: true},
			},
		},
	}

	score, _ := checker.CalculateScore(results, false)
	issues := checker.ListingIssues(results)

	type charged struct {
		Type     model.IssueType
		Severity model.IssueSeverity
		Penalty  int
	}
	want := map[string][]charged{
		"192.0.2.1": {
			{model.IssueTypeRblListed, model.IssueSeverityCritical, 33},
			{model.IssueTypeRblListed, model.IssueSeverityHigh, 33},
			{model.IssueTypeRblNetworkListed, model.IssueSeverityLow, 6},
		},
		"198.51.100.2": {
			{model.IssueTypeRblNetworkListed, model.IssueSeverityLow, 0},
		},
	}
	sum := 0
	for ip, wanted := range want {
		var got []charged
		for _, issue := range issues[ip] {
			got = append(got, charged{issue.Type, issue.Severity, *issue.Penalty})
			sum += *issue.Penalty
		}
		if fmt.Sprint(got) != fmt.Sprint(wanted) {
			t.Errorf("%s: issues = %v, want %v", ip, got, wanted)
		}
	}
	if score != 100-sum {
		t.Errorf("score = %d, the issues cost %d", score, sum)
	}
}

// A single address looked up on its own is scored as a report scores it,
// from its checks: the counts of a lookup do not tell its lists apart.
func TestCalculateScoreReadsTheChecks(t *testing.T) {
	checker := NewRBLChecker(0, []string{"zen.spamhaus.org", "bl.mailspike.net", "dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net"}, false)
	results := &DNSListResults{
		IPsChecked:  []string{"192.0.2.1"},
		Checks:      map[string][]model.BlacklistCheck{"192.0.2.1": {{Rbl: "zen.spamhaus.org", Listed: true}}},
		ListedCount: 1,
	}

	if score, _ := checker.CalculateScore(results, false); score != 50 {
		t.Errorf("score = %d, want 50: one of two scoring lists", score)
	}
}

// With only network-wide lists configured, nothing is scored: the listings
// are told, and cost nothing.
func TestListingIssuesWithoutScoringLists(t *testing.T) {
	checker := NewRBLChecker(0, []string{"dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net"}, false)
	results := &DNSListResults{
		IPsChecked: []string{"192.0.2.1"},
		Checks:     map[string][]model.BlacklistCheck{"192.0.2.1": {{Rbl: "dnsbl-3.uceprotect.net", Listed: true}}},
	}
	score, _ := checker.CalculateScore(results, false)
	issues := checker.ListingIssues(results)["192.0.2.1"]
	if score != 100 || len(issues) != 1 || issues[0].Type != model.IssueTypeRblNetworkListed || *issues[0].Penalty != 0 {
		t.Errorf("score = %d, issues = %v, want 100 and one free rbl_network_listed", score, issues)
	}
}

// The share of a listing comes from the lists configured: an informational
// list left out of them takes nothing off the count of scoring lists.
func TestCalculateScoreCountsConfiguredLists(t *testing.T) {
	tests := []struct {
		name  string
		rbls  []string
		want  int
		grade string
	}{
		{"single list", []string{"a.example"}, 0, "F"},
		{"two lists", []string{"a.example", "b.example"}, 50, "E"},
		{"five lists", []string{"a.example", "b.example", "c.example", "d.example", "e.example"}, 80, "C"},
		{"one informational list configured", []string{"a.example", "b.example", "dnsbl-2.uceprotect.net"}, 50, "E"},
		{"both informational lists configured", []string{"a.example", "b.example", "dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net"}, 50, "E"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := NewRBLChecker(0, tt.rbls, false)
			results := &DNSListResults{
				IPsChecked:  []string{"192.0.2.1"},
				Checks:      map[string][]model.BlacklistCheck{"192.0.2.1": {{Rbl: "a.example", Listed: true}}},
				ListedCount: 1,
			}

			score, gotGrade := checker.CalculateScore(results, false)
			if score != tt.want || gotGrade != tt.grade {
				t.Errorf("CalculateScore = %d, %q, want %d, %q", score, gotGrade, tt.want, tt.grade)
			}
		})
	}
}

// A network-wide list costs its flat penalty as soon as one list scores, even
// with the other informational list left out of the configuration.
func TestInformationalPenaltyWithOneScoringList(t *testing.T) {
	checker := NewRBLChecker(0, []string{"a.example", "dnsbl-2.uceprotect.net"}, false)
	results := &DNSListResults{
		IPsChecked:  []string{"192.0.2.1"},
		Checks:      map[string][]model.BlacklistCheck{"192.0.2.1": {{Rbl: "dnsbl-2.uceprotect.net", Listed: true}}},
		ListedCount: 1,
	}

	if score, _ := checker.CalculateScore(results, false); score != 100-informationalPenalty {
		t.Errorf("score = %d, want %d", score, 100-informationalPenalty)
	}
}

// A network-wide listing alone keeps the score from an A, and still costs less
// than a listing on any of the default scoring lists.
func TestInformationalPenaltyStaysBelowAnA(t *testing.T) {
	checker := NewRBLChecker(0, nil, false)
	score := func(list string) (int, string) {
		return checker.CalculateScore(&DNSListResults{
			IPsChecked: []string{"192.0.2.1"},
			Checks:     map[string][]model.BlacklistCheck{"192.0.2.1": {{Rbl: list, Listed: true}}},
		}, false)
	}

	informational, informationalGrade := score("dnsbl-3.uceprotect.net")
	scoring, _ := score("zen.spamhaus.org")

	if informationalGrade != "B" {
		t.Errorf("grade = %s, want B", informationalGrade)
	}
	if informational <= scoring {
		t.Errorf("informational listing scores %d, a scoring one %d: it must cost less", informational, scoring)
	}
}

// A single address is scored from its checks, informational lists apart, as
// the address checker scores it.
func TestCalculateScoreForASingleAddress(t *testing.T) {
	checker := NewRBLChecker(5*time.Second, nil, false)
	ip := "198.51.100.1"

	tests := []struct {
		name          string
		listed        []string
		expectedScore int
	}{
		{"not listed", nil, 100},
		// A scoring list costs its share, not the flat penalty of an informational one
		{"listed on a scoring list", []string{"zen.spamhaus.org"}, 88},
		{"listed on three scoring lists", []string{"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org"}, 63},
		{"listed on an informational list", []string{"dnsbl-3.uceprotect.net"}, 94},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var checks []model.BlacklistCheck
			for _, list := range checker.Lists {
				checks = append(checks, model.BlacklistCheck{Rbl: list, Listed: slices.Contains(tt.listed, list)})
			}

			results := &DNSListResults{
				Checks:      map[string][]model.BlacklistCheck{ip: checks},
				IPsChecked:  []string{ip},
				ListedCount: len(tt.listed),
			}
			if score, _ := checker.CalculateScore(results, false); score != tt.expectedScore {
				t.Errorf("CalculateScore() = %d, want %d", score, tt.expectedScore)
			}
		})
	}
}

func TestListCheckersQueryEachListOnce(t *testing.T) {
	lists := []string{"a.example", "b.example", "a.example"}
	want := []string{"a.example", "b.example"}

	if got := NewRBLChecker(0, lists, false).Lists; !slices.Equal(got, want) {
		t.Errorf("RBL lists = %v, want %v", got, want)
	}
	if got := NewDNSWLChecker(0, lists, false).Lists; !slices.Equal(got, want) {
		t.Errorf("DNSWL lists = %v, want %v", got, want)
	}
}
