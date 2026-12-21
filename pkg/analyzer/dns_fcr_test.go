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
	"testing"

	"git.happydns.org/happyDeliver/internal/model"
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
