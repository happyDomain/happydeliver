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
	"strings"
	"testing"
)

const b23Record = "v=DMARC1; p=none; " + "rua=mailto:dmarc-feedback@example.com; " + "ruf=mailto:auth-reports@thirdparty.example.net"

func externalOf(t *testing.T, txt map[string][]string, errs map[string]error) []ExternalDestination {
	t.Helper()
	walker := NewWalker(&fakeResolver{txt: txt, errs: errs})
	d := walker.Discover(context.Background(), "example.com")
	if d.Err != nil {
		t.Fatalf("Discover: %v", d.Err)
	}
	return walker.VerifyExternalDestinations(context.Background(), d)
}

// TestRFC9989_B2_3_ExternalFailureReports: the failure reports of example.com
// go to a third party, which accepts them.
func TestRFC9989_B2_3_ExternalFailureReports(t *testing.T) {
	dests := externalOf(t, map[string][]string{
		"_dmarc.example.com": {b23Record},
		"example.com._report._dmarc.thirdparty.example.net": {"v=DMARC1;"},
	}, nil)

	if len(dests) != 2 {
		t.Fatalf("destinations = %+v, want rua and ruf", dests)
	}
	if dests[0].Tag != "rua" || dests[0].Status != ExternalNotNeeded {
		t.Errorf("rua: %+v, want no verification for example.com", dests[0])
	}
	if d := dests[1]; d.Tag != "ruf" || d.Status != ExternalAuthorized || d.Name != "example.com._report._dmarc.thirdparty.example.net" || d.Override != nil {
		t.Errorf("ruf: %+v, want authorized at the name of appendix B.2.3", d)
	}
}

// TestRFC9989_B2_4_OverridingDestination: the third party overrides the
// address with another one of its own.
func TestRFC9989_B2_4_OverridingDestination(t *testing.T) {
	dests := externalOf(t, map[string][]string{
		"_dmarc.example.com": {b23Record},
		"example.com._report._dmarc.thirdparty.example.net": {"v=DMARC1; " +
			"rua=mailto:aggregate-reports@thirdparty.example.net; " +
			"ruf=mailto:failure-reports@thirdparty.example.net"},
	}, nil)

	d := dests[1]
	if d.Status != ExternalAuthorized || len(d.Override) != 1 || d.Override[0].Address != "failure-reports@thirdparty.example.net" {
		t.Errorf("ruf: %+v, want the failure reports address overriding", d)
	}
}

func TestRFC9990_4_Verification(t *testing.T) {
	failure := errors.New("timeout")
	name := "_report._dmarc.thirdparty.example.net"

	tests := []struct {
		name   string
		txt    map[string][]string
		errs   map[string]error
		status ExternalStatus
	}{
		{"no record: step 7", nil, nil, ExternalUnauthorized},
		{"a record that is no DMARC one: step 6", map[string][]string{"example.com." + name: {"v=spf1 -all"}}, nil, ExternalUnauthorized},
		{"a record with an invalid tag list: step 6", map[string][]string{"example.com." + name: {"v=DMARC1; x=1; x=2"}}, nil, ExternalUnauthorized},
		{"an override on another host", map[string][]string{"example.com." + name: {"v=DMARC1; ruf=mailto:f@elsewhere.example.org"}}, nil, ExternalUnauthorized},
		{"an override of the other tag only", map[string][]string{"example.com." + name: {"v=DMARC1; rua=mailto:a@elsewhere.example.org"}}, nil, ExternalAuthorized},
		{"a failed query: step 5", nil, map[string]error{"example.com." + name: failure}, ExternalUndetermined},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			txt := map[string][]string{"_dmarc.example.com": {b23Record}}
			for k, v := range tt.txt {
				txt[k] = v
			}
			if d := externalOf(t, txt, tt.errs)[1]; d.Status != tt.status {
				t.Errorf("ruf: %+v, want %s", d, tt.status)
			}
		})
	}
}

func TestRFC9990_4_SameOrganizationalDomain(t *testing.T) {
	walker := NewWalker(&fakeResolver{txt: map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=none"}}})
	uri := parseReportURI("mailto:reports@mail.example.com")
	if d := walker.VerifyExternalDestination(context.Background(), "example.com", "rua", uri); d.Status != ExternalNotNeeded {
		t.Errorf("%+v, want a subdomain of the Organizational Domain to need no verification", d)
	}
}

func TestRFC9990_4_Step4_DNSLimits(t *testing.T) {
	// 4 labels of 60 characters: a valid domain, but too long once
	// _report._dmarc and the host are added to it
	long := strings.Repeat(strings.Repeat("a", 60)+".", 3) + strings.Repeat("b", 60) + ".com"
	if len(long) > 253 {
		t.Fatalf("the domain itself is %d characters long", len(long))
	}
	walker := NewWalker(&fakeResolver{})
	d := walker.VerifyExternalDestination(context.Background(), long, "rua", parseReportURI("mailto:r@thirdparty.example.net"))
	if d.Status != ExternalUndetermined || d.Err == nil {
		t.Errorf("%+v, want undetermined: the name exceeds 253 characters", d)
	}
	if !withinDNSLimits("example.com._report._dmarc.example.net") || withinDNSLimits(strings.Repeat("a", 64)+".example.com") {
		t.Error("withinDNSLimits misjudges")
	}
}

func TestRFC9990_4_NoHost(t *testing.T) {
	d := NewWalker(&fakeResolver{}).VerifyExternalDestination(context.Background(), "example.com", "rua", parseReportURI("mailto:"))
	if d.Status != ExternalUndetermined || !errors.Is(d.Err, ErrNoReportHost) {
		t.Errorf("%+v, want ErrNoReportHost", d)
	}
}
