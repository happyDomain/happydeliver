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
	"slices"
	"strings"
	"testing"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// TestValidateSPF exercises validateSPF (and the isValidSPFMechanism check
// it applies to every token). A record is valid when: it starts with the
// literal "v=spf1"; every subsequent whitespace-separated token, after
// stripping an optional qualifier prefix (+, -, ~, ?), is either a known
// standalone mechanism ("all", "a", "mx", "ptr"), a known mechanism with a
// ":" or "/" value ("include:_spf.example.com", "ip4:192.0.2.0/24"), or a
// known modifier ("redirect=...", "exp=...", "ra=/rp=/rr=..."); and — for the
// main (non-included) record only — it ends in an "all" mechanism (e.g.
// "-all", "~all") unless it has a "redirect=" modifier instead. It's invalid
// for using an unrecognized mechanism/modifier name, for using "=" where a
// mechanism expects ":" (e.g. "include=..." is flagged with a dedicated
// error rather than "unknown mechanism"), or for a main record missing both
// a trailing "all" and a "redirect=".
func TestValidateSPF(t *testing.T) {
	tests := []struct {
		name        string
		record      string
		expectError bool
		errorMsg    string // Expected error message (substring match)
	}{
		{
			name:        "Valid SPF with -all",
			record:      "v=spf1 include:_spf.example.com -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with ~all",
			record:      "v=spf1 ip4:192.0.2.0/24 ~all",
			expectError: false,
		},
		{
			name:        "Valid SPF with +all",
			record:      "v=spf1 +all",
			expectError: false,
		},
		{
			name:        "Valid SPF with ?all",
			record:      "v=spf1 mx ?all",
			expectError: false,
		},
		{
			name:        "Valid SPF with redirect",
			record:      "v=spf1 redirect=_spf.example.com",
			expectError: false,
		},
		{
			name:        "Valid SPF with redirect and mechanisms",
			record:      "v=spf1 ip4:192.0.2.0/24 redirect=_spf.example.com",
			expectError: false,
		},
		{
			name:        "Valid SPF with multiple mechanisms",
			record:      "v=spf1 a mx ip4:192.0.2.0/24 include:_spf.example.com -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with exp modifier",
			record:      "v=spf1 mx exp=explain.example.com -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with a modifier after all",
			record:      "v=spf1 ip4:192.0.2.1 -all exp=explain.example.com",
			expectError: false,
		},
		{
			name:        "Valid SPF with a mechanism after all",
			record:      "v=spf1 -all include:_spf.example.org",
			expectError: false,
		},
		{
			name:        "Valid SPF in upper case",
			record:      "v=spf1 IP4:192.0.2.1 MX -ALL",
			expectError: false,
		},
		{
			name:        "Valid SPF with an upper case redirect",
			record:      "v=spf1 REDIRECT=_spf.example.com",
			expectError: false,
		},
		{
			name:        "Valid SPF with an upper case version",
			record:      "V=SPF1 mx -all",
			expectError: false,
		},
		{
			name:        "Invalid SPF - a longer version",
			record:      "v=spf10 mx -all",
			expectError: true,
			errorMsg:    "must start with 'v=spf1'",
		},
		{
			name:        "Valid SPF with networks",
			record:      "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 ip6:2001:db8::1 -all",
			expectError: false,
		},
		{
			name:        "Invalid SPF - IPv4 address out of range",
			record:      "v=spf1 ip4:192.0.2.999 -all",
			expectError: true,
			errorMsg:    "invalid address",
		},
		{
			name:        "Invalid SPF - IPv6 address behind ip4:",
			record:      "v=spf1 ip4:2001:db8::1 -all",
			expectError: true,
			errorMsg:    "invalid address",
		},
		{
			name:        "Invalid SPF - IPv4 address behind ip6:",
			record:      "v=spf1 ip6:192.0.2.1 -all",
			expectError: true,
			errorMsg:    "invalid address",
		},
		{
			name:        "Invalid SPF - no address",
			record:      "v=spf1 ip4: -all",
			expectError: true,
			errorMsg:    "invalid address",
		},
		{
			name:        "Invalid SPF - IPv4 prefix too long",
			record:      "v=spf1 ip4:192.0.2.0/33 -all",
			expectError: true,
			errorMsg:    "invalid prefix length",
		},
		{
			name:        "Invalid SPF - IPv6 prefix too long",
			record:      "v=spf1 ip6:2001:db8::/129 -all",
			expectError: true,
			errorMsg:    "invalid prefix length",
		},
		{
			name:        "Invalid SPF - prefix is not a number",
			record:      "v=spf1 ip4:192.0.2.0/x -all",
			expectError: true,
			errorMsg:    "invalid prefix length",
		},
		{
			name:        "Invalid SPF - redirect twice",
			record:      "v=spf1 redirect=a.example.com redirect=b.example.com",
			expectError: true,
			errorMsg:    "redirect= modifier appears more than once",
		},
		{
			name:        "Invalid SPF - exp twice",
			record:      "v=spf1 -all exp=a.example.com exp=b.example.com",
			expectError: true,
			errorMsg:    "exp= modifier appears more than once",
		},
		{
			name:        "Invalid SPF - empty redirect",
			record:      "v=spf1 redirect=",
			expectError: true,
			errorMsg:    "redirect= modifier has no domain",
		},
		{
			name:        "Valid SPF - an unknown modifier may repeat",
			record:      "v=spf1 x-note=a x-note=b -all",
			expectError: false,
		},
		{
			name:        "Invalid SPF - no version",
			record:      "include:_spf.example.com -all",
			expectError: true,
			errorMsg:    "must start with 'v=spf1'",
		},
		{
			name:        "Invalid SPF - no all mechanism or redirect",
			record:      "v=spf1 include:_spf.example.com",
			expectError: true,
			errorMsg:    "should end with an 'all' mechanism",
		},
		{
			name:        "Invalid SPF - wrong version",
			record:      "v=spf2 include:_spf.example.com -all",
			expectError: true,
			errorMsg:    "must start with 'v=spf1'",
		},
		{
			name:        "Invalid SPF - include= instead of include:",
			record:      "v=spf1 include=icloud.com ~all",
			expectError: true,
			errorMsg:    "should use ':' not '='",
		},
		{
			name:        "Invalid SPF - a= instead of a:",
			record:      "v=spf1 a=example.com -all",
			expectError: true,
			errorMsg:    "should use ':' not '='",
		},
		{
			name:        "Invalid SPF - mx= instead of mx:",
			record:      "v=spf1 mx=example.com -all",
			expectError: true,
			errorMsg:    "should use ':' not '='",
		},
		{
			name:        "Invalid SPF - unknown mechanism",
			record:      "v=spf1 foobar -all",
			expectError: true,
			errorMsg:    "unknown mechanism",
		},
		{
			name:        "Valid SPF with an unknown modifier",
			record:      "v=spf1 -all unknown=value",
			expectError: false,
		},
		{
			name:        "Valid SPF with an unknown modifier before all",
			record:      "v=spf1 ip4:192.0.2.1 x-note=hello -all",
			expectError: false,
		},
		{
			name:        "Invalid SPF - not a modifier name",
			record:      "v=spf1 1x=value -all",
			expectError: true,
			errorMsg:    "invalid modifier name",
		},
		{
			name:        "Valid SPF with RFC 6652 ra modifier",
			record:      "v=spf1 mx ra=postmaster -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with RFC 6652 rp modifier",
			record:      "v=spf1 mx rp=100 -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with RFC 6652 rr modifier",
			record:      "v=spf1 mx rr=all -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with all RFC 6652 modifiers",
			record:      "v=spf1 mx ra=postmaster rp=50 rr=fail -all",
			expectError: false,
		},
		{
			name:        "Valid SPF with RFC 6652 modifiers and redirect",
			record:      "v=spf1 ip4:192.0.2.0/24 ra=abuse redirect=_spf.example.com",
			expectError: false,
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test as main record (isMainRecord = true) since these tests check overall SPF validity
			err := analyzer.validateSPF(tt.record, true)
			if tt.expectError {
				if err == nil {
					t.Errorf("validateSPF(%q) expected error but got nil", tt.record)
				} else if tt.errorMsg != "" && !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("validateSPF(%q) error = %q, want error containing %q", tt.record, err.Error(), tt.errorMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateSPF(%q) unexpected error: %v", tt.record, err)
				}
			}
		})
	}
}

func TestValidateSPF_IncludedRecords(t *testing.T) {
	tests := []struct {
		name         string
		record       string
		isMainRecord bool
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "Main record without 'all' - should error",
			record:       "v=spf1 include:_spf.example.com",
			isMainRecord: true,
			expectError:  true,
			errorMsg:     "should end with an 'all' mechanism",
		},
		{
			name:         "Included record without 'all' - should NOT error",
			record:       "v=spf1 include:_spf.example.com",
			isMainRecord: false,
			expectError:  false,
		},
		{
			name:         "Included record with only mechanisms - should NOT error",
			record:       "v=spf1 ip4:192.0.2.0/24 mx",
			isMainRecord: false,
			expectError:  false,
		},
		{
			name:         "Main record with only mechanisms - should error",
			record:       "v=spf1 ip4:192.0.2.0/24 mx",
			isMainRecord: true,
			expectError:  true,
			errorMsg:     "should end with an 'all' mechanism",
		},
		{
			name:         "Included record with 'all' - valid",
			record:       "v=spf1 ip4:192.0.2.0/24 -all",
			isMainRecord: false,
			expectError:  false,
		},
		{
			name:         "Main record with 'all' - valid",
			record:       "v=spf1 ip4:192.0.2.0/24 -all",
			isMainRecord: true,
			expectError:  false,
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := analyzer.validateSPF(tt.record, tt.isMainRecord)
			if tt.expectError {
				if err == nil {
					t.Errorf("validateSPF(%q, isMainRecord=%v) expected error but got nil", tt.record, tt.isMainRecord)
				} else if tt.errorMsg != "" && !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("validateSPF(%q, isMainRecord=%v) error = %q, want error containing %q", tt.record, tt.isMainRecord, err.Error(), tt.errorMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateSPF(%q, isMainRecord=%v) unexpected error: %v", tt.record, tt.isMainRecord, err)
				}
			}
		})
	}
}

func TestExtractSPFAllQualifier(t *testing.T) {
	tests := []struct {
		name   string
		record string
		want   string
	}{
		{"last term", "v=spf1 mx -all", "-"},
		{"followed by a modifier", "v=spf1 mx ~all exp=explain.example.com", "~"},
		{"no qualifier", "v=spf1 mx all", "+"},
		{"explicit pass", "v=spf1 +all", "+"},
		{"neutral", "v=spf1 ?all", "?"},
		{"upper case", "v=spf1 mx -ALL", "-"},
		{"none", "v=spf1 mx", ""},
		{"a domain named all", "v=spf1 include:all.example.com", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if q := extractSPFAllQualifier(tt.record); q != nil {
				got = string(*q)
			}
			if got != tt.want {
				t.Errorf("extractSPFAllQualifier(%q) = %q, want %q", tt.record, got, tt.want)
			}
		})
	}
}

func TestExtractSPFRedirect(t *testing.T) {
	tests := []struct {
		name             string
		record           string
		expectedRedirect string
	}{
		{
			name:             "SPF with redirect",
			record:           "v=spf1 redirect=_spf.example.com",
			expectedRedirect: "_spf.example.com",
		},
		{
			name:             "SPF with redirect and other mechanisms",
			record:           "v=spf1 ip4:192.0.2.0/24 redirect=_spf.google.com",
			expectedRedirect: "_spf.google.com",
		},
		{
			name:             "SPF without redirect",
			record:           "v=spf1 include:_spf.example.com -all",
			expectedRedirect: "",
		},
		{
			name:             "SPF with only all mechanism",
			record:           "v=spf1 -all",
			expectedRedirect: "",
		},
		{
			name:             "Empty record",
			record:           "",
			expectedRedirect: "",
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := analyzer.extractSPFRedirect(tt.record)
			if result != tt.expectedRedirect {
				t.Errorf("extractSPFRedirect(%q) = %q, want %q", tt.record, result, tt.expectedRedirect)
			}
		})
	}
}

func TestCheckSPFRecordsForeignRecordHint(t *testing.T) {
	// When a record of another type is served at the SPF location (e.g. by a
	// misbehaving resolver), SPF correctly reports no record but hints at the
	// misconfiguration.
	const phantom = "v=DMARC1;p=quarantine;pct=0;rua=mailto:dmarc_rua@emaildefense.proofpoint.com;fo=1"

	analyzer := newMockAnalyzer(map[string][]string{
		"example.com": {phantom},
	}, nil)

	records := analyzer.checkSPFRecords("example.com")
	if records == nil || len(*records) != 1 {
		t.Fatalf("expected exactly one SPF result, got %v", records)
	}
	rec := (*records)[0]
	if rec.Valid {
		t.Fatalf("expected SPF record to be invalid, got valid")
	}
	if rec.Record != nil {
		t.Errorf("Record should be nil (the foreign record must not be adopted as SPF), got %q", *rec.Record)
	}
	if rec.Error == nil || !strings.Contains(*rec.Error, "No SPF record found") {
		t.Errorf("Error = %v, want to contain %q", rec.Error, "No SPF record found")
	}
	if rec.Error == nil || !strings.Contains(*rec.Error, "a DMARC record") {
		t.Errorf("Error = %v, want to mention the misplaced DMARC record", rec.Error)
	}
}

func TestNoSPFRecordErrorPlain(t *testing.T) {
	if got := noSPFRecordError(nil); got != "No SPF record found" {
		t.Errorf("noSPFRecordError(nil) = %q, want %q", got, "No SPF record found")
	}
	if got := noSPFRecordError([]string{"some unrelated txt value"}); got != "No SPF record found" {
		t.Errorf("noSPFRecordError(unrelated) = %q, want plain message", got)
	}
}

func TestCheckHeloSPFRecord(t *testing.T) {
	tests := []struct {
		name             string
		helo             string
		txt              map[string][]string
		errMap           map[string]error
		wantValid        bool
		wantRecord       *string
		wantAllQualifier *model.SPFRecordAllQualifier
		wantErrSubst     string
	}{
		{
			name: "HELO hostname publishes a valid policy",
			helo: "mail.example.com",
			txt: map[string][]string{
				"mail.example.com": {"v=spf1 ip4:192.0.2.10 -all"},
			},
			wantValid:        true,
			wantRecord:       utils.PtrTo("v=spf1 ip4:192.0.2.10 -all"),
			wantAllQualifier: utils.PtrTo(model.SPFRecordAllQualifier("-")),
		},
		{
			// The common case: a relay hostname carries no policy of its own
			name:         "no SPF record",
			helo:         "mail.example.com",
			txt:          map[string][]string{"mail.example.com": {"some-unrelated-txt"}},
			wantErrSubst: "No SPF record found",
		},
		{
			name:         "hostname does not resolve",
			helo:         "mail.example.com",
			txt:          map[string][]string{},
			wantErrSubst: "Failed to lookup TXT records",
		},
		{
			name: "multiple SPF records",
			helo: "mail.example.com",
			txt: map[string][]string{
				"mail.example.com": {"v=spf1 ip4:192.0.2.10 -all", "v=spf1 ip4:192.0.2.11 -all"},
			},
			wantRecord:   utils.PtrTo("v=spf1 ip4:192.0.2.11 -all"),
			wantErrSubst: "Multiple SPF records found",
		},
		{
			name: "invalid policy is reported but stays informational",
			helo: "mail.example.com",
			txt: map[string][]string{
				"mail.example.com": {"v=spf1 include=example.net -all"},
			},
			wantRecord:   utils.PtrTo("v=spf1 include=example.net -all"),
			wantErrSubst: "should use ':' not '='",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := newMockAnalyzer(tt.txt, tt.errMap)

			records := analyzer.checkSPFRecords(tt.helo)

			if records == nil || len(*records) == 0 {
				t.Fatal("checkSPFRecords() returned nothing, want a result")
			}
			result := (*records)[0]
			if result.Domain == nil || *result.Domain != tt.helo {
				t.Errorf("Domain = %v, want %v", result.Domain, tt.helo)
			}
			if result.Valid != tt.wantValid {
				t.Errorf("Valid = %v, want %v", result.Valid, tt.wantValid)
			}

			if tt.wantRecord == nil {
				if result.Record != nil {
					t.Errorf("Record = %q, want none", *result.Record)
				}
			} else if result.Record == nil || *result.Record != *tt.wantRecord {
				t.Errorf("Record = %v, want %q", result.Record, *tt.wantRecord)
			}

			if tt.wantAllQualifier == nil {
				if result.AllQualifier != nil {
					t.Errorf("AllQualifier = %q, want none", *result.AllQualifier)
				}
			} else if result.AllQualifier == nil || *result.AllQualifier != *tt.wantAllQualifier {
				t.Errorf("AllQualifier = %v, want %q", result.AllQualifier, *tt.wantAllQualifier)
			}

			if tt.wantErrSubst == "" {
				if result.Error != nil {
					t.Errorf("Error = %q, want none", *result.Error)
				}
			} else if result.Error == nil || !strings.Contains(*result.Error, tt.wantErrSubst) {
				t.Errorf("Error = %v, want it to contain %q", result.Error, tt.wantErrSubst)
			}
		})
	}
}

// TestCheckHeloSPFRecordFollowsIncludes pins that the HELO policy is resolved
// like the envelope sender one: receivers follow its includes all the same.
func TestCheckHeloSPFRecordFollowsIncludes(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"mail.example.com": {"v=spf1 include:_spf.example.net -all"},
		"_spf.example.net": {"v=spf1 ip4:192.0.2.0/24 a ~all"},
	}, nil)

	records := analyzer.checkSPFRecords("mail.example.com")
	if records == nil || len(*records) != 2 {
		t.Fatalf("checkSPFRecords() = %v, want the record and its include", records)
	}
	if d := (*records)[1].Domain; d == nil || *d != "_spf.example.net" {
		t.Errorf("second record domain = %v, want _spf.example.net", d)
	}
	if n := (*records)[0].DnsLookups; n == nil || *n != 2 {
		t.Errorf("DnsLookups = %v, want 2", n)
	}
}

// TestCheckHeloSPFRecordDoesNotAffectScore pins the informational nature of the
// check: whatever it finds, it must not move the DNS SPF score.
func TestCheckHeloSPFRecordDoesNotAffectScore(t *testing.T) {
	analyzer := newMockAnalyzer(nil, nil)

	results := &model.DNSResults{
		FromDomain: "example.com",
		SpfRecords: &[]model.SPFRecord{
			{
				Domain:       utils.PtrTo("example.com"),
				Record:       utils.PtrTo("v=spf1 ip4:192.0.2.10 -all"),
				Valid:        true,
				AllQualifier: utils.PtrTo(model.SPFRecordAllQualifier("-")),
			},
		},
	}

	want, _ := analyzer.calculateSPFScore(results)

	for _, heloRecord := range []model.SPFRecord{
		{Domain: utils.PtrTo("mail.example.com"), Error: utils.PtrTo("No SPF record found")},
		{Domain: utils.PtrTo("mail.example.com"), Valid: true, Record: utils.PtrTo("v=spf1 -all")},
	} {
		results.HeloSpfRecords = &[]model.SPFRecord{heloRecord}

		if got, _ := analyzer.calculateSPFScore(results); got != want {
			t.Errorf("calculateSPFScore() = %d with a HELO record, want %d", got, want)
		}
	}
}

// TestHeloLookupName pins which announcements are worth a DNS lookup: the name
// comes verbatim from the Received header, so it is not always a hostname.
func TestHeloLookupName(t *testing.T) {
	tests := []struct {
		name string
		helo string
		want string
	}{
		{
			name: "hostname",
			helo: "mail.example.com",
			want: "mail.example.com",
		},
		{
			// Announcements are compared and looked up in their canonical form
			name: "hostname is normalized",
			helo: "  Mail.Example.Com.  ",
			want: "mail.example.com",
		},
		{
			// Postfix's placeholder when the reverse lookup fails
			name: "unknown",
			helo: "unknown",
			want: "",
		},
		{
			name: "address literal",
			helo: "[192.0.2.1]",
			want: "",
		},
		{
			name: "IPv6 address literal",
			helo: "[IPv6:2001:db8::1]",
			want: "",
		},
		{
			name: "bare address",
			helo: "192.0.2.1",
			want: "",
		},
		{
			// A single label can never hold a policy of its own
			name: "single label",
			helo: "localhost",
			want: "",
		},
		{
			name: "empty",
			helo: "   ",
			want: "",
		},
		{
			// An empty label makes the name unqueryable
			name: "empty label",
			helo: "mail..example.com",
			want: "",
		},
		{
			name: "dots only",
			helo: "..",
			want: "",
		},
		{
			// Underscores are not allowed in a hostname (RFC 1123 section 2.1)
			name: "underscore",
			helo: "mail_relay.example.com",
			want: "",
		},
		{
			name: "label starting with a hyphen",
			helo: "-mail.example.com",
			want: "",
		},
		{
			// Queried in A-labels
			name: "U-labels",
			helo: "Mail.Exämple.de.",
			want: "mail.xn--exmple-cua.de",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := heloLookupName(tt.helo); got != tt.want {
				t.Errorf("heloLookupName(%q) = %q, want %q", tt.helo, got, tt.want)
			}
		})
	}
}

func TestCountSPFLookups(t *testing.T) {
	tests := []struct {
		name        string
		txt         map[string][]string
		wantLookups int
		wantPartial bool
	}{
		{
			name: "mechanisms without lookups cost nothing",
			txt: map[string][]string{
				"example.com": {"v=spf1 ip4:192.0.2.1 ip6:2001:db8::/32 -all"},
			},
			wantLookups: 0,
		},
		{
			name: "each lookup term counts, the included record's too",
			txt: map[string][]string{
				"example.com":      {"v=spf1 include:_spf.example.net ip4:192.0.2.1 mx a ptr -all"},
				"_spf.example.net": {"v=spf1 ip4:198.51.100.1 mx a/24 ~all"},
			},
			// include, mx, a, ptr here; mx, a there
			wantLookups: 6,
		},
		{
			name: "a domain included twice is counted twice",
			txt: map[string][]string{
				"example.com":   {"v=spf1 include:a.example.net include:b.example.net -all"},
				"a.example.net": {"v=spf1 include:c.example.net ~all"},
				"b.example.net": {"v=spf1 include:c.example.net ~all"},
				"c.example.net": {"v=spf1 exists:%{i}.example.net mx ~all"},
			},
			// 2 includes + (1 include + 2) twice
			wantLookups: 8,
		},
		{
			name: "includes before a redirect are evaluated too",
			txt: map[string][]string{
				"example.com":      {"v=spf1 include:_spf.example.net redirect=example.org"},
				"_spf.example.net": {"v=spf1 a ~all"},
				"example.org":      {"v=spf1 mx -all"},
			},
			wantLookups: 4,
		},
		{
			name: "a record with all never reaches its redirect",
			txt: map[string][]string{
				"example.com": {"v=spf1 mx -all redirect=example.org"},
				"example.org": {"v=spf1 mx a -all"},
			},
			wantLookups: 1,
		},
		{
			name: "even when the redirect is written before all",
			txt: map[string][]string{
				"example.com": {"v=spf1 redirect=example.org mx -all"},
				"example.org": {"v=spf1 mx a -all"},
			},
			wantLookups: 1,
		},
		{
			name: "an include loop leaves the count partial",
			txt: map[string][]string{
				"example.com":   {"v=spf1 include:a.example.net -all"},
				"a.example.net": {"v=spf1 include:b.example.net ~all"},
				"b.example.net": {"v=spf1 include:a.example.net ~all"},
			},
			wantLookups: 3,
			wantPartial: true,
		},
		{
			name: "an include target is matched whatever its case",
			txt: map[string][]string{
				"example.com":      {"v=spf1 include:_spf.example.net include:_SPF.Example.NET -all"},
				"_spf.example.net": {"v=spf1 mx ~all"},
			},
			// DNS names are case-insensitive: both includes cost the record
			// fetched for the first
			wantLookups: 4,
		},
		{
			name: "a macro target cannot be followed",
			txt: map[string][]string{
				"example.com": {"v=spf1 include:%{d}._spf.example.net -all"},
			},
			wantLookups: 1,
			wantPartial: true,
		},
		{
			name: "an include that cannot be fetched leaves the count partial",
			txt: map[string][]string{
				"example.com": {"v=spf1 include:missing.example.net -all"},
			},
			wantLookups: 1,
			wantPartial: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records := newMockAnalyzer(tt.txt, nil).checkSPFRecords("example.com")
			if records == nil || len(*records) == 0 {
				t.Fatal("no SPF result")
			}
			root := (*records)[0]
			if root.DnsLookups == nil || *root.DnsLookups != tt.wantLookups {
				t.Errorf("DnsLookups = %v, want %d", root.DnsLookups, tt.wantLookups)
			}
			if partial := root.DnsLookupsPartial != nil && *root.DnsLookupsPartial; partial != tt.wantPartial {
				t.Errorf("DnsLookupsPartial = %v, want %v", partial, tt.wantPartial)
			}
		})
	}
}

func TestCountSPFLookupsStopsAtAll(t *testing.T) {
	records := []model.SPFRecord{
		{Domain: utils.PtrTo("example.com"), Record: utils.PtrTo("v=spf1 mx -all a exists:x.example.com include:_spf.example.org")},
	}

	countSPFLookups(records)

	if got := utils.Deref(records[0].DnsLookups); got != 1 {
		t.Errorf("DnsLookups = %d, want 1: nothing after all is evaluated", got)
	}
	if records[0].DnsLookupsPartial != nil {
		t.Errorf("DnsLookupsPartial = %v, want nil", *records[0].DnsLookupsPartial)
	}
}

// TestSPFSoftfailUnderTheAppliedDMARCPolicy: a softfail is mostly forgiven
// under an enforcing DMARC policy, which for a subdomain is sp, not p.
func TestSPFSoftfailUnderTheAppliedDMARCPolicy(t *testing.T) {
	spf := &[]model.SPFRecord{{Domain: utils.PtrTo("mail.example.com"), Record: utils.PtrTo("v=spf1 mx ~all"), Valid: true, AllQualifier: utils.PtrTo(model.SPFRecordAllQualifier("~"))}}
	dmarcRecord := func(applied string) *model.DMARCRecord {
		return &model.DMARCRecord{Valid: true, Policy: utils.PtrTo(model.DMARCRecordPolicy("reject")),
			AppliedPolicy: utils.PtrTo(model.DMARCRecordAppliedPolicy(applied)), AppliedTag: utils.PtrTo(model.DMARCRecordAppliedTag("sp"))}
	}

	analyzer := NewDNSAnalyzer(time.Second, nil)
	enforced, _ := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "mail.example.com", SpfRecords: spf, DmarcRecord: dmarcRecord("reject")})
	monitored, _ := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "mail.example.com", SpfRecords: spf, DmarcRecord: dmarcRecord("none")})
	if enforced != 95 || monitored != 75 {
		t.Errorf("softfail under sp=reject scores %d, under sp=none %d, want 95 and 75", enforced, monitored)
	}
}

func TestSPFTooManyLookups(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net include:_spf.example.org -all"},
		"_spf.example.net": {"v=spf1 a mx ptr exists:x.example.net a:mail.example.net ~all"},
		"_spf.example.org": {"v=spf1 a mx mx:mx.example.org a:www.example.org ~all"},
	}, nil)
	records := analyzer.checkSPFRecords("example.com")
	if got := *(*records)[0].DnsLookups; got != 11 {
		t.Fatalf("DnsLookups = %d, want 11", got)
	}

	score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
	if score > 25 {
		t.Errorf("score = %d, want at most 25", score)
	}
	found := false
	for _, issue := range issues {
		found = found || issue.Type == model.IssueTypeSpfTooManyLookups
	}
	if !found {
		t.Errorf("issues = %v, want one of type %s", issues, model.IssueTypeSpfTooManyLookups)
	}
}

// Each record carries what it costs on its own, the includes it leads to
// included, so that every branch of the tree tells its share.
func TestCountSPFLookupsOfAnIncludedRecord(t *testing.T) {
	records := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net -all"},
		"_spf.example.net": {"v=spf1 include:_spf.example.org mx ~all"},
		"_spf.example.org": {"v=spf1 a ~all"},
	}, nil).checkSPFRecords("example.com")

	for _, want := range []struct {
		domain  string
		lookups int
	}{{"example.com", 4}, {"_spf.example.net", 3}, {"_spf.example.org", 1}} {
		found := false
		for _, r := range *records {
			if r.Domain != nil && *r.Domain == want.domain {
				found = true
				if r.DnsLookups == nil || *r.DnsLookups != want.lookups {
					t.Errorf("%s: DnsLookups = %v, want %d", want.domain, r.DnsLookups, want.lookups)
				}
			}
		}
		if !found {
			t.Errorf("no record for %s", want.domain)
		}
	}
}

// The limit is ten lookups: the tenth is still within it.
func TestSPFTenLookupsAreWithinTheLimit(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net include:_spf.example.org -all"},
		"_spf.example.net": {"v=spf1 a mx ptr exists:x.example.net ~all"},
		"_spf.example.org": {"v=spf1 a mx mx:mx.example.org a:www.example.org ~all"},
	}, nil)
	records := analyzer.checkSPFRecords("example.com")
	if got := *(*records)[0].DnsLookups; got != 10 {
		t.Fatalf("DnsLookups = %d, want 10", got)
	}

	_, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
	for _, issue := range issues {
		if issue.Type == model.IssueTypeSpfTooManyLookups {
			t.Errorf("issues = %v, want none of type %s", issueTypes(issues), model.IssueTypeSpfTooManyLookups)
		}
	}
}

func TestCheckSPFRecordsFollowsIncludesBeforeRedirect(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net redirect=example.org"},
		"_spf.example.net": {"v=spf1 a ~all"},
		"example.org":      {"v=spf1 mx -all"},
	}, nil)

	records := analyzer.checkSPFRecords("example.com")
	var domains []string
	for _, r := range *records {
		domains = append(domains, *r.Domain)
	}
	// The redirect target comes right after the record, where the scoring reads it
	want := []string{"example.com", "example.org", "_spf.example.net"}
	if strings.Join(domains, " ") != strings.Join(want, " ") {
		t.Errorf("domains = %v, want %v", domains, want)
	}
}

// A redirect back to the record itself is a loop the resolution cuts short:
// the record after it is then its first include, which must not be scored
// as the domain's policy.
func TestCheckSPFRecordsStopsAtAll(t *testing.T) {
	const record = "v=spf1 ip4:192.0.2.1 -all include:gone.example.org"
	tests := []struct {
		name   string
		record string
	}{
		{"include after all", record},
		{"redirect beside all", "v=spf1 ip4:192.0.2.1 redirect=gone.example.org -all"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := newMockAnalyzer(map[string][]string{"example.com": {tt.record}}, nil)

			records := analyzer.resolveSPFRecords("example.com", &spfWalk{visited: map[string]bool{}, void: map[string]bool{}}, 0, true)
			if len(*records) != 1 {
				t.Fatalf("records = %+v, want the record alone", *records)
			}

			score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
			if score != 100 || len(issues) != 0 {
				t.Errorf("score = %d, issues = %v, want 100 and none: receivers never go there", score, issues)
			}
		})
	}
}

func TestExtractSPFIncludes(t *testing.T) {
	got := (&DNSAnalyzer{}).extractSPFIncludes("v=spf1 INCLUDE:a.example.com ~include:b.example.com x-note=include:c.example.com -all include:d.example.com")
	want := []string{"a.example.com", "b.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("extractSPFIncludes = %v, want %v", got, want)
	}
}

func TestSPFScoreOfAnInvalidRecordThatRedirects(t *testing.T) {
	tests := []struct {
		name   string
		record string
	}{
		{"redirect twice", "v=spf1 redirect=a.example.org redirect=b.example.org"},
		{"bad address before the redirect", "v=spf1 ip4:192.0.2.999 redirect=a.example.org"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := newMockAnalyzer(map[string][]string{
				"example.com":   {tt.record},
				"a.example.org": {"v=spf1 mx -all"},
				"b.example.org": {"v=spf1 mx -all"},
			}, nil)

			records := analyzer.resolveSPFRecords("example.com", &spfWalk{visited: map[string]bool{}, void: map[string]bool{}}, 0, true)
			score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
			if score != 25 || len(issues) != 1 || issues[0].Type != model.IssueTypeSpfInvalid {
				t.Errorf("score = %d, issues = %v, want 25 and spf_invalid: a sound target does not fix the record", score, issues)
			}
		})
	}
}

func TestSPFScoreTakesTheIncludeNamedLikeAnIgnoredRedirectForAnInclude(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.org redirect=_spf.example.org -all"},
		"_spf.example.org": {"v=spf1 mx ?all"},
	}, nil)

	records := analyzer.resolveSPFRecords("example.com", &spfWalk{visited: map[string]bool{}, void: map[string]bool{}}, 0, true)
	score, issues := analyzer.calculateSPFScore(&model.DNSResults{FromDomain: "example.com", SpfRecords: records})
	if score != 100 || len(issues) != 0 {
		t.Errorf("score = %d, issues = %v, want the -all of the record to count", score, issues)
	}
}

func TestSPFScoreTakesNoIncludeForTheRedirectTarget(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.net redirect=example.com"},
		"_spf.example.net": {"v=spf1 a -all"},
	}, nil)

	results := &model.DNSResults{FromDomain: "example.com", SpfRecords: analyzer.checkSPFRecords("example.com")}
	score, issues := analyzer.calculateSPFScore(results)

	if score == 100 || len(issues) == 0 {
		t.Errorf("score = %d with issues %v, want the record itself scored, not its include's -all", score, issueTypes(issues))
	}
}
