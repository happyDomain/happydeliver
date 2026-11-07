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
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/dmarc"
)

// mockDNSResolver maps domain names to TXT records for testing.
// An entry with value nil means NXDOMAIN; an error value triggers a DNS error.
type mockDNSResolver struct {
	txt map[string][]string
	err map[string]error
}

func (m *mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	// Some lookups reach the resolver on the absolute name (see
	// absoluteDNSName), so the maps are keyed on the location itself rather
	// than on whether the caller spelled out the root label.
	key := strings.TrimSuffix(name, ".")
	if err, ok := m.err[key]; ok {
		return nil, err
	}
	if records, ok := m.txt[key]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (m *mockDNSResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return nil, nil
}
func (m *mockDNSResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}
func (m *mockDNSResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func newMockAnalyzer(txt map[string][]string, errMap map[string]error) *DNSAnalyzer {
	if errMap == nil {
		errMap = map[string]error{}
	}
	return NewDNSAnalyzerWithResolver(5*time.Second, nil, &mockDNSResolver{txt: txt, err: errMap}).WithDomainInfo(nil, 0)
}

func TestCheckDMARCRecordFallback(t *testing.T) {
	const orgRecord = "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
	const subRecord = "v=DMARC1; p=reject"
	const psdRecord = "v=DMARC1; p=none; psd=y"

	tests := []struct {
		name         string
		domain       string
		txt          map[string][]string
		errMap       map[string]error
		wantValid    bool
		wantDomain   *string
		wantErrSubst string
	}{
		{
			name:   "exact domain has DMARC record — no fallback",
			domain: "mail.example.com",
			txt: map[string][]string{
				"_dmarc.mail.example.com": {subRecord},
				"_dmarc.example.com":      {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("mail.example.com"),
		},
		{
			name:   "exact domain NXDOMAIN — tree walk reaches org domain",
			domain: "mail.example.com",
			txt: map[string][]string{
				"_dmarc.example.com": {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("example.com"),
		},
		{
			name:   "exact domain has no v=DMARC1 TXT — tree walk reaches org domain",
			domain: "mail.example.com",
			txt: map[string][]string{
				"_dmarc.mail.example.com": {"some-other-txt"},
				"_dmarc.example.com":      {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("example.com"),
		},
		{
			name:   "both exact and org NXDOMAIN but PSD (TLD) has psd=y — DMARCbis Tree Walk",
			domain: "mail.example.com",
			txt: map[string][]string{
				"_dmarc.com": {psdRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("com"),
		},
		{
			// RFC 9989 section 4.10.2, rule 3: without psd tags, the record
			// at the fewest labels is the Organizational Domain, a
			// top-level domain included
			name:   "PSD record exists but no psd=y — it is the Organizational Domain",
			domain: "mail.example.com",
			txt: map[string][]string{
				"_dmarc.com": {"v=DMARC1; p=none"},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("com"),
		},
		{
			// The walk goes on past the first record found: the one at
			// the fewest labels applies (RFC 9989 section 4.10.2)
			name:   "records at two levels above the domain — the highest applies",
			domain: "a.mail.example.com",
			txt: map[string][]string{
				"_dmarc.mail.example.com": {subRecord},
				"_dmarc.example.com":      {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("example.com"),
		},
		{
			name:         "no record at any level",
			domain:       "mail.example.com",
			txt:          map[string][]string{},
			wantValid:    false,
			wantErrSubst: "No DMARC record found",
		},
		{
			name:   "DNS error on exact domain — error returned",
			domain: "mail.example.com",
			errMap: map[string]error{
				"_dmarc.mail.example.com": fmt.Errorf("SERVFAIL"),
			},
			wantValid:    false,
			wantErrSubst: "SERVFAIL",
		},
		{
			name:   "domain already at org level — found immediately",
			domain: "example.com",
			txt: map[string][]string{
				"_dmarc.example.com": {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("example.com"),
		},
		{
			name:   "deep subdomain — tree walk finds record two levels up",
			domain: "a.b.example.com",
			txt: map[string][]string{
				"_dmarc.example.com": {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("example.com"),
		},
		{
			name:   "8-label domain — shortcut to 7-label suffix on miss",
			domain: "a.b.c.d.e.f.example.com",
			txt: map[string][]string{
				"_dmarc.b.c.d.e.f.example.com": {orgRecord},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("b.c.d.e.f.example.com"),
		},
		{
			name:   "psd=n record stops tree walk at that level",
			domain: "mail.sub.example.com",
			txt: map[string][]string{
				"_dmarc.sub.example.com": {"v=DMARC1; p=reject; psd=n"},
			},
			wantValid:  true,
			wantDomain: utils.PtrTo("sub.example.com"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := newMockAnalyzer(tt.txt, tt.errMap)
			result := analyzer.checkDMARCRecord(tt.domain, domainExistence(nil))

			if result.Valid != tt.wantValid {
				t.Errorf("Valid = %v, want %v", result.Valid, tt.wantValid)
			}
			if tt.wantDomain != nil {
				if result.Domain == nil {
					t.Fatalf("Domain = nil, want %q", *tt.wantDomain)
				}
				if *result.Domain != *tt.wantDomain {
					t.Errorf("Domain = %q, want %q", *result.Domain, *tt.wantDomain)
				}
			}
			if tt.wantErrSubst != "" {
				if result.Error == nil {
					t.Fatalf("Error = nil, want substring %q", tt.wantErrSubst)
				}
				if !contains(*result.Error, tt.wantErrSubst) {
					t.Errorf("Error = %q, want substring %q", *result.Error, tt.wantErrSubst)
				}
			}
		})
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsStr(s, substr))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// TestParseDMARCRecordPolicy exercises how parseDMARCRecord derives Policy
// from the "p=" tag. Only "none", "quarantine", or "reject" are recognized
// and passed through verbatim (e.g. "p=reject" -> Policy "reject"); any other
// value, including a missing "p=" tag entirely ("v=DMARC1"), falls back to
// "unknown" rather than an error.
func TestParseDMARCRecordPolicy(t *testing.T) {
	tests := []struct {
		name           string
		record         string
		expectedPolicy string
	}{
		{
			name:           "Policy none",
			record:         "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
			expectedPolicy: "none",
		},
		{
			name:           "Policy quarantine",
			record:         "v=DMARC1; p=quarantine; pct=100",
			expectedPolicy: "quarantine",
		},
		{
			name:           "Policy reject",
			record:         "v=DMARC1; p=reject; sp=reject",
			expectedPolicy: "reject",
		},
		{
			name:           "Policy in upper case",
			record:         "v=DMARC1; p=REJECT",
			expectedPolicy: "reject",
		},
		{
			// Tag names are case-sensitive: P= is an unknown tag, so the
			// record has no policy
			name:           "Tag name in upper case",
			record:         "v=DMARC1; P=quarantine",
			expectedPolicy: "unknown",
		},
		{
			name:           "No policy",
			record:         "v=DMARC1",
			expectedPolicy: "unknown",
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := analyzer.parseDMARCRecord("example.com", tt.record)
			if rec.Policy == nil {
				t.Fatalf("parseDMARCRecord(%q).Policy = nil", tt.record)
			}
			if string(*rec.Policy) != tt.expectedPolicy {
				t.Errorf("parseDMARCRecord(%q).Policy = %q, want %q", tt.record, string(*rec.Policy), tt.expectedPolicy)
			}
		})
	}
}

func TestParseDMARCRecordTestMode(t *testing.T) {
	tests := []struct {
		name     string
		record   string
		wantMode *bool
	}{
		{
			name:     "t=y sets test mode",
			record:   "v=DMARC1; p=reject; t=y",
			wantMode: utils.PtrTo(true),
		},
		{
			name:     "t=n explicitly disables test mode",
			record:   "v=DMARC1; p=reject; t=n",
			wantMode: utils.PtrTo(false),
		},
		{
			name:     "absent t tag returns nil",
			record:   "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com",
			wantMode: nil,
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := analyzer.parseDMARCRecord("example.com", tt.record).TestMode
			if tt.wantMode == nil {
				if result != nil {
					t.Errorf("parseDMARCRecord(%q).TestMode = %v, want nil", tt.record, *result)
				}
			} else {
				if result == nil {
					t.Fatalf("parseDMARCRecord(%q).TestMode = nil, want %v", tt.record, *tt.wantMode)
				}
				if *result != *tt.wantMode {
					t.Errorf("parseDMARCRecord(%q).TestMode = %v, want %v", tt.record, *result, *tt.wantMode)
				}
			}
		})
	}
}

func TestParseDMARCRecordPSD(t *testing.T) {
	tests := []struct {
		name    string
		record  string
		wantPSD *string
	}{
		{
			name:    "psd=y marks Public Suffix Domain",
			record:  "v=DMARC1; p=none; psd=y",
			wantPSD: utils.PtrTo("y"),
		},
		{
			name:    "psd=n marks Org Domain boundary",
			record:  "v=DMARC1; p=reject; psd=n",
			wantPSD: utils.PtrTo("n"),
		},
		{
			name:    "psd=u is explicit unknown",
			record:  "v=DMARC1; p=quarantine; psd=u",
			wantPSD: utils.PtrTo("u"),
		},
		{
			name:    "absent psd tag returns nil",
			record:  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com",
			wantPSD: nil,
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := analyzer.parseDMARCRecord("example.com", tt.record).Psd
			if tt.wantPSD == nil {
				if result != nil {
					t.Errorf("parseDMARCRecord(%q).Psd = %v, want nil", tt.record, *result)
				}
			} else {
				if result == nil {
					t.Fatalf("parseDMARCRecord(%q).Psd = nil, want %q", tt.record, *tt.wantPSD)
				}
				if string(*result) != *tt.wantPSD {
					t.Errorf("parseDMARCRecord(%q).Psd = %q, want %q", tt.record, string(*result), *tt.wantPSD)
				}
			}
		})
	}
}

func TestParseDMARCRecordDeprecatedTags(t *testing.T) {
	tests := []struct {
		name   string
		record string
		wantRf bool
		wantRi bool
	}{
		{name: "rf tag present", record: "v=DMARC1; p=none; rf=afrf", wantRf: true, wantRi: false},
		{name: "ri tag present", record: "v=DMARC1; p=none; ri=86400", wantRf: false, wantRi: true},
		{name: "rf tag absent", record: "v=DMARC1; p=quarantine; rua=mailto:x@example.com", wantRf: false, wantRi: false},
		{name: "ri tag absent", record: "v=DMARC1; p=quarantine", wantRf: false, wantRi: false},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := analyzer.parseDMARCRecord("example.com", tt.record)
			gotRf := rec.DeprecatedRf != nil && *rec.DeprecatedRf
			gotRi := rec.DeprecatedRi != nil && *rec.DeprecatedRi
			if gotRf != tt.wantRf {
				t.Errorf("parseDMARCRecord(%q).DeprecatedRf = %v, want %v", tt.record, gotRf, tt.wantRf)
			}
			if gotRi != tt.wantRi {
				t.Errorf("parseDMARCRecord(%q).DeprecatedRi = %v, want %v", tt.record, gotRi, tt.wantRi)
			}
		})
	}
}

func TestParseDMARCRecordDuplicateTag(t *testing.T) {
	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; p=none")
	if rec.Valid {
		t.Error("Valid = true, want false")
	}
	if rec.Error == nil || !strings.Contains(*rec.Error, "p= tag appears more than once") {
		t.Errorf("Error = %v, want it to name the tag", rec.Error)
	}

	// P= is another tag, which receivers ignore: p=reject stands
	other := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; P=none")
	if !other.Valid || string(utils.Deref(other.Policy)) != "reject" {
		t.Errorf("Valid = %v, Policy = %v, want a valid p=reject: %v", other.Valid, utils.Deref(other.Policy), utils.Deref(other.Error))
	}

	if rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; sp=none"); !rec.Valid {
		t.Errorf("distinct tags refused: %v", utils.Deref(rec.Error))
	}
}

func TestDMARCInvalidReportURIs(t *testing.T) {
	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; rua=mailto:ok@example.com, dmarc@example.com; ruf=forensic.example.com")
	if rec.InvalidReportUris == nil || strings.Join(*rec.InvalidReportUris, " ") != "dmarc@example.com forensic.example.com" {
		t.Fatalf("InvalidReportUris = %v, want the two bad entries", rec.InvalidReportUris)
	}

	score, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	if score != 95 {
		t.Errorf("score = %d, want 95: the policy holds, but the record is invalid", score)
	}
	if len(issues) != 1 || issues[0].Type != model.IssueTypeDmarcReportUriInvalid {
		t.Errorf("issues = %v, want dmarc_report_uri_invalid", issues)
	}

	good := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
	if good.InvalidReportUris != nil {
		t.Errorf("InvalidReportUris = %v, want nil", *good.InvalidReportUris)
	}
}

func TestDMARCUnknownPolicy(t *testing.T) {
	tests := []struct {
		name       string
		record     string
		valid      bool
		policy     string
		score      int
		issues     []model.IssueType
		wantInText string
	}{
		{
			name:       "typo without reports",
			record:     "v=DMARC1; p=rejet",
			policy:     "unknown",
			score:      20,
			issues:     []model.IssueType{model.IssueTypeDmarcInvalid},
			wantInText: "p=rejet is not a DMARC policy",
		},
		{
			name:       "typo with reports that cannot work",
			record:     "v=DMARC1; p=rejet; rua=dmarc@example.com",
			policy:     "unknown",
			score:      20,
			issues:     []model.IssueType{model.IssueTypeDmarcInvalid},
			wantInText: "rua= holds no valid address",
		},
		{
			name:       "typo with reports",
			record:     "v=DMARC1; p=rejet; rua=mailto:dmarc@example.com",
			valid:      true,
			policy:     "none",
			score:      30,
			issues:     []model.IssueType{model.IssueTypeDmarcPolicyNone, model.IssueTypeDmarcInvalid},
			wantInText: "treat the record as p=none",
		},
		{
			name:       "subdomain typo with reports overrides a good policy",
			record:     "v=DMARC1; p=reject; sp=foo; rua=mailto:dmarc@example.com",
			valid:      true,
			policy:     "none",
			score:      30,
			issues:     []model.IssueType{model.IssueTypeDmarcPolicyNone, model.IssueTypeDmarcInvalid},
			wantInText: "sp=foo is not a DMARC policy",
		},
		{
			name:       "non-existent subdomain typo without reports",
			record:     "v=DMARC1; p=reject; np=foo",
			policy:     "reject",
			score:      20,
			issues:     []model.IssueType{model.IssueTypeDmarcInvalid},
			wantInText: "np=foo is not a DMARC policy",
		},
		{
			name:       "non-existent subdomain typo with reports",
			record:     "v=DMARC1; p=reject; np=foo; rua=mailto:dmarc@example.com",
			valid:      true,
			policy:     "none",
			score:      30,
			issues:     []model.IssueType{model.IssueTypeDmarcPolicyNone, model.IssueTypeDmarcInvalid},
			wantInText: "np=foo is not a DMARC policy",
		},
		{
			name:   "no policy with reports",
			record: "v=DMARC1; rua=mailto:dmarc@example.com",
			valid:  true,
			policy: "none",
			score:  55,
			issues: []model.IssueType{model.IssueTypeDmarcPolicyNone},
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := analyzer.parseDMARCRecord("example.com", tt.record)
			if rec.Valid != tt.valid {
				t.Errorf("Valid = %v, want %v", rec.Valid, tt.valid)
			}
			if got := string(utils.Deref(rec.Policy)); got != tt.policy {
				t.Errorf("Policy = %q, want %q", got, tt.policy)
			}
			if !strings.Contains(utils.Deref(rec.Error), tt.wantInText) {
				t.Errorf("Error = %q, want it to hold %q", utils.Deref(rec.Error), tt.wantInText)
			}

			score, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
			if score != tt.score {
				t.Errorf("score = %d, want %d", score, tt.score)
			}
			var types []model.IssueType
			for _, issue := range issues {
				types = append(types, issue.Type)
			}
			if !slices.Equal(types, tt.issues) {
				t.Errorf("issues = %v, want %v", types, tt.issues)
			}
		})
	}
}

func TestCheckDMARCRecordMultipleRecords(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject", "v=DMARC1; p=none"},
	}, nil)

	rec := analyzer.checkDMARCRecord("mail.example.com", domainExistence(nil))
	if rec.Valid {
		t.Error("Valid = true, want false: both records are discarded")
	}
	if got := utils.Deref(rec.Domain); got != "mail.example.com" {
		t.Errorf("Domain = %q, want the name holding them", got)
	}

	score, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "mail.example.com", DmarcRecord: rec})
	if score != 20 || len(issues) != 1 || issues[0].Type != model.IssueTypeDmarcInvalid {
		t.Fatalf("score = %d, issues = %v, want 20 and dmarc_invalid", score, issues)
	}
	if advice := utils.Deref(issues[0].Advice); !strings.Contains(advice, "single DMARC record at _dmarc.mail.example.com") {
		t.Errorf("advice = %q", advice)
	}
}

func TestCheckDMARCRecordMultipleRecordsWalkOn(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject", "v=DMARC1; p=none"},
		"_dmarc.example.com":      {"v=DMARC1; p=quarantine"},
	}, nil)

	rec := analyzer.checkDMARCRecord("mail.example.com", domainExistence(nil))
	if !rec.Valid || utils.Deref(rec.Domain) != "example.com" || string(utils.Deref(rec.Policy)) != "quarantine" {
		t.Errorf("Valid = %v, Domain = %q, Policy = %q, want the record of example.com: the walk goes on past discarded records",
			rec.Valid, utils.Deref(rec.Domain), utils.Deref(rec.Policy))
	}
}

// TestDMARCAppliedPolicy scores the policy applying to the From domain, which
// for a subdomain is sp or np of the record above it (RFC 9989 section
// 4.10.1), and charges a weaker sp once.
func TestDMARCAppliedPolicy(t *testing.T) {
	const parent = "v=DMARC1; p=reject; sp=none; np=quarantine; rua=mailto:dmarc@example.com"
	tests := []struct {
		name      string
		domain    string
		existence dmarc.Existence
		policy    string
		tag       string
		score     int
		issues    []model.IssueType
	}{
		{"the domain publishing the record", "example.com", dmarc.ExistenceUnknown, "reject", "p", 75,
			[]model.IssueType{model.IssueTypeDmarcSpWeaker}},
		{"an existing subdomain", "mail.example.com", dmarc.DomainExists, "none", "sp", 55,
			[]model.IssueType{model.IssueTypeDmarcInherited, model.IssueTypeDmarcPolicyNone}},
		{"a subdomain that does not exist", "nowhere.example.com", dmarc.DomainDoesNotExist, "quarantine", "np", 80,
			[]model.IssueType{model.IssueTypeDmarcInherited, model.IssueTypeDmarcPolicyQuarantine}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := newMockAnalyzer(map[string][]string{"_dmarc.example.com": {parent}}, nil)
			rec := analyzer.checkDMARCRecord(tt.domain, tt.existence)
			if got := string(utils.Deref(rec.AppliedPolicy)); got != tt.policy || string(utils.Deref(rec.AppliedTag)) != tt.tag {
				t.Fatalf("applied %q from %q, want %q from %q", got, utils.Deref(rec.AppliedTag), tt.policy, tt.tag)
			}
			if utils.Deref(rec.OrganizationalDomain) != "example.com" {
				t.Errorf("OrganizationalDomain = %q", utils.Deref(rec.OrganizationalDomain))
			}

			score, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: tt.domain, DmarcRecord: rec})
			var types []model.IssueType
			for _, issue := range issues {
				types = append(types, issue.Type)
			}
			if score != tt.score || !slices.Equal(types, tt.issues) {
				t.Errorf("score = %d, issues = %v, want %d, %v", score, types, tt.score, tt.issues)
			}
		})
	}
}

func TestDMARCAppliedPolicyUndetermined(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; sp=none; np=quarantine"}}, nil)
	rec := analyzer.checkDMARCRecord("mail.example.com", dmarc.ExistenceUnknown)
	if string(utils.Deref(rec.AppliedPolicy)) != "none" || string(utils.Deref(rec.AppliedPolicyIfNonexistent)) != "quarantine" {
		t.Errorf("applied %v, if nonexistent %v, want none and quarantine", utils.Deref(rec.AppliedPolicy), utils.Deref(rec.AppliedPolicyIfNonexistent))
	}
}

// TestDMARCRecordOfIDNFromDomain: a From domain written in U-labels finds its
// record under its A-labels (RFC 9989 section 5.3.1), which is its own record
// and not one it inherits.
func TestDMARCRecordOfIDNFromDomain(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{"_dmarc.xn--bcher-kva.example": {"v=DMARC1; p=reject; rua=mailto:dmarc@xn--bcher-kva.example"}}, nil)
	rec := analyzer.checkDMARCRecord("bücher.example", dmarc.DomainExists)
	if !rec.Valid || string(utils.Deref(rec.AppliedPolicy)) != "reject" || utils.Deref(rec.PolicySource) != model.DMARCRecordPolicySourceAuthor {
		t.Fatalf("Valid = %v, applied %q from %q, want reject from the author domain", rec.Valid, utils.Deref(rec.AppliedPolicy), utils.Deref(rec.PolicySource))
	}

	_, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "bücher.example", DmarcRecord: rec})
	if issue := hasIssue(issues, model.IssueTypeDmarcInherited); issue != nil {
		t.Errorf("unexpected %s issue: %s", issue.Type, issue.Message)
	}
}

func TestDomainExistence(t *testing.T) {
	tests := []struct {
		reach *model.ReturnOKDomain
		want  dmarc.Existence
	}{
		{nil, dmarc.ExistenceUnknown},
		{&model.ReturnOKDomain{HasMx: utils.PtrTo(true)}, dmarc.DomainExists},
		{&model.ReturnOKDomain{HasAddress: utils.PtrTo(true)}, dmarc.DomainExists},
		{&model.ReturnOKDomain{HasMx: utils.PtrTo(false), HasAddress: utils.PtrTo(false)}, dmarc.ExistenceUnknown},
		{&model.ReturnOKDomain{HasMx: utils.PtrTo(true), OrgDomain: utils.PtrTo("example.com")}, dmarc.ExistenceUnknown},
	}
	for _, tt := range tests {
		if got := domainExistence(tt.reach); got != tt.want {
			t.Errorf("domainExistence(%+v) = %v, want %v", tt.reach, got, tt.want)
		}
	}
}

func TestDMARCLookupFailure(t *testing.T) {
	analyzer := newMockAnalyzer(nil, map[string]error{"_dmarc.example.com": fmt.Errorf("SERVFAIL")})
	rec := analyzer.checkDMARCRecord("mail.example.com", domainExistence(nil))

	score, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "mail.example.com", DmarcRecord: rec})
	if score != 0 || len(issues) != 1 {
		t.Fatalf("score = %d, issues = %v, want 0 and one issue", score, issues)
	}
	if message := issues[0].Message; !strings.Contains(message, "could not be looked up") || strings.Contains(message, "publishes no DMARC policy") {
		t.Errorf("message = %q, want it to say the lookup failed, not that there is no record", message)
	}
}

func TestDMARCRecordsDiscarded(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.a.mail.example.com": {"v=DMARC1; p=reject", "v=DMARC1; p=none"},
		"_dmarc.mail.example.com":   {"v=DMARC1; p=reject; p=none"},
		"_dmarc.example.com":        {"v=DMARC1; p=quarantine"},
	}, nil)

	rec := analyzer.checkDMARCRecord("a.mail.example.com", domainExistence(nil))
	var outcomes []string
	for _, step := range utils.Deref(rec.TreeWalk) {
		outcomes = append(outcomes, step.Domain+":"+string(step.Outcome))
	}
	if want := []string{"a.mail.example.com:discarded", "mail.example.com:invalid", "example.com:record", "com:none"}; !slices.Equal(outcomes, want) {
		t.Fatalf("tree walk = %q, want %q", outcomes, want)
	}

	_, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "a.mail.example.com", DmarcRecord: rec})
	var discarded []string
	for _, issue := range issues {
		if issue.Type == model.IssueTypeDmarcRecordsDiscarded {
			discarded = append(discarded, utils.Deref(issue.Location))
		}
	}
	if !slices.Equal(discarded, []string{"a.mail.example.com", "mail.example.com"}) {
		t.Errorf("dmarc_records_discarded at %q, want both names below example.com", discarded)
	}
}

func TestDMARCReportDestinations(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.example.com":                             {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com,mailto:agg@reports.example.net,https://reports.example.com/dmarc; ruf=mailto:f@thirdparty.example.org"},
		"example.com._report._dmarc.reports.example.net": {"v=DMARC1;"},
	}, nil)

	rec := analyzer.checkDMARCRecord("example.com", domainExistence(nil))
	got := map[string]string{}
	for _, uri := range utils.Deref(rec.ReportUris) {
		got[uri.Uri] = string(utils.Deref(uri.Verification))
	}
	want := map[string]string{
		"mailto:dmarc@example.com":          "internal",
		"mailto:agg@reports.example.net":    "authorized",
		"https://reports.example.com/dmarc": "internal",
		"mailto:f@thirdparty.example.org":   "unauthorized",
	}
	for uri, status := range want {
		if got[uri] != status {
			t.Errorf("%s: verification %q, want %q", uri, got[uri], status)
		}
	}

	_, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	var types []model.IssueType
	for _, issue := range issues {
		types = append(types, issue.Type)
	}
	if !slices.Equal(types, []model.IssueType{model.IssueTypeDmarcReportUnauthorized, model.IssueTypeDmarcReportUriUnsupported}) {
		t.Errorf("issues = %v, want the unauthorized destination and the https URI", types)
	}
}

func TestDMARCUnknownTags(t *testing.T) {
	analyzer := NewDNSAnalyzer(5*time.Second, nil)
	rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; Sp=none; x=1; fo=1; ruf=mailto:f@example.com")

	if got := utils.Deref(rec.FailureOptions); len(got) != 1 || got[0] != "1" {
		t.Errorf("FailureOptions = %v, want 1", got)
	}
	tags := utils.Deref(rec.UnknownTags)
	if len(tags) != 2 || utils.Deref(tags[0].Resembles) != "sp" || tags[1].Resembles != nil {
		t.Fatalf("UnknownTags = %+v, want Sp resembling sp, then x", tags)
	}

	_, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	var severities []model.IssueSeverity
	for _, issue := range issues {
		if issue.Type == model.IssueTypeDmarcUnknownTag {
			severities = append(severities, issue.Severity)
		}
	}
	// Sp= gets a dmarc_tag_case issue instead
	if !slices.Equal(severities, []model.IssueSeverity{model.IssueSeverityInfo}) {
		t.Errorf("dmarc_unknown_tag severities = %v", severities)
	}

	if without := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=reject; fo=1"); without.FailureOptions != nil {
		t.Errorf("fo without ruf = %v, want it ignored", *without.FailureOptions)
	}
}

// TestAlignByTreeWalk: mail.example.com publishes psd=n, so it is its own
// Organizational Domain, while the Public Suffix List says example.com.
func TestAlignByTreeWalk(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.mail.example.com": {"v=DMARC1; p=reject; psd=n"},
		"_dmarc.example.com":      {"v=DMARC1; p=none"},
	}, nil)
	alignment := &model.DomainAlignment{
		FromDomain:          utils.PtrTo("mail.example.com"),
		FromOrgDomain:       utils.PtrTo("example.com"),
		ReturnPathDomain:    utils.PtrTo("bounce.example.com"),
		ReturnPathOrgDomain: utils.PtrTo("example.com"),
	}
	computeDomainAlignment(alignment)
	if !utils.Deref(alignment.RelaxedAligned) {
		t.Fatal("the Public Suffix List aligns them")
	}

	alignByTreeWalk(analyzer.dmarcWalker(), alignment)

	if utils.Deref(alignment.FromOrgDomain) != "mail.example.com" || utils.Deref(alignment.ReturnPathOrgDomain) != "example.com" {
		t.Errorf("organizational domains %q and %q, want mail.example.com and example.com",
			utils.Deref(alignment.FromOrgDomain), utils.Deref(alignment.ReturnPathOrgDomain))
	}
	if utils.Deref(alignment.RelaxedAligned) {
		t.Error("RelaxedAligned = true, want the tree walk to tell them apart")
	}
	divergences := utils.Deref(alignment.OrgDomainDivergences)
	if len(divergences) != 1 || divergences[0].Domain != "mail.example.com" || divergences[0].PublicSuffixList != "example.com" {
		t.Errorf("divergences = %+v, want the From domain only", divergences)
	}

	_, issues := calculateAlignmentScore(alignment, nil)
	found := false
	for _, issue := range issues {
		found = found || issue.Type == model.IssueTypeDmarcOrgDomainDivergence
	}
	if !found {
		t.Errorf("issues = %v, want dmarc_org_domain_divergence", issues)
	}
}

// TestOrgDomainDivergenceNotedOnce: domains sharing both organizational domains
// diverge for the same reason, which one issue tells.
func TestOrgDomainDivergenceNotedOnce(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.corp.example.net": {"v=DMARC1; p=reject; psd=n"},
	}, nil)
	alignment := &model.DomainAlignment{
		FromDomain:          utils.PtrTo("corp.example.net"),
		FromOrgDomain:       utils.PtrTo("example.net"),
		ReturnPathDomain:    utils.PtrTo("bounce.corp.example.net"),
		ReturnPathOrgDomain: utils.PtrTo("example.net"),
	}

	alignByTreeWalk(analyzer.dmarcWalker(), alignment)
	if divergences := utils.Deref(alignment.OrgDomainDivergences); len(divergences) != 2 {
		t.Errorf("divergences = %+v, want both domains listed", divergences)
	}

	_, issues := calculateAlignmentScore(alignment, nil)
	var noted []model.Issue
	for _, issue := range issues {
		if issue.Type == model.IssueTypeDmarcOrgDomainDivergence {
			noted = append(noted, issue)
		}
	}
	if len(noted) != 1 || !strings.Contains(noted[0].Message, "corp.example.net and bounce.corp.example.net") {
		t.Errorf("dmarc_org_domain_divergence = %+v, want one issue naming both domains", noted)
	}
}

func TestAlignByTreeWalkKeepsTheListOnFailure(t *testing.T) {
	analyzer := newMockAnalyzer(nil, map[string]error{"_dmarc.example.com": fmt.Errorf("SERVFAIL")})
	alignment := &model.DomainAlignment{FromDomain: utils.PtrTo("mail.example.com"), FromOrgDomain: utils.PtrTo("example.com")}

	alignByTreeWalk(analyzer.dmarcWalker(), alignment)

	if utils.Deref(alignment.FromOrgDomain) != "example.com" || alignment.OrgDomainDivergences != nil {
		t.Errorf("FromOrgDomain = %q, divergences = %v, want the list kept", utils.Deref(alignment.FromOrgDomain), alignment.OrgDomainDivergences)
	}
}

func TestCheckDMARCRecordIgnoresOtherTXT(t *testing.T) {
	analyzer := newMockAnalyzer(map[string][]string{
		"_dmarc.example.com": {"unrelated=1", "v=DMARC1; p=reject"},
	}, nil)

	if rec := analyzer.checkDMARCRecord("example.com", domainExistence(nil)); !rec.Valid {
		t.Errorf("Valid = false: %s", utils.Deref(rec.Error))
	}
}

// TestParseDMARCRecordAlignment exercises how parseDMARCRecord derives
// SpfAlignment/DkimAlignment from the "aspf="/"adkim=" tags. Both default to
// "relaxed" when their tag is absent or explicitly "r" (e.g.
// "v=DMARC1; p=quarantine" or "aspf=r" both yield "relaxed"); only the exact
// value "s" switches a given tag to "strict" ("aspf=s" -> SpfAlignment
// "strict"). The two tags are independent, so any combination is valid.
func TestParseDMARCRecordAlignment(t *testing.T) {
	tests := []struct {
		name         string
		record       string
		expectedSPF  string
		expectedDKIM string
	}{
		{
			name:         "SPF strict, DKIM relaxed",
			record:       "v=DMARC1; p=quarantine; aspf=s; adkim=r",
			expectedSPF:  "strict",
			expectedDKIM: "relaxed",
		},
		{
			name:         "SPF relaxed explicit, DKIM strict",
			record:       "v=DMARC1; p=quarantine; aspf=r; adkim=s",
			expectedSPF:  "relaxed",
			expectedDKIM: "strict",
		},
		{
			name:         "Defaults when neither specified",
			record:       "v=DMARC1; p=quarantine",
			expectedSPF:  "relaxed",
			expectedDKIM: "relaxed",
		},
		{
			name:         "Both strict in complex record",
			record:       "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; aspf=s; adkim=s; pct=100",
			expectedSPF:  "strict",
			expectedDKIM: "strict",
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := analyzer.parseDMARCRecord("example.com", tt.record)
			if rec.SpfAlignment == nil {
				t.Fatalf("parseDMARCRecord(%q).SpfAlignment = nil", tt.record)
			}
			if string(*rec.SpfAlignment) != tt.expectedSPF {
				t.Errorf("SpfAlignment = %q, want %q", string(*rec.SpfAlignment), tt.expectedSPF)
			}
			if rec.DkimAlignment == nil {
				t.Fatalf("parseDMARCRecord(%q).DkimAlignment = nil", tt.record)
			}
			if string(*rec.DkimAlignment) != tt.expectedDKIM {
				t.Errorf("DkimAlignment = %q, want %q", string(*rec.DkimAlignment), tt.expectedDKIM)
			}
		})
	}
}

// TestParseDMARCRecordSubdomainPolicy exercises how parseDMARCRecord derives
// SubdomainPolicy ("sp=") and NonexistentSubdomainPolicy ("np=", DMARCbis).
// Each tag is recognized independently and only for "none", "quarantine", or
// "reject" (e.g. "sp=quarantine" -> SubdomainPolicy "quarantine"); an absent
// tag leaves the corresponding field nil rather than inheriting the "p="
// policy — there is no fallback performed at this layer.
func TestParseDMARCRecordSubdomainPolicy(t *testing.T) {
	tests := []struct {
		name       string
		record     string
		expectedSP *string
		expectedNP *string
	}{
		{
			name:       "sp=none, no np",
			record:     "v=DMARC1; p=quarantine; sp=none",
			expectedSP: utils.PtrTo("none"),
			expectedNP: nil,
		},
		{
			name:       "sp=reject, np=reject",
			record:     "v=DMARC1; p=reject; sp=quarantine; np=reject; rua=mailto:dmarc@example.com; pct=100",
			expectedSP: utils.PtrTo("quarantine"),
			expectedNP: utils.PtrTo("reject"),
		},
		{
			name:       "No sp or np (both default)",
			record:     "v=DMARC1; p=quarantine",
			expectedSP: nil,
			expectedNP: nil,
		},
		{
			name:       "np=quarantine, no sp",
			record:     "v=DMARC1; p=reject; np=quarantine",
			expectedSP: nil,
			expectedNP: utils.PtrTo("quarantine"),
		},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := analyzer.parseDMARCRecord("example.com", tt.record)
			if tt.expectedSP == nil {
				if rec.SubdomainPolicy != nil {
					t.Errorf("parseDMARCRecord(%q).SubdomainPolicy = %v, want nil", tt.record, *rec.SubdomainPolicy)
				}
			} else {
				if rec.SubdomainPolicy == nil {
					t.Fatalf("parseDMARCRecord(%q).SubdomainPolicy = nil, want %q", tt.record, *tt.expectedSP)
				}
				if string(*rec.SubdomainPolicy) != *tt.expectedSP {
					t.Errorf("SubdomainPolicy = %q, want %q", string(*rec.SubdomainPolicy), *tt.expectedSP)
				}
			}
			if tt.expectedNP == nil {
				if rec.NonexistentSubdomainPolicy != nil {
					t.Errorf("parseDMARCRecord(%q).NonexistentSubdomainPolicy = %v, want nil", tt.record, *rec.NonexistentSubdomainPolicy)
				}
			} else {
				if rec.NonexistentSubdomainPolicy == nil {
					t.Fatalf("parseDMARCRecord(%q).NonexistentSubdomainPolicy = nil, want %q", tt.record, *tt.expectedNP)
				}
				if string(*rec.NonexistentSubdomainPolicy) != *tt.expectedNP {
					t.Errorf("NonexistentSubdomainPolicy = %q, want %q", string(*rec.NonexistentSubdomainPolicy), *tt.expectedNP)
				}
			}
		})
	}
}

// TestParseDMARCRecordPercentage exercises how parseDMARCRecord derives
// Percentage from the "pct=" tag (deprecated in DMARCbis). A value is kept
// only if it parses as an integer in [0, 100] (e.g. "pct=0" and "pct=100"
// both round-trip); an out-of-range value ("pct=150") or a missing tag both
// leave Percentage nil, so the two cases aren't distinguishable from this
// field alone.
func TestParseDMARCRecordPercentage(t *testing.T) {
	tests := []struct {
		name               string
		record             string
		expectedPercentage *int
	}{
		{name: "pct=100", record: "v=DMARC1; p=quarantine; pct=100", expectedPercentage: utils.PtrTo(100)},
		{name: "pct=50", record: "v=DMARC1; p=quarantine; pct=50", expectedPercentage: utils.PtrTo(50)},
		{name: "pct=0", record: "v=DMARC1; p=none; pct=0", expectedPercentage: utils.PtrTo(0)},
		{name: "no pct", record: "v=DMARC1; p=quarantine", expectedPercentage: nil},
		{name: "pct=150 ignored", record: "v=DMARC1; p=quarantine; pct=150", expectedPercentage: nil},
	}

	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := analyzer.parseDMARCRecord("example.com", tt.record).Percentage
			if tt.expectedPercentage == nil {
				if result != nil {
					t.Errorf("parseDMARCRecord(%q).Percentage = %d, want nil", tt.record, *result)
				}
			} else {
				if result == nil {
					t.Fatalf("parseDMARCRecord(%q).Percentage = nil, want %d", tt.record, *tt.expectedPercentage)
				}
				if *result != *tt.expectedPercentage {
					t.Errorf("parseDMARCRecord(%q).Percentage = %d, want %d", tt.record, *result, *tt.expectedPercentage)
				}
			}
		})
	}
}

func TestDMARCMiscasedTags(t *testing.T) {
	analyzer := NewDNSAnalyzer(5*time.Second, nil)

	rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=none; SP=reject; Adkim=s; X=1")
	if got := strings.Join(utils.Deref(rec.MiscasedTags), ","); got != "SP,Adkim" {
		t.Fatalf("MiscasedTags = %q, want \"SP,Adkim\"", got)
	}
	_, issues := analyzer.calculateDMARCScore(&model.DNSResults{FromDomain: "example.com", DmarcRecord: rec})
	var found bool
	for _, issue := range issues {
		if issue.Type == model.IssueTypeDmarcTagCase {
			found = true
			if !strings.Contains(issue.Message, "SP=, Adkim=") || !strings.Contains(issue.Message, "RFC 7489 read as sp=, adkim=") {
				t.Errorf("Message = %q, want it to name the tags", issue.Message)
			}
		}
	}
	if !found {
		t.Errorf("no %s issue in %v", model.IssueTypeDmarcTagCase, issues)
	}

	if rec := analyzer.parseDMARCRecord("example.com", "v=DMARC1; p=REJECT"); rec.MiscasedTags != nil {
		t.Errorf("MiscasedTags = %v for a value in upper case, want none", *rec.MiscasedTags)
	}
}
