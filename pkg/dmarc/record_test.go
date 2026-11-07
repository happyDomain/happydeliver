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
	"slices"
	"testing"
)

func policyOf(p *Policy) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

// TestRFC9989_B2_Records parses the records of appendix B.2, their TXT
// strings joined as DNS joins them.
func TestRFC9989_B2_Records(t *testing.T) {
	tests := []struct {
		section string
		record  string
		policy  string
		test    bool
		rua     []string
		ruf     []string
	}{
		{"B.2.1", "v=DMARC1; p=none; " + "rua=mailto:dmarc-feedback@example.com",
			"none", false, []string{"dmarc-feedback@example.com"}, nil},
		{"B.2.2", "v=DMARC1; p=none; " + "rua=mailto:dmarc-feedback@example.com; " + "ruf=mailto:auth-reports@example.com",
			"none", false, []string{"dmarc-feedback@example.com"}, []string{"auth-reports@example.com"}},
		{"B.2.3", "v=DMARC1; p=none; " + "rua=mailto:dmarc-feedback@example.com; " + "ruf=mailto:auth-reports@thirdparty.example.net",
			"none", false, []string{"dmarc-feedback@example.com"}, []string{"auth-reports@thirdparty.example.net"}},
		{"B.2.5", "v=DMARC1; p=quarantine; " + "rua=mailto:dmarc-feedback@example.com," + "mailto:tld-test@thirdparty.example.net; " + "t=y",
			"quarantine", true, []string{"dmarc-feedback@example.com", "tld-test@thirdparty.example.net"}, nil},
		{"B.2.5, at enforcement", "v=DMARC1; p=reject; " + "rua=mailto:dmarc-feedback@example.com," + "mailto:tld-test@thirdparty.example.net",
			"reject", false, []string{"dmarc-feedback@example.com", "tld-test@thirdparty.example.net"}, nil},
	}

	addresses := func(uris []ReportURI) (out []string) {
		for _, uri := range uris {
			if !uri.Usable() {
				t.Errorf("%q is not usable", uri.Raw)
			}
			out = append(out, uri.Address)
		}
		return out
	}

	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			r, err := Parse(tt.record)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if policyOf(r.Policy) != tt.policy || r.TestMode != tt.test || !r.HasValidPolicy() {
				t.Errorf("policy %q, test mode %v, want %q, %v", policyOf(r.Policy), r.TestMode, tt.policy, tt.test)
			}
			if got := addresses(r.AggregateReportURIs); !slices.Equal(got, tt.rua) {
				t.Errorf("rua = %q, want %q", got, tt.rua)
			}
			if got := addresses(r.FailureReportURIs); !slices.Equal(got, tt.ruf) {
				t.Errorf("ruf = %q, want %q", got, tt.ruf)
			}
			if len(r.Diagnostics) != 0 || len(r.Unknown) != 0 {
				t.Errorf("Diagnostics = %+v, Unknown = %+v, want none", r.Diagnostics, r.Unknown)
			}
		})
	}
}

// TestRFC9989_4_7_Version covers the v tag: it must come first, be the whole
// value DMARC1, or the entire record is ignored.
func TestRFC9989_4_7_Version(t *testing.T) {
	for _, record := range []string{"", "p=reject; v=DMARC1", " v=DMARC1; p=reject", "v=DMARC1x; p=reject", "v=dmarc1; p=reject", "v=DMARC2; p=reject", "v=spf1 -all"} {
		if _, err := Parse(record); !errors.Is(err, ErrNotDMARC) {
			t.Errorf("Parse(%q) error = %v, want ErrNotDMARC", record, err)
		}
	}
	for _, record := range []string{"v=DMARC1", "v=DMARC1;", "v = DMARC1 ; p = reject ;", "V=DMARC1; p=reject"} {
		if _, err := Parse(record); err != nil {
			t.Errorf("Parse(%q) error = %v, want none", record, err)
		}
	}
}

// TestRFC9989_4_8_SyntaxErrorsTakeDefaults covers the remainder of a record:
// a syntax error falls back to the default, and the record still applies.
func TestRFC9989_4_8_SyntaxErrorsTakeDefaults(t *testing.T) {
	r, err := Parse("v=DMARC1; p=reject; adkim=x; aspf=s; t=maybe; psd=yes; fo=0:1; ;; junk; rua=mailto:ok@example.com,dmarc@example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if policyOf(r.Policy) != "reject" || r.DKIMAlignment != AlignmentRelaxed || r.SPFAlignment != AlignmentStrict ||
		r.TestMode || r.PSD != PSDUnknown || !slices.Equal(r.FailureOptions, []string{"0"}) {
		t.Errorf("record = %+v, want the defaults where the values are invalid", r)
	}

	var tags []string
	for _, d := range r.Diagnostics {
		tags = append(tags, d.Tag+"="+d.Value)
	}
	want := []string{"adkim=x", "t=maybe", "psd=yes", "fo=0:1", "=", "=", "=junk", "rua=dmarc@example.com"}
	if !slices.Equal(tags, want) {
		t.Errorf("Diagnostics = %q, want %q", tags, want)
	}
	if !r.HasValidAggregateReportURI() {
		t.Error("the valid rua entry does not count")
	}
}

// TestRFC6376_3_2_Tags covers what DMARC takes from the DKIM tag lists: tag
// names are case-sensitive, and a tag given twice invalidates the record.
func TestRFC6376_3_2_Tags(t *testing.T) {
	r, err := Parse("v=DMARC1; P=quarantine; Rua=mailto:dmarc@example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Policy != nil || r.AggregateReportURIs != nil {
		t.Errorf("P= and Rua= read as p= and rua=: %+v", r)
	}
	if len(r.Unknown) != 2 || r.Unknown[0].Resembles() != "p" || r.Unknown[1].Resembles() != "rua" {
		t.Errorf("Unknown = %+v, want P and Rua, resembling p and rua", r.Unknown)
	}

	for _, record := range []string{"v=DMARC1; p=reject; p=none", "v=DMARC1; p=reject; x=1; x=2", "v=DMARC1; p=reject; v=DMARC1", "v=DMARC1; p=reject; V=DMARC1"} {
		var dup *DuplicateTagError
		if _, err := Parse(record); !errors.As(err, &dup) {
			t.Errorf("Parse(%q) error = %v, want a *DuplicateTagError", record, err)
		}
	}
}

// TestRFC9989_4_10_1_PolicyValidity covers what policy discovery asks of a
// record: a valid p, and no invalid sp or np.
func TestRFC9989_4_10_1_PolicyValidity(t *testing.T) {
	tests := []struct {
		record  string
		valid   bool
		invalid []string
		rua     bool
	}{
		{"v=DMARC1; p=reject", true, nil, false},
		{"v=DMARC1", false, nil, false},
		{"v=DMARC1; p=rejet", false, []string{"p"}, false},
		{"v=DMARC1; p=reject; sp=foo; np=bar", false, []string{"sp", "np"}, false},
		{"v=DMARC1; p=rejet; rua=mailto:dmarc@example.com", false, []string{"p"}, true},
		{"v=DMARC1; rua=mailto:", false, nil, true},
		{"v=DMARC1; rua=dmarc@example.com", false, nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.record, func(t *testing.T) {
			r, err := Parse(tt.record)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if r.HasValidPolicy() != tt.valid || !slices.Equal(r.InvalidPolicyTags(), tt.invalid) || r.HasValidAggregateReportURI() != tt.rua {
				t.Errorf("valid %v, invalid %q, rua %v, want %v, %q, %v",
					r.HasValidPolicy(), r.InvalidPolicyTags(), r.HasValidAggregateReportURI(), tt.valid, tt.invalid, tt.rua)
			}
		})
	}
}

func TestRFC9989_9_3_HistoricTags(t *testing.T) {
	r, err := Parse("v=DMARC1; p=reject; pct=50; rf=afrf; ri=3600")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []Tag{{"pct", "50"}, {"rf", "afrf"}, {"ri", "3600"}}
	if !slices.Equal(r.Historic, want) || len(r.Unknown) != 0 {
		t.Errorf("Historic = %+v, Unknown = %+v", r.Historic, r.Unknown)
	}
}

func TestRFC9989_4_7_FailureOptionsNeedRuf(t *testing.T) {
	without, _ := Parse("v=DMARC1; p=none; fo=1")
	if without.EffectiveFailureOptions() != nil {
		t.Errorf("fo without ruf = %q, want it ignored", without.EffectiveFailureOptions())
	}
	with, _ := Parse("v=DMARC1; p=none; fo=d:s; ruf=mailto:f@example.com")
	if got := with.EffectiveFailureOptions(); !slices.Equal(got, []string{"d", "s"}) {
		t.Errorf("fo = %q, want d and s", got)
	}
}

func TestRecordTags(t *testing.T) {
	r, err := Parse("v = DMARC1; p=reject; t=n; junk; x=1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []Tag{{"v", "DMARC1"}, {"p", "reject"}, {"t", "n"}, {"x", "1"}}
	if !slices.Equal(r.Tags, want) {
		t.Errorf("Tags = %+v, want %+v", r.Tags, want)
	}
	if !r.Has("t") || r.Has("psd") || r.Has("junk") {
		t.Errorf("Has: t %v, psd %v, junk %v", r.Has("t"), r.Has("psd"), r.Has("junk"))
	}
}

func TestPolicyStrength(t *testing.T) {
	if !(PolicyNone.Strength() < PolicyQuarantine.Strength() && PolicyQuarantine.Strength() < PolicyReject.Strength()) {
		t.Error("none < quarantine < reject does not hold")
	}
}
