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
	"strings"
	"testing"

	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
)

// sophosFirewallMessage is a message as a Sophos Firewall scanning what leaves
// its network hands it over, its hits folded over several lines.
const sophosFirewallMessage = "From: Alice <alice@example.com>\r\n" +
	"To: bob@example.net\r\n" +
	"Subject: Hello\r\n" +
	"X-Sophos-OBS: success\r\n" +
	"X-SASI-Version: Antispam-Engine: 6.0.3, AntispamData: 2026.11.27.115719\r\n" +
	"X-SASI-RCODE: 200\r\n" +
	"X-SASI-SpamProbability: 8%\r\n" +
	"X-SASI-MailType: Bulk\r\n" +
	"X-SASI-Hits: BODYTEXTH_SIZE_10000_LESS 0.000000,\r\n" +
	" FROM_NAME_ONE_WORD 0.050000, HTML_70_90 0.100000,\r\n" +
	" OUTBOUND_SOPHOS 0.000000, __X_VIRUS_SCANNED 0.000000\r\n" +
	"\r\n" +
	"Hello Bob\r\n"

func TestSpamScannerHeadersSophosFirewall(t *testing.T) {
	email, err := mailmsg.Parse([]byte(sophosFirewallMessage))
	if err != nil {
		t.Fatal(err)
	}

	headers := spamScannerHeaders(email).For(ScannerSophosFirewall)
	for _, name := range []string{"X-Sophos-Obs", "X-Sasi-Version", "X-Sasi-Rcode", "X-Sasi-Spamprobability", "X-Sasi-Hits"} {
		if !headers.Has(name) {
			t.Errorf("%s not attributed to Sophos Firewall: %v", name, headers)
		}
	}

	details := AnalyzeSophosFirewall(headers)
	if details == nil {
		t.Fatal("got nil, want details")
	}
	if details.Probability != 8 {
		t.Errorf("Probability = %v, want 8", details.Probability)
	}
	if utils.Deref(details.Direction) != sophosOutbound || utils.Deref(details.Scan) != "success" {
		t.Errorf("Direction = %v, Scan = %v, want outbound success", utils.Deref(details.Direction), utils.Deref(details.Scan))
	}
	if utils.Deref(details.MailType) != "Bulk" {
		t.Errorf("MailType = %v, want Bulk", utils.Deref(details.MailType))
	}
	if utils.Deref(details.Engine) != "6.0.3" || utils.Deref(details.Data) != "2026.11.27.115719" {
		t.Errorf("Engine = %v, Data = %v", utils.Deref(details.Engine), utils.Deref(details.Data))
	}

	want := []sophosHit{
		{"BODYTEXTH_SIZE_10000_LESS", 0},
		{"FROM_NAME_ONE_WORD", 0.05},
		{"HTML_70_90", 0.1},
		{"OUTBOUND_SOPHOS", 0},
		{"__X_VIRUS_SCANNED", 0},
	}
	if len(details.Hits) != len(want) {
		t.Fatalf("Hits = %v, want %v", details.Hits, want)
	}
	for i := range want {
		if details.Hits[i] != want[i] {
			t.Errorf("Hits[%d] = %v, want %v", i, details.Hits[i], want[i])
		}
	}
}

func TestAnalyzeSophosFirewallVerdict(t *testing.T) {
	tests := []struct {
		name        string
		headers     ScannerHeaders
		wantNil     bool
		wantVerdict string
		wantSpam    bool
		wantGrade   string
	}{
		{
			name:    "no headers",
			headers: ScannerHeaders{},
			wantNil: true,
		},
		{
			name:    "a stamp without a probability",
			headers: ScannerHeaders{"X-Sophos-Ibs": "success", "X-Sasi-Rcode": "200"},
			wantNil: true,
		},
		{
			name:    "a failed scan",
			headers: ScannerHeaders{"X-Sophos-Ibs": "fail", "X-Sasi-Rcode": "none", "X-Sasi-Spamprobability": "95%"},
			wantNil: true,
		},
		{
			name:    "an engine error",
			headers: ScannerHeaders{"X-Sasi-Rcode": "500", "X-Sasi-Spamprobability": "95%"},
			wantNil: true,
		},
		{
			name:    "a probability out of range",
			headers: ScannerHeaders{"X-Sasi-Spamprobability": "120%"},
			wantNil: true,
		},
		{
			name:        "clean",
			headers:     ScannerHeaders{"X-Sophos-Obs": "success", "X-Sasi-Rcode": "200", "X-Sasi-Spamprobability": "8%"},
			wantVerdict: "Not spam",
		},
		{
			name:        "right below the spam threshold",
			headers:     ScannerHeaders{"X-Sasi-Spamprobability": "49%"},
			wantVerdict: "Not spam",
		},
		{
			name:        "at the spam threshold",
			headers:     ScannerHeaders{"X-Sophos-Ibs": "success", "X-Sasi-Spamprobability": "50%"},
			wantVerdict: "Spam",
			wantSpam:    true,
			wantGrade:   "E",
		},
		{
			name:        "right below the confirmed spam threshold",
			headers:     ScannerHeaders{"X-Sasi-Spamprobability": "89%"},
			wantVerdict: "Spam",
			wantSpam:    true,
			wantGrade:   "E",
		},
		{
			name:        "confirmed spam",
			headers:     ScannerHeaders{"X-Sasi-Spamprobability": "90%"},
			wantVerdict: "Confirmed spam",
			wantSpam:    true,
			wantGrade:   "F",
		},
		{
			name:        "bulk is not graded",
			headers:     ScannerHeaders{"X-Sasi-Spamprobability": "30%", "X-Sasi-Mailtype": "Bulk"},
			wantVerdict: "Not spam",
		},
		{
			name:        "the probability under its UTM name",
			headers:     ScannerHeaders{"X-Sasi-Probability": "82%"},
			wantVerdict: "Spam",
			wantSpam:    true,
			wantGrade:   "E",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict := analyzeSophosFirewallVerdict(tt.headers)
			if tt.wantNil {
				if verdict != nil {
					t.Errorf("got %+v, want nil", verdict)
				}
				return
			}
			if verdict == nil {
				t.Fatal("got nil, want a verdict")
			}
			if verdict.Verdict != tt.wantVerdict || verdict.IsSpam != tt.wantSpam || verdict.Grade != tt.wantGrade {
				t.Errorf("got %q spam=%v grade=%q, want %q spam=%v grade=%q",
					verdict.Verdict, verdict.IsSpam, verdict.Grade, tt.wantVerdict, tt.wantSpam, tt.wantGrade)
			}
			if _, ok := verdict.Details.(*sophosFirewallDetails); !ok {
				t.Errorf("Details = %T, want *sophosFirewallDetails", verdict.Details)
			}
		})
	}
}

func TestParseSophosVersion(t *testing.T) {
	engine, data, region := parseSophosVersion("[eu-central-1] Antispam-Engine: 5.0.0, AntispamData: 2023.1.4.224518")
	if utils.Deref(engine) != "5.0.0" || utils.Deref(data) != "2023.1.4.224518" || utils.Deref(region) != "eu-central-1" {
		t.Errorf("got %v %v %v", utils.Deref(engine), utils.Deref(data), utils.Deref(region))
	}

	engine, data, region = parseSophosVersion("")
	if engine != nil || data != nil || region != nil {
		t.Errorf("got %v %v %v, want nothing", engine, data, region)
	}
}

func TestParseSophosHits(t *testing.T) {
	hits := parseSophosHits(strings.Join([]string{
		"SXL_IP_SPAM 8.000000",
		" BROKEN",
		"__FUR_HEADER 0.000000",
		"NEGATIVE -0.5",
		"NAN_WEIGHT abc",
	}, ","))

	want := []sophosHit{{"SXL_IP_SPAM", 8}, {"__FUR_HEADER", 0}, {"NEGATIVE", -0.5}}
	if len(hits) != len(want) {
		t.Fatalf("got %v, want %v", hits, want)
	}
	for i := range want {
		if hits[i] != want[i] {
			t.Errorf("hits[%d] = %v, want %v", i, hits[i], want[i])
		}
	}

	if hits := parseSophosHits(""); hits != nil {
		t.Errorf("got %v, want nil", hits)
	}
}

// sophosEmailMessage is a message as Sophos Email hands it over.
const sophosEmailMessage = "From: alice@example.com\r\n" +
	"To: bob@example.net\r\n" +
	"Subject: Hello\r\n" +
	"X-Sophos-Email: [eu-central-1] Antispam-Engine: 5.0.0,\r\n" +
	" AntispamData: 2023.1.4.224518\r\n" +
	"X-Sophos-SenderHistory: ip=192.0.2.17, fs=498690, fso=498690, mc=3672, sc=0\r\n" +
	"X-LASED-SpamProbability: 0.151100\r\n" +
	"X-LASED-Hits: BLOGSPOT_URI 0.050000, BODYTEXTH_SIZE_10000_LESS 0.000000\r\n" +
	"X-LASED-Impersonation: False\r\n" +
	"X-LASED-Spam: NonSpam\r\n" +
	"\r\n" +
	"Hello Bob\r\n"

func TestSpamScannerHeadersSophosEmail(t *testing.T) {
	email, err := mailmsg.Parse([]byte(sophosEmailMessage))
	if err != nil {
		t.Fatal(err)
	}

	set := spamScannerHeaders(email)
	if len(set.For(ScannerSophosFirewall)) != 0 {
		t.Errorf("Sophos Firewall credited with %v", set.For(ScannerSophosFirewall))
	}

	details := AnalyzeSophosEmail(set.For(ScannerSophosEmail))
	if details == nil {
		t.Fatal("got nil, want details")
	}
	if p := utils.Deref(details.Probability); p < 15.10 || p > 15.12 {
		t.Errorf("Probability = %v, want 15.11", p)
	}
	if utils.Deref(details.Spam) != "NonSpam" || details.Impersonation == nil || *details.Impersonation {
		t.Errorf("Spam = %v, Impersonation = %v", utils.Deref(details.Spam), details.Impersonation)
	}
	if utils.Deref(details.Region) != "eu-central-1" || utils.Deref(details.Engine) != "5.0.0" || utils.Deref(details.Data) != "2023.1.4.224518" {
		t.Errorf("Region = %v, Engine = %v, Data = %v", utils.Deref(details.Region), utils.Deref(details.Engine), utils.Deref(details.Data))
	}
	if !strings.HasPrefix(utils.Deref(details.SenderHistory), "ip=192.0.2.17,") {
		t.Errorf("SenderHistory = %q", utils.Deref(details.SenderHistory))
	}
	if len(details.Hits) != 2 || details.Hits[0] != (sophosHit{"BLOGSPOT_URI", 0.05}) {
		t.Errorf("Hits = %v", details.Hits)
	}
	if details.IsSpam {
		t.Error("IsSpam = true, want false")
	}
}

func TestAnalyzeSophosEmailVerdict(t *testing.T) {
	tests := []struct {
		name        string
		headers     ScannerHeaders
		wantNil     bool
		wantVerdict string
		wantSpam    bool
		wantGrade   string
	}{
		{
			name:    "no verdict",
			headers: ScannerHeaders{"X-Sophos-Email": "[us-west-2] Antispam-Engine: 5.1.1", "X-Lased-Impersonation": "True"},
			wantNil: true,
		},
		{
			name:    "a probability out of range",
			headers: ScannerHeaders{"X-Lased-Spamprobability": "9.5"},
			wantNil: true,
		},
		{
			name:        "clean",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.095349", "X-Lased-Spam": "NonSpam"},
			wantVerdict: "Not spam",
		},
		{
			name:        "a probability alone",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.6"},
			wantVerdict: "Spam",
			wantSpam:    true,
			wantGrade:   "E",
		},
		{
			name:        "a high probability the class clears",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.95", "X-Lased-Spam": "NonSpam"},
			wantVerdict: "Not spam",
		},
		{
			name:        "confirmed spam",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.2", "X-Lased-Spam": "Confirmed"},
			wantVerdict: "Confirmed spam",
			wantSpam:    true,
			wantGrade:   "F",
		},
		{
			name:        "suspected spam",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.3", "X-Lased-Spam": "Suspected L3"},
			wantVerdict: "Suspected L3",
			wantSpam:    true,
			wantGrade:   "E",
		},
		{
			name:        "suspected spam of a high probability",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.95", "X-Lased-Spam": "Suspected L1"},
			wantVerdict: "Suspected L1",
			wantSpam:    true,
			wantGrade:   "E",
		},
		{
			name:        "bulk",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.3", "X-Lased-Spam": "Bulk"},
			wantVerdict: "Bulk",
		},
		{
			name:        "bulk of a spam probability",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.6", "X-Lased-Spam": "Bulk"},
			wantVerdict: "Bulk",
		},
		{
			name:        "an unknown class alone",
			headers:     ScannerHeaders{"X-Lased-Spam": "DisallowedCountry"},
			wantVerdict: "DisallowedCountry",
		},
		{
			name:        "an unknown class leaves the probability to decide",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.95", "X-Lased-Spam": "Junk"},
			wantVerdict: "Confirmed spam",
			wantSpam:    true,
			wantGrade:   "F",
		},
		{
			name:        "impersonation is not graded",
			headers:     ScannerHeaders{"X-Lased-Spamprobability": "0.1", "X-Lased-Spam": "NonSpam", "X-Lased-Impersonation": "True"},
			wantVerdict: "Not spam",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict := analyzeSophosEmailVerdict(tt.headers)
			if tt.wantNil {
				if verdict != nil {
					t.Errorf("got %+v, want nil", verdict)
				}
				return
			}
			if verdict == nil {
				t.Fatal("got nil, want a verdict")
			}
			if verdict.Verdict != tt.wantVerdict || verdict.IsSpam != tt.wantSpam || verdict.Grade != tt.wantGrade {
				t.Errorf("got %q spam=%v grade=%q, want %q spam=%v grade=%q",
					verdict.Verdict, verdict.IsSpam, verdict.Grade, tt.wantVerdict, tt.wantSpam, tt.wantGrade)
			}
			if _, ok := verdict.Details.(*sophosEmailDetails); !ok {
				t.Errorf("Details = %T, want *sophosEmailDetails", verdict.Details)
			}
		})
	}
}
