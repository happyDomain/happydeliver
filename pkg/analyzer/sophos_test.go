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
