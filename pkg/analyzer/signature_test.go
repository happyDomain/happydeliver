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
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/pkg/mailmsg"
	"git.happydns.org/happyDeliver/pkg/msgsign"
)

// signedReport reports on a fixture of pkg/msgsign, content and attachments
// alone.
func signedReport(t *testing.T, name string) *model.Report {
	t.Helper()
	raw, err := os.ReadFile("../msgsign/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return reportOf(t, raw)
}

func reportOf(t *testing.T, raw []byte) *model.Report {
	t.Helper()
	email, err := mailmsg.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReportGenerator(GeneratorOptions{})
	results := &AnalysisResults{Email: email}
	r.readContent(results, nil)
	return r.GenerateReport(uuid.New(), results)
}

func TestSignatureReport(t *testing.T) {
	report := signedReport(t, "pgp-autocrypt.eml")
	if report.MessageSignature == nil || len(report.MessageSignature.Signatures) != 1 {
		t.Fatal("the signature is not reported")
	}
	if g := report.Summary.AttachmentsGrade; g != "" {
		t.Errorf("signature.asc was graded %s as an attachment", g)
	}
	if report.Summary.ContentGrade == "" {
		t.Error("the content was not graded")
	}
}

func TestSignatureReportOpaque(t *testing.T) {
	report := signedReport(t, "smime-opaque.eml")
	if report.Summary.ContentGrade == "" || report.Summary.AttachmentsGrade != "" {
		t.Errorf("got content %q, attachments %q", report.Summary.ContentGrade, report.Summary.AttachmentsGrade)
	}
}

func TestSignatureReportEncrypted(t *testing.T) {
	for _, name := range []string{"pgp-encrypted.eml", "smime-encrypted.eml"} {
		report := signedReport(t, name)
		if report.ContentAnalysis != nil || report.Summary.ContentGrade != "" || report.Summary.AttachmentsGrade != "" {
			t.Errorf("%s: an unreadable body was judged", name)
		}
		if s := report.MessageSignature; s == nil || s.Encryption == nil || s.ContentUnreadable == nil {
			t.Errorf("%s: the encryption is not reported", name)
		}
	}
}

func TestSignatureReportUnsigned(t *testing.T) {
	if messageSignatureReport(&msgsign.Result{}) != nil {
		t.Error("an unsigned message has a signature block")
	}
}

// Only an altered content costs points: everything else a signature can be
// wrong about is either the sender's choice or a limit of ours.
func TestSignaturePenalty(t *testing.T) {
	penalty := func(report *model.Report) (total int) {
		for _, issue := range *report.ContentAnalysis.Issues.Structure {
			if issue.Type == model.IssueTypeSignatureInvalid && issue.Penalty != nil {
				total += *issue.Penalty
			}
		}
		return total
	}

	raw, err := os.ReadFile("../msgsign/testdata/pgp-autocrypt.eml")
	if err != nil {
		t.Fatal(err)
	}
	altered := reportOf(t, bytes.Replace(raw, []byte("Hello,"), []byte("Hallo,"), 1))
	if got := penalty(altered); got != 10 {
		t.Errorf("an altered content costs %d points, want 10", got)
	}

	want := signedReport(t, "pgp-autocrypt.eml").Summary.ContentScore
	if got := altered.Summary.ContentScore; got != want-10 {
		t.Errorf("altered content scores %d, want %d", got, want-10)
	}
	for _, name := range []string{
		"pgp-nokey.eml", "pgp-sha1.eml", "pgp-expired-key.eml", "pgp-revoked-key.eml", "pgp-other-address.eml",
		"smime-keyid.eml", "smime-self-signed.eml", "smime-expired.eml", "smime-server-cert.eml",
	} {
		if got := signedReport(t, name).Summary.ContentScore; got != want {
			t.Errorf("%s: content scores %d, want %d", name, got, want)
		}
	}
}

func TestKeyPublicationIssues(t *testing.T) {
	absent := &msgsign.Lookup{Source: msgsign.SourceWKD, Status: msgsign.LookupAbsent}
	failed := &msgsign.Lookup{Source: msgsign.SourceDNS, Status: msgsign.LookupFailed}
	other := &msgsign.Lookup{Source: msgsign.SourceWKD, Status: msgsign.LookupOther}
	unconfirmed := &msgsign.Lookup{Source: msgsign.SourceKeyServer, Status: msgsign.LookupAbsent,
		Problems: []msgsign.Problem{{Code: msgsign.CodeUnconfirmed}}}

	for name, tc := range map[string]struct {
		address string
		lookups []*msgsign.Lookup
		want    []model.IssueType
		advice  string
	}{
		"absent everywhere": {"alice@example.com", []*msgsign.Lookup{absent}, []model.IssueType{model.IssueTypeSignatureKeyUnpublished}, "https://example.com/hu"},
		"free mailbox":      {"alice@gmail.com", []*msgsign.Lookup{absent}, []model.IssueType{model.IssueTypeSignatureKeyUnpublished}, "keys.openpgp.org"},
		"no answer":         {"alice@example.com", []*msgsign.Lookup{absent, failed}, nil, ""},
		"another key":       {"alice@example.com", []*msgsign.Lookup{other}, []model.IssueType{model.IssueTypeSignatureKeyOther}, "sign with"},
		"unconfirmed":       {"alice@example.com", []*msgsign.Lookup{absent, unconfirmed}, []model.IssueType{model.IssueTypeSignatureKeyUnconfirmed}, "verification"},
	} {
		p := keyPublication(&msgsign.Publication{Address: tc.address, Lookups: tc.lookups, WKDLocation: "https://example.com/hu", DNSLocation: "x._openpgpkey.example.com"})
		var got []model.IssueType
		if p.Issues != nil {
			for _, issue := range *p.Issues {
				got = append(got, issue.Type)
				if !strings.Contains(*issue.Advice, tc.advice) {
					t.Errorf("%s: advice %q", name, *issue.Advice)
				}
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}
