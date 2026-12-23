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
	"os"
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
