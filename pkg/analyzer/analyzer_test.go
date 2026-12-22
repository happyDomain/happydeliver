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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

// forwardedEML attaches forwardedInner, which attaches a message of its own.
const forwardedInner = "From: original@example.com\r\n" +
	"To: someone@example.net\r\n" +
	"Subject: forwarded\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"INNER\"\r\n" +
	"\r\n" +
	"--INNER\r\n" +
	"Content-Type: text/plain\r\n" +
	"\r\n" +
	"Original body.\r\n" +
	"--INNER\r\n" +
	"Content-Type: message/rfc822\r\n" +
	"Content-Disposition: attachment; filename=\"deepest.eml\"\r\n" +
	"\r\n" +
	"From: deepest@example.org\r\n" +
	"Subject: deepest\r\n" +
	"\r\n" +
	"Deepest body.\r\n" +
	"--INNER--\r\n"

const forwardedEML = "From: forwarder@example.com\r\n" +
	"To: test@example.net\r\n" +
	"Subject: Fwd: forwarded\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"OUTER\"\r\n" +
	"\r\n" +
	"--OUTER\r\n" +
	"Content-Type: text/plain\r\n" +
	"\r\n" +
	"See the message below.\r\n" +
	"--OUTER\r\n" +
	"Content-Type: message/rfc822\r\n" +
	"Content-Disposition: attachment; filename=\"forwarded.eml\"\r\n" +
	"\r\n" +
	forwardedInner +
	"--OUTER--\r\n"

func TestReanalyzeEmailBytesKeepsParent(t *testing.T) {
	a := &APIAdapter{analyzer: &EmailAnalyzer{generator: NewReportGenerator(GeneratorOptions{DNSTimeout: time.Second, HTTPTimeout: time.Second})}}

	parentID := utils.UUIDToBase32(uuid.New())
	// The score stands for any field whose type changed since
	previous := `{"score":"outdated","parent_id":"` + parentID + `"}`

	reportJSON, err := a.ReanalyzeEmailBytes([]byte(forwardedEML), uuid.New(), model.ReportSourceUploaded, []byte(previous))
	if err != nil {
		t.Fatalf("ReanalyzeEmailBytes() error = %v", err)
	}

	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		t.Fatalf("Unable to decode the report: %v", err)
	}
	if report.ParentId == nil || *report.ParentId != parentID {
		t.Errorf("Report names parent %v, expected %s", report.ParentId, parentID)
	}
}

// attachingEML returns a message attaching n distinct messages, and their
// SHA-256 in order.
func attachingEML(n int) (string, []string) {
	var eml strings.Builder
	sums := make([]string, n)
	eml.WriteString("From: a@example.com\r\nSubject: many\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n")
	for i := range n {
		raw := fmt.Sprintf("From: b@example.org\r\nSubject: message %d\r\n\r\nBody", i)
		sums[i] = sha256Hex([]byte(raw))
		fmt.Fprintf(&eml, "--B\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"%d.eml\"\r\n\r\n%s\r\n", i, raw)
	}
	eml.WriteString("--B--\r\n")
	return eml.String(), sums
}

// missingReasons returns why attached messages of report have no report of
// their own, by SHA-256.
func missingReasons(report *model.Report) map[string]model.AttachedReportMissing {
	missing := map[string]model.AttachedReportMissing{}
	for _, check := range *report.AttachmentAnalysis.Attachments {
		if check.AttachedReportMissing != nil {
			missing[check.Sha256] = *check.AttachedReportMissing
		}
	}
	return missing
}

func TestAttachedMessagesAreLeftToRequest(t *testing.T) {
	a := &EmailAnalyzer{generator: NewReportGenerator(GeneratorOptions{DNSTimeout: time.Second, HTTPTimeout: time.Second})}

	// Not the message the attached one attaches in turn
	result, err := a.AnalyzeEmailBytes([]byte(forwardedEML), uuid.New(), AnalysisOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The CRLF ahead of the closing delimiter belongs to the delimiter, not to
	// the attached message.
	want := map[string]model.AttachedReportMissing{
		sha256Hex([]byte(strings.TrimSuffix(forwardedInner, "\r\n"))): model.AttachedReportMissingNotRequested,
	}
	if got := missingReasons(result.Report); !reflect.DeepEqual(got, want) {
		t.Errorf("Missing %v, expected %v", got, want)
	}
}

func TestAnalyzeAttached(t *testing.T) {
	a := &APIAdapter{analyzer: &EmailAnalyzer{generator: NewReportGenerator(GeneratorOptions{DNSTimeout: time.Second, HTTPTimeout: time.Second})}}
	eml, sums := attachingEML(2)
	parentID := uuid.New()

	attached, err := a.AnalyzeAttached([]byte(eml), parentID, sums[1])
	if err != nil {
		t.Fatalf("AnalyzeAttached() error = %v", err)
	}
	if got := sha256Hex(attached.RawEmail); got != sums[1] {
		t.Errorf("Analyzed %s, expected %s", got, sums[1])
	}
	if attached.Report.Source == nil || *attached.Report.Source != model.ReportSourceUploaded {
		t.Errorf("Not analyzed as an upload: %v", attached.Report.Source)
	}
	if attached.Report.ParentId == nil || *attached.Report.ParentId != utils.UUIDToBase32(parentID) {
		t.Errorf("Report names parent %v, expected %s", attached.Report.ParentId, utils.UUIDToBase32(parentID))
	}

	if _, err := a.AnalyzeAttached([]byte(eml), parentID, sha256Hex([]byte("other"))); !errors.Is(err, model.ErrNoSuchAttachedMessage) {
		t.Errorf("Unknown message: error = %v, expected %v", err, model.ErrNoSuchAttachedMessage)
	}
}
