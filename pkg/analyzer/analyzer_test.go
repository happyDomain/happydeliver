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
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

func TestAnalyzeEmailWithAttached(t *testing.T) {
	a := &EmailAnalyzer{generator: NewReportGenerator(GeneratorOptions{DNSTimeout: time.Second, HTTPTimeout: time.Second})}

	testID := uuid.New()
	childID := uuid.New()
	// The CRLF ahead of the closing delimiter belongs to the delimiter, not to
	// the attached message.
	wantRaw := strings.TrimSuffix(forwardedInner, "\r\n")
	sum := sha256.Sum256([]byte(wantRaw))
	wantSum := hex.EncodeToString(sum[:])

	var asked []string
	var saved []uuid.UUID
	var savedReport []byte
	result, err := a.AnalyzeEmailWithAttached([]byte(forwardedEML), testID, AnalysisOptions{Source: model.ReportSourceReceived},
		func(s string) uuid.UUID {
			asked = append(asked, s)
			return childID
		},
		func(id uuid.UUID, raw, reportJSON []byte) error {
			saved = append(saved, id)
			savedReport = reportJSON
			if string(raw) != wantRaw {
				t.Errorf("Saved raw %q, expected the attached message", raw)
			}
			return nil
		})
	if err != nil {
		t.Fatalf("AnalyzeEmailWithAttached() error = %v", err)
	}

	// Only the message attached directly is analyzed, not the one it attaches.
	if len(asked) != 1 || asked[0] != wantSum {
		t.Fatalf("idFor asked for %v, expected only %s", asked, wantSum)
	}
	if len(saved) != 1 || saved[0] != childID {
		t.Fatalf("Saved %v, expected only %s", saved, childID)
	}

	body := string(savedReport)
	if !strings.Contains(body, `"source":"uploaded"`) {
		t.Errorf("Attached report not analyzed as an upload: %s", body)
	}
	if !strings.Contains(body, `"parent_id":"`+utils.UUIDToBase32(testID)+`"`) {
		t.Errorf("Attached report does not name its parent: %s", body)
	}

	var linked *model.AttachedReport
	for _, check := range *result.Report.AttachmentAnalysis.Attachments {
		if check.AttachedReport != nil {
			if linked != nil {
				t.Errorf("More than one attachment linked to a report")
			}
			if check.Sha256 != wantSum {
				t.Errorf("Linked attachment %s, expected %s", check.Sha256, wantSum)
			}
			linked = check.AttachedReport
		}
	}
	if linked == nil {
		t.Fatal("Expected the attached message's check to link to its report")
	}
	if linked.Id != utils.UUIDToBase32(childID) {
		t.Errorf("Linked to %s, expected %s", linked.Id, utils.UUIDToBase32(childID))
	}
	if linked.Score == nil {
		t.Error("Expected the link to carry the attached message's score")
	}
}

func TestAnalyzeEmailWithAttachedSaveFailure(t *testing.T) {
	a := &EmailAnalyzer{generator: NewReportGenerator(GeneratorOptions{DNSTimeout: time.Second, HTTPTimeout: time.Second})}

	result, err := a.AnalyzeEmailWithAttached([]byte(forwardedEML), uuid.New(), AnalysisOptions{},
		func(string) uuid.UUID { return uuid.New() },
		func(uuid.UUID, []byte, []byte) error { return errors.New("storage down") })
	if err != nil {
		t.Fatalf("AnalyzeEmailWithAttached() error = %v, expected the email to be analyzed anyway", err)
	}

	// A report that could not be stored is not linked to.
	for _, check := range *result.Report.AttachmentAnalysis.Attachments {
		if check.AttachedReport != nil {
			t.Errorf("Attachment %s links to a report that was not stored", check.Sha256)
		}
	}
}
