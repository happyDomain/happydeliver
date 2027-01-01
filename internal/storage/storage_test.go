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

package storage

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

func TestGetReportSummary(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	testID := uuid.New()
	if _, err := store.CreateReport(testID, []byte("raw"), []byte(`{"score":85,"grade":"B","dns_results":{"from_domain":"example.com"}}`), nil); err != nil {
		t.Fatal(err)
	}

	summary, err := store.GetReportSummary(testID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Score == nil || *summary.Score != 85 || summary.Grade == nil || *summary.Grade != "B" || summary.FromDomain == nil || *summary.FromDomain != "example.com" {
		t.Errorf("unexpected summary: %+v", summary)
	}

	if _, err := store.GetReportSummary(uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown test: got error %v, want ErrNotFound", err)
	}
}

func TestTestProgress(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	expect := func(t *testing.T, testID uuid.UUID, want model.TestStatus) {
		t.Helper()
		if got, err := store.TestStatus(testID); err != nil || got != want {
			t.Errorf("TestStatus() = %q, %v, want %q", got, err, want)
		}
	}
	start := func(t *testing.T, testID uuid.UUID) uuid.UUID {
		t.Helper()
		id, err := store.StartAnalysis(testID)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fail := func(t *testing.T, analysisID uuid.UUID) {
		t.Helper()
		if err := store.FailAnalysis(analysisID); err != nil {
			t.Fatal(err)
		}
	}
	deferTest := func(t *testing.T, testID uuid.UUID) {
		t.Helper()
		if err := store.DeferTest(testID); err != nil {
			t.Fatal(err)
		}
	}
	age := func(t *testing.T, testID uuid.UUID, by time.Duration) {
		t.Helper()
		if err := store.(*DBStorage).db.Model(&TestProgress{}).Where("test_id = ?", testID).
			UpdateColumn("updated_at", time.Now().Add(-by)).Error; err != nil {
			t.Fatal(err)
		}
	}

	t.Run("one message", func(t *testing.T) {
		testID := uuid.New()
		expect(t, testID, model.TestStatusPending)
		deferTest(t, testID)
		expect(t, testID, model.TestStatusDeferred)
		analysis := start(t, testID)
		expect(t, testID, model.TestStatusReceived)
		fail(t, analysis)
		expect(t, testID, model.TestStatusFailed)
		start(t, testID)
		expect(t, testID, model.TestStatusReceived)
		if _, err := store.CreateReport(testID, []byte("raw"), []byte(`{}`), nil); err != nil {
			t.Fatal(err)
		}
		expect(t, testID, model.TestStatusAnalyzed)
	})

	t.Run("several messages", func(t *testing.T) {
		testID := uuid.New()
		first, second := start(t, testID), start(t, testID)
		deferTest(t, testID)
		expect(t, testID, model.TestStatusReceived)
		fail(t, second)
		expect(t, testID, model.TestStatusReceived)
		fail(t, first)
		expect(t, testID, model.TestStatusFailed)
	})

	t.Run("a failure once the report is there", func(t *testing.T) {
		testID := uuid.New()
		start(t, testID)
		second := start(t, testID)
		if _, err := store.CreateReport(testID, []byte("raw"), []byte(`{}`), nil); err != nil {
			t.Fatal(err)
		}
		fail(t, second)
		expect(t, testID, model.TestStatusAnalyzed)

		var left int64
		if err := store.(*DBStorage).db.Model(&TestProgress{}).Where("test_id = ?", testID).Count(&left).Error; err != nil || left != 0 {
			t.Errorf("%d progress left by the report (%v), want none", left, err)
		}
	})

	t.Run("an analysis a restart cut short", func(t *testing.T) {
		testID := uuid.New()
		start(t, testID)
		age(t, testID, analysisTimeout+time.Minute)
		expect(t, testID, model.TestStatusPending)
		deferTest(t, testID)
		expect(t, testID, model.TestStatusDeferred)
	})

	t.Run("deletion of the old ones", func(t *testing.T) {
		old, recent := uuid.New(), uuid.New()
		deferTest(t, old)
		age(t, old, 2*time.Hour)
		deferTest(t, recent)
		if n, err := store.DeleteOldTestProgress(time.Now().Add(-time.Hour)); err != nil || n != 1 {
			t.Errorf("DeleteOldTestProgress() = %d, %v, want one deleted", n, err)
		}
		expect(t, old, model.TestStatusPending)
		expect(t, recent, model.TestStatusDeferred)
	})
}

func TestGetReportJSON(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	testID := uuid.New()
	const report = `{"score":85,"grade":"B"}`
	if _, err := store.CreateReport(testID, []byte("raw"), []byte(report), nil); err != nil {
		t.Fatal(err)
	}

	got, err := store.GetReportJSON(testID)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != report {
		t.Errorf("got %q, want %q", got, report)
	}

	if _, err := store.GetReportJSON(uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown test: got error %v, want ErrNotFound", err)
	}
}

func TestAttachedReportsExpireWithTheirParent(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("NewStorage() error = %v", err)
	}
	defer store.Close()

	parentID, childID, grandchildID := uuid.New(), uuid.New(), uuid.New()
	received := time.Now().Add(-29 * 24 * time.Hour)
	if _, err := CreateReportFromBackup(store, &Report{TestID: parentID, RawEmail: []byte("parent"), ReportJSON: []byte(`{}`), CreatedAt: received}); err != nil {
		t.Fatal(err)
	}
	// Both analyzed on request, today
	if _, err := store.CreateReport(childID, []byte("child"), []byte(`{}`), &parentID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateReport(grandchildID, []byte("grandchild"), []byte(`{}`), &childID); err != nil {
		t.Fatal(err)
	}
	// Its parent is not stored: it is dated from now
	aloneID, unknownID := uuid.New(), uuid.New()
	if _, err := store.CreateReport(aloneID, []byte("alone"), []byte(`{}`), &unknownID); err != nil {
		t.Fatal(err)
	}

	deleted, err := store.DeleteOldReports(received.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Errorf("Deleted %d reports, expected the parent and both attached ones", deleted)
	}
	if exists, err := store.ReportExists(aloneID); err != nil || !exists {
		t.Errorf("Recent report: exists = %v, error %v, expected it to be kept", exists, err)
	}
}

func TestListReportSummariesLeavesOutAttachedReports(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("NewStorage() error = %v", err)
	}
	defer store.Close()

	parentID := uuid.New()
	if _, err := store.CreateReport(uuid.New(), []byte("child"), []byte(`{"score":70,"grade":"C","source":"uploaded"}`), &parentID); err != nil {
		t.Fatalf("CreateReport(child) error = %v", err)
	}
	if _, err := store.CreateReport(parentID, []byte("parent"), []byte(`{"score":90,"grade":"A","source":"received"}`), nil); err != nil {
		t.Fatalf("CreateReport(parent) error = %v", err)
	}

	summaries, total, err := store.ListReportSummaries(0, 10)
	if err != nil {
		t.Fatalf("ListReportSummaries() error = %v", err)
	}
	if total != 1 || len(summaries) != 1 {
		t.Fatalf("Listed %d of %d reports, expected only the parent", len(summaries), total)
	}
	if summaries[0].Grade == nil || *summaries[0].Grade != "A" {
		t.Errorf("Listed grade %v, expected the parent's", summaries[0].Grade)
	}
}

// TestLastReportDate checks that neither the reports of the other source nor
// those of attached messages hide the last one.
func TestLastReportDate(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := store.LastReportDate(model.TestSummarySourceReceived); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty database: got error %v, want ErrNotFound", err)
	}

	create := func(source string, parentID *uuid.UUID) time.Time {
		t.Helper()
		time.Sleep(time.Millisecond) // for the dates to differ
		report, err := store.CreateReport(uuid.New(), []byte("raw"), []byte(`{"source":"`+source+`"}`), parentID)
		if err != nil {
			t.Fatal(err)
		}
		return report.CreatedAt
	}
	create("received", nil)
	received := create("received", nil)
	uploaded := create("uploaded", nil)
	orphan := uuid.New()
	create("received", &orphan)
	create("uploaded", &orphan)

	for source, want := range map[model.TestSummarySource]time.Time{
		model.TestSummarySourceReceived: received,
		model.TestSummarySourceUploaded: uploaded,
	} {
		if got, err := store.LastReportDate(source); err != nil || !got.Equal(want) {
			t.Errorf("last %s report at %v, error %v, want %v", source, got, err, want)
		}
	}
}

// parentJSON is the report of a message attaching the messages aa and bb.
const parentJSON = `{"attachment_analysis":{"has_attachments":true,"attachments":[` +
	`{"sha256":"aa","size":1,"attached_report_missing":"pending"},` +
	`{"sha256":"bb","size":1,"attached_report_missing":"pending"}]}}`

func attachedEmail() *model.AttachedEmail {
	return &model.AttachedEmail{TestID: uuid.New(), RawEmail: []byte("raw"), Report: &model.Report{Score: utils.PtrTo(70)}}
}

func storedReport(t *testing.T, store Storage, id uuid.UUID) *model.Report {
	t.Helper()
	reportJSON, err := store.GetReportJSON(id)
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		t.Fatal(err)
	}
	return &report
}

func TestLinkAttached(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	parentID := uuid.New()
	if _, err := store.CreateReport(parentID, []byte("raw"), []byte(parentJSON), nil); err != nil {
		t.Fatal(err)
	}

	// Both links, and a reanalysis started before them, at the same time
	var wg sync.WaitGroup
	for _, sum := range []string{"aa", "bb"} {
		wg.Go(func() {
			if _, err := store.LinkAttached(parentID, sum, attachedEmail()); err != nil {
				t.Errorf("LinkAttached(%s) error = %v", sum, err)
			}
		})
	}
	wg.Go(func() {
		if _, err := store.ReplaceReport(parentID, []byte(strings.Replace(parentJSON, "{", `{"score":12,`, 1))); err != nil {
			t.Errorf("ReplaceReport() error = %v", err)
		}
	})
	wg.Wait()

	parent := storedReport(t, store, parentID)
	first := parent.AttachedReportOf("aa")
	if first == nil || parent.AttachedReportOf("bb") == nil {
		t.Fatalf("Lost a link: %+v", *parent.AttachmentAnalysis.Attachments)
	}
	if parent.Score == nil || *parent.Score != 12 {
		t.Errorf("Lost the reanalysis: score %v", parent.Score)
	}

	second := attachedEmail()
	if link, err := store.LinkAttached(parentID, "aa", second); err != nil || link.Id != first.Id {
		t.Errorf("Second report linked: %v, error %v, expected the first one", link, err)
	}
	orphan := attachedEmail()
	if _, err := store.LinkAttached(parentID, "cc", orphan); !errors.Is(err, model.ErrNoSuchAttachedMessage) {
		t.Errorf("Unknown message: error = %v", err)
	}
	if _, err := store.LinkAttached(uuid.New(), "aa", orphan); !errors.Is(err, ErrNotFound) {
		t.Errorf("Unknown parent: error = %v", err)
	}
	for _, dropped := range []*model.AttachedEmail{second, orphan} {
		if exists, err := store.ReportExists(dropped.TestID); err != nil || exists {
			t.Errorf("A report that is not linked was stored (error %v)", err)
		}
	}
	if err := store.SetAttachedMissing(parentID, "aa", model.AttachedReportMissingError); err != nil {
		t.Fatal(err)
	}
	if storedReport(t, store, parentID).AttachedReportOf("aa") == nil {
		t.Error("A failure replaced the link")
	}
}

func TestAbandonPendingAttached(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	parentID := uuid.New()
	if _, err := store.CreateReport(parentID, []byte("raw"), []byte(parentJSON), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateReport(uuid.New(), []byte("raw"), []byte(`{"score":1}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LinkAttached(parentID, "aa", attachedEmail()); err != nil {
		t.Fatal(err)
	}

	for _, want := range []int{1, 0} {
		if n, err := store.AbandonPendingAttached(); err != nil || n != want {
			t.Errorf("AbandonPendingAttached() = %d, %v, expected %d", n, err, want)
		}
	}
	checks := *storedReport(t, store, parentID).AttachmentAnalysis.Attachments
	if checks[0].AttachedReport == nil {
		t.Error("Lost the link of the message already analyzed")
	}
	if m := checks[1].AttachedReportMissing; m == nil || *m != model.AttachedReportMissingNotRequested {
		t.Errorf("Pending message left as %v, expected not_requested", m)
	}
}

func TestReplaceReportRefreshesItsParent(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	parentID := uuid.New()
	if _, err := store.CreateReport(parentID, []byte("raw"), []byte(parentJSON), nil); err != nil {
		t.Fatal(err)
	}
	child, sibling := attachedEmail(), attachedEmail()
	for sum, attached := range map[string]*model.AttachedEmail{"aa": child, "bb": sibling} {
		if _, err := store.LinkAttached(parentID, sum, attached); err != nil {
			t.Fatal(err)
		}
	}

	reanalyzed := `{"score":95,"grade":"A","parent_id":"` + utils.UUIDToBase32(parentID) + `"}`
	if _, err := store.ReplaceReport(child.TestID, []byte(reanalyzed)); err != nil {
		t.Fatal(err)
	}
	parent := storedReport(t, store, parentID)
	link := parent.AttachedReportOf("aa")
	if link.Id != utils.UUIDToBase32(child.TestID) || link.Score == nil || *link.Score != 95 || link.Grade == nil || *link.Grade != "A" {
		t.Errorf("Parent links to %+v, expected the new score and grade", link)
	}
	if other := parent.AttachedReportOf("bb"); other.Score == nil || *other.Score != 70 {
		t.Errorf("Link to the other attached message changed: %+v", other)
	}

	// Whose parent is gone
	orphan := strings.Replace(reanalyzed, utils.UUIDToBase32(parentID), utils.UUIDToBase32(uuid.New()), 1)
	if _, err := store.ReplaceReport(child.TestID, []byte(orphan)); err != nil {
		t.Errorf("Without its parent: error = %v", err)
	}
	if score := storedReport(t, store, child.TestID).Score; score == nil || *score != 95 {
		t.Errorf("Without its parent: score %v, expected 95", score)
	}
}

// outdate makes a stored report one that no longer decodes, as after a change
// of schema.
func outdate(t *testing.T, store Storage, id uuid.UUID) {
	t.Helper()
	res := store.(*DBStorage).db.Model(&Report{}).Where("test_id = ?", id).UpdateColumn("report_json", []byte(`{"score":"outdated"}`))
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("Updated %d reports, error = %v", res.RowsAffected, res.Error)
	}
}

func TestAbandonPendingAttachedSkipsUnreadableReports(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// Readable ones on both sides, whatever the order they are listed in
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for _, id := range ids {
		if _, err := store.CreateReport(id, []byte("raw"), []byte(parentJSON), nil); err != nil {
			t.Fatal(err)
		}
	}
	outdate(t, store, ids[1])

	if n, err := store.AbandonPendingAttached(); n != 2 || !errors.Is(err, ErrUnreadableReport) {
		t.Errorf("AbandonPendingAttached() = %d, %v, expected 2 and the unreadable report", n, err)
	}
	for _, id := range []uuid.UUID{ids[0], ids[2]} {
		if pending := storedReport(t, store, id).PendingAttached(); len(pending) != 0 {
			t.Errorf("Report %s still has %v pending", id, pending)
		}
	}
}

func TestReplaceReportWithUnreadableParent(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	parentID := uuid.New()
	if _, err := store.CreateReport(parentID, []byte("raw"), []byte(parentJSON), nil); err != nil {
		t.Fatal(err)
	}
	child := attachedEmail()
	if _, err := store.LinkAttached(parentID, "aa", child); err != nil {
		t.Fatal(err)
	}
	outdate(t, store, parentID)

	reanalyzed := `{"score":95,"parent_id":"` + utils.UUIDToBase32(parentID) + `"}`
	if _, err := store.ReplaceReport(child.TestID, []byte(reanalyzed)); err != nil {
		t.Fatalf("ReplaceReport() error = %v", err)
	}
	if score := storedReport(t, store, child.TestID).Score; score == nil || *score != 95 {
		t.Errorf("Score %v, expected 95", score)
	}
}
