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

package attached

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
)

type fakeAnalyzer func(sha256 string) (*model.AttachedEmail, error)

func (f fakeAnalyzer) AnalyzeAttached(_ []byte, _ uuid.UUID, sha256 string) (*model.AttachedEmail, error) {
	return f(sha256)
}

func analyzed() *model.AttachedEmail {
	return &model.AttachedEmail{TestID: uuid.New(), RawEmail: []byte("attached"), Report: &model.Report{Score: utils.PtrTo(70)}}
}

func newStore(t *testing.T) storage.Storage {
	t.Helper()
	store, err := storage.NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// parentReport returns a report on a message attaching those of sums.
func parentReport(sums ...string) *model.Report {
	checks := []model.AttachmentCheck{{Sha256: "file"}}
	for _, sum := range sums {
		checks = append(checks, model.AttachmentCheck{Sha256: sum, AttachedReportMissing: utils.PtrTo(model.AttachedReportMissingNotRequested)})
	}
	return &model.Report{AttachmentAnalysis: &model.AttachmentAnalysis{HasAttachments: true, Attachments: &checks}}
}

// submit plans, stores and submits report as the API and the receiver do.
func submit(t *testing.T, q *Queue, store storage.Storage, ip string, report *model.Report) uuid.UUID {
	t.Helper()
	q.Plan(report)
	reportJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := store.CreateReport(id, []byte("parent"), reportJSON, nil); err != nil {
		t.Fatal(err)
	}
	q.Submit(id, ip, report)
	return id
}

// outcomes returns what the stored report says of each attached message:
// "linked", or why it has no report.
func outcomes(t *testing.T, store storage.Storage, id uuid.UUID) map[string]string {
	t.Helper()
	reportJSON, err := store.GetReportJSON(id)
	if err != nil {
		t.Fatal(err)
	}
	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, check := range *report.AttachmentAnalysis.Attachments {
		if check.AttachedReport != nil {
			got[check.Sha256] = "linked"
		} else if check.AttachedReportMissing != nil {
			got[check.Sha256] = string(*check.AttachedReportMissing)
		}
	}
	return got
}

func expect(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("Got outcomes %v, expected %v", got, want)
	}
	for sum := range want {
		if got[sum] != want[sum] {
			t.Fatalf("Got outcomes %v, expected %v", got, want)
		}
	}
}

func TestQueue(t *testing.T) {
	store := newStore(t)
	proceed := make(chan struct{})
	q := NewQueue(store, fakeAnalyzer(func(sum string) (*model.AttachedEmail, error) {
		<-proceed
		switch sum {
		case "fails":
			return nil, errors.New("boom")
		case "panics":
			panic("boom")
		}
		return analyzed(), nil
	}), 4, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q.Start(ctx)

	// "twice" is attached twice, and analyzed once
	id := submit(t, q, store, "", parentReport("twice", "fails", "twice", "panics", "ok", "over"))
	expect(t, outcomes(t, store, id), map[string]string{
		"twice": "pending", "fails": "pending", "panics": "pending", "ok": "pending", "over": "limit",
	})

	close(proceed)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		got := outcomes(t, store, id)
		if got["twice"] != "pending" && got["fails"] != "pending" && got["panics"] != "pending" && got["ok"] != "pending" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Still pending: %v", got)
		}
	}
	expect(t, outcomes(t, store, id), map[string]string{
		"twice": "linked", "fails": "error", "panics": "error", "ok": "linked", "over": "limit",
	})
}

func TestQueueAllowance(t *testing.T) {
	store := newStore(t)
	limiter := quota.New(3, time.Minute)
	limiter.Allow(quota.IPKey("192.0.2.1")) // the message itself
	q := NewQueue(store, nil, 5, limiter)

	id := submit(t, q, store, "192.0.2.1", parentReport("a", "b", "c"))
	expect(t, outcomes(t, store, id), map[string]string{"a": "pending", "b": "pending", "c": "not_requested"})

	id = submit(t, q, store, "", parentReport("a", "b", "c", "d"))
	expect(t, outcomes(t, store, id), map[string]string{"a": "pending", "b": "pending", "c": "pending", "d": "pending"})
}

func TestQueueFull(t *testing.T) {
	store := newStore(t)
	limiter := quota.New(2, time.Minute)
	q := NewQueue(store, nil, 5, limiter)
	q.jobs = make(chan job, 1)

	id := submit(t, q, store, "192.0.2.1", parentReport("a", "b"))
	expect(t, outcomes(t, store, id), map[string]string{"a": "pending", "b": "not_requested"})
	if ok, _ := limiter.Allow(quota.IPKey("192.0.2.1")); !ok {
		t.Error("The message that found no room was still counted")
	}
}

func TestQueueDisabled(t *testing.T) {
	store := newStore(t)
	for name, q := range map[string]*Queue{"nil": nil, "none automatically": NewQueue(store, nil, 0, nil)} {
		id := submit(t, q, store, "", parentReport("a"))
		if got := outcomes(t, store, id); got["a"] != "not_requested" {
			t.Errorf("%s: got %v, expected not_requested", name, got)
		}
	}
}
