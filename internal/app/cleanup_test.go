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

package app

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/storage"
)

// progressSpy records the cleanups asked to the storage.
type progressSpy struct {
	storage.Storage
	progressBefore time.Time
	reports        int
}

func (s *progressSpy) DeleteOldTestProgress(olderThan time.Time) (int64, error) {
	s.progressBefore = olderThan
	return s.Storage.DeleteOldTestProgress(olderThan)
}

func (s *progressSpy) DeleteOldReports(olderThan time.Time) (int64, error) {
	s.reports++
	return s.Storage.DeleteOldReports(olderThan)
}

func TestCleanupWithoutRetention(t *testing.T) {
	store, err := storage.NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	testID := uuid.New()
	if err := store.DeferTest(testID); err != nil {
		t.Fatal(err)
	}

	spy := &progressSpy{Storage: store}
	svc := NewCleanupService(spy, 0)
	svc.Start(t.Context())
	defer svc.Stop()

	if age := time.Since(spy.progressBefore); age < progressRetention || age > progressRetention+time.Minute {
		t.Errorf("progress older than %s deleted, want %s", age, progressRetention)
	}
	if spy.reports != 0 {
		t.Error("reports were deleted without a retention")
	}
	if status, err := store.TestStatus(testID); err != nil || status != model.TestStatusDeferred {
		t.Errorf("TestStatus() = %q, %v, want the recent one kept", status, err)
	}
}
