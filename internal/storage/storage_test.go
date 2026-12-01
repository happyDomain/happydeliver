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

package storage

import (
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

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
	if summaries[0].Grade != "A" {
		t.Errorf("Listed grade %q, expected the parent's", summaries[0].Grade)
	}
}
