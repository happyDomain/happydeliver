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
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestGetReportSummary(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	testID := uuid.New()
	if _, err := store.CreateReport(testID, []byte("raw"), []byte(`{"score":85,"grade":"B","dns_results":{"from_domain":"example.com"}}`)); err != nil {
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

func TestGetReportJSON(t *testing.T) {
	store, err := NewStorage("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	testID := uuid.New()
	const report = `{"score":85,"grade":"B"}`
	if _, err := store.CreateReport(testID, []byte("raw"), []byte(report)); err != nil {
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
