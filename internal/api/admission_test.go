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

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/config"
)

func upload(t *testing.T, handler *APIHandler, ctx context.Context) *httptest.ResponseRecorder {
	t.Helper()

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = uploadRequest(t, "file", "message.eml", sampleEML).WithContext(ctx)
	handler.UploadEml(c)
	return rec
}

// TestUploadEmlTurnsAwayWhenBusy checks that an upload finding no free slot
// is answered 503 without running, and that the slot comes back once an
// analysis ends.
func TestUploadEmlTurnsAwayWhenBusy(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MaxConcurrentAnalyses = 1
	handler, _, analyzer := newTestHandler(t, cfg)

	// The one slot is taken by an analysis still running.
	if err := handler.admission.slots.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}

	// A client that gave up stops the wait at once, which spares the test the
	// whole queueing delay.
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	rec := upload(t, handler, gone)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Expected a Retry-After header")
	}
	if analyzer.lastRaw != nil {
		t.Error("The analysis ran although no slot was free")
	}

	// Once the running analysis ends, the next upload goes through.
	handler.admission.slots.Release(1)

	rec = upload(t, handler, context.Background())
	if rec.Code != http.StatusCreated {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}

	// And the slot was given back.
	if !handler.admission.slots.TryAcquire(1) {
		t.Error("The slot was not given back once the analysis ended")
	}
}
