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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/quota"
	"git.happydns.org/happyDeliver/internal/utils"
)

// newAdmissionTestHandler returns a handler running at most maxConcurrent
// analyses at once, and allowing each IP perIP analyses a minute.
func newAdmissionTestHandler(t *testing.T, maxConcurrent, perIP uint) (*APIHandler, *fakeStorage, *fakeAnalyzer) {
	t.Helper()

	handler, store, analyzer := newTestHandler(t, nil)
	handler.admission = newAnalysisAdmission(maxConcurrent, quota.New(perIP, time.Minute))
	return handler, store, analyzer
}

func upload(t *testing.T, handler *APIHandler, field, ip string, ctx context.Context) *httptest.ResponseRecorder {
	t.Helper()

	req := uploadRequest(t, field, "message.eml", sampleEML).WithContext(ctx)
	req.RemoteAddr = ip + ":12345"

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	handler.UploadEml(c)
	return rec
}

func reanalyze(handler *APIHandler, id uuid.UUID, ip string) *httptest.ResponseRecorder {
	base32ID := utils.UUIDToBase32(id)

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/report/%s/reanalyze", base32ID), nil)
	req.RemoteAddr = ip + ":12345"

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	handler.ReanalyzeReport(c, base32ID)
	return rec
}

// TestUploadEmlTurnsAwayWhenBusy checks that an upload finding no free slot
// is answered 503 without running, without costing the client any of its
// allowance, and that the slot comes back once an analysis ends.
func TestUploadEmlTurnsAwayWhenBusy(t *testing.T) {
	handler, _, analyzer := newAdmissionTestHandler(t, 1, 1)

	// The one slot is taken by an analysis still running.
	if err := handler.admission.slots.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}

	// A client that gave up stops the wait at once, which spares the test the
	// whole queueing delay.
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	rec := upload(t, handler, "file", "192.0.2.1", gone)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Expected a Retry-After header")
	}
	if analyzer.lastRaw != nil {
		t.Error("The analysis ran although no slot was free")
	}

	// Once the running analysis ends, the next upload goes through: the 503
	// did not spend the one analysis the client is allowed.
	handler.admission.slots.Release(1)

	rec = upload(t, handler, "file", "192.0.2.1", context.Background())
	if rec.Code != http.StatusCreated {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}

	// And the slot was given back.
	if !handler.admission.slots.TryAcquire(1) {
		t.Error("The slot was not given back once the analysis ended")
	}
}

// TestAnalysisAllowanceCountsStartedAnalysesOnly checks that uploads and
// reanalyses share one allowance per client IP, and that only the requests
// that start an analysis spend it.
func TestAnalysisAllowanceCountsStartedAnalysesOnly(t *testing.T) {
	handler, store, analyzer := newAdmissionTestHandler(t, 0, 2)

	stored := uuid.New()
	store.reports[stored] = []byte(`{"source":"uploaded"}`)
	store.rawEmails[stored] = []byte(sampleEML)

	// Requests failing before the analysis cost nothing.
	if rec := upload(t, handler, "not-file", "192.0.2.1", context.Background()); rec.Code != http.StatusBadRequest {
		t.Fatalf("Upload without file: Status = %d, expected 400", rec.Code)
	}
	if rec := reanalyze(handler, uuid.New(), "192.0.2.1"); rec.Code != http.StatusNotFound {
		t.Fatalf("Reanalysis of an unknown report: Status = %d, expected 404", rec.Code)
	}

	// The two analyses allowed, one of each kind.
	if rec := upload(t, handler, "file", "192.0.2.1", context.Background()); rec.Code != http.StatusCreated {
		t.Fatalf("First analysis: Status = %d, expected 201: %s", rec.Code, rec.Body.String())
	}
	if rec := reanalyze(handler, stored, "192.0.2.1"); rec.Code != http.StatusOK {
		t.Fatalf("Second analysis: Status = %d, expected 200: %s", rec.Code, rec.Body.String())
	}

	// The third is refused, before running.
	analyzer.lastRaw = nil
	rec := upload(t, handler, "file", "192.0.2.1", context.Background())
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("Third analysis: Status = %d, expected 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Expected a Retry-After header")
	}
	if analyzer.lastRaw != nil {
		t.Error("The analysis ran although the allowance was spent")
	}

	// Another client keeps its own allowance.
	if rec := reanalyze(handler, stored, "198.51.100.1"); rec.Code != http.StatusOK {
		t.Errorf("Analysis from another client: Status = %d, expected 200", rec.Code)
	}
}

// TestOverAllowanceIsRefusedWithoutQueueing checks that a client that spent
// its allowance is answered 429 at once, even when every slot is taken: it
// must not wait in the queue, ahead of the clients that may still analyse.
func TestOverAllowanceIsRefusedWithoutQueueing(t *testing.T) {
	handler, _, analyzer := newAdmissionTestHandler(t, 1, 1)

	if rec := upload(t, handler, "file", "192.0.2.1", context.Background()); rec.Code != http.StatusCreated {
		t.Fatalf("First analysis: Status = %d, expected 201: %s", rec.Code, rec.Body.String())
	}

	// The one slot is taken by an analysis still running.
	if err := handler.admission.slots.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	defer handler.admission.slots.Release(1)

	analyzer.lastRaw = nil
	start := time.Now()
	rec := upload(t, handler, "file", "192.0.2.1", context.Background())
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusTooManyRequests, rec.Body.String())
	}
	if waited := time.Since(start); waited > analysisQueueWait/2 {
		t.Errorf("The refusal took %s: the request queued for a slot", waited)
	}
	if analyzer.lastRaw != nil {
		t.Error("The analysis ran although the allowance was spent")
	}
}

// TestAnalysisAllowanceIsSharedByAnIPv6Subnet checks that the addresses of one
// /64 share one allowance, while another /64 keeps its own.
func TestAnalysisAllowanceIsSharedByAnIPv6Subnet(t *testing.T) {
	handler, _, _ := newAdmissionTestHandler(t, 0, 1)

	if rec := upload(t, handler, "file", "[2001:db8:1:2::1]", context.Background()); rec.Code != http.StatusCreated {
		t.Fatalf("First analysis: Status = %d, expected 201: %s", rec.Code, rec.Body.String())
	}
	if rec := upload(t, handler, "file", "[2001:db8:1:2::2]", context.Background()); rec.Code != http.StatusTooManyRequests {
		t.Errorf("Another address of the same /64: Status = %d, expected 429", rec.Code)
	}
	if rec := upload(t, handler, "file", "[2001:db8:1:3::1]", context.Background()); rec.Code != http.StatusCreated {
		t.Errorf("Another /64: Status = %d, expected 201: %s", rec.Code, rec.Body.String())
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	for _, tt := range []struct {
		wait time.Duration
		want int
	}{
		{-time.Second, 1},
		{0, 1},
		{400 * time.Millisecond, 1},
		{time.Second, 1},
		{1100 * time.Millisecond, 2},
		{59 * time.Second, 59},
	} {
		if got := retryAfterSeconds(tt.wait); got != tt.want {
			t.Errorf("retryAfterSeconds(%s) = %d, want %d", tt.wait, got, tt.want)
		}
	}
}

// TestDomainTestTakesASlot checks that a domain test finding no free slot is
// answered 503, and that it does not spend the allowance of the client IP.
func TestDomainTestTakesASlot(t *testing.T) {
	handler, _, _ := newAdmissionTestHandler(t, 1, 1)
	if err := handler.admission.slots.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}

	testDomain := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/domain", strings.NewReader(`{"domain":"example.com"}`)).WithContext(ctx)
		req.RemoteAddr = "192.0.2.1:12345"
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		handler.TestDomain(c)
		return rec
	}

	gone, cancel := context.WithCancel(context.Background())
	cancel()
	rec := testDomain(gone)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Expected a Retry-After header")
	}

	handler.admission.slots.Release(1)
	for range 3 {
		if rec := testDomain(context.Background()); rec.Code != http.StatusOK {
			t.Fatalf("Status = %d, expected %d: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
	}
	if !handler.admission.slots.TryAcquire(1) {
		t.Error("The slot was not given back once the analysis ended")
	}
	handler.admission.slots.Release(1)
	if rec := upload(t, handler, "file", "192.0.2.1", context.Background()); rec.Code != http.StatusCreated {
		t.Errorf("Upload after domain tests: Status = %d, expected %d", rec.Code, http.StatusCreated)
	}
}
