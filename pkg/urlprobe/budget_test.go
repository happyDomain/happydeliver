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

package urlprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestProbeSpendsAtMostMaxRequests: however many URLs a message names, it has
// no more than DefaultMaxRequests sent, and the URLs left over are said to be
// unattempted rather than unreachable.
func TestProbeSpendsAtMostMaxRequests(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	var requests []Request
	for i := range DefaultMaxRequests + 30 {
		requests = append(requests, Request{URL: fmt.Sprintf("%s/%d", server.URL, i)})
	}

	answers := prober.Probe(context.Background(), requests)

	if got := hits.Load(); got != DefaultMaxRequests {
		t.Errorf("the server was hit %d times, want %d", got, DefaultMaxRequests)
	}

	exhausted := 0
	for url, answer := range answers {
		switch {
		case answer.Err == nil && answer.Status == http.StatusOK:
		case NotAttempted(answer.Err):
			exhausted++
		default:
			t.Errorf("%s answered %d, %v, want 200 or an unattempted probe", url, answer.Status, answer.Err)
		}
	}
	if exhausted != 30 {
		t.Errorf("%d URL(s) were left unattempted, want 30", exhausted)
	}
}

// TestProbeBudgetCountsEveryHop: a redirection is a request like any other, so
// a chain spends one request per hop, and one cut short by the budget is
// unattempted rather than broken.
func TestProbeBudgetCountsEveryHop(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/end" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/end", http.StatusFound)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.MaxRequests = 3

	// Each URL takes two requests: whichever order the probes run in, one
	// chain completes and the other is cut short.
	answers := prober.Probe(context.Background(), []Request{{URL: server.URL + "/a"}, {URL: server.URL + "/b"}})

	if got := hits.Load(); got != 3 {
		t.Errorf("the server was hit %d times, want 3", got)
	}

	done, cut := 0, 0
	for _, answer := range answers {
		switch {
		case answer.Err == nil && answer.Status == http.StatusOK:
			done++
		case NotAttempted(answer.Err):
			cut++
		default:
			t.Errorf("a probe answered %d, %v, want 200 or an unattempted probe", answer.Status, answer.Err)
		}
	}
	if done != 1 || cut != 1 {
		t.Errorf("%d probe(s) completed and %d cut short, want one of each", done, cut)
	}
}

// TestProbeBudgetLeavesARefusedHEADUnchecked: when the budget runs out before
// the GET a refused HEAD falls back to, the refusal says nothing about the
// page, and must not be reported as its answer.
func TestProbeBudgetLeavesARefusedHEADUnchecked(t *testing.T) {
	server, methods := methodsServer(t, func(r *http.Request) int {
		if r.Method == http.MethodHead {
			return http.StatusMethodNotAllowed
		}
		return http.StatusOK
	})

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.MaxRequests = 1

	answer := probe(t, prober, server.URL)

	if !NotAttempted(answer.Err) {
		t.Errorf("the probe answered %d, %v, want an unattempted probe", answer.Status, answer.Err)
	}
	if len(*methods) != 1 {
		t.Errorf("the server was asked %v, want the HEAD alone", *methods)
	}
}

// TestProbeBudgetIsPerCall: each message gets a budget of its own, so one that
// spent its own leaves the next one whole.
func TestProbeBudgetIsPerCall(t *testing.T) {
	server, _ := methodsServer(t, func(*http.Request) int { return http.StatusOK })

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.MaxRequests = 1

	for i := range 2 {
		if answer := probe(t, prober, server.URL); answer.Err != nil || answer.Status != http.StatusOK {
			t.Errorf("call %d answered %d, %v, want 200", i, answer.Status, answer.Err)
		}
	}
}

// TestProbeWithoutRequestBudget: a MaxRequests of 0 lifts the budget, the
// other bounds still holding.
func TestProbeWithoutRequestBudget(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.MaxRequests = 0

	var requests []Request
	for i := range DefaultMaxRequests + 30 {
		requests = append(requests, Request{URL: fmt.Sprintf("%s/%d", server.URL, i)})
	}

	for url, answer := range prober.Probe(context.Background(), requests) {
		if answer.Err != nil || answer.Status != http.StatusOK {
			t.Errorf("%s answered %d, %v, want 200", url, answer.Status, answer.Err)
		}
	}
	if got := hits.Load(); got != DefaultMaxRequests+30 {
		t.Errorf("the server was hit %d times, want %d", got, DefaultMaxRequests+30)
	}
}
