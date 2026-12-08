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

package quota

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := New(2, time.Minute)
	limiter.now = func() time.Time { return clock }

	for i := range 2 {
		if ok, _ := limiter.Allow("192.0.2.1"); !ok {
			t.Fatalf("event %d refused, want allowed", i+1)
		}
	}

	clock = clock.Add(20 * time.Second)
	ok, retryAfter := limiter.Allow("192.0.2.1")
	if ok {
		t.Error("third event allowed, want refused")
	}
	if retryAfter != 40*time.Second {
		t.Errorf("retryAfter = %v, want 40s", retryAfter)
	}

	if ok, _ := limiter.Allow("198.51.100.1"); !ok {
		t.Error("another key was refused")
	}

	clock = clock.Add(40 * time.Second)
	if ok, _ := limiter.Allow("192.0.2.1"); !ok {
		t.Error("event refused once the window ended, want allowed")
	}

	// The window of 198.51.100.1 has run its period too: the sweep forgets it.
	clock = clock.Add(time.Minute)
	limiter.Allow("192.0.2.1")
	if _, found := limiter.windows["198.51.100.1"]; found {
		t.Error("an expired window was kept")
	}
}

func TestNilLimiter(t *testing.T) {
	limiter := New(0, time.Minute)
	if limiter != nil {
		t.Fatal("New(0) is not nil")
	}
	for range 100 {
		if ok, _ := limiter.Allow("192.0.2.1"); !ok {
			t.Fatal("a nil limiter refused an event")
		}
	}
}

func TestReserveCancel(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := New(1, time.Minute)
	limiter.now = func() time.Time { return clock }

	cancel, ok, _ := limiter.Reserve("192.0.2.1")
	if !ok {
		t.Fatal("first event refused")
	}
	if ok, _ := limiter.Allow("192.0.2.1"); ok {
		t.Fatal("second event allowed, want refused")
	}

	// Taken back, the event leaves room for another, and only one: a second
	// call gives nothing more.
	cancel()
	cancel()
	if ok, _ := limiter.Allow("192.0.2.1"); !ok {
		t.Fatal("event refused after the reservation was cancelled")
	}
	if ok, _ := limiter.Allow("192.0.2.1"); ok {
		t.Fatal("cancelling twice gave back two events")
	}

	// A reservation cancelled once its window is over does not take an event
	// from the window that replaced it.
	stale, ok, _ := limiter.Reserve("198.51.100.1")
	if !ok {
		t.Fatal("first event of another key refused")
	}
	clock = clock.Add(time.Minute)
	if ok, _ := limiter.Allow("198.51.100.1"); !ok {
		t.Fatal("event refused in a new window")
	}
	stale()
	if ok, _ := limiter.Allow("198.51.100.1"); ok {
		t.Fatal("a stale cancel gave back an event of the new window")
	}
}

func TestNilLimiterReserve(t *testing.T) {
	var limiter *Limiter
	cancel, ok, _ := limiter.Reserve("192.0.2.1")
	if !ok || cancel == nil {
		t.Fatal("a nil limiter refused, or returned no cancel")
	}
	cancel()
}

func TestIPKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
		"":                     "",
	} {
		if got := IPKey(ip); got != want {
			t.Errorf("IPKey(%q) = %q, want %q", ip, got, want)
		}
	}
}
