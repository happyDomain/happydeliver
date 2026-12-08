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

// Package quota counts what each client asks for over a fixed window, so that
// the requests reaching the instance by different ways (an upload over HTTP, a
// message over SMTP) can be held to one allowance.
package quota

import (
	"net/netip"
	"sync"
	"time"
)

// Limiter allows each key a number of events per period. A nil Limiter
// allows everything, which is what a limit of 0 builds.
//
// The window is fixed: it opens on a key's first event and the count starts
// over once it has run its period.
type Limiter struct {
	limit  uint
	period time.Duration
	now    func() time.Time

	mu        sync.Mutex
	windows   map[string]*window
	lastSweep time.Time
}

type window struct {
	start time.Time
	count uint
}

// New returns a limiter allowing limit events per period to each key, or nil
// when limit is 0.
func New(limit uint, period time.Duration) *Limiter {
	if limit == 0 {
		return nil
	}

	return &Limiter{
		limit:   limit,
		period:  period,
		now:     time.Now,
		windows: make(map[string]*window),
	}
}

// Allow records one event for key and reports whether it is within the
// allowance. When it is not, the event is not counted and retryAfter says when
// the window of key ends.
func (l *Limiter) Allow(key string) (ok bool, retryAfter time.Duration) {
	_, ok, retryAfter = l.Reserve(key)
	return ok, retryAfter
}

// Reserve is Allow for an event that may still fall through: on ok, cancel
// takes the event back from the window it was counted in, if that window still
// counts. cancel is never nil and may be called more than once.
func (l *Limiter) Reserve(key string) (cancel func(), ok bool, retryAfter time.Duration) {
	if l == nil {
		return func() {}, true, 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweep(now)

	w, found := l.windows[key]
	if !found || now.Sub(w.start) >= l.period {
		w = &window{start: now}
		l.windows[key] = w
	}

	if w.count >= l.limit {
		return func() {}, false, w.start.Add(l.period).Sub(now)
	}

	w.count++

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()

			if l.windows[key] == w && w.count > 0 {
				w.count--
			}
		})
	}, true, 0
}

// IPKey returns what the events of the client at ip are counted under. An
// IPv6 client is counted under its /64: a subscriber is commonly handed a whole
// /64, and would otherwise get one allowance per address it picks from it.
func IPKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}

	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}

	return netip.PrefixFrom(addr, 64).Masked().String()
}

// sweep forgets the windows that have run their period, at most once a
// period, so that the map does not grow with every client ever seen.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.period {
		return
	}
	l.lastSweep = now

	for key, w := range l.windows {
		if now.Sub(w.start) >= l.period {
			delete(l.windows, key)
		}
	}
}
