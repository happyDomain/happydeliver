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
	"io"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/semaphore"
)

// MaxConcurrentProbesPerDomain is what a server passes to NewGate to bound the
// requests in flight to one registrable domain.
//
// It bounds concurrency rather than count: a mailing whose every link goes
// through its ESP's click tracker is legitimate, and must still be checked in
// full.
const MaxConcurrentProbesPerDomain = 2

// Gate holds the probes of a whole process to its bounds: total requests in
// flight, and requests in flight to any one domain. The probers of every
// analyzer the process builds must share one Gate for the bounds to hold
// however many analyzers there are. A nil Gate bounds nothing, which suits a
// process analysing a single message.
type Gate struct {
	slots   *semaphore.Weighted
	domains *domainLimiter
}

// NewGate returns a Gate letting total requests be in flight at once, no more
// than perDomain of them to the same registrable domain.
func NewGate(total, perDomain int64) *Gate {
	return &Gate{
		slots:   semaphore.NewWeighted(total),
		domains: newDomainLimiter(perDomain),
	}
}

// acquire waits for a slot of the domain of host, then for a slot of the
// process, or for ctx to end. On success the returned function gives both
// back.
//
// In that order, a request queued behind a slow domain holds nothing the
// requests to other domains are waiting for. Each request holds at most one
// slot of each kind, always taken in the same order, so no two of them can
// wait on each other.
func (g *Gate) acquire(ctx context.Context, host string) (func(), error) {
	if g == nil {
		return func() {}, nil
	}

	releaseDomain, err := g.domains.acquire(ctx, domainKey(host))
	if err != nil {
		return nil, err
	}

	if err := g.slots.Acquire(ctx, 1); err != nil {
		releaseDomain()
		return nil, err
	}

	return func() {
		g.slots.Release(1)
		releaseDomain()
	}, nil
}

// gatedTransport is the one place the bounds of the Gate are enforced. Every
// request a prober sends goes through its RoundTrip, each hop of a
// redirection chain included, so every hop is counted against the domain it
// reaches, not the one the message named.
//
// A request holds its slots for as long as it occupies a connection: from
// before it is sent until its response body is closed. The client closes the
// body of each hop before following a redirection, so a chain never holds
// more than one slot at a time, and probeOnce closes the last one.
//
// The wait is bounded by the context of the request, which carries the budget
// of the analysis alone: the timeouts of the network are left to the
// transport, so that time spent queueing is not taken from the request.
type gatedTransport struct {
	next http.RoundTripper
	gate *Gate
}

func (t *gatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	release, err := t.gate.acquire(req.Context(), req.URL.Hostname())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBusy, err)
	}

	resp, err := t.next.RoundTrip(req)
	if err != nil {
		release()
		return nil, err
	}

	resp.Body = &releasingBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}

// releasingBody gives the slots of a request back once its body is closed.
type releasingBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (b *releasingBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// domainLimiter hands out a bounded number of slots per domain. A domain
// holds an entry only while someone holds or awaits one of its slots, so the
// map does not grow with every domain ever probed.
type domainLimiter struct {
	limit int64

	mu      sync.Mutex
	domains map[string]*domainSlot
}

type domainSlot struct {
	slots *semaphore.Weighted
	users int
}

func newDomainLimiter(limit int64) *domainLimiter {
	return &domainLimiter{limit: limit, domains: make(map[string]*domainSlot)}
}

// acquire waits for a slot of domain, or for ctx to end. On success the
// returned function gives the slot back.
func (l *domainLimiter) acquire(ctx context.Context, domain string) (func(), error) {
	l.mu.Lock()
	slot, ok := l.domains[domain]
	if !ok {
		slot = &domainSlot{slots: semaphore.NewWeighted(l.limit)}
		l.domains[domain] = slot
	}
	slot.users++
	l.mu.Unlock()

	leave := func() {
		l.mu.Lock()
		slot.users--
		if slot.users == 0 {
			delete(l.domains, domain)
		}
		l.mu.Unlock()
	}

	if err := slot.slots.Acquire(ctx, 1); err != nil {
		leave()
		return nil, err
	}

	return func() {
		slot.slots.Release(1)
		leave()
	}, nil
}

// domainKey is what the requests to a host are counted under: its
// registrable domain, so that a site cannot be reached through as many
// subdomains as an attacker cares to write. A host that has none, an address
// or a bare suffix, is counted on its own.
func domainKey(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return domain
	}

	return host
}
