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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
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

// MaxConcurrentProbesPerAddress is what a server passes to NewGate to bound
// the requests in flight to one IP address, which more domains or an address
// literal would otherwise get around. It is looser than the bound of a domain
// since unrelated sites share CDN or hosting addresses.
const MaxConcurrentProbesPerAddress = 4

// Gate bounds the requests in flight of every prober sharing it: in total, per
// domain and per IP address. A nil Gate bounds nothing.
type Gate struct {
	slots     *semaphore.Weighted
	domains   *keyedLimiter
	addresses *keyedLimiter
}

func NewGate(total, perDomain, perAddress int64) *Gate {
	return &Gate{
		slots:     semaphore.NewWeighted(total),
		domains:   newKeyedLimiter(perDomain),
		addresses: newKeyedLimiter(perAddress),
	}
}

// resolver turns a host into the one address a request to it will connect to.
type resolver func(ctx context.Context, host string) (netip.Addr, error)

// gateError reports a request that got no slot, and never reached the network.
type gateError struct{ err error }

func (e gateError) Error() string { return e.err.Error() }
func (e gateError) Unwrap() error { return e.err }

// acquire waits for a slot of the domain of host, of the address it resolves
// to, then of the process. It returns that address, invalid for a nil Gate,
// and the function giving the slots back.
//
// In that order, a request queued behind a slow domain or server holds nothing
// the requests to other ones wait for, and slots always taken in the same
// order cannot deadlock. A failure to resolve is returned as is, being what
// the URL answered, rather than as a gateError.
func (g *Gate) acquire(ctx context.Context, host string, resolve resolver) (netip.Addr, func(), error) {
	if g == nil {
		return netip.Addr{}, func() {}, nil
	}

	releaseDomain, err := g.domains.acquire(ctx, domainKey(host))
	if err != nil {
		return netip.Addr{}, nil, gateError{err}
	}

	addr, err := resolve(ctx, host)
	if err != nil {
		releaseDomain()
		return netip.Addr{}, nil, err
	}

	releaseAddress, err := g.addresses.acquire(ctx, addr.String())
	if err != nil {
		releaseDomain()
		return netip.Addr{}, nil, gateError{err}
	}

	if err := g.slots.Acquire(ctx, 1); err != nil {
		releaseAddress()
		releaseDomain()
		return netip.Addr{}, nil, gateError{err}
	}

	return addr, func() {
		g.slots.Release(1)
		releaseAddress()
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
//
// A request holds its slots until its response body is closed. The wait is
// bounded by the request context alone, so that queueing is not taken from the
// network timeouts. The dial is pinned to the address the request was counted
// against, so that it cannot land elsewhere.
type gatedTransport struct {
	next    http.RoundTripper
	gate    *Gate
	resolve resolver
}

func (t *gatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	addr, release, err := t.gate.acquire(req.Context(), req.URL.Hostname(), t.resolve)
	var waited gateError
	if errors.As(err, &waited) {
		return nil, fmt.Errorf("%w: %w", ErrBusy, waited.err)
	} else if err != nil {
		return nil, err
	}

	if addr.IsValid() {
		req = req.WithContext(withPinnedAddress(req.Context(), req.URL.Hostname(), addr))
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

// keyedLimiter hands out a bounded number of slots per key. A key is forgotten
// once nobody holds or awaits its slots, so the map does not grow forever.
type keyedLimiter struct {
	limit int64

	mu   sync.Mutex
	keys map[string]*keySlot
}

type keySlot struct {
	slots *semaphore.Weighted
	users int
}

func newKeyedLimiter(limit int64) *keyedLimiter {
	return &keyedLimiter{limit: limit, keys: make(map[string]*keySlot)}
}

// acquire waits for a slot of key, or for ctx to end. On success the returned
// function gives the slot back.
func (l *keyedLimiter) acquire(ctx context.Context, key string) (func(), error) {
	l.mu.Lock()
	slot, ok := l.keys[key]
	if !ok {
		slot = &keySlot{slots: semaphore.NewWeighted(l.limit)}
		l.keys[key] = slot
	}
	slot.users++
	l.mu.Unlock()

	leave := func() {
		l.mu.Lock()
		slot.users--
		if slot.users == 0 {
			delete(l.keys, key)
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
