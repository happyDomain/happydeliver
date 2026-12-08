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
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// loopbackNames has every name resolve to the loopback address, where the
// test servers listen, as a set of domains an attacker registered for one
// target would.
func loopbackNames(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// TestProbeBoundsTheRequestsToOneAddress: URLs naming as many domains as they
// like, all resolving to one server, get no more requests to it at once than
// the bound of an address, though each domain is within its own.
func TestProbeBoundsTheRequestsToOneAddress(t *testing.T) {
	var mu sync.Mutex
	var current, peak int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		current++
		peak = max(peak, current)
		mu.Unlock()

		time.Sleep(50 * time.Millisecond)

		mu.Lock()
		current--
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober, _ := gatedProber(5 * time.Second)
	prober.lookup = loopbackNames
	port := server.Listener.Addr().(*net.TCPAddr).Port

	// Enough distinct domains for each to stay within its bound, the probes
	// of one message running more at once than the bound of an address.
	var requests []Request
	for i := range 12 {
		requests = append(requests, Request{URL: fmt.Sprintf("http://site%d.example:%d/", i, port)})
	}

	for url, answer := range prober.Probe(context.Background(), requests) {
		if answer.Status != http.StatusOK {
			t.Errorf("%s: Status = %d, want 200 (err: %v)", url, answer.Status, answer.Err)
		}
	}

	if peak > MaxConcurrentProbesPerAddress {
		t.Errorf("%d requests reached the server at once, want at most %d", peak, MaxConcurrentProbesPerAddress)
	}
}

// TestProbeWaitsForItsAddress: a request whose address has no slot left waits
// without connecting, and gives up once the budget of its analysis runs out,
// whatever name it reaches that address by.
func TestProbeWaitsForItsAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the server was reached while its address had no slot left")
	}))
	defer server.Close()

	prober, gate := gatedProber(2 * time.Second)
	prober.lookup = loopbackNames

	for range MaxConcurrentProbesPerAddress {
		release, err := gate.addresses.acquire(context.Background(), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	url := fmt.Sprintf("http://another.example:%d/", server.Listener.Addr().(*net.TCPAddr).Port)
	if answer := prober.Probe(ctx, []Request{{URL: url}})[url]; !errors.Is(answer.Err, ErrBusy) {
		t.Errorf("Err = %v, want ErrBusy", answer.Err)
	}
}

// TestProbeConnectsWhereItWasCounted: the dial goes to the address the Gate
// resolved the host to, not to whatever the host resolves to when dialled.
// The names of the test resolve nowhere but through the prober, so reaching
// the server at all says the dial was pinned.
func TestProbeConnectsWhereItWasCounted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := net.SplitHostPort(r.Host); host != "pinned.example" {
			t.Errorf("Host = %q, want the name of the URL", r.Host)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober, _ := gatedProber(2 * time.Second)
	prober.lookup = loopbackNames

	url := fmt.Sprintf("http://pinned.example:%d/", server.Listener.Addr().(*net.TCPAddr).Port)
	if answer := probe(t, prober, url); answer.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200 (err: %v)", answer.Status, answer.Err)
	}
}

// TestProbeReportsAHostThatDoesNotResolve: a name resolving to nothing is what
// the URL answered, not a probe the instance had no room for.
func TestProbeReportsAHostThatDoesNotResolve(t *testing.T) {
	prober, _ := gatedProber(2 * time.Second)
	prober.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}

	answer := probe(t, prober, "http://nowhere.example/")

	var dnsErr *net.DNSError
	if !errors.As(answer.Err, &dnsErr) || NotAttempted(answer.Err) {
		t.Errorf("Err = %v, want the resolution error", answer.Err)
	}
}

// TestResolve checks which address a request is counted against and connects
// to.
func TestResolve(t *testing.T) {
	addrs := func(list ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			var parsed []netip.Addr
			for _, addr := range list {
				parsed = append(parsed, netip.MustParseAddr(addr))
			}
			return parsed, nil
		}
	}

	tests := []struct {
		name         string
		host         string
		lookup       func(context.Context, string) ([]netip.Addr, error)
		allowPrivate bool
		want         string
		wantErr      bool
	}{
		{name: "first public address", host: "example.com", lookup: addrs("10.0.0.1", "192.0.2.1", "198.51.100.1"), want: "192.0.2.1"},
		{name: "private allowed", host: "example.com", lookup: addrs("10.0.0.1", "192.0.2.1"), allowPrivate: true, want: "10.0.0.1"},
		{name: "no public address keeps the first, for the dial to refuse", host: "example.com", lookup: addrs("10.0.0.1", "127.0.0.1"), want: "10.0.0.1"},
		{name: "IPv4-mapped address is unmapped", host: "example.com", lookup: addrs("::ffff:192.0.2.1"), want: "192.0.2.1"},
		{name: "address literal is not looked up", host: "2001:db8::1", lookup: addrs(), want: "2001:db8::1"},
		{name: "no address at all", host: "example.com", lookup: addrs(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := New(time.Second)
			prober.AllowPrivateTargets = tt.allowPrivate
			prober.lookup = tt.lookup

			got, err := prober.resolve(context.Background(), tt.host)
			if tt.wantErr {
				var dnsErr *net.DNSError
				if !errors.As(err, &dnsErr) {
					t.Errorf("resolve(%q) = %v, %v, want a DNS error", tt.host, got, err)
				}
				return
			}
			if err != nil || got.String() != tt.want {
				t.Errorf("resolve(%q) = %v, %v, want %s", tt.host, got, err, tt.want)
			}
		})
	}
}

// TestProbeRefusesAPrivateAddressItWasPinnedTo: pinning the dial does not get
// around the refusal of private addresses, which the dial still makes.
func TestProbeRefusesAPrivateAddressItWasPinnedTo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a private address was reached")
	}))
	defer server.Close()

	prober, _ := gatedProber(2 * time.Second)
	prober.AllowPrivateTargets = false
	prober.lookup = loopbackNames

	url := fmt.Sprintf("http://inside.example:%d/", server.Listener.Addr().(*net.TCPAddr).Port)
	if answer := probe(t, prober, url); !errors.Is(answer.Err, ErrPrivateTarget) {
		t.Errorf("Err = %v, want ErrPrivateTarget", answer.Err)
	}
}
