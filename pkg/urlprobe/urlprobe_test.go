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

// probe fetches one URL and returns what came back.
func probe(t *testing.T, prober *Prober, url string) Answer {
	t.Helper()

	answers := prober.Probe(context.Background(), []Request{{URL: url}})
	answer, ok := answers[url]
	if !ok {
		t.Fatalf("nothing came back for %q", url)
	}

	return answer
}

// TestProbeable says which URLs are worth a request at all: it answers on the
// scheme, an address on the web being the only thing there is to fetch.
func TestProbeable(t *testing.T) {
	tests := map[string]bool{
		"https://example.com/page":  true,
		"http://example.com/page":   true,
		"mailto:sender@example.com": false,
		"tel:+33123456789":          false,
		"data:text/plain,hello":     false,
		"/relative/path":            false,
		"http://exa mple.com/":      false,
		"":                          false,
	}

	for rawURL, want := range tests {
		if got := Probeable(rawURL); got != want {
			t.Errorf("Probeable(%q) = %v, want %v", rawURL, got, want)
		}
	}
}

// TestProbeRefusesPrivateTargets is what this package exists for: the messages
// analysed are supplied by whoever asks for the analysis, so a URL naming an
// address inside the network happyDeliver runs in must not be fetched.
//
// The refusal sits on the dial, so it holds whatever the URL looked like.
func TestProbeRefusesPrivateTargets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	answer := probe(t, New(2*time.Second), server.URL)

	if answer.Status != 0 {
		t.Errorf("the loopback server answered %d, want the probe to have refused to dial it", answer.Status)
	}
	if !errors.Is(answer.Err, ErrPrivateTarget) {
		t.Errorf("the probe failed with %v, want it to name the refusal", answer.Err)
	}
}

// TestProbeAllowsPrivateTargetsWhenTold covers the seam the tests of the
// analysis rely on, without which none of them could serve a fixture.
func TestProbeAllowsPrivateTargetsWhenTold(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL)

	if answer.Err != nil {
		t.Fatalf("the probe failed: %v", answer.Err)
	}
	if answer.Status != http.StatusOK {
		t.Errorf("the server answered %d, want %d", answer.Status, http.StatusOK)
	}
}

// TestProbeRecordsWhereTheChainWent pins what a caller reads a redirection off:
// the hops in the order they were walked, and the URL the chain ended at.
func TestProbeRecordsWhereTheChainWent(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, server.URL+"/middle", http.StatusFound)
		case "/middle":
			http.Redirect(w, r, server.URL+"/end", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL+"/start")

	if answer.Status != http.StatusOK {
		t.Fatalf("the chain ended on %d, want %d", answer.Status, http.StatusOK)
	}
	if len(answer.RedirectChain) != 2 {
		t.Fatalf("the chain reads %v, want the two hops it walked", answer.RedirectChain)
	}
	if answer.FinalURL != server.URL+"/end" {
		t.Errorf("the chain ended at %q, want %q", answer.FinalURL, server.URL+"/end")
	}
}

// TestProbeStopsALoop: a destination sending the request back where it came
// from never ends, so the probe gives up and says why.
func TestProbeStopsALoop(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, server.URL+"/loop", http.StatusFound)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL+"/loop")

	if answer.Err == nil {
		t.Fatal("the probe followed a loop to its end, which it has none of")
	}
	if !RedirectExhausted(answer.Err) {
		t.Errorf("the probe failed with %v, want an exhausted chain", answer.Err)
	}
}

// TestProbeStopsAChainThatRunsTooLong: a chain that never loops but never
// ends either is given up on past MaxRedirects, and the hops walked are kept.
func TestProbeStopsAChainThatRunsTooLong(t *testing.T) {
	var server *httptest.Server
	hop := 0
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hop++
		http.Redirect(w, r, fmt.Sprintf("%s/hop/%d", server.URL, hop), http.StatusFound)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL+"/start")

	if !RedirectExhausted(answer.Err) {
		t.Fatalf("the probe failed with %v, want an exhausted chain", answer.Err)
	}
	if len(answer.RedirectChain) != MaxRedirects {
		t.Errorf("the chain reads %d hop(s), want the %d it walked before giving up", len(answer.RedirectChain), MaxRedirects)
	}
}

// methodsServer answers each request by what it was asked, and records the
// methods in the order they were tried.
func methodsServer(t *testing.T, answer func(r *http.Request) int) (*httptest.Server, *[]string) {
	t.Helper()

	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		w.WriteHeader(answer(r))
	}))
	t.Cleanup(server.Close)

	return server, &methods
}

// TestProbeFallsBackToGET: a server refusing the HEAD itself has not said
// anything about the page, so the question is asked again the way a browser
// would.
func TestProbeFallsBackToGET(t *testing.T) {
	for _, refusal := range []int{http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		t.Run(http.StatusText(refusal), func(t *testing.T) {
			server, methods := methodsServer(t, func(r *http.Request) int {
				if r.Method == http.MethodHead {
					return refusal
				}
				if r.Header.Get("Range") != "bytes=0-0" {
					t.Errorf("the GET asked for %q, want the first byte alone", r.Header.Get("Range"))
				}
				return http.StatusOK
			})

			prober := New(2 * time.Second)
			prober.AllowPrivateTargets = true
			prober.AllowAnyPort = true

			answer := probe(t, prober, server.URL)

			if answer.Status != http.StatusOK || answer.Method != http.MethodGet {
				t.Errorf("the probe answered %d by %s, want %d by GET", answer.Status, answer.Method, http.StatusOK)
			}
			if len(*methods) != 2 {
				t.Errorf("the server was asked %v, want a HEAD then a GET", *methods)
			}
		})
	}
}

// TestProbeAsksAgainWithoutTheRange: a server refusing the byte range has the
// document, and is asked for it whole.
func TestProbeAsksAgainWithoutTheRange(t *testing.T) {
	server, methods := methodsServer(t, func(r *http.Request) int {
		switch {
		case r.Method == http.MethodHead:
			return http.StatusMethodNotAllowed
		case r.Header.Get("Range") != "":
			return http.StatusRequestedRangeNotSatisfiable
		default:
			return http.StatusOK
		}
	})

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL)

	if answer.Status != http.StatusOK {
		t.Errorf("the probe answered %d, want %d once asked without the range", answer.Status, http.StatusOK)
	}
	if len(*methods) != 3 {
		t.Errorf("the server was asked %v, want a HEAD then two GETs", *methods)
	}
}

// TestProbeKeepsTheHEADWhenTold: a GET on an unsubscribe endpoint may
// unsubscribe the recipient for real, so the refusal of the HEAD is what is
// reported.
func TestProbeKeepsTheHEADWhenTold(t *testing.T) {
	server, methods := methodsServer(t, func(*http.Request) int { return http.StatusMethodNotAllowed })

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answers := prober.Probe(context.Background(), []Request{{URL: server.URL, Opts: Options{NoGETFallback: true}}})

	answer := answers[server.URL]
	if answer.Status != http.StatusMethodNotAllowed || answer.Method != http.MethodHead {
		t.Errorf("the probe answered %d by %s, want the HEAD's refusal", answer.Status, answer.Method)
	}
	if len(*methods) != 1 {
		t.Errorf("the server was asked %v, want the HEAD alone", *methods)
	}
}

// TestProbeKeepsTheHEADWhenTheGETFailsToo: a refusal is a better answer than
// a connection that dropped.
func TestProbeKeepsTheHEADWhenTheGETFailsToo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// Hang up on the GET without answering.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true

	answer := probe(t, prober, server.URL)

	if answer.Err != nil || answer.Status != http.StatusForbidden || answer.Method != http.MethodHead {
		t.Errorf("the probe answered %+v, want the HEAD's refusal", answer)
	}
}

// TestProbeOfAURLThatDoesNotParse: a URL naming no destination fails before
// anything is dialled.
func TestProbeOfAURLThatDoesNotParse(t *testing.T) {
	answer := probe(t, New(2*time.Second), "http://exa mple.com/")

	if answer.Err == nil || answer.Status != 0 {
		t.Errorf("the probe answered %+v, want a failure to build the request", answer)
	}
}

// TestUseTransport is the seam the analysis tests confine a probe through.
func TestUseTransport(t *testing.T) {
	prober := New(2 * time.Second)
	replaced := http.NewFileTransport(http.Dir(t.TempDir()))

	prober.UseTransport(replaced)

	// The replacement is still wrapped by the bounds of the process, which
	// have to hold whatever carries the requests.
	gated, ok := prober.client.Transport.(*gatedTransport)
	if !ok || gated.next != replaced {
		t.Error("the prober still dials through its own transport")
	}
}

// gatedProber returns a prober allowed to reach the test servers, held to a
// Gate of its own so that no test sees the slots another one holds.
func gatedProber(timeout time.Duration) (*Prober, *Gate) {
	gate := NewGate(MaxConcurrentProbes, MaxConcurrentProbesPerDomain, MaxConcurrentProbesPerAddress)

	prober := New(timeout)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.UseGate(gate)

	return prober, gate
}

// TestProbeWaitsForAGlobalSlot checks the bound shared by every analysis: a
// probe finding every slot taken waits for one, and gives up without
// connecting once the budget of its analysis runs out.
func TestProbeWaitsForAGlobalSlot(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober, gate := gatedProber(2 * time.Second)

	// Other analyses hold every slot.
	if err := gate.slots.Acquire(context.Background(), MaxConcurrentProbes); err != nil {
		t.Fatal(err)
	}
	release := func() { gate.slots.Release(MaxConcurrentProbes) }

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	answer := prober.Probe(ctx, []Request{{URL: server.URL}})[server.URL]
	release()

	if !errors.Is(answer.Err, ErrBusy) {
		t.Errorf("Err = %v, want ErrBusy", answer.Err)
	}
	if hits != 0 {
		t.Errorf("server was hit %d times, want none", hits)
	}

	// With the slots free again, the same URL is fetched.
	if answer := probe(t, prober, server.URL); answer.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200 (err: %v)", answer.Status, answer.Err)
	}
}

// TestProbeKeepsToTheStandardPorts checks the port restriction on the dial,
// where it also catches a redirection leading to another port.
func TestProbeKeepsToTheStandardPorts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a non-standard port was reached")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true

	if prober.PortAllowed(server.URL) {
		t.Errorf("PortAllowed(%q) = true, want false", server.URL)
	}
	for _, rawURL := range []string{"http://example.com/", "https://example.com/", "http://example.com:80/", "https://example.com:443/"} {
		if !prober.PortAllowed(rawURL) {
			t.Errorf("PortAllowed(%q) = false, want true", rawURL)
		}
	}

	answer := probe(t, prober, server.URL)
	if !errors.Is(answer.Err, ErrPortNotAllowed) {
		t.Errorf("Err = %v, want ErrPortNotAllowed", answer.Err)
	}
}

// TestDomainKey checks what the requests to a host are counted under.
func TestDomainKey(t *testing.T) {
	tests := map[string]string{
		"example.com":           "example.com",
		"www.example.com":       "example.com",
		"a.b.c.example.co.uk":   "example.co.uk",
		"WWW.Example.COM.":      "example.com",
		"192.0.2.1":             "192.0.2.1",
		"2001:db8::1":           "2001:db8::1",
		"click.example.net":     "example.net",
		"tracker.example.co.uk": "example.co.uk",
	}

	for host, want := range tests {
		if got := domainKey(host); got != want {
			t.Errorf("domainKey(%q) = %q, want %q", host, got, want)
		}
	}
}

// TestKeyedLimiter checks that a key gets no more than its slots, that another
// key is not held up by it, and that a key nobody uses any more is forgotten.
func TestKeyedLimiter(t *testing.T) {
	limiter := newKeyedLimiter(2)
	ctx := context.Background()

	first, err := limiter.acquire(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	second, err := limiter.acquire(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}

	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := limiter.acquire(short, "example.com"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("third slot of example.com: err = %v, want a timeout", err)
	}

	other, err := limiter.acquire(ctx, "example.org")
	if err != nil {
		t.Errorf("example.org was held up by example.com: %v", err)
	} else {
		other()
	}

	first()
	second()

	limiter.mu.Lock()
	left := len(limiter.keys)
	limiter.mu.Unlock()
	if left != 0 {
		t.Errorf("%d domains still tracked, want none", left)
	}
}

// TestProbeBoundsTheRequestsToOneDomain checks the bound end to end: however
// many URLs of one host a message carries, no more than
// MaxConcurrentProbesPerDomain requests reach it at once.
func TestProbeBoundsTheRequestsToOneDomain(t *testing.T) {
	var mu sync.Mutex
	var current, peak int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		current++
		peak = max(peak, current)
		mu.Unlock()

		time.Sleep(20 * time.Millisecond)

		mu.Lock()
		current--
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober, _ := gatedProber(5 * time.Second)

	var requests []Request
	for i := range 12 {
		requests = append(requests, Request{URL: fmt.Sprintf("%s/%d", server.URL, i)})
	}

	for url, answer := range prober.Probe(context.Background(), requests) {
		if answer.Status != http.StatusOK {
			t.Errorf("%s: Status = %d, want 200 (err: %v)", url, answer.Status, answer.Err)
		}
	}

	if peak > MaxConcurrentProbesPerDomain {
		t.Errorf("%d requests reached the host at once, want at most %d", peak, MaxConcurrentProbesPerDomain)
	}
}

// holdDomain takes every slot of the domain host is counted under, as the
// probes of other analyses would, and returns what gives them back.
func holdDomain(t *testing.T, gate *Gate, host string) func() {
	t.Helper()

	var releases []func()
	for range MaxConcurrentProbesPerDomain {
		release, err := gate.domains.acquire(context.Background(), domainKey(host))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}

	return func() {
		for _, release := range releases {
			release()
		}
	}
}

// waitForDomainUsers waits until n requests hold or await a slot of the
// domain host is counted under.
func waitForDomainUsers(t *testing.T, gate *Gate, host string, n int) {
	t.Helper()

	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		gate.domains.mu.Lock()
		slot := gate.domains.keys[domainKey(host)]
		users := 0
		if slot != nil {
			users = slot.users
		}
		gate.domains.mu.Unlock()

		if users >= n {
			return
		}
	}
	t.Fatalf("fewer than %d requests ever reached the slots of %s", n, host)
}

// TestProbeQueuedOnADomainHoldsNoGlobalSlot: a request waiting for its domain
// must not sit on a slot of the process, or a slow domain would starve the
// analyses probing every other one.
func TestProbeQueuedOnADomainHoldsNoGlobalSlot(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the server was reached while its domain had no slot left")
	}))
	defer server.Close()

	prober, gate := gatedProber(2 * time.Second)

	host := server.Listener.Addr().(*net.TCPAddr).IP.String()
	releaseDomain := holdDomain(t, gate, host)
	defer releaseDomain()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Answer)
	go func() { done <- prober.Probe(ctx, []Request{{URL: server.URL}})[server.URL] }()

	waitForDomainUsers(t, gate, host, MaxConcurrentProbesPerDomain+1)

	if !gate.slots.TryAcquire(MaxConcurrentProbes) {
		t.Error("a request waiting for its domain holds a slot of the process")
	} else {
		gate.slots.Release(MaxConcurrentProbes)
	}

	cancel()
	if answer := <-done; !errors.Is(answer.Err, ErrBusy) {
		t.Errorf("Err = %v, want ErrBusy", answer.Err)
	}
}

// TestProbeWaitIsNotTakenFromItsTimeout: the time a request queues for a slot
// is bounded by the budget of the analysis, not by the timeout of the request,
// or a mailing whose links all go through one click tracker would see most of
// them time out without having been sent.
func TestProbeWaitIsNotTakenFromItsTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	const timeout = 100 * time.Millisecond
	prober, gate := gatedProber(timeout)

	host := server.Listener.Addr().(*net.TCPAddr).IP.String()
	releaseDomain := holdDomain(t, gate, host)
	time.AfterFunc(3*timeout, releaseDomain)

	if answer := probe(t, prober, server.URL); answer.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200 once the slots were given back (err: %v)", answer.Status, answer.Err)
	}
}

// TestProbeHoldsItsSlotsUntilTheBodyIsRead checks that a request counts
// against the bounds for as long as it holds a connection: a server sending
// its body slowly is still being probed, and must not let more requests reach
// it than the bound of its domain.
func TestProbeHoldsItsSlotsUntilTheBodyIsRead(t *testing.T) {
	headersSent := make(chan struct{})
	finish := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The status line goes out at once, the body only when the test says
		// so: the probe is past RoundTrip, still reading.
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		headersSent <- struct{}{}
		<-finish
		w.Write([]byte("done"))
	}))
	defer server.Close()
	defer close(finish)

	prober, gate := gatedProber(5 * time.Second)

	done := make(chan Answer)
	go func() { done <- probe(t, prober, server.URL) }()
	<-headersSent

	if gate.slots.TryAcquire(MaxConcurrentProbes) {
		gate.slots.Release(MaxConcurrentProbes)
		t.Fatal("the slot of the request was given back before its body was read")
	}

	finish <- struct{}{}
	if answer := <-done; answer.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200 (err: %v)", answer.Status, answer.Err)
	}

	if !gate.slots.TryAcquire(MaxConcurrentProbes) {
		t.Error("the slot of the request was not given back once its body was closed")
	} else {
		gate.slots.Release(MaxConcurrentProbes)
	}
}

// TestProbeRedirectionHoldsOneSlotAtATime checks that a redirection chain
// staying on one domain does not wait on itself: each hop gives its slot back
// before the next one is sent, even with a single slot for the domain.
func TestProbeRedirectionHoldsOneSlotAtATime(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, server.URL+"/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := New(2 * time.Second)
	prober.AllowPrivateTargets = true
	prober.AllowAnyPort = true
	prober.UseGate(NewGate(1, 1, 1))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	answer := prober.Probe(ctx, []Request{{URL: server.URL + "/"}})[server.URL+"/"]
	if answer.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200 (err: %v)", answer.Status, answer.Err)
	}
}

// TestNilGateBoundsNothing checks that a prober given no Gate probes at once.
func TestNilGateBoundsNothing(t *testing.T) {
	var gate *Gate
	addr, release, err := gate.acquire(context.Background(), "example.com", func(context.Context, string) (netip.Addr, error) {
		t.Error("a nil Gate resolved the host")
		return netip.Addr{}, nil
	})
	if err != nil {
		t.Fatalf("a nil Gate refused a request: %v", err)
	}
	if addr.IsValid() {
		t.Errorf("a nil Gate pinned the request to %s", addr)
	}
	release()
}
