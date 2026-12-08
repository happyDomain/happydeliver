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

// Package urlprobe fetches the URLs a message carries and reports what came
// back: the status, where the chain of redirections ended, and what went wrong
// when nothing did.
//
// It observes and it judges nothing. Whether a 404 on a link matters more than
// one on an image, how long a chain of redirections may be before it is worth
// reporting, and what a sender should do about either are readings of an
// email, and belong to whoever makes them.
//
// It refuses to fetch anything that is not on the public internet. The
// messages analysed are supplied by whoever asks for the analysis, so without
// that refusal this is a port scanner anyone can point at the network it runs
// in.
package urlprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"git.happydns.org/happyDeliver/internal/utils"
)

const (
	// userAgent identifies the analyzer to the servers it probes.
	userAgent = "happyDeliver/1.0 (Email Deliverability Tester)"
	// MaxRedirects is how many redirections a URL may walk through before
	// the probe gives up on it. ESP click trackers seldom take more than 3 or
	// 4, and each further hop is one more request to a third party.
	MaxRedirects = 6
	// concurrency bounds the probes running at the same time. A
	// message carrying thirty links must not open thirty connections at once,
	// nor check them one after the other.
	concurrency = 6
	// MaxConcurrentProbes is what a server passes to NewGate to bound the
	// probes running at once across all its analyses.
	MaxConcurrentProbes = 32
	// bodyLimit caps what a probe reads of a response body. A server
	// that ignores the Range header answers with the whole document, which the
	// probe has no use for.
	bodyLimit = 4096
	// MaxURLs caps how many distinct URLs one message may have fetched.
	// The messages analysed are supplied by whoever wants them analysed, so the
	// work they can ask for has to be bounded; what is left out is reported
	// rather than passed off as checked.
	MaxURLs = 100
	// DefaultMaxRequests is the default of Prober.MaxRequests. A message
	// needing more requests to be checked in full is not a mailing anyone
	// sends.
	DefaultMaxRequests = 100
	// budget caps how long the whole fetching pass may take, however
	// many URLs it has left. Without it, a message full of links pointing at
	// servers that never answer holds an analysis for as long as they care to
	// stall it.
	budget = 60 * time.Second
)

// ErrPrivateTarget refuses a destination that is not on the public
// internet.
var ErrPrivateTarget = errors.New("destination address is not a public one")

// ErrPortNotAllowed refuses a destination on another port than the standard
// web ones, unless the prober was told to allow any.
var ErrPortNotAllowed = errors.New("destination port is not a standard web one")

// ErrBusy reports a URL left unfetched because the probes of other analyses
// held every slot, of the process or of the URL's domain, until the budget of
// this one ran out.
var ErrBusy = errors.New("too many probes running, this one was not started")

// ErrBudgetExhausted reports a URL left unfetched, or a redirection left
// unfollowed, because the message had spent the requests it is allowed.
var ErrBudgetExhausted = errors.New("the requests allowed to one message are spent, this one was not sent")

// redirectTraceKey addresses the redirection trace carried by a probe's
// context.
type redirectTraceKey struct{}

// redirectTrace collects the URLs a single request was redirected through.
// One trace belongs to one Do call: net/http passes the original request's
// context to every follow-up request and calls CheckRedirect sequentially, so
// the slice is only ever touched by the goroutine that started the probe.
type redirectTrace struct {
	chain []string
}

var (
	errRedirectLoop     = errors.New("redirect loop: the destination sends the request back to a URL already visited")
	errTooManyRedirects = errors.New("too many redirects")
)

// withRedirectTrace attaches a fresh trace to ctx and returns both.
func withRedirectTrace(ctx context.Context) (context.Context, *redirectTrace) {
	trace := &redirectTrace{}
	return context.WithValue(ctx, redirectTraceKey{}, trace), trace
}

// traceRedirect is the http.Client CheckRedirect of the content analyzer. It
// records where each redirection leads before following it, and stops the
// request when the chain loops or runs too long. A request carrying no trace
// (anything else built on the same client) is simply followed as before.
func traceRedirect(req *http.Request, via []*http.Request) error {
	if trace, ok := req.Context().Value(redirectTraceKey{}).(*redirectTrace); ok {
		target := req.URL.String()
		if slices.Contains(trace.chain, target) {
			return errRedirectLoop
		}
		trace.chain = append(trace.chain, target)
	}

	if len(via) >= MaxRedirects {
		return errTooManyRedirects
	}

	return nil
}

// RedirectExhausted reports whether an error ends a chain of redirections
// rather than a connection. http.Client wraps CheckRedirect errors in a
// *url.Error, which unwraps to the sentinel.
func RedirectExhausted(err error) bool {
	return errors.Is(err, errRedirectLoop) || errors.Is(err, errTooManyRedirects)
}

// NotAttempted reports whether an error means the URL was never asked
// anything: the probes had no room for it, the message had spent its
// requests, or it led to a port they do not knock on. Such a URL is
// unchecked rather than unreachable, and must not be reported as a link that
// did not answer.
func NotAttempted(err error) bool {
	return errors.Is(err, ErrBusy) || errors.Is(err, ErrBudgetExhausted) || errors.Is(err, ErrPortNotAllowed)
}

// Answer is what one URL answered. It says nothing about what the URL was
// found as: the same result describes a link, an image source or an
// unsubscribe endpoint, which is what lets a URL appearing as several of them
// be fetched once.
type Answer struct {
	// Status is the code of the final response, or 0 when none was received.
	Status int
	// Method is the HTTP method that produced Status.
	Method string
	// FinalURL is where the chain ended, redirections included.
	FinalURL string
	// RedirectChain lists the URLs walked through, in order, excluding the one
	// the probe started from.
	RedirectChain []string
	// Err is the transport or redirection error, if any.
	Err error
}

// Prober fetches URLs, one message's worth at a time.
//
// It is safe for concurrent use and holds nothing about any particular
// message: one prober serves every analysis running at once, as the
// http.Client inside it is meant to be.
type Prober struct {
	// Timeout bounds each network step of a request (dial, headers, body),
	// not the time it waits for a slot of the Gate, which the budget of the
	// analysis bounds.
	Timeout time.Duration

	// AllowPrivateTargets lifts the refusal to fetch an address that is not on
	// the public internet. It exists for the tests, which serve their fixtures
	// from a loopback address; nothing else sets it.
	AllowPrivateTargets bool

	// AllowAnyPort lifts the restriction of the probes to ports 80 and 443,
	// which keeps the instance from being used to scan the ports of a host.
	AllowAnyPort bool

	// MaxRequests caps the requests one call to Probe may send, each
	// redirection and GET fallback counting as one: MaxURLs alone bounds what
	// a message names, not what it costs. 0 lifts it.
	MaxRequests uint

	// lookup resolves a host to its addresses, best first. Tests replace it.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	client *http.Client
	// gated is the transport of client, through which every request goes.
	gated *gatedTransport
}

// New returns a prober whose every request is bounded by timeout. It is
// bounded by nothing else until given the Gate of its process (see UseGate).
func New(timeout time.Duration) *Prober {
	prober := &Prober{
		Timeout:     timeout,
		MaxRequests: DefaultMaxRequests,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
	prober.gated = &gatedTransport{next: prober.transport(), resolve: prober.resolve}
	prober.client = &http.Client{
		CheckRedirect: traceRedirect,
		Transport:     prober.gated,
	}

	return prober
}

// UseGate holds the requests of the prober to the bounds of gate, which the
// other probers of the process share. A nil gate lifts them. It is meant to be
// called once, before the prober serves any analysis.
func (p *Prober) UseGate(gate *Gate) {
	p.gated.gate = gate
}

// UseTransport replaces what the prober dials through. It exists for the tests
// that must confine a probe to one host, the refusal to leave the public
// internet being what they are there to exercise; nothing else calls it.
func (p *Prober) UseTransport(transport http.RoundTripper) {
	p.gated.next = transport
}

// Options tunes a probe for what the URL is.
type Options struct {
	// NoGETFallback keeps the probe to a single HEAD. It is set for
	// unsubscribe endpoints: a GET on one of them may unsubscribe the
	// recipient for real, which the analyzer must never do.
	NoGETFallback bool
}

// Request pairs a URL with the options it must be probed under.
type Request struct {
	URL  string
	Opts Options
}

// transport builds the transport the analyzer fetches URLs with. Its
// dialer refuses any address that is not on the public internet.
//
// The check sits on the dial rather than on the URL because the URL cannot be
// trusted to name what it resolves to: a hostname whose A record answers
// 127.0.0.1 reads as an ordinary domain. Dialing is also the only place that
// sees every hop of a redirection chain, and the cloud metadata services a
// redirection would otherwise reach (169.254.169.254 and its kin) are
// link-local addresses that never survive it.
//
// Messages are supplied by whoever asks for an analysis, so without this the
// analyzer is a port scanner anyone can point at the network it runs in, with
// the status codes handed back in the report.
func (p *Prober) transport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   p.Timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrPrivateTarget, address)
			}

			// Control runs once the name has been resolved, so host is the
			// literal address about to be connected to.
			if !p.AllowPrivateTargets && !utils.IsPublicIPAddr(host) {
				return fmt.Errorf("%w: %s", ErrPrivateTarget, host)
			}

			// The URL was vetted already, but a redirection is only seen
			// here.
			if !p.AllowAnyPort && !standardPort(port) {
				return fmt.Errorf("%w: %s", ErrPortNotAllowed, port)
			}

			return nil
		},
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, pinnedDialAddress(ctx, address))
	}
	transport.ResponseHeaderTimeout = p.Timeout

	// A reused connection goes to the address the host resolved to the first
	// time, while the Gate counts the request against the one it resolves to
	// now: a name changing its answer would get its requests counted anywhere
	// but where they land.
	transport.DisableKeepAlives = true

	// The cloned transport reads HTTP_PROXY and friends. A proxy would be the
	// address dialled, so the guard above would vet the proxy instead of the
	// target, and the proxy would happily fetch the private address for us.
	transport.Proxy = nil

	return transport
}

// resolve picks the address a request to host is counted against and connects
// to: the first public one, in the resolver's RFC 6724 order. Without any, the
// first one is kept for the dial to refuse.
//
// No fallback onto the next address: a name could otherwise list one refusing
// at once before the one it targets, and be counted against the first.
func (p *Prober) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap(), nil
	}

	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()

	addrs, err := p.lookup(ctx, host)
	if err == nil && len(addrs) == 0 {
		err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if err != nil {
		return netip.Addr{}, &net.OpError{Op: "dial", Net: "tcp", Err: err}
	}

	for _, addr := range addrs {
		if addr = addr.Unmap(); p.AllowPrivateTargets || utils.IsPublicIPAddr(addr.String()) {
			return addr, nil
		}
	}

	return addrs[0].Unmap(), nil
}

type pinnedAddressKey struct{}

type pinnedAddress struct {
	host string
	addr netip.Addr
}

// withPinnedAddress has the dial of a request to host connect to addr.
func withPinnedAddress(ctx context.Context, host string, addr netip.Addr) context.Context {
	return context.WithValue(ctx, pinnedAddressKey{}, pinnedAddress{host: host, addr: addr})
}

// pinnedDialAddress returns the address to dial for address: the one the Gate
// counted the request against, when the context carries it. A dial context
// keeps the values of the request that asked for it.
func pinnedDialAddress(ctx context.Context, address string) string {
	pin, ok := ctx.Value(pinnedAddressKey{}).(pinnedAddress)
	if !ok {
		return address
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil || !strings.EqualFold(host, pin.host) {
		return address
	}

	return net.JoinHostPort(pin.addr.String(), port)
}

// Probeable reports whether a URL designates something the analyzer can
// fetch. Opaque schemes (mailto:, tel:), inline images (data:), attached ones
// (cid:) and relative links designate no destination to reach.
func Probeable(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}

	return parsed.Scheme == "http" || parsed.Scheme == "https"
}

// standardPort reports whether a port is one of the standard web ports.
func standardPort(port string) bool {
	return port == "80" || port == "443"
}

// PortAllowed reports whether the prober would connect to the port a URL
// names, the one implied by its scheme when it names none. A URL it would not
// connect to is better left out of the probes and reported as unchecked than
// sent to fail on the dial.
func (p *Prober) PortAllowed(rawURL string) bool {
	if p.AllowAnyPort {
		return true
	}

	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}

	port := parsed.Port()
	return port == "" || standardPort(port)
}

// Probe fetches every request, concurrency of them at a time, and returns the
// result of each URL. ctx bounds the whole pass: a URL still waiting for a slot
// of the Gate when it ends is answered ErrBusy. Callers hand it distinct URLs,
// so a URL written twenty times in a message is fetched once.
func (p *Prober) Probe(ctx context.Context, requests []Request) map[string]Answer {
	probes := make([]Answer, len(requests))
	if p.MaxRequests > 0 {
		ctx = withRequestBudget(ctx, int64(p.MaxRequests))
	}

	var group errgroup.Group
	group.SetLimit(concurrency)

	for i, request := range requests {
		group.Go(func() error {
			probes[i] = p.probeOne(ctx, request.URL, request.Opts)
			return nil
		})
	}
	group.Wait()

	results := make(map[string]Answer, len(requests))
	for i, request := range requests {
		results[request.URL] = probes[i]
	}

	return results
}

// probeOne fetches one URL. It asks for the headers alone, and only falls back
// to a GET when the server refuses the HEAD itself: a fair number of them
// answer 403, 405 or 501 to a method they simply do not implement, and
// reporting those as a dead link would blame the sender for a page that works.
func (p *Prober) probeOne(ctx context.Context, urlStr string, opts Options) Answer {
	probe := p.probeOnce(ctx, http.MethodHead, urlStr, false)

	if probe.Err != nil || opts.NoGETFallback {
		return probe
	}

	switch probe.Status {
	case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		fallback := p.probeOnce(ctx, http.MethodGet, urlStr, true)

		// A server may refuse the byte range instead of the document. The
		// resource is there; only the way it was asked for was not, so the
		// question is put again without the range rather than recorded as a
		// dead link.
		if fallback.Status == http.StatusRequestedRangeNotSatisfiable {
			fallback = p.probeOnce(ctx, http.MethodGet, urlStr, false)
		}

		// A GET that was never sent leaves the question open: the refusal
		// of the HEAD alone would read as a dead link.
		if fallback.Err == nil || NotAttempted(fallback.Err) {
			return fallback
		}
	}

	return probe
}

// probeOnce issues a single request and reports what came back.
func (p *Prober) probeOnce(ctx context.Context, method, urlStr string, byteRange bool) Answer {
	probe := Answer{Method: method}

	// The transport bounds the request on the network, step by step, and ctx
	// carries the budget of the whole pass. The body is read past the
	// transport, so it gets a deadline of its own below.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ctx, trace := withRedirectTrace(ctx)

	req, err := http.NewRequestWithContext(ctx, method, urlStr, nil)
	if err != nil {
		probe.Err = err
		return probe
	}

	req.Header.Set("User-Agent", userAgent)
	if byteRange {
		// The probe needs the status line, not the document.
		req.Header.Set("Range", "bytes=0-0")
	}

	resp, err := p.client.Do(req)

	// The chain is worth keeping even when the request ended in an error: it
	// is what says the redirections looped.
	probe.RedirectChain = trace.chain

	if err != nil {
		probe.Err = err
		return probe
	}
	defer resp.Body.Close()

	// A server ignoring the Range header answers with the whole document: read
	// a bounded prefix only, and do not let a server dripping it byte by byte
	// hold the probe for the rest of the budget.
	stop := time.AfterFunc(p.Timeout, cancel)
	io.Copy(io.Discard, io.LimitReader(resp.Body, bodyLimit))
	stop.Stop()

	probe.Status = resp.StatusCode
	probe.FinalURL = resp.Request.URL.String()

	return probe
}
