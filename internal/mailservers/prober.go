// This file is part of the happyDeliver (R) project.
// Copyright (c) 2026 happyDomain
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

// Package mailservers probes the MX of a domain the way a sending server
// delivering to it would, for the Mail Servers section of the domain test.
// It drives the happyDomain checkers in process: checker-smtp for the SMTP
// conversation, checker-tls for the certificates, checker-dane for the TLSA
// records. Only the domain test calls it: the analysis of a received message
// never connects to any MX.
package mailservers

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	sdk "git.happydns.org/checker-sdk-go/checker"
	smtpchecker "git.happydns.org/checker-smtp/checker"
	tlschecker "git.happydns.org/checker-tls/checker"
	tlscontract "git.happydns.org/checker-tls/contract"
	"github.com/miekg/dns"

	"git.happydns.org/happyDeliver/internal/checkerhost"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/analyzer"
	"git.happydns.org/netguard"
)

const smtpPort = 25

type Options struct {
	// Timeout bounds the probe of one MX address.
	Timeout time.Duration
	// DNSTimeout bounds each DNS lookup.
	DNSTimeout time.Duration
	// HeloName is announced in EHLO. Empty leaves checker-smtp's own.
	HeloName string
	// RelayRecipient is what the open relay test sends to, see
	// RelayRecipient. Empty skips the test.
	RelayRecipient string
	// Witness is described in config.MXProbeConfig. Empty never concludes
	// the probes inconclusive.
	Witness string
}

// The domain tested chooses its MX, and every address of every MX host gets
// an SMTP conversation: these bound what one probe can make this instance
// open, toward servers it does not run.
const (
	// maxMXHosts is how many MX hosts are probed, by preference.
	maxMXHosts = 10
	// maxAddrsPerHost is how many addresses an MX host may resolve to and
	// still be probed: checker-smtp connects to all of them.
	maxAddrsPerHost = 16
	// maxConcurrentHosts is how many MX hosts are probed at once.
	maxConcurrentHosts = 4
)

// notProbed starts the skip reasons of what this instance chose not to probe,
// as opposed to what no sender could deliver to: those cost nothing.
const notProbed = "Not probed: "

type Prober struct {
	opts     Options
	resolver analyzer.DNSResolver
	// secure answers the TLSA lookups, with their DNSSEC flag. Nil leaves
	// DANE unchecked.
	secure analyzer.SecureResolver
	// policies reads the MTA-STS policy the servers are held to. Nil leaves
	// it unread.
	policies *analyzer.MailPolicyChecker
	smtp     sdk.ObservationProvider
	tls      sdk.ObservationProvider
	// host is the guard and the resolvers the checkers run with.
	host checkerhost.Host
	// publicAddr tells the addresses the probes may connect to.
	publicAddr func(net.IP) bool
	// reachable tells whether a TCP connection to host:25 succeeds, for
	// the witness.
	reachable func(ctx context.Context, host string) bool
	now       func() time.Time
}

func NewProber(opts Options, resolver analyzer.DNSResolver, secure analyzer.SecureResolver, policies *analyzer.MailPolicyChecker) *Prober {
	if opts.Timeout <= 0 {
		opts.Timeout = 12 * time.Second
	}
	if opts.DNSTimeout <= 0 {
		opts.DNSTimeout = 5 * time.Second
	}
	if resolver == nil {
		resolver = analyzer.NewStandardDNSResolver()
	}
	return &Prober{
		opts:       opts,
		resolver:   resolver,
		secure:     secure,
		policies:   policies,
		smtp:       smtpchecker.Provider(),
		tls:        tlschecker.Provider(),
		publicAddr: (*netguard.Guard)(nil).AllowsIP,
		reachable:  dialSMTP,
		now:        time.Now,
	}
}

// WithHost sets the guard and the resolvers the checkers run with. Without
// it, the defaults of checkerhost.Host apply.
func (p *Prober) WithHost(h checkerhost.Host) *Prober {
	p.host = h
	p.publicAddr = h.Guard.AllowsIP
	return p
}

// dialSMTP tells whether host accepts TCP connections on port 25.
//
// The dialer checks the address it connects to, after resolving host: the
// check made on the addresses resolved earlier does not hold for a name that
// resolves differently the second time. It connects under the guard of ctx.
func dialSMTP(ctx context.Context, host string) bool {
	d := sdk.GuardFromContext(ctx).Dialer(0)
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(smtpPort)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

type target struct {
	server *model.MailServer
	host   string
	addrs  map[string]*model.MailServerEndpoint
	// safe is set on a host with an address the probes may connect to.
	safe bool
	// limited is set on a host left out by the limits on what one probe
	// may connect to: the domain is not to blame for it.
	limited bool
	// certs is the TLS probe of each address, by canonical address.
	certs map[string]tlschecker.TLSProbe
}

// Probe connects to every MX address of domain and judges what it found.
func (p *Prober) Probe(ctx context.Context, domain string) *model.MailServersResult {
	result := &model.MailServersResult{
		Domain:   domain,
		Status:   model.MailServersResultStatusComplete,
		CachedAt: utils.PtrTo(p.now().UTC()),
	}
	ctx = p.host.Context(ctx)

	// The MTA-STS policy is fetched while the servers are probed: the
	// verdict needs both, and neither waits on the other.
	var mtaSTS *model.MTASTSResult
	var policyWG sync.WaitGroup
	if p.policies != nil {
		policyWG.Go(func() { mtaSTS = p.policies.CheckMTASTS(ctx, domain) })
	}

	relayTested := p.relayRecipient(domain) != ""
	targets := p.discover(ctx, domain, result)
	if result.Status != model.MailServersResultStatusComplete {
		policyWG.Wait()
		judge(result, nil, relayTested)
		return result
	}

	var wg sync.WaitGroup
	var failMu sync.Mutex
	var failure string
	slots := make(chan struct{}, maxConcurrentHosts)
	for _, t := range targets {
		if !t.safe {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if reason := p.probeTarget(ctx, domain, t); reason != "" {
				failMu.Lock()
				if failure == "" {
					failure = reason
				}
				failMu.Unlock()
			}
		})
	}
	wg.Wait()

	// Nothing probed for want of the checker, or because the limits left
	// every MX out, says nothing of the servers: blaming the domain for it
	// would grade it F for a failure of this instance.
	if !anyProbed(result) {
		switch {
		case failure != "":
			policyWG.Wait()
			result.Status = model.MailServersResultStatusInconclusive
			result.Error = utils.PtrTo(fmt.Sprintf("The probes of the mail servers could not run (%s)", failure))
			judge(result, nil, relayTested)
			return result
		case anyLimited(targets):
			policyWG.Wait()
			result.Status = model.MailServersResultStatusInconclusive
			result.Error = utils.PtrTo(fmt.Sprintf("No MX of %s was probed, each being beyond the limits of what this instance probes", domain))
			judge(result, nil, relayTested)
			return result
		}
	}

	p.probeCertificates(ctx, targets)
	if p.secure != nil {
		p.checkDANE(ctx, targets)
	}
	policyWG.Wait()

	if !anyConnected(result) && anyProbed(result) && p.opts.Witness != "" {
		wctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
		ok := p.reachable(wctx, p.opts.Witness)
		cancel()
		if !ok {
			result.Status = model.MailServersResultStatusInconclusive
			result.Error = utils.PtrTo("No MX of the domain answered on port 25, and neither did a server known to accept connections: this instance cannot reach port 25.")
		}
	}

	judge(result, mtaSTS, relayTested)
	return result
}

// relayRecipient is the recipient of the open relay test of domain, empty
// when the test cannot run: no recipient configured, or the domain tested
// being the one the recipient is in, which its MX rightly accept.
func (p *Prober) relayRecipient(domain string) string {
	r := p.opts.RelayRecipient
	if r == "" || strings.HasSuffix(strings.ToLower(r), "@"+strings.ToLower(domain)) {
		return ""
	}
	return r
}

// discover looks up the MX of domain and their addresses, refusing those not
// routable on the Internet: the probes never connect to them. An MX host the
// resolver gave no answer for says nothing of the domain: it is left
// unprobed, and the probe is inconclusive when no host could be resolved.
func (p *Prober) discover(ctx context.Context, domain string, result *model.MailServersResult) []*target {
	lookup, cancel := context.WithTimeout(ctx, p.opts.DNSTimeout)
	defer cancel()

	mxs, err := p.resolver.LookupMX(lookup, domain)
	if err == nil && analyzer.IsNullMX(mxs) {
		result.Status = model.MailServersResultStatusNullMx
		return nil
	}
	if err != nil && !utils.IsDNSNotFound(err) {
		result.Status = model.MailServersResultStatusInconclusive
		result.Error = utils.PtrTo(fmt.Sprintf("The MX records of %s could not be looked up: %s", domain, err))
		return nil
	}
	if err != nil || len(mxs) == 0 {
		// Implicit MX (RFC 5321 section 5.1): the domain's own address
		mxs = []*net.MX{{Host: domain, Pref: 0}}
		result.ImplicitMx = utils.PtrTo(true)
	}
	slices.SortStableFunc(mxs, func(a, b *net.MX) int { return int(a.Pref) - int(b.Pref) })

	var targets []*target
	seen := map[string]bool{}
	servers := []model.MailServer{}
	for _, mx := range mxs {
		host := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		servers = append(servers, model.MailServer{Host: host, Priority: int(mx.Pref), Endpoints: []model.MailServerEndpoint{}})
	}
	result.Servers = &servers
	if len(servers) > maxMXHosts {
		for i := maxMXHosts; i < len(servers); i++ {
			servers[i].SkipReason = utils.PtrTo(fmt.Sprintf("%sonly the first %d MX hosts, by preference, are probed.", notProbed, maxMXHosts))
		}
	}

	// The hosts are resolved at once, under deadlines of their own: one
	// shared deadline would run out before the last hosts of a long list.
	resolved := make([][]string, len(servers))
	failures := make([]error, len(servers))
	var wg sync.WaitGroup
	for i := range servers {
		if servers[i].SkipReason != nil || net.ParseIP(servers[i].Host) != nil {
			continue
		}
		wg.Go(func() {
			resolved[i], failures[i] = utils.ResolveHost(ctx, p.resolver, servers[i].Host, p.opts.DNSTimeout)
		})
	}
	wg.Wait()

	var lookupFailure error
	anyResolved := false
	for i := range servers {
		srv := &servers[i]
		t := &target{server: srv, host: srv.Host, addrs: map[string]*model.MailServerEndpoint{}, certs: map[string]tlschecker.TLSProbe{}}
		targets = append(targets, t)
		if srv.SkipReason != nil {
			t.limited = true
			continue
		}

		if net.ParseIP(srv.Host) != nil {
			srv.SkipReason = utils.PtrTo("An MX record must name a host, not an address (RFC 5321 section 5.1): senders do not deliver to it.")
			continue
		}
		addrs := resolved[i]
		if failures[i] != nil {
			lookupFailure = failures[i]
			srv.SkipReason = utils.PtrTo(fmt.Sprintf("%s%s could not be resolved by this instance: %s", notProbed, srv.Host, failures[i]))
			continue
		}
		if len(addrs) == 0 {
			srv.SkipReason = utils.PtrTo(fmt.Sprintf("%s does not resolve to any address.", srv.Host))
			continue
		}
		anyResolved = true
		if len(addrs) > maxAddrsPerHost {
			srv.SkipReason = utils.PtrTo(fmt.Sprintf("%s%s resolves to %d addresses, more than the %d probed per host.", notProbed, srv.Host, len(addrs), maxAddrsPerHost))
			t.limited = true
			continue
		}

		// checker-smtp connects under the guard publicAddr reads: it
		// refuses the addresses refused here, so a host with some of them
		// still has its others probed.
		for _, a := range addrs {
			ip := net.ParseIP(a)
			ep := model.MailServerEndpoint{Ip: a, Ipv6: utils.PtrTo(ip != nil && ip.To4() == nil)}
			if p.publicAddr(ip) {
				t.safe = true
			} else {
				ep.SkipReason = utils.PtrTo("Not routable on the Internet: no sender can reach it, and this instance does not connect to it.")
			}
			srv.Endpoints = append(srv.Endpoints, ep)
		}
		for j := range srv.Endpoints {
			t.addrs[canonicalIP(srv.Endpoints[j].Ip)] = &srv.Endpoints[j]
		}
	}

	if lookupFailure != nil && !anyResolved {
		result.Status = model.MailServersResultStatusInconclusive
		result.Error = utils.PtrTo(fmt.Sprintf("The addresses of the MX of %s could not be looked up: %s", domain, lookupFailure))
		return nil
	}
	if len(servers) == 0 || (utils.Deref(result.ImplicitMx) && len(servers[0].Endpoints) == 0) {
		result.Status = model.MailServersResultStatusNoMx
	}
	return targets
}

func canonicalIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

// mxService is the svcs.MXs payload checker-smtp takes its targets from,
// instead of looking the MX up again.
func mxService(host string) json.RawMessage {
	body, _ := json.Marshal(map[string]any{
		"mx": []map[string]any{{"Preference": 0, "Mx": host + "."}},
	})
	return body
}

// probeTarget runs the SMTP conversation with every address of one MX host.
// It returns why checker-smtp could not run, empty when it did.
func (p *Prober) probeTarget(ctx context.Context, domain string, t *target) string {
	opts := sdk.CheckerOptions{
		"domain":           domain,
		"service":          mxService(t.host),
		"timeout":          p.opts.Timeout.Seconds(),
		"test_null_sender": true,
		"test_postmaster":  true,
		"test_open_relay":  false,
	}
	// Hand checker-smtp the addresses discover vetted, so it does not
	// resolve the host again and probe addresses nobody checked. Versions
	// that ignore the option resolve on their own: the match below covers
	// that case.
	addrs := slices.Sorted(maps.Keys(t.addrs))
	opts["mx_addresses"] = map[string][]string{t.host: addrs}
	if p.opts.HeloName != "" {
		opts["helo_name"] = p.opts.HeloName
	}
	if r := p.relayRecipient(domain); r != "" {
		opts["test_open_relay"] = true
		opts["test_probe_address"] = r
	}

	raw, err := p.smtp.Collect(ctx, opts)
	data, ok := raw.(*smtpchecker.SMTPData)
	if err != nil || !ok || data == nil {
		reason := "the SMTP probe could not run"
		if err != nil {
			reason += ": " + err.Error()
		}
		for _, ep := range t.addrs {
			ep.Error = utils.PtrTo(reason)
		}
		return reason
	}

	matched := false
	for _, probe := range data.Endpoints {
		// An address checker-smtp found that discover did not, the host
		// having changed its records in between, is not reported: it was
		// not vetted.
		ep, known := t.addrs[canonicalIP(probe.IP)]
		if !known || ep.SkipReason != nil {
			continue
		}
		fillEndpoint(ep, probe)
		matched = true
	}
	if !matched && len(data.Endpoints) > 0 {
		// The host answered other addresses to checker-smtp than to
		// discover, as hosts that rotate their records do: the servers
		// were reached, only not at the addresses vetted. That is no
		// failure of the domain.
		reason := fmt.Sprintf("%s resolved to other addresses when probed than when looked up", t.host)
		for _, ep := range t.addrs {
			if ep.SkipReason == nil {
				ep.Error = utils.PtrTo(reason)
			}
		}
		return reason
	}
	return ""
}

func fillEndpoint(ep *model.MailServerEndpoint, probe smtpchecker.EndpointProbe) {
	ep.Probed = true
	ep.LatencyMs = utils.PtrTo(int(probe.ElapsedMS))
	if probe.Error != "" {
		ep.Error = utils.PtrTo(probe.Error)
	}
	ep.TcpConnected = utils.PtrTo(probe.TCPConnected)
	if probe.BannerReceived {
		ep.Banner = utils.PtrTo(probe.BannerLine)
		if probe.BannerHostname != "" {
			ep.BannerHostname = utils.PtrTo(probe.BannerHostname)
		}
	}
	ep.Ehlo = utils.PtrTo(probe.EHLOReceived)
	if probe.EHLOHostname != "" {
		ep.EhloHostname = utils.PtrTo(probe.EHLOHostname)
	}
	if probe.EHLOFallbackHELO {
		ep.EhloFallbackHelo = utils.PtrTo(true)
	}
	if len(probe.Extensions) > 0 {
		exts := slices.Clone(probe.Extensions)
		ep.Extensions = &exts
	}
	if probe.EHLOReceived {
		ep.StarttlsOffered = utils.PtrTo(probe.STARTTLSOffered)
		ep.Starttls = utils.PtrTo(probe.STARTTLSUpgraded)
	}
	if probe.TLSVersion != "" {
		ep.TlsVersion = utils.PtrTo(probe.TLSVersion)
		ep.TlsCipher = utils.PtrTo(probe.TLSCipher)
	}
	if len(probe.AUTHPreTLS) > 0 {
		auth := slices.Clone(probe.AUTHPreTLS)
		ep.AuthBeforeTls = &auth
	}
	if probe.PTR != "" {
		ep.Ptr = utils.PtrTo(probe.PTR)
	}
	ep.Fcrdns = utils.PtrTo(probe.FCrDNSPass)
	if probe.NullSenderAccepted != nil {
		ep.NullSenderAccepted = utils.PtrTo(*probe.NullSenderAccepted)
		ep.NullSenderResponse = utils.PtrTo(probe.NullSenderResponse)
	}
	if probe.PostmasterAccepted != nil {
		ep.PostmasterAccepted = utils.PtrTo(*probe.PostmasterAccepted)
		ep.PostmasterResponse = utils.PtrTo(probe.PostmasterResponse)
	}
	if probe.OpenRelay != nil {
		ep.OpenRelay = utils.PtrTo(*probe.OpenRelay)
		ep.OpenRelayResponse = utils.PtrTo(probe.OpenRelayResponse)
	}
}

// probeCertificates has checker-tls look at the certificate of every address
// that completed STARTTLS. The address is dialed directly, with the MX name
// as SNI: no lookup stands between the vetting and the connection.
func (p *Prober) probeCertificates(ctx context.Context, targets []*target) {
	type pending struct {
		target *target
		ep     *model.MailServerEndpoint
	}
	var entries []sdk.DiscoveryEntry
	byRef := map[string]pending{}
	for _, t := range targets {
		for _, ep := range t.addrs {
			if !utils.Deref(ep.Starttls) {
				continue
			}
			entry, err := tlscontract.NewEntry(tlscontract.TLSEndpoint{
				Host:     ep.Ip,
				Port:     smtpPort,
				SNI:      t.host,
				STARTTLS: "smtp",
			})
			if err != nil {
				continue
			}
			entries = append(entries, entry)
			byRef[entry.Ref] = pending{target: t, ep: ep}
		}
	}
	if len(entries) == 0 {
		return
	}

	raw, err := p.tls.Collect(ctx, sdk.CheckerOptions{
		tlschecker.OptionEndpoints:      entries,
		tlschecker.OptionProbeTimeoutMs: int(p.opts.Timeout.Milliseconds()),
	})
	data, ok := raw.(*tlschecker.TLSData)
	if err != nil || !ok || data == nil {
		return
	}
	for ref, probe := range data.Probes {
		target, known := byRef[ref]
		if !known {
			continue
		}
		target.ep.Certificate = certificateOf(probe, p.now())
		target.target.certs[canonicalIP(target.ep.Ip)] = probe
	}
}

func certificateOf(probe tlschecker.TLSProbe, now time.Time) *model.MailServerCertificate {
	if !probe.TLSHandshakeOK {
		// STARTTLS worked for checker-smtp: a failure here is of the
		// connection checker-tls opened, which says nothing of the
		// certificate.
		return nil
	}
	cert := &model.MailServerCertificate{
		Subject:       nonEmpty(probe.Subject),
		Issuer:        nonEmpty(probe.Issuer),
		ChainValid:    probe.ChainValid,
		HostnameMatch: probe.HostnameMatch,
		ChainError:    nonEmpty(probe.ChainVerifyErr),
	}
	if len(probe.DNSNames) > 0 {
		names := slices.Clone(probe.DNSNames)
		cert.DnsNames = &names
	}
	if !probe.NotAfter.IsZero() {
		cert.NotAfter = utils.PtrTo(probe.NotAfter)
		cert.DaysLeft = utils.PtrTo(int(probe.NotAfter.Sub(now).Hours() / 24))
	}
	return cert
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func anyConnected(result *model.MailServersResult) bool {
	for _, srv := range deref(result.Servers) {
		for _, ep := range srv.Endpoints {
			if utils.Deref(ep.TcpConnected) {
				return true
			}
		}
	}
	return false
}

func anyLimited(targets []*target) bool {
	for _, t := range targets {
		if t.limited {
			return true
		}
	}
	return false
}

func anyProbed(result *model.MailServersResult) bool {
	for _, srv := range deref(result.Servers) {
		for _, ep := range srv.Endpoints {
			if ep.Probed {
				return true
			}
		}
	}
	return false
}

// lookupTLSA returns the TLSA records of SMTP on host, and whether a
// validating resolver vouched for them.
func (p *Prober) lookupTLSA(ctx context.Context, host string) ([]*dns.TLSA, bool) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.DNSTimeout)
	defer cancel()
	answer, err := p.secure.Query(ctx, "_25._tcp."+host, dns.TypeTLSA, false)
	if err != nil || answer.Rcode != dns.RcodeSuccess {
		return nil, false
	}
	var records []*dns.TLSA
	for _, rr := range answer.Answer {
		if t, ok := rr.(*dns.TLSA); ok {
			records = append(records, t)
		}
	}
	return records, answer.AuthenticatedData
}

func deref[T any](p *[]T) []T {
	if p == nil {
		return nil
	}
	return *p
}
