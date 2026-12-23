// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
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

package config

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	sdkresolver "git.happydns.org/checker-sdk-go/checker/resolver"
	"git.happydns.org/netguard"

	"git.happydns.org/happyDeliver/pkg/bimi"
	"git.happydns.org/happyDeliver/pkg/domainname"
	"git.happydns.org/happyDeliver/pkg/msgsign"
	"git.happydns.org/happyDeliver/pkg/urlprobe"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func getHostname() string {
	h, _ := os.Hostname()
	return h
}

// Config represents the application configuration
type Config struct {
	DevProxy         string
	Bind             string
	Database         DatabaseConfig
	Email            EmailConfig
	Analysis         AnalysisConfig
	ReportRetention  time.Duration // How long to keep reports. 0 = keep forever
	RateLimit        uint          // API rate limit (requests per second per IP)
	SurveyURL        url.URL       // URL for user feedback survey
	CustomLogoURL    string        // URL for custom logo image in the web UI
	DisableTestList  bool          // Disable the public test listing endpoint
	DisableEmlUpload bool          // Disable the EML file upload endpoint
	DisableMXProbes  bool          // Disable the SMTP probes of the Mail Servers section of the domain test
	MetricsToken     string        // Bearer token giving access to /metrics. Empty = no metrics
	MaxMessageSize   int64         // Maximum size in bytes of a message, whether received over LMTP or uploaded as EML
	// MaxConcurrentAnalyses bounds the uploads and reanalyses running at
	// once; 0 lifts it. Received messages are bounded by the MTA's LMTP
	// concurrency instead.
	MaxConcurrentAnalyses uint
	// AnalysisRateLimit is how many analyses one IP may cause each minute,
	// over HTTP and LMTP together; 0 lifts it.
	AnalysisRateLimit uint
	// TrustedProxies lists the reverse proxies allowed to set client IP
	// headers. Empty, the default, trusts none.
	TrustedProxies []string
	// PublicURL is the scheme and host the web interface is reached on,
	// such as https://happydeliver.example.com, without a trailing slash.
	// Empty, the default, reads them from each request, and from the
	// X-Forwarded-Proto and X-Forwarded-Host of a trusted proxy.
	PublicURL string
	// TrustedRelays lists the mail relays in front of the MTA whose Received
	// header is believed about the sending IP. Never list a network that
	// NATs arbitrary senders: they could then forge the IP counted.
	TrustedRelays []string
	// OutboundAllowedTargets lists the IP addresses and CIDR blocks the
	// checkers of the domain test may reach although they are not publicly
	// routable, as happyDomain's option of the same name. Empty, the
	// default, allows public addresses only.
	OutboundAllowedTargets []string
	// OutboundGuard is the policy built from OutboundAllowedTargets by
	// Validate, so that a list it cannot read is reported at startup.
	OutboundGuard *netguard.Guard `json:"-"`
}

// DatabaseConfig contains database connection settings
type DatabaseConfig struct {
	Type string
	DSN  string
}

// EmailConfig contains email domain and routing settings
type EmailConfig struct {
	Domain            string
	TestAddressPrefix string
	LMTPAddr          string
	ReceiverHostname  string
}

// AnalysisConfig contains timeout and behavior settings for email analysis
type AnalysisConfig struct {
	DNSTimeout  time.Duration
	HTTPTimeout time.Duration
	// ProbeAnyPort lets the URL probes reach any port, not only 80 and 443.
	ProbeAnyPort bool
	// MaxProbeRequests caps the requests the URL probes of one message may
	// send, redirections included; 0 lifts it.
	MaxProbeRequests uint
	// MaxAttachedAnalyses caps the attached messages of one message that are
	// analyzed without being asked for, each one costing a whole analysis;
	// 0 leaves them all to be analyzed on request.
	MaxAttachedAnalyses uint
	// DNSResolver is the DNSSEC-validating resolver ("ip" or "ip:port")
	// the domain test asks for DNSSEC and DANE, and the one the checkers of
	// happyDomain (blacklist, SMTP, TLS, DANE) send their recursive queries
	// to. Empty takes the first nameserver of /etc/resolv.conf for DNSSEC
	// and DANE, and leaves the checkers to /etc/resolv.conf. Validate puts
	// it in canonical "ip:port" form.
	DNSResolver string

	RBLs         []string
	DNSWLs       []string
	CheckAllIPs  bool   // Check all IPs found in headers, not just the first one
	RspamdAPIURL string // rspamd API URL for fetching symbol descriptions (empty = use embedded list)
	// RspamdScanURL is the rspamd normal worker an uploaded message is
	// submitted to, for want of a filter annotation of our own on it. This is
	// the scanning worker (11333 by default), not the controller
	// RspamdAPIURL names: the controller's own /checkv2 is behind its
	// password, while the normal worker is what an MTA talks to. Empty, the
	// default, leaves uploaded messages unscanned.
	RspamdScanURL string
	// VMCRootsFile names the PEM file of BIMI root certificates a Verified
	// Mark Certificate chain must lead back to. Empty uses the bundle
	// embedded in the binary, bimi.DisableVMCRoots skips the check.
	VMCRootsFile string
	// VMCRoots is the pool built from VMCRootsFile by Validate. It is not
	// configurable directly: the file is read once at startup so a broken
	// trust policy is reported there rather than on every analysis.
	VMCRoots *x509.CertPool `json:"-"`
	// SMIMERootsFile names the PEM file of the authorities recognized for the
	// S/MIME signature of a message. Empty uses the list embedded in the
	// binary, msgsign.DisableRoots leaves the issuers unexamined.
	SMIMERootsFile string
	// SMIMERoots is the pool built from SMIMERootsFile by Validate, as
	// VMCRoots is.
	SMIMERoots *x509.CertPool `json:"-"`
	// OpenPGPKeyServer is the URL of the keyserver asked for the key of a
	// signed message. Empty, the default, asks none: it would learn the
	// address of the sender.
	OpenPGPKeyServer string

	Blacklist BlacklistConfig
	MXProbe   MXProbeConfig
}

// MXProbeConfig sets how the domain test connects to the MX of a domain, to
// tell what a sending server sees delivering to it.
type MXProbeConfig struct {
	// Timeout bounds the probe of one MX address: connection, banner,
	// EHLO, STARTTLS and the RCPT transactions.
	Timeout time.Duration
	// HeloName is the hostname announced in EHLO. It should have an A
	// record and a matching PTR, or some MX refuse the connection. Empty
	// takes Email.ReceiverHostname.
	HeloName string
	// Witness is an MX host known to accept connections on port 25, asked
	// when no MX of a domain answers, to tell a domain whose servers are
	// down from an instance whose outbound port 25 is blocked.
	Witness string
	// CacheTTL is how long the result of a domain is served again before
	// its servers are probed anew.
	CacheTTL time.Duration
}

const (
	// DefaultBlacklistWarmupInterval only has to stay below the module's 48h
	// idle cutoff: once started, the module refreshes each feed every TTL by
	// itself, and stops only after that long without a lookup. The warmup
	// ticks just keep a quiet instance's feeds from going cold; on warm caches
	// a tick does no network I/O.
	DefaultBlacklistWarmupInterval = 24 * time.Hour
)

// BlacklistConfig holds what happyDeliver hands the domain-oriented
// checker-blacklist provider, and whether to warm its feed caches. The
// credentials are those of the sources that take themselves out without one:
// empty leaves the matching source disabled. internal/reputation maps them
// onto the module's option IDs.
type BlacklistConfig struct {
	// Warmup starts the feed downloads (OISD, Disconnect, OpenPhish,
	// PhishTank) in background at startup, and keeps the module refreshing
	// them. Off by default: it downloads several feeds on every start, which
	// is an operator's call to make, not a thing to discover. Left off, the
	// first check that needs a feed starts its download, and the checks until
	// it ends get no answer from that feed.
	Warmup bool
	// WarmupInterval is how often the warmup repeats once enabled. 0 runs it
	// at startup only.
	WarmupInterval time.Duration
}

// DefaultConfig returns a configuration with sensible defaults
func DefaultConfig() *Config {
	return &Config{
		DevProxy:              "",
		Bind:                  ":8080",
		ReportRetention:       0,        // Keep reports forever by default
		RateLimit:             1,        // is in fact 2 requests per 2 seconds per IP (default)
		MaxMessageSize:        50 << 20, // 50 MiB, matching the largest message Gmail accepts
		MaxConcurrentAnalyses: 4,
		AnalysisRateLimit:     6,
		TrustedRelays:         []string{"127.0.0.0/8", "::1/128"},
		Database: DatabaseConfig{
			Type: "sqlite",
			DSN:  "happydeliver.db",
		},
		Email: EmailConfig{
			Domain:            "happydeliver.local",
			TestAddressPrefix: "test-",
			LMTPAddr:          "127.0.0.1:2525",
			ReceiverHostname:  getHostname(),
		},
		Analysis: AnalysisConfig{
			DNSTimeout:          5 * time.Second,
			HTTPTimeout:         10 * time.Second,
			MaxProbeRequests:    urlprobe.DefaultMaxRequests,
			MaxAttachedAnalyses: 5,
			RBLs:                []string{},
			DNSWLs:              []string{},
			CheckAllIPs:         false, // By default, only check the first IP
			Blacklist: BlacklistConfig{
				Warmup:         false, // Opt-in: warming downloads other people's feeds
				WarmupInterval: DefaultBlacklistWarmupInterval,
			},
			MXProbe: MXProbeConfig{
				Timeout:  12 * time.Second,
				Witness:  "gmail-smtp-in.l.google.com",
				CacheTTL: 10 * time.Minute,
			},
		},
	}
}

// ConsolidateConfig fills an Options struct by reading configuration from
// config files, environment, then command line.
//
// Should be called only one time.
func ConsolidateConfig() (opts *Config, err error) {
	// Define defaults options
	opts = DefaultConfig()

	declareFlags(opts)

	// Establish a list of possible configuration file locations
	configLocations := []string{
		"happydeliver.conf",
	}

	if home, err := os.UserConfigDir(); err == nil {
		configLocations = append(
			configLocations,
			path.Join(home, "happydeliver", "happydeliver.conf"),
			path.Join(home, "happydomain", "happydeliver.conf"),
		)
	}

	configLocations = append(configLocations, path.Join("etc", "happydeliver.conf"))

	// If config file exists, read configuration from it
	for _, filename := range configLocations {
		if _, e := os.Stat(filename); !os.IsNotExist(e) && !os.IsPermission(e) {
			log.Printf("Loading configuration from %s\n", filename)
			err = parseFile(opts, filename)
			if err != nil {
				return
			}
			break
		}
	}

	// Then, overwrite that by what is present in the environment
	err = parseEnvironmentVariables(opts)
	if err != nil {
		return
	}

	// Finaly, command line takes precedence
	err = parseCLI(opts)
	if err != nil {
		return
	}

	// Whether per-IP limits can be bypassed depends on it: say it at startup
	if len(opts.TrustedProxies) > 0 {
		log.Printf("Trusting client IP headers from: %s\n", strings.Join(opts.TrustedProxies, ", "))
	} else {
		log.Println("No trusted proxy configured: X-Forwarded-For and X-Real-IP headers are ignored, clients are identified by their socket address. If happyDeliver runs behind a reverse proxy, declare it with -trusted-proxy.")
	}

	// Allowed targets widen what anyone testing a domain can make this
	// instance connect to, so log them at startup.
	if len(opts.OutboundAllowedTargets) > 0 {
		log.Printf("The checkers of the domain test may reach public addresses, plus: %s\n", strings.Join(opts.OutboundAllowedTargets, ", "))
	}

	return
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if c.Email.Domain == "" {
		return fmt.Errorf("email domain cannot be empty")
	}

	if _, err := openapi_types.Email(fmt.Sprintf("%s1234-5678-9090@%s", c.Email.TestAddressPrefix, c.Email.Domain)).MarshalJSON(); err != nil {
		return fmt.Errorf("invalid email domain: %w", err)
	}

	roots, err := bimi.LoadVMCRoots(c.Analysis.VMCRootsFile)
	if err != nil {
		return fmt.Errorf("invalid BIMI root certificates: %w", err)
	}
	c.Analysis.VMCRoots = roots

	c.Analysis.SMIMERoots, err = msgsign.LoadRoots(c.Analysis.SMIMERootsFile)
	if err != nil {
		return fmt.Errorf("invalid S/MIME root certificates: %w", err)
	}

	if s := c.Analysis.OpenPGPKeyServer; s != "" {
		if u, err := url.Parse(s); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("invalid -openpgp-keyserver %q: expected a URL such as https://keys.openpgp.org", s)
		}
	}

	c.OutboundGuard, err = netguard.New("outbound", "-outbound-allowed-target", c.OutboundAllowedTargets)
	if err != nil {
		return fmt.Errorf("invalid -outbound-allowed-target: %w", err)
	}

	// A host name is refused: resolving it would need the very resolver
	// being configured.
	resolvers, err := sdkresolver.Parse(c.Analysis.DNSResolver)
	if err != nil {
		return fmt.Errorf("invalid DNS resolver: %w", err)
	}
	switch len(resolvers) {
	case 0:
		c.Analysis.DNSResolver = ""
	case 1:
		c.Analysis.DNSResolver = resolvers[0]
	default:
		return fmt.Errorf("invalid DNS resolver %q: give a single one", c.Analysis.DNSResolver)
	}

	if c.Database.Type != "sqlite" && c.Database.Type != "postgres" {
		return fmt.Errorf("unsupported database type: %s", c.Database.Type)
	}

	if c.Database.DSN == "" {
		return fmt.Errorf("database DSN cannot be empty")
	}

	if c.PublicURL != "" {
		public, err := normalizePublicURL(c.PublicURL)
		if err != nil {
			return fmt.Errorf("invalid public URL %q: %w", c.PublicURL, err)
		}
		c.PublicURL = public
	}

	return nil
}

// normalizePublicURL checks that raw is an http or https URL naming only a
// host, and returns it as scheme://host, an internationalised name in its
// A-labels. The interface is served at the root of its host, so a path other
// than / is refused rather than ignored.
func normalizePublicURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("host is missing")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("only a scheme and a host are expected, happyDeliver is served at the root of its host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("port is empty")
	}

	var host string
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && addr.Zone() == "" {
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		host = domainname.ASCII(u.Hostname())
		if !domainname.IsHostname(host) {
			return "", fmt.Errorf("%q is not a hostname", u.Hostname())
		}
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}

	return u.Scheme + "://" + host, nil
}

// parseLine treats a config line and place the read value in the variable
// declared to the corresponding flag.
func parseLine(o *Config, line string) (err error) {
	fields := strings.SplitN(line, "=", 2)
	orig_key := strings.TrimSpace(fields[0])
	value := strings.TrimSpace(fields[1])

	if len(value) == 0 {
		return
	}

	key := strings.TrimPrefix(strings.TrimPrefix(orig_key, "HAPPYDELIVER_"), "HAPPYDOMAIN_")
	key = strings.Replace(key, "_", "-", -1)
	key = strings.ToLower(key)

	err = flag.Set(key, value)

	return
}
