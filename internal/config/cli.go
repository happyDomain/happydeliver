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
	"flag"

	"git.happydns.org/happyDeliver/pkg/bimi"
	"git.happydns.org/happyDeliver/pkg/msgsign"
)

// declareFlags registers flags for the structure Options.
func declareFlags(o *Config) {
	flag.StringVar(&o.DevProxy, "dev", o.DevProxy, "Proxify traffic to this host for static assets")
	flag.StringVar(&o.Bind, "bind", o.Bind, "Bind port/socket")
	flag.Var(&ProxyList{&o.TrustedProxies}, "trusted-proxy", "Exact IP address (or CIDR block) of a reverse proxy allowed to set X-Forwarded-For/X-Real-IP, and X-Forwarded-Proto/X-Forwarded-Host for the absolute URLs of link previews and canonical links unless -public-url is set; may be repeated or comma separated; use \"none\" to clear what a config file or the environment already set; empty (default) trusts no proxy")
	flag.StringVar(&o.PublicURL, "public-url", o.PublicURL, "Scheme and host the web interface is reached on, e.g. https://happydeliver.example.com, for the absolute URLs of link previews and canonical links (default: read from each request, and from X-Forwarded-Proto/X-Forwarded-Host of a trusted proxy)")
	flag.StringVar(&o.Database.Type, "database-type", o.Database.Type, "Select the database type between sqlite, postgres")
	flag.StringVar(&o.Database.DSN, "database-dsn", o.Database.DSN, "Database DSN or path")
	flag.StringVar(&o.Email.Domain, "domain", o.Email.Domain, "Domain used to receive emails")
	flag.StringVar(&o.Email.TestAddressPrefix, "address-prefix", o.Email.TestAddressPrefix, "Expected email adress prefix (deny address that doesn't start with this prefix)")
	flag.StringVar(&o.Email.LMTPAddr, "lmtp-addr", o.Email.LMTPAddr, "LMTP server listen address")
	flag.StringVar(&o.Email.ReceiverHostname, "receiver-hostname", o.Email.ReceiverHostname, "Hostname used to filter Authentication-Results headers (defaults to os.Hostname())")
	flag.DurationVar(&o.Analysis.DNSTimeout, "dns-timeout", o.Analysis.DNSTimeout, "Timeout when performing DNS query")
	flag.StringVar(&o.Analysis.DNSResolver, "dns-resolver", o.Analysis.DNSResolver, "DNSSEC-validating resolver (ip or ip:port) the domain test uses for DNSSEC and DANE, and the checkers for their recursive queries; DNSBLs refuse the large public resolvers (default: /etc/resolv.conf)")
	flag.DurationVar(&o.Analysis.HTTPTimeout, "http-timeout", o.Analysis.HTTPTimeout, "Timeout when performing HTTP query")
	flag.UintVar(&o.Analysis.MaxProbeRequests, "max-probe-requests", o.Analysis.MaxProbeRequests, "Maximum number of requests the URL probes of one message may send, redirections included (0 = unlimited)")
	flag.UintVar(&o.Analysis.MaxAttachedAnalyses, "max-attached-analyses", o.Analysis.MaxAttachedAnalyses, "Maximum number of messages attached to a message that are analyzed automatically, in the background (0 = none); the others can be analyzed one by one from its report")
	flag.BoolVar(&o.Analysis.ProbeAnyPort, "probe-any-port", o.Analysis.ProbeAnyPort, "Let the URL probes and BIMI fetches connect to any port of a public host, not only to 80 and 443 (443 for BIMI)")
	flag.Var(&StringArray{&o.Analysis.RBLs}, "rbl", "Append a RBL (use this option multiple time to append multiple RBLs)")
	flag.BoolVar(&o.Analysis.CheckAllIPs, "check-all-ips", o.Analysis.CheckAllIPs, "Check all IPs found in email headers against RBLs (not just the first one)")
	flag.StringVar(&o.Analysis.RspamdAPIURL, "rspamd-api-url", o.Analysis.RspamdAPIURL, "rspamd API URL for symbol descriptions (default: use embedded list)")
	flag.StringVar(&o.Analysis.RspamdScanURL, "rspamd-scan-url", o.Analysis.RspamdScanURL, "rspamd normal worker URL to submit uploaded messages to for a content scan, e.g. http://127.0.0.1:11333 (default: do not scan uploads)")
	flag.StringVar(&o.Analysis.VMCRootsFile, "bimi-vmc-roots", o.Analysis.VMCRootsFile, `PEM file of trusted BIMI root certificates ("`+bimi.DisableVMCRoots+`" to skip the check; default: use embedded bundle)`)
	flag.StringVar(&o.Analysis.OpenPGPKeyServer, "openpgp-keyserver", o.Analysis.OpenPGPKeyServer, "URL of a keyserver to ask for the key of PGP signed messages, e.g. https://keys.openpgp.org; it learns the address of their senders (default: ask none)")
	flag.StringVar(&o.Analysis.SMIMERootsFile, "smime-roots", o.Analysis.SMIMERootsFile, `PEM file of the authorities recognized for S/MIME signatures ("`+msgsign.DisableRoots+`" to skip the check; default: those Mozilla trusts for email)`)
	flag.BoolVar(&o.Analysis.Blacklist.Warmup, "blacklist-warmup", o.Analysis.Blacklist.Warmup, "Download the blacklist feeds in background at startup instead of leaving it to the first check that needs them")
	flag.DurationVar(&o.Analysis.Blacklist.WarmupInterval, "blacklist-warmup-interval", o.Analysis.Blacklist.WarmupInterval, "How often the blacklist feed cache warmup repeats once enabled, to keep the feeds refreshed on a quiet instance (keep it under 48h). 0 = at startup only")
	flag.DurationVar(&o.ReportRetention, "report-retention", o.ReportRetention, "How long to keep reports (e.g., 168h, 720h). 0 = keep forever")
	flag.UintVar(&o.RateLimit, "rate-limit", o.RateLimit, "API rate limit (requests per second per IP)")
	flag.Var(&TargetList{&o.OutboundAllowedTargets}, "outbound-allowed-target", "IP address (or CIDR block) that the mail server probes of the domain test (SMTP, TLS, DANE) may reach even though it is not publicly routable, as happyDomain's option of the same name; may be repeated or comma separated; use \"none\" to clear what a config file or the environment already set; empty (default) allows public addresses only")
	flag.Var(&ProxyList{&o.TrustedRelays}, "trusted-relay", "Exact IP address (or CIDR block) of a mail relay in front of the MTA (content filter, front MX) whose Received header is believed about the address of its client, for the analysis rate limit; may be repeated or comma separated, and adds to the default loopback; use \"none\" to clear the list")
	flag.UintVar(&o.AnalysisRateLimit, "analysis-rate-limit", o.AnalysisRateLimit, "Analyses allowed per minute per IP: uploads and reanalyses from a client IP, and new tests received from a sending server IP, all counted together (0 = no limit)")
	flag.Var(&URL{&o.SurveyURL}, "survey-url", "URL for user feedback survey")
	flag.StringVar(&o.CustomLogoURL, "custom-logo-url", o.CustomLogoURL, "URL for custom logo image in the web UI")
	flag.BoolVar(&o.DisableTestList, "disable-test-list", o.DisableTestList, "Disable the public test listing endpoint")
	flag.BoolVar(&o.DisableEmlUpload, "disable-eml-upload", o.DisableEmlUpload, "Disable the EML file upload endpoint")
	flag.UintVar(&o.MaxConcurrentAnalyses, "max-concurrent-analyses", o.MaxConcurrentAnalyses, "Maximum number of uploads and reanalyses the API runs at the same time (0 = unlimited); received messages are bounded by the MTA's LMTP concurrency instead")
	flag.BoolVar(&o.DisableMXProbes, "disable-mx-probes", o.DisableMXProbes, "Disable the Mail Servers section of the domain test, which connects to the MX of the tested domain on port 25")
	flag.DurationVar(&o.Analysis.MXProbe.Timeout, "mx-probe-timeout", o.Analysis.MXProbe.Timeout, "Timeout of the SMTP probe of one MX address")
	flag.StringVar(&o.Analysis.MXProbe.HeloName, "mx-probe-helo", o.Analysis.MXProbe.HeloName, "Hostname announced in EHLO when probing MX (default: -receiver-hostname); give it matching A and PTR records")
	flag.StringVar(&o.Analysis.MXProbe.Witness, "mx-probe-witness", o.Analysis.MXProbe.Witness, "MX host known to accept connections on port 25, used to tell when this instance cannot reach port 25 at all")
	flag.DurationVar(&o.Analysis.MXProbe.CacheTTL, "mx-probe-cache-ttl", o.Analysis.MXProbe.CacheTTL, "How long the Mail Servers result of a domain is reused before probing it again")
	flag.StringVar(&o.MetricsToken, "metrics-token", o.MetricsToken, "Bearer token Prometheus has to present to read /metrics; prefer the environment or a config file, as the command line shows in the process list (default: /metrics is disabled)")
	flag.Int64Var(&o.MaxMessageSize, "max-message-size", o.MaxMessageSize, "Maximum size in bytes of a message, received over LMTP or uploaded as EML")

	// Others flags are declared in some other files likes sources, storages, ... when they need specials configurations
}

// parseCLI parse the flags and treats extra args as configuration filename.
func parseCLI(o *Config) error {
	flag.Parse()

	return nil
}
