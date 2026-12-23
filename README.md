# HappyDeliver - Email Deliverability Tester

![banner](banner.webp)

An open-source email deliverability testing platform that analyzes test emails and provides detailed deliverability reports with scoring.

## Features

- **Complete Email Analysis**: Analyzes SPF, DKIM, DMARC, BIMI, ARC, SpamAssassin and rspamd scores, DNS records, blacklist status, content quality, and more
- **PGP & S/MIME Signatures**: Verifies the signature of the content, and tells who signed, whether their key is published (WKD, DNS), and what would keep recipients from trusting it
- **REST API**: Full-featured API for creating tests and retrieving reports
- **LMTP Server**: Built-in LMTP server for seamless MTA integration
- **Scoring System**: Gives A to F grades and scoring with weighted factors across dns, authentication, spam, blacklists, content, and headers
- **Database Storage**: SQLite or PostgreSQL support
- **Configurable**: via environment or config file for all settings

![A sample deliverability report](web/static/img/report.webp)

## Quick Start

### With Docker (Recommended)

The easiest way to run HappyDeliver is using the all-in-one Docker container that includes Postfix, authentication_milter, SpamAssassin, and the HappyDeliver application.

#### What's included in the Docker container:

- **Postfix MTA**: Receives emails on port 25
- **authentication_milter**: Entreprise grade email authentication
- **SpamAssassin**: Spam scoring and analysis
- **rspamd**: Second spam filter for cross-validated scoring
- **HappyDeliver API**: REST API server on port 8080
- **SQLite Database**: Persistent storage for tests and reports

#### 1. Using docker-compose

```bash
# Clone the repository
git clone https://git.nemunai.re/happyDomain/happyDeliver.git
cd happydeliver

# Edit docker-compose.yml to set your domain
# Change HAPPYDELIVER_DOMAIN environment variable and hostname

# Build and start
docker-compose up -d

# View logs
docker-compose logs -f

# Stop
docker-compose down
```

The API will be available at `http://localhost:8080` and SMTP at `localhost:25`.

#### 2. Using docker build directly

```bash
# Build the image (add --build-arg VERSION=1.2.3 to set the reported version)
docker build -t happydeliver:latest .

# Run the container
docker run -d \
  --name happydeliver \
  -p 25:25 \
  -p 8080:8080 \
  -e HAPPYDELIVER_DOMAIN=yourdomain.com \
  --hostname mail.yourdomain.com \
  -v $(pwd)/data:/var/lib/happydeliver \
  -v $(pwd)/logs:/var/log/happydeliver \
  happydeliver:latest
```

#### 3. Configure TLS Certificates (Optional but Recommended)

To enable TLS encryption for incoming SMTP connections, you can configure Postfix to use your SSL/TLS certificates. This is highly recommended for production deployments.

##### Using docker-compose

Add the certificate paths to your `docker-compose.yml`:

```yaml
environment:
  - POSTFIX_CERT_FILE=/etc/ssl/certs/mail.yourdomain.com.crt
  - POSTFIX_KEY_FILE=/etc/ssl/private/mail.yourdomain.com.key
volumes:
  - /path/to/your/certificate.crt:/etc/ssl/certs/mail.yourdomain.com.crt:ro
  - /path/to/your/private.key:/etc/ssl/private/mail.yourdomain.com.key:ro
```

##### Using docker run

```bash
docker run -d \
  --name happydeliver \
  -p 25:25 \
  -p 8080:8080 \
  -e HAPPYDELIVER_DOMAIN=yourdomain.com \
  -e POSTFIX_CERT_FILE=/etc/ssl/certs/mail.yourdomain.com.crt \
  -e POSTFIX_KEY_FILE=/etc/ssl/private/mail.yourdomain.com.key \
  --hostname mail.yourdomain.com \
  -v /path/to/your/certificate.crt:/etc/ssl/certs/mail.yourdomain.com.crt:ro \
  -v /path/to/your/private.key:/etc/ssl/private/mail.yourdomain.com.key:ro \
  -v $(pwd)/data:/var/lib/happydeliver \
  -v $(pwd)/logs:/var/log/happydeliver \
  happydeliver:latest
```

**Notes:**
- The certificate file should contain the full certificate chain (certificate + intermediate CAs)
- The private key file must be readable by the postfix user inside the container
- TLS is configured with `smtpd_tls_security_level = may`, which means it's opportunistic (STARTTLS supported but not required)
- If both environment variables are not set, Postfix will run without TLS support

#### 4. Configure Network and DNS

##### Open SMTP Port

Port 25 (SMTP) must be accessible from the internet to receive test emails:

```bash
# Check if port 25 is listening
netstat -ln | grep :25

# Allow port 25 through firewall (example with ufw)
sudo ufw allow 25/tcp

# For iptables
sudo iptables -A INPUT -p tcp --dport 25 -j ACCEPT
```

**Note:** Many ISPs and cloud providers block port 25 by default to prevent spam. You may need to request port 25 to be unblocked through your provider's support.

##### Configure DNS Records

Point your domain to the server's IP address.

```
yourdomain.com.  IN  A     203.0.113.10
yourdomain.com.  IN  AAAA  2001:db8::10
```

Replace `yourdomain.com` with the value you set for `HAPPYDELIVER_DOMAIN` and IPs accordingly.

There is no need for an MX record here since the same host will serve both HTTP and SMTP.


### Manual Build

#### 1. Build

```bash
go generate
go build -o happyDeliver ./cmd/happyDeliver
```

### 2. Run the API Server

```bash
./happyDeliver server
```

The server will start on `http://localhost:8080` by default.

#### Behind a reverse proxy?

happyDeliver ignores `X-Forwarded-For` unless you declare which proxies may set
it, with `-trusted-proxy` (`HAPPYDELIVER_TRUSTED_PROXY`). Without it, every
client behind your proxy shares the proxy address, and so a single rate
limit and a single analysis allowance.

Give the exact address of the proxy (`127.0.0.1` for one on the same host, the
proxy container address on a compose network), not the network it sits on:
every listed address may claim any client IP. The option can be repeated or
take a comma separated list, and `none` clears what a config file or the
environment already set. A warning is logged when an undeclared peer sends a
forwarded header.

Link previews and search engines need absolute URLs: of the preview image,
and of the page itself (`og:url`, canonical link). Give the address your
users reach happyDeliver on with `-public-url` (`HAPPYDELIVER_PUBLIC_URL`),
e.g. `https://happydeliver.example.com`. Without it, happyDeliver reads it
from each request, and from the `X-Forwarded-Proto` and `X-Forwarded-Host` of
a trusted proxy: have your proxy send them (nginx needs `proxy_set_header`),
or shared links will point their image, and pages their canonical URL, at
`http://` or at the proxy upstream host.

#### Mail relays in front of the MTA

Each new test received counts against the allowance of the server that sent
it, as the `Received` header written by happyDeliver's MTA gives it. When the
message reached that MTA through a relay of yours, such as a content filter
reinjecting it or a front MX, declare that relay with `-trusted-relay`
(`HAPPYDELIVER_TRUSTED_RELAY`): the server it received the message from is
counted instead, read from the `Received` header it wrote. Otherwise every test
is counted against the relay, and the whole instance shares one allowance.

Loopback is trusted by default, as in Postfix's `mynetworks`; entries add to it,
and `none` clears the list. List only machines that write their own `Received`
header, never a network that NATs arbitrary senders (such as the Docker bridge
gateway when the userland proxy is on): a trusted address is believed about the
sender, so the header below it could be forged.

#### Prometheus metrics

Set a token with `HAPPYDELIVER_METRICS_TOKEN` (`-metrics-token`) to serve
metrics on `/metrics`, to those who present it. Left unset or empty, the route
answers `404`. Generate it with `openssl rand -hex 32` for instance, and give
it to Prometheus:

```yaml
scrape_configs:
  - job_name: happydeliver
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/happydeliver.token
    static_configs:
      - targets: ["happydeliver.example.com"]
```

The token travels in clear over plain HTTP: scrape through HTTPS, or over a
network you trust.

| Metric | Labels | Description |
|--------|--------|-------------|
| `happydeliver_analyses_total` | `trigger`: `received`, `uploaded`, `reanalyzed` | Analyses completed |
| `happydeliver_analysis_errors_total` | `trigger` | Analyses that failed, or whose report could not be stored |
| `happydeliver_report_grades_total` | `grade`: `A+` to `F`, `ungraded` | New reports by grade |
| `happydeliver_section_grades_total` | `section`: `dns`, `authentication`, `blacklist`, `headers`, `spam`, `content`, `attachments`; `grade` | New reports by grade of each section |
| `happydeliver_report_score` | | Histogram of the scores of the new reports, out of 100 |
| `happydeliver_auth_results_total` | `method`: `spf`, `dkim`, `dmarc`, `bimi`, `arc`, `iprev`, `x_tls`...; `result`: `pass`, `fail`, `none`, `absent`... | New reports by authentication result; one pass is enough for a method with several results, such as DKIM |
| `happydeliver_http_requests_total` | `route`, `method`, `code` | HTTP requests, by route pattern such as `/api/report/:id` |
| `happydeliver_build_info` | `version` | Always 1 |
| `happydeliver_postfix_exporter_up` | | Whether the Postfix metrics could be read, `0` or `1` (Docker image only) |
| `postfix_*` | | Postfix activity and queue, from [postfix_exporter](https://github.com/hsn723/postfix_exporter) (Docker image only) |

The usual `go_*` and `process_*` metrics come along. Reanalyses only count in
the first two and in the HTTP requests, for a message not to weigh twice in
the others. Counters start again from zero with happyDeliver, which `rate()`
and `increase()` account for: the average score over a day, for instance, is
`increase(happydeliver_report_score_sum[1d]) / increase(happydeliver_report_score_count[1d])`.
No metric carries a domain, an address or a test ID.

#### 3. Integrate with your existing e-mail setup

It is expected your setup annotate the email with eg. opendkim, spamassassin, rspamd, ...
HappyDeliver will not perform thoses checks, it relies instead on standard software to have real world annotations.

#### Receiver Hostname

HappyDeliver filters `Authentication-Results` headers by hostname to only trust headers added by your MTA (and not headers that may have been injected by the sender). By default, it uses the system hostname (`os.Hostname()`).

If your MTA's `authserv-id` (the hostname at the beginning of `Authentication-Results` headers) differs from the machine running HappyDeliver, you must set it explicitly:

```bash
./happyDeliver server -receiver-hostname mail.example.com
```

Or via environment variable:
```bash
HAPPYDELIVER_RECEIVER_HOSTNAME=mail.example.com ./happyDeliver server
```

**How to find the correct value:** look at the `Authentication-Results` headers in a received email. They start with the authserv-id, e.g. `Authentication-Results: mail.example.com; spf=pass ...` — in this case, use `mail.example.com`.

If the value is misconfigured, HappyDeliver will log a warning when the last `Received` hop doesn't match the expected hostname.

This setting only applies to messages delivered to HappyDeliver. For an uploaded `.eml` file the authserv-id cannot be known in advance, so it is detected from the file itself: the topmost `Authentication-Results` header wins, as it was written by the last server that handled the message. Both the source and the authserv-id that was trusted are recorded in the report (`source`, `authserv_id`, `authserv_ids_found`).

#### Attachment Analysis

HappyDeliver reads the files a message carries alongside its body: file type mismatches (a `.pdf` that is really an executable, `.pdf.exe` double extensions), Office macros, PDF active content, scripts, nested and password-protected archives. Two optional external scanners improve detection:

- **ClamAV**: point HappyDeliver at a running `clamd` daemon:

  ```bash
  ./happyDeliver server -clamav-address tcp://127.0.0.1:3310
  # or a unix socket:
  ./happyDeliver server -clamav-address unix:///run/clamav/clamd.sock
  ```

  With docker compose, start the bundled ClamAV service (requires ~1.5 GB RAM): `docker compose --profile clamav up -d`, then set `HAPPYDELIVER_CLAMAV_ADDRESS=tcp://clamav:3310`.

- **VirusTotal**: attachment SHA-256 hashes are looked up against the VirusTotal database (file content is *not* shared):

  ```bash
  ./happyDeliver server -virustotal-api-key YOUR_API_KEY
  ```

  Add `-virustotal-upload` to also submit files unknown to VirusTotal for analysis. **Warning:** uploaded files are shared with the VirusTotal community; do not enable it if test emails may contain confidential documents. Note the free API tier is limited to 4 requests/minute.

Related options: `-scan-timeout` (default 30s) bounds the reading of one attachment, and `-max-attachment-size` (default 25 MiB) caps the size of the attachments whose content is analyzed. A file above that size is still named, sized and hashed in the report; only its content is left unread. When no scanner is configured, the checks HappyDeliver runs itself still apply and scanner verdicts are reported as `disabled` without affecting the score.

#### Domain Blacklist Sources

The domain check (`/domain/<name>`) queries free blocklists (DNSBLs, Quad9, OISD, OpenPhish, Disconnect, PhishTank, …) out of the box. The following sources only run once the operator supplies a key:

| Flag | Sources |
|---|---|
| `-blacklist-abusech-auth-key` | abuse.ch URLhaus, ThreatFox and MalwareBazaar (free account at [auth.abuse.ch](https://auth.abuse.ch/)) |
| `-blacklist-otx-api-key` | AlienVault OTX (free account) |
| `-blacklist-pulsedive-api-key` | Pulsedive (free account) |
| `-blacklist-criminalip-api-key` | Criminal IP (free tier: 100 requests/day) |
| `-virustotal-api-key` | VirusTotal (free tier: 4 requests/minute; shared with attachment scanning, see above) |
| `-blacklist-safebrowsing-api-key` | Google Safe Browsing |

As any other option, each can be given through the environment, e.g. `HAPPYDELIVER_BLACKLIST_ABUSECH_AUTH_KEY`.

#### Domain Test: Receiving Policies

Beyond the records a received message is also checked against (MX, SPF, DMARC, BIMI), the domain test (`/domain/<name>`) reads the policies a domain publishes about the mail it receives: **MTA-STS** (the `_mta-sts` record and the policy fetched from `https://mta-sts.<domain>/.well-known/mta-sts.txt`, checked against the MX records), **TLS-RPT** (`_smtp._tls`) and **DNSSEC**, along with the MX hosts publishing **DANE** TLSA records. They are never looked up when analyzing a received message. Absent, they are only suggested; published but broken (an enforced MTA-STS policy leaving an MX out, a broken DNSSEC chain), they cost points of the domain score.

DNSSEC needs a validating resolver to tell a signed zone from a forged answer:

| Flag | Environment variable | Default | Description |
|------|----------------------|---------|-------------|
| `-dns-resolver` | `HAPPYDELIVER_DNS_RESOLVER` | first `nameserver` of `/etc/resolv.conf` | DNSSEC-validating resolver (`ip` or `ip:port`) asked for DNSSEC and TLSA records, and by the blacklist, SMTP, TLS and DANE checkers for their recursive queries. A host name is refused. With a resolver that does not validate, signed zones are reported as *unvalidated*; DNSBLs refuse the large public resolvers |

#### Domain Test: Mail Servers

The domain page also probes the MX of the domain on port 25, as a sending server delivering to it would (`POST /api/domain/mail-servers`, asked in parallel of `POST /api/domain` as it can take tens of seconds): TCP reachability of every address of every MX, 220 banner, EHLO, STARTTLS and the certificate presented (through [checker-smtp](https://git.happydns.org/checker-smtp) and [checker-tls](https://git.happydns.org/checker-tls)), DANE TLSA matching ([checker-dane](https://git.happydns.org/checker-dane)), reverse DNS, and whether the null sender, `postmaster@` and relaying are accepted. **No mail is sent**: every transaction stops at `RCPT`. It is graded on its own: A+ is reserved to domains deploying MTA-STS in enforce mode or DANE correctly; an open relay or authentication offered in clear yields an F. The analysis of a received message never connects to any MX.

Safeguards: addresses not routable on the Internet are never connected to (unless listed in `-outbound-allowed-target`), results are cached per domain, and the probes are limited per client address and per domain. The open relay test sends `RCPT TO:<relay-test@DOMAIN>`, `DOMAIN` being the receiving domain of the instance (`-domain`), so a relay accepting it would only bring the message back to you; it is skipped while that domain is the default `happydeliver.local`. When no MX answers and neither does a server known to accept connections, the result says this instance cannot reach port 25 instead of blaming the domain.

| Flag | Environment variable | Default | Description |
|------|----------------------|---------|-------------|
| `-disable-mx-probes` | `HAPPYDELIVER_DISABLE_MX_PROBES` | *enabled* | Turn the probes off, for hosts blocking outbound port 25 (the section disappears from the web UI) |
| `-mx-probe-helo` | `HAPPYDELIVER_MX_PROBE_HELO` | `-receiver-hostname` | Hostname announced in EHLO; give it matching A and PTR records, or some MX refuse the connection |
| `-mx-probe-timeout` | `HAPPYDELIVER_MX_PROBE_TIMEOUT` | `12s` | Timeout of the probe of one MX address |
| `-mx-probe-witness` | `HAPPYDELIVER_MX_PROBE_WITNESS` | `gmail-smtp-in.l.google.com` | MX known to accept connections, to tell a blocked port 25 from servers that are down |
| `-mx-probe-cache-ttl` | `HAPPYDELIVER_MX_PROBE_CACHE_TTL` | `10m` | How long the result of a domain is reused |
| `-outbound-allowed-target` | `HAPPYDELIVER_OUTBOUND_ALLOWED_TARGET` or `HAPPYDOMAIN_OUTBOUND_ALLOWED_TARGET` | *public addresses only* | IP address or CIDR block the probes may reach although it is not publicly routable, as happyDomain's option of the same name; repeated or comma separated, `none` clears it. Anyone testing a domain whose MX points there gets the instance to connect to it |

#### PGP and S/MIME Signatures

When the content of a message is signed, the report tells whether the signature still matches it, who made it, and what would keep a recipient from verifying it: a key that is missing, expired or revoked, a certificate no mail client recognizes, an address other than the `From` one. Only a signature that no longer matches costs points (10, on the content grade); a message without signature loses none. OpenPGP keys are read from the message itself (attached, or in its `Autocrypt` header), and looked for where the sender may publish them; none is ever kept. Encrypted messages are recognized but not decrypted, so their content is left out of the grade. Certificate revocation (OCSP, CRL) is not checked.

| Flag | Environment variable | Default | Description |
|------|----------------------|---------|-------------|
| `-openpgp-keyserver` | `HAPPYDELIVER_OPENPGP_KEYSERVER` | *none* | URL of a keyserver to look the key up on, such as `https://keys.openpgp.org` (any server speaking its VKS interface). See below what it learns |
| `-smime-roots` | `HAPPYDELIVER_SMIME_ROOTS` | *the authorities Mozilla trusts for email* | PEM file of the authorities recognized for S/MIME, for an organization running its own. It replaces the embedded list. `none` leaves the issuers unexamined |

For a message signed with OpenPGP, and only then, the key is looked up by the `From` address in two places its domain controls: its Web Key Directory (HTTPS requests to `openpgpkey.<domain>` or `<domain>`) and an `OPENPGPKEY` DNS record, which only counts when the resolver of `-dns-resolver` validates it with DNSSEC. The report tells whether the signing key is published there, and otherwise the exact URL and DNS name to publish it at. Looking on a keyserver is off by default because it tells a third party about your users: it receives the address of the sender and the fingerprint of their key.

#### Postfix LMTP Transport

You'll obtain the best results with a custom [transport rule](https://www.postfix.org/transport.5.html) using LMTP.

1. Start the HappyDeliver server with LMTP enabled (default listens on `127.0.0.1:2525`):

  ```bash
  ./happyDeliver server
  ```

  You can customize the LMTP address with the `-lmtp-addr` flag or in the config file.

2. Create the file `/etc/postfix/transport_happydeliver` with the following content:

  ```
  # Transport map - route test emails to happyDeliver LMTP server
  # Pattern: test-<base32-uuid>@yourdomain.com -> LMTP on localhost:2525

  /^test-[a-zA-Z2-7-]{26,30}@yourdomain\.com$/  lmtp:inet:127.0.0.1:2525
  ```

3. Append the created file to `transport_maps` in your `main.cf`:

  ```diff
  -transport_maps = texthash:/etc/postfix/transport
  +transport_maps = texthash:/etc/postfix/transport, pcre:/etc/postfix/transport_happydeliver
  ```

  If your `transport_maps` option is not set, just append this line:

  ```
  transport_maps = pcre:/etc/postfix/transport_happydeliver
  ```

  Note: to use the `pcre:` type, you need to have `postfix-pcre` installed.

4. Reload Postfix configuration:

  ```bash
  postfix reload
  ```

#### 4. Create a Test

```bash
curl -X POST http://localhost:8080/api/test
```

Response:
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "test-kfauqaao-ukj2if3n-fgrfkiafaa@localhost",
  "status": "pending",
  "message": "Send your test email to the address above"
}
```

#### 5. Send Test Email

Send a test email to the address provided (you'll need to configure your MTA to route emails to the analyzer - see MTA Integration below).

Alternatively, upload a message you already received elsewhere (no test address needed!), the report is produced immediately:

```bash
curl -F "file=@message.eml" http://localhost:8080/api/test/upload
```

Only what the file already carries can be reported: SPF, DKIM, DMARC, ARC, BIMI, reverse DNS, transport encryption and the spam filters' verdicts are all produced by the server that receives a message, so an uploaded file only has them if that server wrote them. The report records `"source": "uploaded"` so a missing verdict is not mistaken for a misconfiguration of your instance.

The content, though, is in the file. With `-rspamd-scan-url` set to an rspamd normal worker (`http://127.0.0.1:11333` in the bundled image), an uploaded message is submitted to it and what it observes about the content (hidden text, a linked image standing in for the whole message, an archive inside an archive, a link to a domain listed for phishing) is reported as advice in the content section, just as it is for a message received over SMTP. The bundled image sets it to its own rspamd, so this works out of the box; it is off by default for a binary run on its own.

The scan is deliberately envelope-less: no client IP, HELO or MAIL FROM is claimed, because an uploaded file has no SMTP connection behind it and reconstructing one from `Received:` headers would describe whichever relay wrote them rather than the sender under test. Everything rspamd derives from a connection is therefore meaningless in such a scan, so only the content observations are read out of it: the **spam score of the report is not affected**, and an uploaded message keeps whatever verdict its own headers carried. Note also that checking link reputation means DNS queries to public URI blocklists for every upload, from your instance's resolver.

These settings control this endpoint:

| Flag | Environment variable | Default | Description |
|------|----------------------|---------|-------------|
| `-disable-eml-upload` | `HAPPYDELIVER_DISABLE_EML_UPLOAD` | *enabled* | Turn the upload endpoint off (it also hides the widget in the web UI) |
| `-max-message-size` | `HAPPYDELIVER_MAX_MESSAGE_SIZE` | `52428800` (50 MiB) | Maximum size in bytes of a message, matching the largest message Gmail accepts. It caps uploaded files, and is also announced as the SMTP `SIZE` limit by the LMTP receiver |
| `-analysis-rate-limit` | `HAPPYDELIVER_ANALYSIS_RATE_LIMIT` | `6` | How many analyses one IP may cause each minute, on top of the general `-rate-limit`: uploads and reanalyses from that client IP, and messages for a new test received from that sending server IP (as your MTA wrote it in the topmost `Received:` header), all counted together with the attached messages analyzed along with them. An attached message over the limit is left to be analyzed on request. A message over the limit is deferred with a `450`, so your MTA keeps it and hands it over again later. `0` lifts it |
| `-max-concurrent-analyses` | `HAPPYDELIVER_MAX_CONCURRENT_ANALYSES` | `4` | How many uploads and reanalyses the API runs at the same time. Each one may fetch up to 100 URLs, so this is what keeps a burst of requests from becoming a burst of connections to third parties. A request finding no room waits 10 seconds, then gets a `503` with `Retry-After`. `0` lifts the bound. Received messages are not counted here: each LMTP delivery runs its analysis at once, so their number is bounded by your MTA's concurrency towards the LMTP receiver (`lmtp_destination_concurrency_limit` in Postfix, 20 by default; the bundled image sets it to 4 through `POSTFIX_LMTP_CONCURRENCY`) |
| `-max-attached-analyses` | `HAPPYDELIVER_MAX_ATTACHED_ANALYSES` | `5` | How many of the messages attached (`message/rfc822`) to a message are analyzed automatically, each one costing a whole analysis. They are analyzed in the background once its report is available, two at a time, on top of `-max-concurrent-analyses`. The others can be analyzed one by one from its report, as can those a restart interrupts. `0` leaves them all to be analyzed on request |
| `-rspamd-scan-url` | `HAPPYDELIVER_RSPAMD_SCAN_URL` | *unset standalone; `http://127.0.0.1:11333` in the image* | rspamd **normal worker** to submit an uploaded message to, for what it can say about the content. Not the controller `-rspamd-api-url` names: the controller answers `/checkv2` too, but behind its password. Unset leaves uploads unscanned |

Note that an uploaded message is stored and listed like any other report; disable the upload endpoint, or the public listing with `-disable-test-list`, if that does not suit your instance.

Whether received or uploaded, a message has the links and images it carries fetched from your instance, to report the dead ones. Since anyone can submit a message, these probes are bounded: at most 100 distinct URLs and 100 requests per message (each redirection and each `GET` retried after a refused `HEAD` counting as one, at most 6 redirections per URL; `-max-probe-requests`, `HAPPYDELIVER_MAX_PROBE_REQUESTS`, changes the latter, `0` lifting it), 32 requests in flight for the whole instance, 2 to any one domain and 4 to any one IP address, whatever names reach it (redirections included), never an address outside the public internet, and only the standard web ports 80 and 443 (`-probe-any-port`, `HAPPYDELIVER_PROBE_ANY_PORT`, lifts the latter). What is left out is reported as unchecked. BIMI logos and certificates are likewise fetched on port 443 only, unless `-probe-any-port` is set.

#### 6. Get Report

```bash
curl http://localhost:8080/api/report/550e8400-e29b-41d4-a716-446655440000
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/test` | POST | Create a new deliverability test |
| `/api/test/upload` | POST | Analyze an uploaded `.eml` file (multipart, field `file`) |
| `/api/test/{id}` | GET | Get test metadata and status |
| `/api/report/{id}` | GET | Get detailed analysis report |
| `/api/report/{id}/raw` | GET | Get raw annotated email |
| `/api/status` | GET | Service health and status (503 when unhealthy) |
| `/api/domain` | POST | Test the DNS configuration, receiving policies and reputation of a domain |
| `/api/domain/mail-servers` | POST | Probe the MX of a domain on port 25 (no mail sent) |
| `/metrics` | GET | Prometheus metrics, when a token is set (see [Prometheus metrics](#prometheus-metrics)) |

## Email Analyzer (CLI Mode)

For manual testing or debugging, you can analyze emails from the command line:

```bash
cat email.eml | ./happyDeliver analyze
```

Or specify recipient explicitly:

```bash
cat email.eml | ./happyDeliver analyze -recipient test-uuid@yourdomain.com
```

For a message received by *another* server (an archive, a mail from your inbox), add `-eml` so the authserv-id is taken from the file instead of `-receiver-hostname`:

```bash
cat inbox-message.eml | ./happyDeliver analyze -eml -json
```

**Note:** In production, emails are delivered via LMTP (see integration instructions above).

## Go Libraries

Beyond the server and CLI, HappyDeliver publishes some of its email checks as
standalone Go libraries under `pkg/`, so you can embed the same validation
logic in your own tools without running the whole platform. They have no
dependency on the server, its API or a database, and reach the network only
through interfaces you provide (so they are easy to test and to point at your
own resolver or HTTP client).

### `pkg/bimi`: BIMI validation

Validate [BIMI](https://bimigroup.org/) records and the assets they reference
(the SVG Tiny Portable/Secure logo and the Verified Mark Certificate, or VMC),
and get back, for each record, the detailed evidence explaining *why* it is
valid or not (rather than a bare yes/no).

```go
import "git.happydns.org/happyDeliver/pkg/bimi"

v := bimi.NewValidator()
rec, err := v.Analyze(ctx, "example.com", "default")
// rec.Valid, rec.Error, rec.Checks (per-asset evidence) and rec.VMC
```

You can also call the individual checks directly when you already hold the
inputs: `ParseRecord` (a record string), `CheckLogoXML` / `CheckLogoSVGTinyPS`
(an SVG document), or `AnalyzeVMC` (a PEM certificate chain).

### `pkg/maildate`: strict email dates

Read the dates of an email as [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322)
defines them, obsolete syntax included, and refuse the ones it does not allow,
such as a day of week that is not the one of the date.

```go
import "git.happydns.org/happyDeliver/pkg/maildate"

date, err := maildate.Parse("Mon, 02 Jan 2006 15:04:05 +0000")
// date.Time, and date.Obsolete for a syntax senders must no longer write
```

The error wraps `ErrSyntax`, `ErrOutOfRange` or `ErrDayOfWeek`, according to
what is wrong.

More checks (SPF, DKIM, DMARC, ...) will be made available as libraries here
over time.

## Use with HappyDomain

HappyDeliver can be driven by [HappyDomain](https://happydomain.org) through
the [`checker-happydeliver`](https://git.nemunai.re/happyDomain/checker-happydeliver)
plugin, so the deliverability of a domain you manage is monitored alongside
its DNS and inbound SMTP posture.

How it works:

1. Attach the **Outbound deliverability** checker to the mail service of a zone
   in HappyDomain. Point it at a HappyDeliver instance via `happydeliver_url`;
   operators can configure a default instance globally.
2. On each run, the checker calls `POST /api/test` to allocate a fresh
   recipient address, prompts the user (or an automated sender) to mail it from
   the tested domain, then polls `GET /api/test/{id}` until the report is
   ready.
3. The structured report from `GET /api/report/{id}` is translated into
   HappyDomain rule states: CRIT/WARN/INFO on SPF, DKIM, DMARC, alignment, spam
   score, blacklists and headers, plus an overall score threshold
   (`min_score`/`warn_score`).
4. Runs repeat on a configurable interval so a regression in deliverability (a
   new RBL listing, a DKIM key rotation gone wrong, a broken SPF include, ...)
   surfaces as a domain-level alert in HappyDomain.

See the [`checker-happydeliver` repository](https://git.nemunai.re/happyDomain/checker-happydeliver)
for build instructions and the full list of run options.

## Scoring System

The deliverability score is calculated from A to F based on:

- **DNS**: Step-by-step analysis of PTR, Forward-Confirmed Reverse DNS, MX, SPF, DKIM, DMARC and BIMI records
- **Authentication**: IPRev, SPF, DKIM, DMARC, BIMI and ARC validation
- **Blacklist**: RBL/DNSBL checks
- **Headers**: Required headers, MIME structure, Domain alignment
- **Spam**: SpamAssassin and rspamd scores (combined 50/50)
- **Content**: HTML quality, links, images, unsubscribe

## Funding

This project is funded through [NGI Zero Core](https://nlnet.nl/core), a fund established by [NLnet](https://nlnet.nl) with financial support from the European Commission's [Next Generation Internet](https://ngi.eu) program. Learn more at the [NLnet project page](https://nlnet.nl/project/happyDomain).

[<img src="https://nlnet.nl/logo/banner.png" alt="NLnet foundation logo" width="20%" />](https://nlnet.nl)
[<img src="https://nlnet.nl/image/logos/NGI0_tag.svg" alt="NGI Zero Logo" width="20%" />](https://nlnet.nl/core)

## License

GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)

The datasets an email is read against, under `pkg/emaildata/`, are third-party
material used verbatim under their own licenses: the URL shortener domain list
under CC-BY-SA-4.0, the Can I email client support data under MIT. See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
