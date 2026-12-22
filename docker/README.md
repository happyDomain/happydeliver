# happyDeliver Docker Configuration

This directory contains all configuration files for the all-in-one Docker container.

## Architecture

The Docker container integrates multiple components:

- **Postfix**: Mail Transfer Agent (MTA) that receives emails on port 25
- **OpenDKIM**: DKIM signature verification
- **OpenDMARC**: DMARC policy validation
- **SpamAssassin**: Spam scoring and content analysis
- **happyDeliver**: Go application (API server + email analyzer)
- **postfix_exporter**: Postfix metrics, which happyDeliver relays on `/metrics`
- **Supervisor**: Process manager that runs all services

## Directory Structure

```
docker/
├── postfix/
│   ├── main.cf              # Postfix main configuration
│   ├── master.cf            # Postfix service definitions
│   └── transport_maps       # Email routing rules
├── opendkim/
│   └── opendkim.conf        # DKIM verification config
├── opendmarc/
│   └── opendmarc.conf       # DMARC validation config
├── spamassassin/
│   └── local.cf             # SpamAssassin rules and scoring
├── supervisor/
│   └── supervisord.conf     # Supervisor service definitions
├── entrypoint.sh            # Container initialization script
├── run-postfix.sh           # Postfix launcher for supervisord
└── config.docker.yaml       # happyDeliver default config
```

## Configuration Details

### Postfix (postfix/)

**main.cf**: Core Postfix settings
- Configures hostname, domain, and network interfaces
- Sets up milter integration for OpenDKIM and OpenDMARC
- Configures SPF policy checking
- Routes emails through SpamAssassin content filter
- Uses transport_maps to route test emails to happyDeliver
- Limits the messages and recipients accepted per minute from one SMTP client (`POSTFIX_MESSAGE_RATE_LIMIT`)
- Limits the messages handed to happyDeliver at once, hence the analyses of received messages running at the same time (`POSTFIX_LMTP_CONCURRENCY`)

**master.cf**: Service definitions
- Defines SMTP service with content filtering
- Sets up SPF policy service (postfix-policyd-spf-perl)
- Configures SpamAssassin content filter
- Defines happydeliver pipe for email analysis

**transport_maps**: PCRE-based routing
- Matches test-UUID@domain emails
- Routes them to the happydeliver pipe

### OpenDKIM (opendkim/)

**opendkim.conf**: DKIM verification settings
- Operates in verification-only mode
- Adds Authentication-Results headers
- Socket communication with Postfix via milter
- 5-second DNS timeout

### OpenDMARC (opendmarc/)

**opendmarc.conf**: DMARC validation settings
- Validates DMARC policies
- Adds results to Authentication-Results headers
- Does not reject emails (analysis mode only)
- Socket communication with Postfix via milter

### SpamAssassin (spamassassin/)

**local.cf**: Spam detection rules
- Enables network tests (RBL checks)
- SPF and DKIM checking
- Required score: 5.0 (standard threshold)
- Adds detailed spam report headers
- 5-second RBL timeout

### Supervisor (supervisor/)

**supervisord.conf**: Service orchestration
- Runs all services as daemons
- Start order: OpenDKIM → OpenDMARC → SpamAssassin → Postfix → API
- Automatic restart on failure
- Centralized logging

### Entrypoint Script (entrypoint.sh)

Initialization script that:
1. Creates required directories and sets permissions
2. Replaces configuration placeholders with environment variables
3. Initializes Postfix (aliases, transport maps)
4. Updates SpamAssassin rules
5. Starts Supervisor to launch all services

### happyDeliver Config (config.docker.yaml)

Default configuration for the Docker environment:
- API server on 0.0.0.0:8080
- SQLite database at /var/lib/happydeliver/happydeliver.db
- Configurable domain for test emails
- RBL servers for blacklist checking
- Timeouts for DNS and HTTP checks

## Environment Variables

The container accepts these environment variables:

- `HAPPYDELIVER_DOMAIN`: Email domain for test addresses (default: happydeliver.local)
- `HAPPYDELIVER_RECEIVER_HOSTNAME`: Hostname used to filter `Authentication-Results` headers (see below)
- `HAPPYDELIVER_PUBLIC_URL`: Scheme and host users reach the web interface on, e.g. `https://happydeliver.example.com`, for the absolute URLs of link previews and canonical links. Unset, it is read from each request, and from the forwarded headers of a trusted proxy
- `HAPPYDELIVER_TRUSTED_PROXY`: Exact address of the reverse proxy in front of the web interface, if any, so that its `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are honoured (the last two give the absolute URLs of link previews and canonical links, unless `HAPPYDELIVER_PUBLIC_URL` is set). Unset, forwarded headers are ignored
- `HAPPYDELIVER_TRUSTED_RELAY`: Exact address of a mail relay in front of the embedded Postfix (a front MX), if any, so that new tests are counted against the server it received them from rather than against the relay. Loopback is always trusted; never list the Docker bridge gateway
- `HAPPYDELIVER_METRICS_TOKEN`: Bearer token Prometheus has to present to read `/metrics`. Unset or empty, the route answers 404
- `POSTFIX_CERT_FILE` / `POSTFIX_KEY_FILE`: TLS certificate and key paths for Postfix SMTP
- `POSTFIX_MESSAGE_RATE_LIMIT`: Messages, and recipients, Postfix accepts per minute from one SMTP client, beyond which it answers a temporary error (default: 20, `0` for no limit). happyDeliver also holds each sending IP to `HAPPYDELIVER_ANALYSIS_RATE_LIMIT` new tests a minute; this one turns a flood away before it reaches the queue
- `POSTFIX_LMTP_CONCURRENCY`: Messages Postfix hands over to happyDeliver at the same time, each one being analysed as it is delivered (default: 4). This is what bounds the analyses of received messages, as `HAPPYDELIVER_MAX_CONCURRENT_ANALYSES` bounds those of uploads and reanalyses; the two add up. Messages beyond it wait in Postfix's queue and are delivered as soon as one is done, without the delay of a retry

### Receiver Hostname

happyDeliver filters `Authentication-Results` headers by hostname to only trust results from the expected MTA. By default, it uses the system hostname (i.e., the container's `--hostname`).

In the all-in-one Docker container, the container hostname is also used as the `authserv-id` in the embedded Postfix and authentication_milter, so everything matches automatically.

**When bypassing the embedded Postfix** (e.g., routing emails from your own MTA via LMTP), your MTA's `authserv-id` will likely differ from the container hostname. In that case, set `HAPPYDELIVER_RECEIVER_HOSTNAME` to your MTA's hostname:

```bash
docker run -d \
  -e HAPPYDELIVER_DOMAIN=example.com \
  -e HAPPYDELIVER_RECEIVER_HOSTNAME=mail.example.com \
  ...
```

To find the correct value, look at the `Authentication-Results` headers in a received email — they start with the authserv-id, e.g. `Authentication-Results: mail.example.com; spf=pass ...`.

If the value is misconfigured, happyDeliver will log a warning when the last `Received` hop doesn't match the expected hostname.

Example (all-in-one, no override needed):
```bash
docker run -e HAPPYDELIVER_DOMAIN=example.com --hostname mail.example.com ...
```

Example (external MTA integration):
```bash
docker run -e HAPPYDELIVER_DOMAIN=example.com -e HAPPYDELIVER_RECEIVER_HOSTNAME=mail.example.com ...
```

## Volumes

**Required volumes:**
- `/var/lib/happydeliver`: Database and persistent data
- `/var/log/happydeliver`: Log files of the services supervisord runs. It rotates each of them at 50 MB, and keeps 10 old files

**Optional volumes:**
- `/etc/happydeliver/config.yaml`: Custom configuration file

Postfix logs to syslog, along with spamass-milter and authentication_milter: see `/var/log/messages` in the container. It is rotated at 10 MB, 5 old files are kept, and it does not outlive the container.

## Ports

- **25**: SMTP (Postfix)
- **8080**: HTTP API (happyDeliver)

## Service Startup Order

Supervisor ensures services start in the correct order:

1. **OpenDKIM** (priority 10): DKIM verification milter
2. **OpenDMARC** (priority 11): DMARC validation milter
3. **SpamAssassin** (priority 12): Spam scoring daemon
4. **Postfix** (priority 20): MTA that uses the above services
5. **happyDeliver API** (priority 30): REST API server

## Email Processing Flow

1. Email arrives at Postfix on port 25
2. Postfix sends to OpenDKIM milter
   - Verifies DKIM signature
   - Adds `Authentication-Results: ... dkim=pass/fail`
3. Postfix sends to OpenDMARC milter
   - Validates DMARC policy
   - Adds `Authentication-Results: ... dmarc=pass/fail`
4. Postfix routes through SpamAssassin content filter
   - Checks SPF record
   - Scores email for spam
   - Adds `X-Spam-Status` and `X-Spam-Report` headers
5. Postfix checks transport_maps
   - If recipient matches test-UUID pattern, route to happydeliver pipe
6. happyDeliver analyzer receives email
   - Extracts test ID from recipient
   - Parses all headers added by filters
   - Performs additional analysis (DNS, RBL, content)
   - Generates deliverability score
   - Stores report in database
