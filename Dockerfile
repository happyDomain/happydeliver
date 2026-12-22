# Multi-stage Dockerfile for happyDeliver with integrated MTA
# Stage 1: Build the Svelte application
FROM node:24-alpine AS nodebuild

WORKDIR /build

COPY api/ api/
COPY web/ web/

RUN yarn --cwd web install && \
    yarn --cwd web run generate:api && \
    yarn --cwd web --offline build

# Stage 2: Build the Go application
FROM golang:1-alpine AS builder

WORKDIR /build

# Install build dependencies
RUN apk add --no-cache ca-certificates git gcc musl-dev

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .
COPY --from=nodebuild /build/web/build/ ./web/build/

# Build the application
ARG VERSION
# bundledmta: /api/status also reports on the Postfix and filters of this image,
# and /metrics on its Postfix
RUN go generate ./... && \
    CGO_ENABLED=1 GOOS=linux go build -tags bundledmta -a -installsuffix cgo -ldflags="-w -s ${VERSION:+-X git.happydns.org/happyDeliver/internal/version.Version=${VERSION}}" -o happyDeliver ./cmd/happyDeliver

# Stage 3: Prepare perl and spamass-milt
FROM alpine:3.25 AS pl

RUN apk add --no-cache \
    build-base \
    libmilter-dev \
    musl-obstack-dev \
    openssl \
    openssl-dev \
    perl-app-cpanminus \
    perl-alien-libxml2 \
    perl-class-load-xs \
    perl-cpanel-json-xs \
    perl-crypt-openssl-rsa \
    perl-crypt-openssl-random \
    perl-crypt-openssl-verify \
    perl-crypt-openssl-x509 \
    perl-cryptx \
    perl-dbd-sqlite \
    perl-dbi \
    perl-email-address-xs \
    perl-json-xs \
    perl-list-moreutils \
    perl-moose \
    perl-net-idn-encode \
    perl-net-ssleay \
    perl-netaddr-ip \
    perl-package-stash \
    perl-params-util \
    perl-params-validate \
    perl-proc-processtable \
    perl-sereal-decoder \
    perl-sereal-encoder \
    perl-socket6 \
    perl-sub-identify \
    perl-variable-magic \
    perl-xml-libxml \
    perl-dev \
    spamassassin-client \
    zlib-dev \
    && \
    ln -s /usr/bin/ld /bin/ld

# renovate: datasource=cpan depName=Mail::SPF
ARG MAIL_SPF_VERSION=3.20261105
# renovate: datasource=cpan depName=Mail::DKIM
ARG MAIL_DKIM_VERSION=1.20261116
# PINNED: >=1.20260612 recurses unboundedly with the milter's Resolver (OOM, no
# mail authenticated). Unpin once fastmail/authentication_milter#180 is released.
# renovate: datasource=cpan depName=Mail::DMARC
ARG MAIL_DMARC_VERSION=1.20260306
# renovate: datasource=cpan depName=Mail::Milter::Authentication
ARG AUTHENTICATION_MILTER_VERSION=4.20261122

RUN cpanm --notest "Mail::SPF~== ${MAIL_SPF_VERSION}" && \
    cpanm --notest "Mail::DKIM~== ${MAIL_DKIM_VERSION}" && \
    cpanm --notest "Mail::DMARC~== ${MAIL_DMARC_VERSION}" && \
    cpanm --notest "Mail::Milter::Authentication~== ${AUTHENTICATION_MILTER_VERSION}";

# Google now computes X-Google-DKIM-Signature over the header's real name, not
# as though it were a DKIM-Signature: verify both ways. Not fixed upstream yet.
COPY docker/authentication_milter/xgoogledkim-header-name.patch /tmp/
RUN patch "$(find /usr/local -path '*/Mail/Milter/Authentication/Handler/XGoogleDKIM.pm')" /tmp/xgoogledkim-header-name.patch && \
    perl -c "$(find /usr/local -path '*/Mail/Milter/Authentication/Handler/XGoogleDKIM.pm')" && \
    rm /tmp/xgoogledkim-header-name.patch

# renovate: datasource=custom.savannah-spamass-milter depName=spamass-milter versioning=loose
ARG SPAMASS_MILT_VERSION=0.4.0
# download.savannah.nongnu.org returns sporadic 502s, use the mirror instead.
RUN wget https://download-mirror.savannah.gnu.org/releases/spamass-milt/spamass-milter-${SPAMASS_MILT_VERSION}.tar.gz && \
    tar xzf spamass-milter-${SPAMASS_MILT_VERSION}.tar.gz && \
    cd spamass-milter-${SPAMASS_MILT_VERSION} && \
    ./configure && make install

# Stage 4: Postfix metrics, relayed by happyDeliver on /metrics
FROM ghcr.io/hsn723/postfix_exporter:0.20.0 AS postfix_exporter

# Stage 5: Runtime image with Postfix and all filters
FROM alpine:3.25

# Install all required packages
RUN apk add --no-cache \
    bash \
    ca-certificates \
    libmilter \
    openssl \
    perl \
    perl-alien-libxml2 \
    perl-class-load-xs \
    perl-cpanel-json-xs \
    perl-crypt-openssl-rsa \
    perl-crypt-openssl-random \
    perl-crypt-openssl-verify \
    perl-crypt-openssl-x509 \
    perl-cryptx \
    perl-dbd-sqlite \
    perl-dbi \
    perl-email-address-xs \
    perl-json-xs \
    perl-list-moreutils \
    perl-moose \
    perl-net-idn-encode \
    perl-net-ssleay \
    perl-netaddr-ip \
    perl-package-stash \
    perl-params-util \
    perl-params-validate \
    perl-proc-processtable \
    perl-sereal-decoder \
    perl-sereal-encoder \
    perl-socket6 \
    perl-sub-identify \
    perl-variable-magic \
    perl-xml-libxml \
    postfix \
    postfix-pcre \
    rspamd \
    spamassassin \
    spamassassin-client \
    supervisor \
    sqlite \
    tzdata \
    && rm -rf /var/cache/apk/*

# Copy Mail::Milter::Authentication and its dependancies
COPY --from=pl /usr/local/ /usr/local/

# Create happydeliver user and group
# mail: for /api/status to reach the milter sockets
RUN addgroup -g 1000 happydeliver && \
    adduser -D -u 1000 -G happydeliver happydeliver && \
    addgroup happydeliver mail

# postdrop: to reach the socket of showq, which lists the queue
RUN adduser -S -D -H -s /sbin/nologin -G postdrop postfix_exporter

# Create necessary directories
RUN mkdir -p /etc/happydeliver \
    /var/lib/happydeliver \
    /var/log/happydeliver \
    /var/cache/authentication_milter \
    /var/lib/authentication_milter \
    /var/spool/postfix/authentication_milter \
    /var/spool/postfix/spamassassin \
    /var/spool/postfix/rspamd \
    && chown -R happydeliver:happydeliver /var/lib/happydeliver /var/log/happydeliver \
    && chown -R mail:mail /var/spool/postfix/authentication_milter /var/spool/postfix/spamassassin \
    && chown rspamd:mail /var/spool/postfix/rspamd \
    && chmod 750 /var/spool/postfix/rspamd

# Copy the built application
COPY --from=builder /build/happyDeliver /usr/local/bin/happyDeliver
RUN chmod +x /usr/local/bin/happyDeliver

COPY --from=postfix_exporter /postfix_exporter /usr/local/bin/postfix_exporter

# Copy configuration files
COPY docker/postfix/ /etc/postfix/
COPY docker/authentication_milter/authentication_milter.json /etc/authentication_milter.json
COPY docker/authentication_milter/mail-dmarc.ini /etc/mail-dmarc.ini
COPY docker/spamassassin/ /etc/mail/spamassassin/
COPY docker/rspamd/local.d/ /etc/rspamd/local.d/
COPY docker/supervisor/ /etc/supervisor/
COPY docker/entrypoint.sh /entrypoint.sh
COPY docker/run-postfix.sh /usr/local/bin/run-postfix

RUN chmod +x /entrypoint.sh /usr/local/bin/run-postfix

# Expose ports
# 25 - SMTP
# 8080 - API server
EXPOSE 25 8080

# Default configuration
ENV HAPPYDELIVER_DATABASE_TYPE=sqlite \
    HAPPYDELIVER_DATABASE_DSN=/var/lib/happydeliver/happydeliver.db \
    HAPPYDELIVER_DOMAIN=happydeliver.local \
    HAPPYDELIVER_ADDRESS_PREFIX=test- \
    HAPPYDELIVER_DNS_TIMEOUT=5s \
    HAPPYDELIVER_HTTP_TIMEOUT=10s \
    HAPPYDELIVER_RSPAMD_API_URL=http://127.0.0.1:11334 \
    HAPPYDELIVER_RSPAMD_SCAN_URL=http://127.0.0.1:11333

# Volume for persistent data
VOLUME ["/var/lib/happydeliver", "/var/log/happydeliver"]

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD wget --quiet --tries=1 --spider http://localhost:8080/api/status || exit 1

# Set entrypoint
ENTRYPOINT ["/entrypoint.sh"]
CMD ["supervisord", "-c", "/etc/supervisor/supervisord.conf"]
