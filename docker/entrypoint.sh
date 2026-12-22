#!/bin/bash
set -e

echo "Starting happyDeliver container..."

# Get environment variables with defaults
[ -n "${HOSTNAME}" ] || HOSTNAME=$(hostname)
HAPPYDELIVER_DOMAIN="${HAPPYDELIVER_DOMAIN:-happydeliver.local}"
POSTFIX_MESSAGE_RATE_LIMIT="${POSTFIX_MESSAGE_RATE_LIMIT:-20}"
case "${POSTFIX_MESSAGE_RATE_LIMIT}" in
    ''|*[!0-9]*)
        echo "POSTFIX_MESSAGE_RATE_LIMIT must be a number, got '${POSTFIX_MESSAGE_RATE_LIMIT}'" >&2
        exit 1
        ;;
esac
POSTFIX_LMTP_CONCURRENCY="${POSTFIX_LMTP_CONCURRENCY:-4}"
case "${POSTFIX_LMTP_CONCURRENCY}" in
    ''|*[!0-9]*|0)
        echo "POSTFIX_LMTP_CONCURRENCY must be a number of 1 or more, got '${POSTFIX_LMTP_CONCURRENCY}'" >&2
        exit 1
        ;;
esac

echo "Hostname: $HOSTNAME"
echo "Domain: $HAPPYDELIVER_DOMAIN"

# Create socket directories
mkdir -p /var/spool/postfix/authentication_milter
chown mail:mail /var/spool/postfix/authentication_milter
chmod 750 /var/spool/postfix/authentication_milter

mkdir -p /var/spool/postfix/rspamd
chown rspamd:mail /var/spool/postfix/rspamd
chmod 750 /var/spool/postfix/rspamd

# Create log directory
mkdir -p /var/log/happydeliver /var/cache/authentication_milter /var/spool/authentication_milter /var/lib/authentication_milter /run/authentication_milter
chown happydeliver:happydeliver /var/log/happydeliver
chown mail:mail /var/cache/authentication_milter /run/authentication_milter /var/spool/authentication_milter /var/lib/authentication_milter

# Replace placeholders in Postfix configuration
echo "Configuring Postfix..."
sed -i "s/__HOSTNAME__/${HOSTNAME}/g" /etc/postfix/main.cf
sed -i "s/__DOMAIN__/${HAPPYDELIVER_DOMAIN}/g" /etc/postfix/main.cf
sed -i "s/__MESSAGE_RATE_LIMIT__/${POSTFIX_MESSAGE_RATE_LIMIT}/g" /etc/postfix/main.cf
sed -i "s/__LMTP_CONCURRENCY__/${POSTFIX_LMTP_CONCURRENCY}/g" /etc/postfix/main.cf

# Add certificates to postfix
[ -n "${POSTFIX_CERT_FILE}" ] && [ -n "${POSTFIX_KEY_FILE}" ] && {
    cat <<EOF >> /etc/postfix/main.cf
smtpd_tls_cert_file = ${POSTFIX_CERT_FILE}
smtpd_tls_key_file = ${POSTFIX_KEY_FILE}
smtpd_tls_security_level = may
EOF
}

# Replace placeholders in configurations
sed -i "s/__HOSTNAME__/${HOSTNAME}/g" /etc/authentication_milter.json

# Opt-in verbose milter tracing (MILTER_DEBUG=1).
if [ "${MILTER_DEBUG}" = "1" ]; then
    echo "Enabling authentication_milter debug logging..."
    sed -i 's/"debug"       : 0,/"debug"       : 1,/' /etc/authentication_milter.json
fi
sed -i -e "s/__HOSTNAME__/${HOSTNAME}/g" -e "s/__DOMAIN__/${HAPPYDELIVER_DOMAIN}/g" /etc/mail-dmarc.ini

# Initialize Postfix aliases
if [ -f /etc/postfix/aliases ]; then
    echo "Initializing Postfix aliases..."
    postalias /etc/postfix/aliases || true
fi

# Compile transport maps
if [ -f /etc/postfix/transport_maps ]; then
    echo "Compiling transport maps..."
    postmap /etc/postfix/transport_maps
fi

# Update SpamAssassin rules
echo "Updating SpamAssassin rules..."
sa-update || echo "SpamAssassin rules update failed (might be first run)"

# Compile SpamAssassin rules
sa-compile || echo "SpamAssassin compilation skipped"

# Initialize database if it doesn't exist
if [ ! -f /var/lib/happydeliver/happydeliver.db ]; then
    echo "Database will be initialized on first API startup..."
fi

# Set proper permissions
chown -R happydeliver:happydeliver /var/lib/happydeliver

# Without a token, /metrics is disabled: nobody would read the Postfix metrics.
# supervisord refuses to start if this variable is not set.
if [ -n "${HAPPYDELIVER_METRICS_TOKEN}" ]; then
    export POSTFIX_EXPORTER_AUTOSTART="${POSTFIX_EXPORTER_AUTOSTART:-true}"
else
    export POSTFIX_EXPORTER_AUTOSTART="${POSTFIX_EXPORTER_AUTOSTART:-false}"
fi

echo "Configuration complete, starting services..."

# Execute the main command (supervisord)
exec "$@"
