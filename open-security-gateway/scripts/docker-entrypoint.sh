#!/bin/sh
# Gateway entrypoint:
#  1. Ensure a TLS cert exists (generate a self-signed one for dev if the
#     mounted /etc/ssl/wildbox is writable and empty; prod mounts real certs).
#  2. Write the per-address rate-limit zones nginx.conf includes, from the
#     container's settings (render_rate_limits.sh, #756). A setting that is
#     not a whole number in range stops the container here.
#  3. Hand what the host mounted to the nginx user: the key becomes readable
#     by its group, the log directory writable. These steps are why the
#     container starts as root; nothing else runs as root.
#  4. Start OpenResty as the nginx user, master process included, with the
#     project's nginx.conf — NOT the stock openresty default, which lacks our
#     lua_shared_dicts, rate-limit zones, `env` exports and CORS maps (without
#     them auth_handler.lua cannot run).
set -e

CRT=/etc/ssl/wildbox/wildbox.crt
KEY=/etc/ssl/wildbox/wildbox.key

if [ ! -f "$CRT" ] || [ ! -f "$KEY" ]; then
    if mkdir -p /etc/ssl/wildbox 2>/dev/null && [ -w /etc/ssl/wildbox ]; then
        echo "[entrypoint] No TLS cert found — generating a self-signed dev cert."
        # With subjectAltName. A certificate carrying only a CN is rejected
        # outright by every current TLS client -- OpenSSL 3 and Python 3.7+
        # stopped falling back to the CN years ago -- so the previous
        # "/CN=localhost" cert could not be verified by anything, no matter
        # whose trust store it was placed in. Anything talking to the gateway
        # was therefore forced to disable verification entirely.
        #
        # The names are the ones the gateway answers to: the server_name in
        # conf.d/wildbox_gateway.conf, the compose service name and its
        # container_name (used by other containers), and loopback.
        openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CRT" \
            -days 365 -subj "/CN=api.wildbox.local" \
            -addext "subjectAltName=DNS:api.wildbox.local,DNS:wildbox.local,DNS:*.wildbox.local,DNS:localhost,DNS:gateway,DNS:open-security-gateway,IP:127.0.0.1" \
            2>/dev/null
    else
        echo "[entrypoint] WARNING: no TLS cert and /etc/ssl/wildbox is read-only;" \
             "mount real certs at $CRT / $KEY."
    fi
fi

# Publish the certificate -- never the key -- for containers that call the
# gateway over HTTPS and must trust it (the sensor, #628). Mounted only where
# docker-compose.yml provides the volume. Copied on every start, so a replaced
# certificate reaches them at the next restart; written to a temporary name
# and renamed, so no reader sees a half-written file.
PUBLIC_DIR=/etc/ssl/wildbox-public
if [ -f "$CRT" ] && [ -d "$PUBLIC_DIR" ] && [ -w "$PUBLIC_DIR" ]; then
    cp "$CRT" "$PUBLIC_DIR/.wildbox.crt.tmp"
    chmod 0644 "$PUBLIC_DIR/.wildbox.crt.tmp"
    mv -f "$PUBLIC_DIR/.wildbox.crt.tmp" "$PUBLIC_DIR/wildbox.crt"
    echo "[entrypoint] Published the TLS certificate to $PUBLIC_DIR."
fi

# The limit_req zones, written outside /etc/nginx: the Compose stack mounts
# that directory read-only. `set -e` stops the container if a rate is refused.
/usr/local/bin/render_rate_limits.sh

# $@ is what runs OpenResty: nothing, or su-exec nginx.
start_openresty() {
    exec "$@" /usr/local/openresty/bin/openresty -e stderr -c /etc/nginx/nginx.conf -g "daemon off;"
}

# Started with --user or `user:` already: nothing to hand over, nothing to drop.
if [ "$(id -u)" != 0 ]; then
    start_openresty
fi

as_nginx() { su-exec nginx "$@"; }

# The key, readable by the nginx group and never by others. A key generated
# above, or mounted from a host directory, belongs to root or to the host user
# with mode 0600, which the nginx user cannot read.
if [ -f "$KEY" ] && ! as_nginx test -r "$KEY"; then
    chgrp nginx "$KEY" && chmod 0640 "$KEY" || true
fi
# The log directory is a bind mount in the Compose stack, created by the host.
if ! as_nginx test -w /var/log/nginx; then
    chown nginx:nginx /var/log/nginx || true
fi
for f in /var/log/nginx/*.log; do
    if [ -e "$f" ] && ! as_nginx test -w "$f"; then
        chown nginx:nginx "$f" || true
    fi
done
# The pid file and the rate-limit zones (a tmpfs in Compose), and the cache.
chown -R nginx:nginx /run/wildbox-gateway
if ! as_nginx test -w /var/cache/nginx; then
    chown -R nginx:nginx /var/cache/nginx || true
fi

# Say which path is wrong rather than let OpenResty fail on it later, or a
# step above fail without a word.
fail=0
if [ -f "$KEY" ] && ! as_nginx test -r "$KEY"; then
    echo "[entrypoint] ERROR: the nginx user cannot read $KEY. Make it readable by the nginx group (chgrp/chmod 0640) on the host." >&2
    fail=1
fi
for d in /var/log/nginx /var/cache/nginx /run/wildbox-gateway; do
    if ! as_nginx test -w "$d"; then
        echo "[entrypoint] ERROR: the nginx user cannot write $d." >&2
        fail=1
    fi
done
[ "$fail" = 0 ] || exit 1

start_openresty su-exec nginx
