# Base image pinned by digest: a floating tag is republished upstream, so the
# same commit built a month apart produced a different interpreter patch level,
# a different OpenSSL and a different set of OS CVEs, with nothing recording
# which one shipped (WILDBO-BLD-01). Dependabot's docker ecosystem proposes
# digest bumps as reviewable PRs.
FROM openresty/openresty:alpine@sha256:2cb90d64192934c26b3749cf744f47edd59277787fe761bd109eeebdc3e2214a

# Build metadata. Nothing used to be baked in, so an image identified by digest,
# retagged, or copied to another registry lost the link to its commit -- the tag
# was the only trace (WILDBO-BLD-03). CI passes GIT_SHA=${{ github.sha }}.
ARG GIT_SHA=unknown
ARG BUILD_DATE=unknown
ENV WILDBOX_GIT_SHA=$GIT_SHA \
    WILDBOX_BUILD_DATE=$BUILD_DATE
LABEL org.opencontainers.image.revision=$GIT_SHA \
      org.opencontainers.image.created=$BUILD_DATE \
      org.opencontainers.image.source="https://github.com/fabriziosalmi/wildbox"
# What the image uses, and nothing else: curl for the HEALTHCHECK below,
# openssl for the certificate the entrypoint generates when none is mounted,
# wget and ca-certificates to fetch lua-resty-http over HTTPS in this build,
# su-exec for the entrypoint to start OpenResty as the nginx user.
# gettext, unzip, make, gcc and musl-dev were installed as well, "build tools
# and luarocks" for a luarocks that was never installed: nothing is compiled
# or unpacked here and nothing calls envsubst, so the image that faces the
# network shipped a compiler for no reason (#776).
# tests/scripts/test_gateway_unused_parts.py asks for a user of each package.
RUN apk add --no-cache \
    curl \
    openssl \
    ca-certificates \
    wget \
    su-exec

# Create directories
RUN mkdir -p /etc/nginx/lua \
    && mkdir -p /var/log/nginx \
    && mkdir -p /var/cache/nginx \
    && mkdir -p /etc/ssl/wildbox

# Install lua-resty-http from official release (v0.17.2)
# Using pinned version for stability instead of master branch
# The three files are checked against SHA-256 values recorded here: a git tag
# can be moved, and the gateway runs this code on every authenticated request
# (#657). The values are those of the files at tag v0.17.2 (commit 18331032).
RUN cd /usr/local/openresty/lualib/resty \
    && wget -O http.lua https://raw.githubusercontent.com/ledgetech/lua-resty-http/v0.17.2/lib/resty/http.lua \
    && wget -O http_headers.lua https://raw.githubusercontent.com/ledgetech/lua-resty-http/v0.17.2/lib/resty/http_headers.lua \
    && wget -O http_connect.lua https://raw.githubusercontent.com/ledgetech/lua-resty-http/v0.17.2/lib/resty/http_connect.lua \
    && printf '%s  %s\n' \
        3587e013ada745c4976280037c5ce4d41a7e463b720bb5e49683ac732caef1cd http.lua \
        4dc87bc7c47be6e26e6ab4905945a146649b2b64c8da894d594dec50f6d6dc1a http_headers.lua \
        3b093b4be129f0d3a8ee723dc4b6c1d4d18da466d556ce1b9e3ee314a0b98b7f http_connect.lua \
        | sha256sum -c -

# The base image ships a server of its own, /etc/nginx/conf.d/default.conf
# (server_name localhost, port 80, its welcome page). nginx.conf includes
# conf.d/*.conf, so left in place it was loaded beside wildbox_gateway.conf
# and answered port 80 for Host: localhost: the HEALTHCHECK below got 404,
# a container run from this image was reported unhealthy, and port 80 served
# the welcome page instead of the redirect to HTTPS (#713). The Compose stack
# hid it by mounting nginx/ over /etc/nginx. Only this project's
# configuration belongs in the image.
RUN rm -f /etc/nginx/conf.d/default.conf

# Copy configuration files
COPY nginx/ /etc/nginx/
COPY scripts/ /usr/local/bin/

# Make scripts executable
RUN chmod +x /usr/local/bin/*.sh

# Create nginx user and set permissions
RUN adduser -D -s /bin/sh nginx \
    && mkdir -p /run/wildbox-gateway \
    && chown -R nginx:nginx /var/log/nginx \
    && chown -R nginx:nginx /var/cache/nginx \
    && chown -R nginx:nginx /run/wildbox-gateway \
    && chown -R nginx:nginx /etc/nginx

# Expose ports
EXPOSE 80 443

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:80/health || exit 1

# Start OpenResty via the entrypoint, which loads /etc/nginx/nginx.conf
# (the stock openresty default config does NOT load our rate-limit zones,
# lua_shared_dicts or env exports, so auth_handler.lua would fail) and ensures
# a TLS cert exists.
# No USER here: the entrypoint starts as root only to prepare what the host
# mounted (the certificate, the log directory) and then runs OpenResty as the
# nginx user through su-exec, master process included. Ports 80 and 443 need
# no privilege for that: Docker sets net.ipv4.ip_unprivileged_port_start=0 in
# the container's network namespace. It used to stay root for the bind, and
# the gateway is the container that faces the network.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
