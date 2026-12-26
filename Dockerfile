# Stage 1: Get CoreDNS binary
FROM coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26 AS binary

# Stage 1b: Fetch @faserf/* design system assets from GitHub Packages
FROM --platform=$BUILDPLATFORM node:26-alpine AS ui-assets
WORKDIR /ui
COPY admin/www/package.json admin/www/.npmrc ./
RUN --mount=type=secret,id=NODE_AUTH_TOKEN \
    NODE_AUTH_TOKEN="$(cat /run/secrets/NODE_AUTH_TOKEN 2>/dev/null || true)" \
    npm install --no-audit --no-fund && \
    mkdir -p /out/vendor/faserf/fonts && \
    cp node_modules/@faserf/tokens/faserf-tokens.css node_modules/@faserf/tokens/faserf-themes.css node_modules/@faserf/tokens/faserf-base.css /out/vendor/faserf/ && \
    cp -r node_modules/@faserf/tokens/fonts/* /out/vendor/faserf/fonts/ && \
    cp node_modules/@faserf/ui-core/dist/ui-core.css node_modules/@faserf/ui-core/dist/ui-core.js /out/vendor/faserf/

# Stage 2: Build Admin UI Backend
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS admin-build
ARG TARGETARCH
ARG VERSION=""
ARG COMMIT_ID=""
WORKDIR /app
COPY VERSION /tmp/VERSION
COPY admin/ .
COPY --from=ui-assets /out/vendor/faserf/ ./www/vendor/faserf/
RUN go mod download && go mod tidy
RUN VER="${VERSION:-v$(tr -d '[:space:]' < /tmp/VERSION)}" && \
    case "$VER" in v*) ;; *) VER="v$VER" ;; esac && \
    GOOS=linux GOARCH=$TARGETARCH go build \
      -ldflags "-s -w -X main.Version=${VER} -X main.CommitID=${COMMIT_ID}" \
      -o shielddns-admin .

# Stage 3: Runtime Image
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# Install dependencies including libcap for setcap and native VPN clients (OpenVPN & WireGuard)
RUN apk add --no-cache jq ca-certificates bash curl dos2unix openssl libcap su-exec openvpn wireguard-tools iproute2 iptables

# Create shielddns user and group with fixed IDs for easier volume permissions
RUN addgroup -g 1000 -S shielddns && adduser -u 1000 -S shielddns -G shielddns

# Create required directories and ensure correct ownership for non-root user
RUN mkdir -p /etc/shielddns /ssl /data && \
    chown -R shielddns:shielddns /etc/shielddns /ssl /data

RUN ln -s /ssl /certs

# Copy CoreDNS binary
COPY --from=binary /coredns /usr/bin/coredns

# Copy Admin binary (contains embedded web assets)
COPY --from=admin-build /app/shielddns-admin /usr/bin/shielddns-admin

# Grant capability to bind to privileged ports (53, 443, 853).
# CAP_NET_ADMIN / CAP_NET_RAW are applied dynamically at startup in run.sh
# only when present in the container bounding set, avoiding execve EPERM
# in default Docker runs without --cap-add=NET_ADMIN.
RUN setcap 'cap_net_bind_service=+ep' /usr/bin/coredns && \
    setcap 'cap_net_bind_service=+ep' /usr/bin/shielddns-admin

# Expose ports
EXPOSE 53/udp 53/tcp 443/tcp 853/tcp

# Define persistent volumes
VOLUME ["/etc/shielddns", "/ssl"]

# Copy official presets lists for local fallback
COPY official/ /official/
RUN chown -R shielddns:shielddns /official

# Copy the entrypoint script
COPY run.sh /run.sh
RUN dos2unix /run.sh && chmod +x /run.sh && chown shielddns:shielddns /run.sh

# Switch to non-root user (initially root to fix volume permissions)
# USER shielddns

# The entrypoint will explicitly call bash to avoid shebang issues
ENTRYPOINT ["/bin/bash", "/run.sh"]
