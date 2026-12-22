<!-- readme:header-start -->
<!-- ha-marketplace:exclude-start -->
<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=00add8&height=200&section=header&text=ShieldDNS&fontSize=44&fontColor=ffffff&fontAlignY=40&desc=ShieldDNS%20is%20a%20lightweight%2C%20efficient%2C%20and%20privacy-focused%20DNS%20over%20HTTPS%20%28DoH%29%20and%20DNS...&descAlignY=68&descSize=18" alt="ShieldDNS Banner" width="100%">
</p>
<!-- ha-marketplace:exclude-end -->

# ShieldDNS

<!-- ha-marketplace:exclude-start -->
[![CI](https://github.com/FaserF/ShieldDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/FaserF/ShieldDNS/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/FaserF/ShieldDNS?style=flat-square)](https://github.com/FaserF/ShieldDNS/releases)
[![License](https://img.shields.io/github/license/FaserF/ShieldDNS.svg?style=flat-square)](LICENSE)
[![Hermes Agent](https://img.shields.io/badge/managed_by-Hermes_Fleet_AI-blue.svg)](https://github.com/apps/faserf-hermes-agent)
[![Documentation](https://img.shields.io/badge/docs-Astro_Starlight-blue.svg?style=flat-square)](https://faserf.github.io/ShieldDNS/)
<!-- ha-marketplace:exclude-end -->

ShieldDNS is a lightweight, efficient, and privacy-focused DNS over HTTPS (DoH) and DNS-over-TLS (DoT) proxy

## 🧭 Quick Links

| | | | |
| :--- | :--- | :--- | :--- |
| [📖 Docs](https://faserf.github.io/ShieldDNS/) | [✨ Features](#-features) | [📦 Installation](#-installation) | [🐛 Issues](https://github.com/FaserF/ShieldDNS/issues) |
| [🛡️ Security](SECURITY.md) | [🤝 Contributing](#-contributing) | [❤️ Support](#-support-this-project) | [📄 License](#-license) |
<!-- readme:header-end -->

<!-- readme:docs-start -->
## 📖 Documentation & Guides

> Browse the interactive documentation UI at **[https://faserf.github.io/ShieldDNS/](https://faserf.github.io/ShieldDNS/)** — featuring full-text search, dark/light mode, configuration guides, and FAQ.

[📦 Installation](https://faserf.github.io/ShieldDNS/installation/) · [⚙️ Configuration](https://faserf.github.io/ShieldDNS/configuration/) · [📋 Changelog](https://faserf.github.io/ShieldDNS/changelog/) · [🛡️ Security](https://faserf.github.io/ShieldDNS/security/) · [📄 Admin And Clients](https://faserf.github.io/ShieldDNS/admin_and_clients/) · [📄 Architecture And Comparison](https://faserf.github.io/ShieldDNS/architecture_and_comparison/) · [📄 Cloudflare Worker Failover](https://faserf.github.io/ShieldDNS/cloudflare_worker_failover/) · [📄 Cluster Architecture](https://faserf.github.io/ShieldDNS/cluster_architecture/)
<!-- readme:docs-end -->

<!-- readme:custom-start -->
**ShieldDNS** is a high-performance, hardened, privacy-focused DNS solution supporting **DNS-over-TLS (DoT)**, **DNS-over-HTTPS (DoH)**, **DNS-over-QUIC (DoQ)** and standard DNS.

It features a **State-of-the-art Premium Admin Dashboard** with a modern Glassmorphism-design, persistent SQLite-backed analytics, and a powerful **Filtering Engine**.

## 🚀 Key Features

- 🔒 **Secure DNS**: Native support for **DNS-over-TLS (DoT)** (port 853), **DNS-over-HTTPS (DoH)** (port 443), and **DNS-over-QUIC (DoQ)** — zero extra setup needed.
- 📊 **Persistent Analytics**: SQLite-backed query history and advanced analytics (Top Blocked Domains, Top Clients, Client Aliasing).
- 🏳️ **Custom Rules**: Instantly allow or block individual domains via the Admin UI. Input is auto-sanitized — paste a full URL if you like!
- 🛡️ **DNS Filtering**: Integrated engine for blocklists with automatic updates and deduplication.
- 🔌 **Protection Kill-Switch**: Instantly disable all filtering via the dashboard or API.
- ⚡ **Optimized Performance**: Caching, prefetching, and **SQLite PRAGMAs** (WAL, Normal Sync, Memory TempStore) for high-load durability.
- 🔐 **Secure Admin**: Mandatory password protection (bcrypt) with optional **Multi-Factor Authentication (MFA)**. Supports multiple named **Authenticator Apps (TOTP)** and **Passkeys (WebAuthn)** for granular security management and lockout prevention.
- 📱 **Modern Protocols**: Perfect for Android Private DNS and standard system-wide filtering (iOS `.mobileconfig` with DoT/DoH/DoQ support).
- ⚡ **Live Monitoring**: Real-time query log updates via Server-Sent Events (SSE).
- 🧠 **Smart DNS**: Automatic upstream selection based on live latency (RTT) with **Broadcast Mode** for ultra-low latency.
- 🌙 **Dark & Light Mode**: Full theme support, persisted locally per user.
- 🔄 **Config Backup & Restore**: One-click backup download and in-browser JSON configuration restore.
- ⚡ **1-Click Allow / Block**: Directly allow or block any domain from the live Query Log table.
- 🔍 **Client IP Diagnostics**: Clickable Client IPs in logs with detailed GeoIP, Reverse DNS, and history preview.
- 🚫 **Client IP Blocking**: Block any client IP from using your DNS server directly from the Client Details view.
- 🤖 **Abuse Detection Engine**: Automatically detects and blocks clients exhibiting malicious behaviors. Includes **log suppression** to keep system logs clean from repeater bot handshake errors.
- 🔍 **Settings Search**: Instant search functionality within the Admin Settings to find specific options across multiple categories.
- 🧹 **Optimized Default Lists**: Ships with a single, curated default (HaGeZi Multi Normal) for maximum protection with minimal RAM usage on any hardware.
- 📜 **Performant Query Logs**: Virtual scrolling implementation allows silky-smooth browsing through thousands of query entries without DOM lag.
- 🌐 **Multi-Node Clustering & Federation**: Connect Primary and Edge Replica nodes with automated configuration sync, offline fallback, role-specific environment tuning (Private/Public/Hybrid), and centralized MFA/password lockout.
- ☁️ **Cloudflare Dispatcher & HA Failover**: Support for Cloudflare Worker edge dispatchers with active health checks, automatic DoH failover between nodes, and quick administrative shortcuts (`/master`, `/slave`).
- 🤖 **Embedded MCP Server**: Built-in Model Context Protocol endpoint (`/api/mcp`) for AI-assisted diagnostics, rule management, and cluster status inspection.
- 🛠️ **Config Integrity Guard**: Proactive JSON validation and automatic corruption backups (`config.json.corrupted`) prevent configuration loss during system crashes.
- 🚀 **Decoupled Analytics**: Independent background workers for logging and stats aggregation ensure continuous data ingestion without blocking service-level maintenance tasks.

## 🏗️ Architecture & Documentation Guides

- [Architecture, Comparison & Troubleshooting](docs/architecture_and_comparison.md) — CoreDNS internals, AdGuard Home/Pi-hole comparison, port 53 & OCI setup, blocklist recommendations, and test URL.
- [MCP Server & Tools Reference](docs/mcp_tools.md) — Native `/api/mcp` setup, Antigravity configuration, RBAC scopes, and the complete 43-tool catalog.
- [Admin Dashboard, Clients & Hardening](docs/admin_and_clients.md) — Setup wizard, analytics, client IP blocking, abuse detection, DoT/DoQ/OpenWrt client setup, MFA, and security hardening.

## 🔌 Recommended Hardware & Ecosystem Links

| Device / Service | Integration Use Case | Link |
| :--- | :--- | :--- |
| **OpenWrt-compatible Wi-Fi 6/7 Routers & Gateways** | Native Ubus/RPC, WireGuard, SQM & presence detection in Home Assistant | [Official Device Page →](https://openwrt.org/) |
| **Home Assistant Green / Yellow Hub** | Dedicated, power-efficient 24/7 smart home appliance | [Official Device Page →](https://fabiseitz.de/go/ha-hardware) |

## 🛠️ Usage

### Docker Compose

```yaml
services:
  shielddns:
    image: ghcr.io/faserf/shielddns:latest
    ports:
      - "53:53/udp"      # DNS (UDP)
      - "53:53/tcp"      # DNS (TCP)
      - "853:853/tcp"    # DoT
      - "443:443/tcp"    # Admin Dashboard (HTTPS)
    environment:
      - UPSTREAM_DNS=86.54.11.100, 1.1.1.1, 9.9.9.9, 8.8.8.8, 1.0.0.1 # Max 5
      - UPSTREAM_DOT=unfiltered.joindns4.eu, dns.quad9.net, one.one.one.one # Max 5
      - PREFER_ENCRYPTED=true
      - LOG_LEVEL=info
      - DATA_DIR=/etc/shielddns
    volumes:
      - ./ssl:/ssl
      - ./data:/etc/shielddns # Persistent config, database, and lists
```

### 🐋 Standard Docker

If you prefer the command line, use the following to build and run with persistence:

```bash
docker build -t shielddns:local .
docker run -d \
  --name shielddns \
  -p 53:53/udp -p 53:53/tcp \
  -p 443:443/tcp -p 853:853/tcp \
  -v $(pwd)/data:/etc/shielddns \
  -v $(pwd)/ssl:/ssl \
  shielddns:local
```

### 💾 Persistent Storage

To ensure your configuration, query logs, and SSL certificates are saved across container updates and restarts, you **must** mount the following directories:

- `/etc/shielddns` (Config, SQLite Database, Blocklists)
- `/ssl` (Your certificates, or where ShieldDNS generates fallback ones)

## 🔐 API Key Management & RBAC

ShieldDNS includes a secure, granular API key system for remote monitoring and automation (e.g., Home Assistant integration).

### Authentication

Authenticate by sending your API key in the `X-API-Key` header or as a `Bearer` token in the `Authorization` header.

### Permissions (RBAC)

ShieldDNS uses a granular Role-Based Access Control model. Tokens can be restricted to:

- `admin:all`: Full administrative access (Master Key).
- `exec:mcp`: Access and execution rights for the native Model Context Protocol (MCP) server.
- `read:stats`: Dashboard metrics and analytics history.
- `read:logs`: Sensitive data including Query Logs and Client IPs.
- `read:config` / `write:config`: View or modify global system settings.
- `read:rules` / `write:rules`: View or manage filtering lists and custom rules.
- `read:diagnostics`: Access hardware metrics, SSL info, and upstream latency data.
- `write:maintenance`: Perform system actions (Clear logs, Backup, Restore, Reset).
- `read:system`: View system terminal logs and service events.
- `read:health`: Basic liveness check access.

### Health & Metrics Endpoints

- `/api/health`: Comprehensive system health check including DB writability test (Requires `read:health` permission).
- `/api/health/live`: Public endpoint for container liveness checks (No authentication required).
- `/api/metrics`: Prometheus-compatible metrics (Requires `read:metrics` permission).
  - `shielddns_queries_total`: Total DNS queries (status, type).
  - `shielddns_cache_hits_total`: Total cache hits.
  - `shielddns_query_duration_seconds`: Response latency histogram.
  - `shielddns_active_clients_count`: Unique clients (24h).
  - `shielddns_db_size_bytes`: SQLite database size.
  - `shielddns_abuse_blocked_total`: Auto-blocking events.

## 🤖 Model Context Protocol (MCP) Server

ShieldDNS ships with a native, disabled-by-default **MCP Server** (`/api/mcp`, JSON-RPC 2.0 / SSE) protected by granular RBAC (`exec:mcp` plus per-tool scopes) for AI-assisted diagnostics, rule changes, and cluster management.

See **[MCP Server & Tools Reference](docs/mcp_tools.md)** for Antigravity configuration and all 43 available tools.

## 🖥️ Admin Dashboard & Client Setup

Access the dashboard at `https://your.domain/` for the setup wizard, SQLite analytics, live SSE logs, client IP blocking, abuse detection, custom rules, and MFA (TOTP + WebAuthn Passkeys). Configure Android Private DNS, iOS `.mobileconfig`, DoQ (`quic://your.domain:853`), and OpenWrt forwarding via **[Admin Dashboard, Clients & Hardening](docs/admin_and_clients.md)**.

## 💻 Development & Testing

ShieldDNS uses Go's standard `testing` package with a fully in-memory test environment (no Docker required).

```bash
# Run all tests
cd admin
go test ./... -v

# Run a specific test
go test ./... -run TestProcessList_StreamingMemoryEfficiency -v
```

### Test Coverage

| Area | Test File | What's Covered |
| :--- | :--- | :--- |
| Corefile Templates | `dns.go`, `dns_test.go` | `text/template` based Corefile generation with dynamic parameter validation |
| Blocklist streaming parser | `config_test.go` | AdBlock/hosts/dnsmasq/allowlist formats, streaming line-by-line download |
| CoreDNS log parser | `dns_test.go` | Structured log format, blocked detection, SSE broadcast, latency parsing |
| API handlers | `main_test.go`, `api_test.go` | Stats, search, history, auth, token management |
| Client IP Blocking | `client_block_test.go` | Block/unblock lifecycle, idempotency, config preservation, ACL rule generation |
| Upstream health & smart sorting | `main_test.go` | Latency-based upstream ordering, Corefile generation |
| Presets integrity | `presets_test.go` | Default preset list availability |

## 🏠 Home Assistant Integration

ShieldDNS has full first-class Home Assistant support:

- **Official HA Addon** (run ShieldDNS directly inside Home Assistant with Ingress support):
  👉 [hassio-addons / ShieldDNS](https://github.com/FaserF/hassio-addons/tree/master/ShieldDNS)

- **Official HA Integration** (expose ShieldDNS stats and controls as sensors/services in Home Assistant):
  👉 [ha-shielddns](https://github.com/FaserF/ha-shielddns)

## 🙏 Acknowledgements

ShieldDNS stands on the shoulders of giants. We would like to express our profound gratitude to the following projects:

- **[CoreDNS](https://coredns.io/)**: The incredibly fast, flexible, and robust CNCF-hosted DNS server that powers the core naming resolution engine of ShieldDNS.
- **[TelltaleDNS](https://github.com/paimonsoror/telltaledns)**: Thank you for inspiring key feature concepts in ShieldDNS including explainable decision attribution, 24h what-if change simulation, deterministic device fingerprinting, periodic beaconing anomaly detection, SafeSearch/blocked-services presets, Simple vs. Advanced guided UI, and agent plan/apply workflows.
- **[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome)** & **[Pi-hole](https://pi-hole.net/)**: The trailblazers in network-wide ad-blocking. Their pioneering ideas, standard-setting filter list syntax, and community-driven approach deeply inspired the development and feature-set of ShieldDNS.

## Optional OIDC SSO & MCP OAuth 2.1

- **Web UI OIDC (PKCE S256):** Configure `OIDC_ENABLED=true`, `OIDC_FORCE_SSO=false`, `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URI` alongside local password/passkey break-glass (`?local=1`).
- **MCP OAuth 2.1 Resource Server (RFC 9728):** Exposes `/.well-known/oauth-protected-resource`, returns `401` with `WWW-Authenticate: Bearer resource_metadata="..."`, validates JWKS + `iss` + `aud` + `shielddns:read` / `shielddns:write` scopes, and supports `MCP_AUTH_MODE=hybrid|oidc|apikey` (default `hybrid`).
<!-- readme:custom-end -->

<!-- readme:install-start -->
## 📦 Installation

Download a pre-built binary from [GitHub Releases](https://github.com/FaserF/ShieldDNS/releases) or build from source:

```bash
git clone https://github.com/FaserF/ShieldDNS.git
cd ShieldDNS
go build ./...
```
<!-- readme:install-end -->

<!-- readme:support-start -->
## ❤️ Support This Project

> I maintain this project in my **free time** — bug hunting, new features, and testing on real hardware. Every donation helps keep open-source projects independent and 100% free.

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor%20on-GitHub-%23EA4AAA?style=for-the-badge&logo=github-sponsors&logoColor=white)](https://github.com/sponsors/FaserF)&nbsp;&nbsp;
[![PayPal](https://img.shields.io/badge/Donate%20via-PayPal-%2300457C?style=for-the-badge&logo=paypal&logoColor=white)](https://paypal.me/FaserF)

</div>

More sponsorship options: [https://github.com/sponsors/FaserF](https://github.com/sponsors/FaserF)
<!-- readme:support-end -->

<!-- readme:footer-start -->
## 🤖 Autonomous Agent Commands

Interact with `faserf-hermes-agent[bot]` in issues and pull requests:

- `@faserf-hermes-agent review` — Request an on-demand automated code review.
- `@faserf-hermes-agent resolve` — Request autonomous investigation and bugfix PR generation.
- `@faserf-hermes-agent help` — Display supported commands and capabilities.

## 🤝 Contributing

Contributions, issues, and feature requests are welcome via the [issues page](https://github.com/FaserF/ShieldDNS/issues).

## 📄 License

Distributed under the [MIT License](LICENSE).
<!-- readme:footer-end -->
