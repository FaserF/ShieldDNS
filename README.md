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

[🛡️ Security](https://faserf.github.io/ShieldDNS/security/) · [📄 Cloudflare Worker Failover](https://faserf.github.io/ShieldDNS/cloudflare-worker-failover/) · [📄 Cluster Architecture](https://faserf.github.io/ShieldDNS/cluster-architecture/) · [📄 Mobile Setup Help](https://faserf.github.io/ShieldDNS/mobile-setup-help/) · [📄 Routing Rules](https://faserf.github.io/ShieldDNS/routing-rules/)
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

## 🏗️ Technical Architecture

ShieldDNS is designed for high performance and long-term maintainability:

- **CoreDNS Integration**: Powered by a robust, CNCF-hosted DNS engine.
- **Template-based Configuration**: CoreDNS `Corefile` generation uses Go `text/template` for flexibility and safety.
- **Modular Backend**: The API logic is separated into specialized components (`api_stats.go`, `api_rules.go`, `api_tokens.go`, `api_system.go`, `api_utils.go`) to ensure a clean, maintainable codebase.
- **Structured Logging**: Uses structured JSON logging (`log/slog`) for integration with logging stacks like Grafana Loki or ELK.
- **SQLite Optimization**: Tuned for extreme DNS loads using `synchronous=NORMAL`, `cache_size=-64000`, and `journal_mode=WAL` to prevent database locking bottlenecks.

## ❤️ Support This Project

> I maintain this Project in my **free time alongside my regular job** — bug hunting, new features, and keeping up with OCI updates. Every donation helps me stay independent and dedicate more time to open-source work.
>
> **This project is and will always remain 100% free.**
>
> Donations are completely voluntary — but the more support I receive, the more time I can realistically invest into these projects. 💪

<div align="center">


</div>

---

## 🔌 Recommended Hardware & Ecosystem Links

| Device / Service | Integration Use Case | Link |
| :--- | :--- | :--- |
| **OpenWrt-compatible Wi-Fi 6/7 Routers & Gateways** | Native Ubus/RPC, WireGuard, SQM & presence detection in Home Assistant | [Official Device Page →](https://openwrt.org/) |
| **Home Assistant Green / Yellow Hub** | Dedicated, power-efficient 24/7 smart home appliance | [Official Device Page →](https://fabiseitz.de/go/ha-hardware) |

## 🧐 ShieldDNS vs. AdGuard Home vs. Pi-hole

ShieldDNS is a modern, lightweight alternative to established solutions like AdGuard Home or Pi-hole. It was built with a focus on performance (CoreDNS-based) and native support for encrypted DNS (DoT/DoH).

### 🛡️ Comparison Table

| Feature | ShieldDNS 🛡️ | AdGuard Home | Pi-hole |
| :--- | :--- | :--- | :--- |
| **Base** | CoreDNS (Go) | Cloudflare Go | dnsmasq (C) |
| **DoT (Port 853)** | Native ✅ | Native ✅ | Requires Unbound ❌ |
| **DoH (Port 443)** | Native ✅ | Native ✅ | Requires cloudflared ❌ |
| **DoQ (QUIC)** | Native ✅ | Native ✅ | ❌ |
| **Performance** | Ultra-High (Go/WAL) | High | Moderate (dnsmasq) |
| **Analytics** | SQLite (WAL/Batching) | Internal (Local) | FTL (C/Stats) |
| **Observability** | Enhanced (RAM, CPU, Uptime, DB Size) ✅ | Standard | Standard |
| **Hardening** | AEAD-only Ciphers | Standard | Upstream Dependent |
| **Home Assistant** | [HA App Available](https://github.com/FaserF/hassio-addons/tree/master/ShieldDNS) | HA App Available | HA App Available |

### 🛠️ API Extension for Integration

ShieldDNS now provides specialized endpoints for high-level monitoring and device management:

- **`GET /api/stats`**: Now includes `uptime_seconds`, `db_size_mb`, `ram_used_mb`, `cpu_usage`, and `unique_clients`.
- **`GET /api/clients`**: Returns a comprehensive list of all discovered devices with their aliases, last-seen timestamps, and current block status.
- **`POST /api/client/alias`**: Dynamically set friendly names for specific IP addresses.
- **`POST /api/client/block`**: Instantly toggle local filtering/blocking for individual clients.

### 🛠️ Pros and Cons

#### **ShieldDNS**

- **Pros**: Incredibly performant thanks to the CoreDNS core; native DoT/DoH/DoQ support; modern security stack; transaction-safe logging via SQLite WAL; real-time SSE updates.
- **Cons**: Focused feature set designed for efficiency.

#### **AdGuard Home**

- **Pros**: Very comprehensive user interface; supports DNS-over-QUIC; integrated parental controls.
- **Cons**: Can be more resource-intensive with many clients; more closed architecture.

#### **Pi-hole**

- **Pros**: Massive community support; runs on almost any hardware; very detailed statistics.
- **Cons**: Based on `dnsmasq`; lacks native DoT/DoH support (often requires additional Docker containers like `unbound`).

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

## 🛠️ Troubleshooting

### Port 53 already in use

On many Linux systems (like Ubuntu), `systemd-resolved` uses port 53 by default. To use ShieldDNS, you must disable the stub listener on your host:

1. Edit `/etc/systemd/resolved.conf` and set `DNSStubListener=no`.
2. Run `sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf`.
3. Restart the service: `sudo systemctl restart systemd-resolved`.

### Oracle Cloud VM (OCI) - Ubuntu 24.04

Oracle Cloud VMs have multiple layers of firewalls. For 2026, the recommended approach is as follows:

1. **OCI Console**: Use the search bar to find **Network Security Groups**. Add ingress rules for UDP 53 and TCP 53, 443, 853.
2. **Host Firewall (iptables)**:

```bash
sudo iptables -I INPUT -p udp --dport 53 -j ACCEPT
sudo iptables -I INPUT -p tcp -m multiport --dports 53,443,853 -j ACCEPT
sudo netfilter-persistent save
```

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

## 🤖 Model Context Protocol (MCP) Server & Antigravity Setup

ShieldDNS Docker images ship with a **native embedded MCP Server** compliant with the [Model Context Protocol](https://modelcontextprotocol.io/) specification (JSON-RPC 2.0 / SSE transport). This enables AI coding assistants and autonomous agents (such as **Google Antigravity**, **Cursor**, or **Claude Desktop**) to monitor, analyze, and manage 100% of ShieldDNS features safely.

### 🛡️ Security & Defaults

- **Disabled by default**: The MCP server is off out of the box. Enable it in **Admin Settings -> Model Context Protocol (MCP)**.
- **Granular RBAC**: MCP operations require the `exec:mcp` permission **plus** the specific permission corresponding to each tool (e.g. `read:stats`, `write:rules`, `write:config`).
- **Direct Parameter Authentication**: Supports `?token=<API_TOKEN>` directly in the URL as well as `X-API-Key` and `Bearer` headers.

### 🔌 Connecting in Antigravity

In **Google Antigravity**, configure your ShieldDNS server in `antigravity.json` or `.antigravity/mcp_servers.json`:

```json
{
  "mcpServers": {
    "shielddns": {
      "url": "https://your.shielddns-domain.com/api/mcp?token=YOUR_GENERATED_API_TOKEN"
    }
  }
}
```

### 🛠️ Available MCP Tools (360° Control)

| Tool Name | Required Permission | Description |
| --- | --- | --- |
| `get_stats` | `read:stats` | Real-time & 24h stats (queries, blocks, latency, CPU/RAM, QPS) |
| `get_queries` | `read:logs` | Query logs with search, status, and client filters |
| `get_top_statistics` | `read:stats` | Top blocked domains and top client IPs in last 24h |
| `get_domain_details` | `read:logs` | Domain analytics, top clients, and filter list matches |
| `get_client_details` | `read:stats` | Client IP stats, aliases, top queries, and ban info |
| `list_all_clients` | `read:stats` | List all discovered clients and their status |
| `search_domain_status` | `read:logs` | Check domain blocking attribution across all lists |
| `explain_decision` | `read:logs` | Full DNS pipeline explanation (rules, SafeSearch, services, routing, optional Omniroute AI verdict) |
| `simulate_change` | `read:logs` | Dry-run 24h historical query log replay for rules or blocked services |
| `identify_device` | `read:stats` | Fingerprint client IP via domain traffic signatures & optional Omniroute AI inference |
| `find_anomalies` | `read:logs` | Detect periodic beaconing, chatty loops, DGA entropy, and block storms |
| `acknowledge_anomaly` | `write:rules` | Acknowledge or unacknowledge a behavioral anomaly finding |
| `plan_rule_change` | `write:rules` | Stage a rule/service change with 24h simulation for UI inbox approval |
| `apply_plan` | `write:rules` | Execute a staged agent plan by ID |
| `list_pending_plans` | `read:rules` | List staged AI agent plans and approval status |
| `ai_triage_domain` | `read:logs` | Analyze a domain with AI Guardian (Omniroute/OpenAI) |
| `add_custom_rule` | `write:rules` | Add domain to Custom Whitelist or Blacklist |
| `remove_custom_rule` | `write:rules` | Remove domain from Custom Whitelist or Blacklist |
| `set_custom_mapping` | `write:rules` | Create/update local DNS override record (`domain -> IP`) |
| `remove_custom_mapping` | `write:rules` | Remove local DNS override record |
| `toggle_global_filtering` | `write:rules` | Emergency kill-switch / toggle global filtering |
| `manage_filter_lists` | `write:config` | List, add, remove, or toggle blocklists and allowlists |
| `block_client_ip` | `write:rules` | Block or unblock a client IP |
| `set_client_alias` | `write:rules` | Set friendly name for client IP |
| `get_geo_block_status` | `read:config` | View Geo-blocking status and blocked countries |
| `set_blocked_countries` | `write:config` | Modify blocked country list |
| `toggle_malicious_ip_blocking` | `write:config` | Configure automated IP threat feeds |
| `get_catalog_presets` | `read:rules` | Get curated blocklist & allowlist catalogs |
| `apply_recommended_presets` | `write:rules` | Apply all recommended blocklists |
| `manage_autoblock_whitelist` | `write:config` | Manage IPs exempt from abuse rate-limits |
| `list_api_tokens` | `admin:all` | List active API keys and permission scopes |
| `create_api_token` | `admin:all` | Generate new API key with custom RBAC |
| `delete_api_token` | `admin:all` | Revoke and delete API token |
| `create_system_backup` | `write:maintenance` | Snapshot backup of database, config, & certs |
| `check_updates` | `read:system` | Check for updates on current channel |
| `get_system_diagnostics` | `read:diagnostics` | Upstream RTT latencies, CoreDNS health, CPU & memory |
| `recheck_upstreams` | `write:maintenance` | Trigger live upstream server reachability tests |
| `get_system_logs` | `read:system` | Read daemon & CoreDNS terminal logs |
| `trigger_system_refresh` | `write:maintenance` | Full system reload, list re-download, and cache flush |
| `clear_query_logs` | `write:maintenance` | Purge query database records |
| `get_configuration` | `read:config` | Read full sanitized configuration |
| `update_configuration` | `write:config` | Modify upstreams, DoT, cache, rate limits, and DNSSEC |
| `get_help` | `read:health` | Built-in troubleshooting, permissions, and tips for autonomous agents |

## 🖥️ Admin Dashboard

Access the dashboard at `https://your.domain/`.

### 🛡️ Setup Wizard

On your first visit, a multi-step setup wizard will guide you through:

1. **Security**: Setting a strong administrative password (hashed with bcrypt).
2. **Upstream DNS**: Selecting your preferred DoT and standard DNS providers.
3. **Protection**: Choosing from a curated catalog of industry-standard blocklists.

### 📊 Advanced Analytics

ShieldDNS now stores your query history in a persistent SQLite database:

- **Query History**: View the last 100 queries or search through historical data.
- **Top Blocked Domains**: identify the most aggressive trackers on your network.
- **Top Clients**: See which devices are generating the most traffic.
- **Client Aliasing**: Assign friendly names to IPs for easier identification across all views.
- **Hourly Trends**: 24-hour traffic visualization shows you exactly when your network is most active.
- **Live Logs**: Zero-latency query streaming via Server-Sent Events (SSE).
- **Blocked Domains Count**: Real-time counter showing the total number of unique domains blocked across all filter lists and custom rules.
- **Client IP Diagnostics**: Interactive query logs where clicking an IP reveals GeoIP location, Reverse DNS hostname, and a client-specific query history preview.
- **Cache Hit Ratio & Upstream Performance**: Real-time diagnostic trackers showing local cache efficiency and a live upstream latency chart.

### 🚫 Client IP Blocking

ShieldDNS allows you to permanently block any individual client IP address from using your DNS server — directly from the Admin UI, without editing any configuration files.

**How it works:**

1. In the **Query Log** or **Top Clients** view, click on any client IP to open the **Client Details** modal.
2. In the modal header, click **🚫 Block Client** to immediately prevent that IP from receiving DNS responses.
3. The IP is added to the `blocked_clients` list in your configuration and takes effect instantly via a CoreDNS ACL rule update.
4. To reverse the action, re-open the same Client Details modal and click **✅ Unblock Client**.

**Technical details:**

- Blocked IPs are stored in `config.json` under `blocked_clients` and survive container restarts.
- The `blocked_clients_info` field tracks the exact timestamp and context (e.g., manual vs auto-blocked).
- Enforcement is handled by CoreDNS's built-in `acl` plugin using `block net <IP>` directives.
- Multiple blocked IPs are combined into a single ACL block, so there is no performance penalty.
- Blocking is applied across all protocols simultaneously (DNS/TCP, DoT, DoH, DoQ).

### 🤖 Abuse Detection Engine (Auto-Blocking)

ShieldDNS monitors traffic in real-time to detect anomalous patterns and automatically blocks misbehaving clients or bots. This protects your DNS server from being used in amplification attacks or being overwhelmed by infected devices.

**How it works:**
The engine uses sliding-window tracking in-memory (cleaned up efficiently via background routines) to measure traffic against four thresholds:

1. **Domain Flood**: A single client requests the exact same domain (excluding common infrastructure like Google/Apple) ≥ 300 times in 60 seconds (`auto:domain_flood`).
2. **Rate Limit**: A single client requests ≥ 1000 total DNS queries in 60 seconds (`auto:rate_limit`).
3. **NXDOMAIN Flood (DGA Bots)**: A client triggers ≥ 300 NXDOMAIN (Domain Not Found) responses in 60 seconds, indicative of malware searching for randomized domains (`auto:nxdomain_flood`).
4. **TLD Scan**: A client heavily queries a single uncommon Top Level Domain (e.g., ≥ 1000 requests in 5 minutes, representing ≥ 90% of their total traffic) (`auto:tld_scan`).

When a threshold is exceeded, the client IP is instantly blocked, and a warning badge (e.g., `Automatically blocked: auto:domain_flood`) will appear in the **Client Details** UI.

*This feature is **ON** by default but can be disabled via the Settings toggle.*

### 🏳️ Custom Rules

Immediately take control of your network without managing external lists:

- **Custom Blocklist**: Instantly block any domain (e.g., `tiktok.com`). Paste a full URL — it's auto-sanitized to a clean domain.
- **Custom Allowlist**: Ensure critical domains are never blocked.
- **1-Click Allow/Block**: Act on any domain directly from the live Query Log without copy-pasting.
- **Explain Decision ("Why?")**: Inspect any domain + client IP through the full rule, SafeSearch, service preset, and routing pipeline—with optional Omniroute AI Guardian semantic analysis.
- **24h What-If Simulation (`?dryRun=true`)**: Replay proposed rules or blocked services against the last 24 hours of real queries before saving.
- **Parental Controls (SafeSearch & Blocked Services)**: 1-click toggles for SafeSearch (Google, Bing, DuckDuckGo, Yandex, Pixabay, YouTube Restricted Moderate/Strict) and app bundles (TikTok, Facebook, Instagram, Steam, Roblox, Discord, Netflix, etc.) enforced natively via CoreDNS.
- **Deterministic Device Fingerprinting**: Automatically identifies device class and product (Apple TV, Roku, PlayStation, Sonos, Smart TVs, IoT) from domain traffic signatures and user-agent signals, with interactive `ClientChip`s and Omniroute AI fallback.
- **Behavioral Anomalies & Periodic Beaconing**: Detects fixed-interval C2/telemetry heartbeats, chatty loops, high-entropy DGA domains, and block storms with Acknowledge and Mute workflows.
- **Simple vs. Advanced Mode & Guided Help Drawer**: Global UI mode toggle (`Simple` vs. `Advanced`), slide-out `?` help drawer with inline SVG packet-flow diagrams, chart change markers (annotations), a full-screen **Wall / Kiosk Display** (`#/wall`), an **Agent Plan/Apply Inbox**, and a **Redacted Support Package** (`.zip`) exporter.

### ⚡ Optimization & Health

- **Caching**: 10k-entry cache reduces upstream lookups.
- **IP Info Caching**: In-memory caching for GeoIP and Reverse DNS lookups (cached for 24h) to ensure zero-latency UI interaction.
- **Prefetching**: ShieldDNS proactively refreshes popular records before they expire.
- **Upstream Probing**: Background health checks every 30 seconds ensure you only use healthy upstreams.
- **Smart Selection**: Optionally reorder upstreams dynamically to always use the lowest-latency provider.
- **Data Retention & Maintenance**: Configurable history purging (e.g., 7, 30, 90 days) augmented with automated background SQL VACUUM tasks to maintain database performance and optimize disk space.
- **System Backups**: One-click `.zip` backup of configuration and query history.
- **Config Restore**: Upload a `config.json` directly from the Settings page to instantly restore a previous configuration.
- **Manual & Automated Updates**: Check for and apply updates (Stable, Beta, or Dev channels) directly from the UI. An "Update Now" action automatically triggers a full backup download before pulling the new Docker image and restarting the container.
- **Nightly Auto-Updates**: Schedule automated update checks and installations once a day at a specified hour (e.g., 3:00 AM) with automatic local backup generation as a safety fallback.
- **Dark & Light Mode**: Toggle the UI theme — preference is saved locally.
- **Optimized Default Lists**: Ships with a single curated default (HaGeZi Multi Normal). Avoids enabling multiple overlapping lists (e.g., OISD + HaGeZi + AdGuard) by default, which would triple RAM usage with near-zero added coverage.
- **Streaming Blocklist Downloader**: Lists are processed line-by-line via streaming (not loaded fully into RAM) — critical for low-memory hardware like Raspberry Pi 3/4.
- **Structured Log Parsing**: Uses CoreDNS structured log format for robust, format-change-resistant query parsing.

## 📱 Client Configuration

### DoT (DNS-over-TLS) & DoQ (DNS-over-QUIC) - Port 853

- **Android**: Scan the QR code on the public landing page, or manually go to **Settings > Network > Private DNS** and enter your domain (e.g., `dns.example.com`). Modern Android versions will automatically attempt DoT first. For DoQ, use a supporting app like *Nebulo* or *Personal DNS Filter*.
- **iOS/macOS**: Download the `.mobileconfig` from your ShieldDNS dashboard. It implements both DoT and DoH. For native DoQ, ensure you are on iOS 17+.

### ⚡ Setup DNS-over-QUIC (DoQ)

DNS-over-QUIC is the fastest encrypted protocol as it eliminates TCP head-of-line blocking by using UDP/443. ShieldDNS supports it natively on **port 853 (UDP)**.

#### **Android (Advanced)**

Standard "Private DNS" uses DoT. To use **DoQ** for superior performance on mobile data:

1. **Install**: [Google Intra](https://play.google.com/store/apps/details?id=app.intra) or [AdGuard for Android](https://adguard.com/).
2. **Configure**: In the app settings, add a custom server using the QUIC scheme:
    `quic://your.domain:853`

#### **iOS 17+ (Native)**

For native DoQ support on modern iPhones:

1. Ensure **Port 853 (UDP)** is open in your firewall.
2. **App Approach**: Use [DNSecure](https://github.com/tateisu/DNSecure). Add a "DNS-over-QUIC" configuration and enter your domain.
3. **Profile Approach**: The `.mobileconfig` generated by ShieldDNS includes a DoQ payload. If you are on iOS 17+, it will automatically be available in **Settings > VPN & Device Management > DNS**.

#### **Desktop (AdGuard Home/CoreDNS)**

If using ShieldDNS as an upstream for another server:
`quic://your.domain:853`

### OpenWrt Integration (Best Practices)

If you host ShieldDNS publicly and want to route your entire home network through it via an OpenWrt router, follow these steps:

#### 1. Configure DNS Forwarding

Navigate to **Network > DHCP and DNS** in LuCI:

- **DNS forwardings**: Enter the IP of your ShieldDNS server (e.g., `94.31.75.54`).
- **Fallback**: Add a secondary DNS server (e.g., `1.1.1.1`) as a second entry.
- **Strict Order**: (Optional) In the **Advanced Settings** tab, check `Strict Order` to ensure ShieldDNS is always tried first.

#### 2. Enforce ShieldDNS (DNS Hijacking)

To prevent devices from bypassing ShieldDNS by using hardcoded DNS servers (like 8.8.8.8), add a NAT rule under **Network > Firewall > Traffic Rules > DNAT**:

- **Protocol**: `UDP`, `TCP`
- **Source zone**: `lan`
- **Destination port**: `53`
- **Action**: `DNAT`
- **Rewrite IP**: (Select your router's LAN IP)
- **Rewrite port**: `53`

This forces all DNS traffic on your network to go through the router's DNSmasq, which then forwards it to ShieldDNS.

## 🛡️ Technical Hardening

ShieldDNS is built for extreme reliability in production environments:

1. **Graceful Shutdown**: SIGTERM/SIGINT handling ensures all buffered logs are flushed to SQLite and connections are closed safely, preventing data corruption.
2. **IPv6 Robustness**: Native support for IPv6 client IP extraction using `net.SplitHostPort`.
3. **Brute-Force Protection**: Rate-limiting on the `/api/login` endpoint (max 5 attempts/min/IP).
4. **Modern TLS**: Enforced AEAD-only cipher suites (TLS 1.2/1.3) for all management and DNS-over-TLS endpoints.

## 🔐 Multi-Factor Authentication (MFA)

ShieldDNS supports industry-standard Multi-Factor Authentication to protect your administrative dashboard:

- **TOTP (Authenticator Apps)**: Use any standard TOTP app like Google Authenticator, Authy, or Bitwarden.
- **Passkeys (WebAuthn)**: Use hardware security keys (YubiKey), biometric login (TouchID, FaceID), or OS-native passkeys (Windows Hello, iCloud Keychain).

### **How to enable MFA:**

1. Navigate to **Settings > Security**.
2. Click **Set Up MFA**.
3. Scan the QR code with your Authenticator App.
4. Verify the setup with a 6-digit code.
5. (Optional but recommended) Register a **Passkey** as a secondary secure login method.

> [!IMPORTANT]
> **Domain Requirement**: To use Passkeys (WebAuthn), your ShieldDNS server **must** be accessed via a valid domain (e.g., `dns.example.com`) and served over HTTPS. WebAuthn will not work on plain IP addresses.

## 🛡️ Security Best Practices

1. **Password**: Use a strong, unique password for the Admin UI.
2. **Certificates**: Use valid Let's Encrypt certificates for both DoT and the Admin UI.
3. **Firewall**: Only expose ports 53, 443, and 853.

## 📋 Blocklist Recommendations

The preset catalog is organized by category. For most home users, the following configuration offers the best balance of protection vs. compatibility:

| Scenario | Recommended Lists |
| :--- | :--- |
| **Minimal (fast, few false positives)** | HaGeZi Multi (Light) |
| **Balanced (recommended default ✅)** | HaGeZi Multi (Normal) |
| **Max Protection** | HaGeZi Multi (Pro) + HaGeZi TIF |
| **+ Malware/Phishing** | + HaGeZi TIF (Threat Intelligence) |
| **+ Adult Content Blocking** | + OISD NSFW |
| **+ Regional (German)** | + KADhost (German Blocklist) |

> [!WARNING]
> **Avoid enabling multiple large lists in the same category at once** (e.g., HaGeZi Normal + OISD Full + AdGuard Main). These lists overlap heavily — using all three triples your RAM consumption without adding meaningful coverage.

---

> [!TIP]
> **UI Feedback**: When lists are downloading, real-time progress entries appear in the **System Logs** tab. On first setup with many large lists, the dashboard may take 1–2 minutes to populate blocklist data — this is normal.

## 🧪 Testing Your Setup

To verify that your devices are correctly using ShieldDNS and that filtering is active, you can visit the following built-in test URL in your browser:

👉 **[http://shielddns-maleware.test](http://shielddns-maleware.test)**

This test domain is permanently blocked at the system level regardless of which blocklists you have enabled. If ShieldDNS is working correctly, you will see the official ShieldDNS "Website Blocked" page.

> [!NOTE]
> For the block page to be reachable by network clients, you must set the **Block Page IP** to your ShieldDNS server's actual IP address in the **Settings** or via the `BLOCK_PAGE_IP` environment variable.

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

## 📄 License

**ShieldDNS** is released under the **[ShieldDNS Personal & Internal Commercial License](LICENSE)**.

✅ **Allowed (Free)**:

- Personal and home usage.
- Internal business/company usage to protect your own networks or employees.

❌ **Prohibited (Without Permission)**:

- Commercial hosted services (e.g., offering ShieldDNS as a paid cloud service or SaaS).
- Reselling the software or packaging it into a commercial product for profit.

For the full legal text, please review the [LICENSE](LICENSE) file.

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

More sponsorship options: [https://fabiseitz.de/sponsor.html](https://fabiseitz.de/sponsor.html)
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
