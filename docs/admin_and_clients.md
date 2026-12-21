---
title: Admin Dashboard, Clients & Hardening
description: Dashboard features, abuse detection, custom rules, DoT/DoQ/OpenWrt client setup, MFA, and security hardening.
---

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
2. **App Approach**: Use a DoQ-capable iOS client such as **DNSecure** or [AdGuard for iOS](https://adguard.com/en/adguard-ios/overview.html). Add a "DNS-over-QUIC" configuration and enter your domain.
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

