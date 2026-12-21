---
title: Architecture, Comparison & Troubleshooting
description: Technical architecture, AdGuard Home/Pi-hole comparison, troubleshooting, blocklist recommendations, and setup verification.
---

## 🏗️ Technical Architecture

ShieldDNS is designed for high performance and long-term maintainability:

- **CoreDNS Integration**: Powered by a robust, CNCF-hosted DNS engine.
- **Template-based Configuration**: CoreDNS `Corefile` generation uses Go `text/template` for flexibility and safety.
- **Modular Backend**: The API logic is separated into specialized components (`api_stats.go`, `api_rules.go`, `api_tokens.go`, `api_system.go`, `api_utils.go`) to ensure a clean, maintainable codebase.
- **Structured Logging**: Uses structured JSON logging (`log/slog`) for integration with logging stacks like Grafana Loki or ELK.
- **SQLite Optimization**: Tuned for extreme DNS loads using `synchronous=NORMAL`, `cache_size=-64000`, and `journal_mode=WAL` to prevent database locking bottlenecks.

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

