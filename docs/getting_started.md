---
title: Getting Started
description: Quick introduction and first-run setup for ShieldDNS.
---

ShieldDNS is a lightweight, privacy-focused DNS server built on CoreDNS (Go) with native support for **DNS-over-TLS (DoT)**, **DNS-over-HTTPS (DoH)**, and **DNS-over-QUIC (DoQ)**.

## Quick Start

1. Deploy ShieldDNS using Docker Compose (see [Installation](installation.md)).
2. Open the Admin Dashboard over HTTPS (`https://<your-host>/admin/`) and complete initial password setup.
3. Point a test client or router to port `53` (UDP/TCP), `853` (DoT), or `https://<your-host>/dns-query` (DoH).
4. Verify live queries and blocking status in **Query Log** and **Analytics**.

## Key Dashboard Views

- **Dashboard**: Real-time request metrics, uptime, CPU/RAM/DB health, and quick protection kill-switch.
- **Query Log**: Virtual-scrolled live DNS stream via Server-Sent Events (SSE) with 1-click allow/block.
- **Custom Rules**: Instant domain allow/block and rewrite rules (auto-sanitizes pasted URLs).
- **Filtering Lists**: Managed blocklists with automatic updates and deduplication (ships with HaGeZi Multi Normal by default).
- **Settings**: Upstream selection, TLS/ACME, clustering, OIDC SSO, MFA (TOTP & WebAuthn), and config backup/restore.

## Next Steps

- Review all environment variables and storage paths in [Configuration](configuration.md).
- Configure split-horizon or WireGuard DNS paths in [Routing Rules](routing_rules.md).
- Set up iOS or Android clients with [Mobile Setup Help](mobile_setup_help.md).
