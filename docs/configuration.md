---
title: Configuration
description: Environment variables, TLS, upstreams, API keys, and observability options.
---

ShieldDNS is configured through environment variables and the persistent Admin UI (`/etc/shielddns/config.json`).

## Core Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATA_DIR` | `/etc/shielddns` | Directory for `config.json`, SQLite DB, and cached blocklists. |
| `UPSTREAM_DNS` | — | Comma-separated plaintext upstream resolvers (max 5). |
| `UPSTREAM_DOT` | — | Comma-separated DNS-over-TLS upstream hostnames (max 5). |
| `PREFER_ENCRYPTED` | `true` | Prefer encrypted upstream resolution (DoT) over plaintext DNS. |
| `LOG_LEVEL` | `info` | Structured JSON (`slog`) log level (`debug`, `info`, `warn`, `error`). |
| `CERT_FILE` | `/ssl/fullchain.pem` | Path to TLS certificate chain. |
| `INTERNAL_DOH_PORT` | `5553` | Loopback port used by the reverse proxy to reach CoreDNS DoH. |

## Security & Access Control

- **Admin Auth**: Mandatory bcrypt-hashed password with optional TOTP and WebAuthn Passkeys.
- **OIDC SSO**: Supports external identity providers, optional Force SSO mode, and user mapping.
- **API Keys (RBAC)**: Granular tokens for automation and integrations such as Home Assistant.
- **Config Integrity Guard**: Validates `config.json` on load and saves backups (`config.json.corrupted`) on corruption.

## Key API Endpoints

- `GET /api/health/live` — Liveness probe (unauthenticated).
- `GET /api/health` — Authenticated health check.
- `GET /api/stats` — Uptime, DB size, RAM/CPU usage, and unique client counts.
- `GET /api/clients` — Discovered devices, aliases, last-seen timestamps, and block status.
- `POST /api/client/alias` — Assign a friendly alias to a client IP.
- `POST /api/client/block` — Toggle blocking for an individual client IP.
- `/api/mcp` — Embedded Model Context Protocol endpoint for AI-assisted diagnostics and rule management.

## Advanced Features

- [Policy-Based Routing Rules](routing_rules.md)
- [Cluster & High Availability Architecture](cluster_architecture.md)
- [Cloudflare Worker Failover](cloudflare_worker_failover.md)
- [MCP Tools](mcp_tools.md)
