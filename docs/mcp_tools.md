---
title: MCP Server & Tools Reference
description: Embedded Model Context Protocol (MCP) server setup, RBAC permissions, and complete tool catalog.
---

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

