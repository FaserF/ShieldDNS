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
## 📖 Website, Live Demo & Documentation

> Explore the website & interactive documentation at **[https://faserf.github.io/ShieldDNS/](https://faserf.github.io/ShieldDNS/)** — featuring full-text search, dark/light mode, configuration guides, and FAQ.

[📦 Installation](https://faserf.github.io/ShieldDNS/installation/) · [⚙️ Configuration](https://faserf.github.io/ShieldDNS/configuration/) · [📋 Changelog](https://faserf.github.io/ShieldDNS/changelog/) · [🛡️ Security](https://faserf.github.io/ShieldDNS/security/) · [📄 Admin And Clients](https://faserf.github.io/ShieldDNS/admin_and_clients/) · [📄 Architecture And Comparison](https://faserf.github.io/ShieldDNS/architecture_and_comparison/) · [📄 Cloudflare Worker Failover](https://faserf.github.io/ShieldDNS/cloudflare_worker_failover/) · [📄 Cluster Architecture](https://faserf.github.io/ShieldDNS/cluster_architecture/)
<!-- readme:docs-end -->

<!-- readme:auto-start -->

## 🏗️ Architecture Overview

ShieldDNS is a lightweight, efficient, and privacy-focused DNS over HTTPS (DoH) and DNS-over-TLS (DoT) proxy (`v1.13.16`)

- **Type:** `go`
- **Repository:** `https://github.com/FaserF/ShieldDNS`
- **Detected CLI Flags:** 2 option(s)

## 📋 Prerequisites

- Go 1.22+ (when building from source)

## 🚀 Quickstart

```bash
git clone https://github.com/FaserF/ShieldDNS.git
cd ShieldDNS
```

## ⚙️ Configuration

| Flag | Scope | Type | Description |
| :--- | :--- | :--- | :--- |
| `--out` | `cli` | `option` | Detected CLI option |
| `--version` | `cli` | `option` | Detected CLI option |

## 🔗 Automatic FaserF Ecosystem Connectors

| Connector | Protocol | Integration |
| :--- | :--- | :--- |
| **FaserF Repo Template** | `github-actions` | Standardized CI, releases, security scanning & parity checks |

## 🛠️ Troubleshooting

- Check application / Home Assistant logs with `debug` logging enabled.
- Verify `/api/health` returns `200 OK` (for services/add-ons with a web backend).
- Open an issue at `https://github.com/FaserF/ShieldDNS/issues` with redacted diagnostics.

<!-- readme:auto-end -->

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
