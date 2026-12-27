<!-- readme:header-start -->
<!-- ha-marketplace:exclude-start -->
<p align="center">
  <img src="https://opengraph.githubassets.com/1/FaserF/ShieldDNS" alt="ShieldDNS Banner" width="100%">
</p>
<!-- ha-marketplace:exclude-end -->

# ShieldDNS

<!-- ha-marketplace:exclude-start -->
[![CI](https://img.shields.io/github/actions/workflow/status/FaserF/ShieldDNS/ci.yml?label=CI&style=flat-square)](https://github.com/FaserF/ShieldDNS/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/FaserF/ShieldDNS?style=flat-square)](https://github.com/FaserF/ShieldDNS/releases)
[![License](https://img.shields.io/github/license/FaserF/ShieldDNS?style=flat-square)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-Documentation-blue?style=flat-square)](https://faserf.github.io/ShieldDNS/)
<!-- ha-marketplace:exclude-end -->

ShieldDNS is a lightweight, efficient, and privacy-focused DNS over HTTPS (DoH) and DNS-over-TLS (DoT) proxy

## 🧭 Quick Links

[📖 Docs](https://faserf.github.io/ShieldDNS/) · [📦 Installation](#-installation) · [🐛 Issues](https://github.com/FaserF/ShieldDNS/issues) · [🛡️ Security](SECURITY.md) · [🤝 Contributing](#-contributing) · [❤️ Support](#-support-this-project) · [📄 License](#-license)
<!-- readme:header-end -->

<!-- readme:docs-start -->
## 📖 Website, Live Demo & Documentation

> Explore the documentation at **[https://faserf.github.io/ShieldDNS/](https://faserf.github.io/ShieldDNS/)** — configuration guides, usage examples, and troubleshooting.

[📦 Installation](https://faserf.github.io/ShieldDNS/installation/) · [⚙️ Configuration](https://faserf.github.io/ShieldDNS/configuration/) · [📋 Changelog](https://faserf.github.io/ShieldDNS/changelog/) · [🛡️ Security](https://faserf.github.io/ShieldDNS/security/) · [📄 Admin And Clients](https://faserf.github.io/ShieldDNS/admin_and_clients/) · [📄 Architecture And Comparison](https://faserf.github.io/ShieldDNS/architecture_and_comparison/) · [📄 Cloudflare Worker Failover](https://faserf.github.io/ShieldDNS/cloudflare_worker_failover/) · [📄 Cluster Architecture](https://faserf.github.io/ShieldDNS/cluster_architecture/)
<!-- readme:docs-end -->

<!-- readme:auto-start -->

## 🏗️ Overview

ShieldDNS is a lightweight, efficient, and privacy-focused DNS over HTTPS (DoH) and DNS-over-TLS (DoT) proxy

## 📋 Prerequisites

- Go 1.22+ (when building from source)

## 🔌 Integrations & Protocols

| Integration | Protocol | Description |
| :--- | :--- | :--- |
| **ShieldDNS** | `auto-discovery` | DNS filtering & status integration |

## 🛠️ Troubleshooting

- Check application or Home Assistant logs with debug logging enabled.
- Open an issue at `https://github.com/FaserF/ShieldDNS/issues` with relevant log output.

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
## 🤝 Contributing

Contributions, issues, and feature requests are welcome via the [issues page](https://github.com/FaserF/ShieldDNS/issues).

## 📄 License

Distributed under the [MIT License](LICENSE).
<!-- readme:footer-end -->
