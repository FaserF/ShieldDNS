---
title: Changelog
description: Recent ShieldDNS releases and template updates.
---

Current repository version: **`1.13.16`** (see [`VERSION`](https://github.com/FaserF/ShieldDNS/blob/main/VERSION)).

For full release notes and artifacts, visit [GitHub Releases](https://github.com/FaserF/ShieldDNS/releases).

## Recent Highlights

- **Design System & Docs (v5)**: Adopted `@faserf/*` v5 tokens (`eco: infra`, auto/light/dark themes, `ui-core` web components) in `admin/www/vendor/faserf/`, pinned `repo-template` workflows to `v5`, and added structured Starlight docs (`getting_started`, `installation`, `configuration`, `changelog`).
- **Dependencies**: Updated `github.com/quic-go/quic-go` to `v0.67.0` (#346) and `golang:1.27-alpine` base image digest (#337).
- **Logging & Abuse Detection**: Suppressed CNAME cloaking INFO log spam and reduced DGA false positives.
- **OIDC SSO & UI**: Added OIDC settings, Force SSO, user mapping, multi-app navigation fixes, and restored dashboard stats.
- **Documentation**: Linked Web UI help and footer directly to Astro Starlight GitHub Pages.
