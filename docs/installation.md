---
title: Installation
description: Deploy ShieldDNS with Docker Compose, Docker CLI, or Home Assistant.
---

ShieldDNS runs as a single container image (`ghcr.io/faserf/shielddns:latest`) backed by CoreDNS and SQLite (WAL mode).

## Docker Compose

```yaml
services:
  shielddns:
    image: ghcr.io/faserf/shielddns:latest
    ports:
      - "53:53/udp"      # DNS (UDP)
      - "53:53/tcp"      # DNS (TCP)
      - "853:853/tcp"    # DoT
      - "443:443/tcp"    # DoH & Admin Dashboard (HTTPS)
    environment:
      - UPSTREAM_DNS=86.54.11.100,1.1.1.1,9.9.9.9,8.8.8.8,1.0.0.1
      - UPSTREAM_DOT=unfiltered.joindns4.eu,dns.quad9.net,one.one.one.one
      - PREFER_ENCRYPTED=true
      - LOG_LEVEL=info
      - DATA_DIR=/etc/shielddns
    volumes:
      - ./ssl:/ssl
      - ./data:/etc/shielddns
```

## Docker CLI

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

## Persistent Volumes

- `/etc/shielddns`: Configuration (`config.json`), SQLite database, and blocklists.
- `/ssl`: TLS certificates (`fullchain.pem` / `privkey.pem`), or auto-generated fallback certificates.

## Troubleshooting

### Port 53 already in use (Ubuntu / systemd-resolved)

1. Set `DNSStubListener=no` in `/etc/systemd/resolved.conf`.
2. Run `sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf`.
3. Restart: `sudo systemctl restart systemd-resolved`.

### Oracle Cloud (OCI) Firewalls

Allow ingress for UDP `53` and TCP `53`, `443`, `853` in your OCI Network Security Group and host firewall:

```bash
sudo iptables -I INPUT -p udp --dport 53 -j ACCEPT
sudo iptables -I INPUT -p tcp -m multiport --dports 53,443,853 -j ACCEPT
sudo netfilter-persistent save
```
