package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"os"

	"sort"
	"strings"
	"text/template"
	"time"
)

func getInternalEnginePort() string {
	p := os.Getenv("INTERNAL_ENGINE_PORT")
	if p == "" {
		return "11053"
	}
	return p
}

var corefileTmpl = template.Must(template.New("corefile").Parse(CorefileTemplate))

func updateCorefile() bool {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()
	debugModeAtomic.Store(cfg.DebugMode)
	syncContainerResolvConf(cfg)

	healthLock.RLock()
	hDNS := make([]string, len(healthyUpstreams))
	copy(hDNS, healthyUpstreams)
	hDoT := make([]string, len(healthyDoT))
	copy(hDoT, healthyDoT)
	healthLock.RUnlock()

	if cfg.UseFastestUpstream {
		const latencyBucket = 15 * time.Millisecond
		latencyLock.RLock()
		sort.SliceStable(hDNS, func(i, j int) bool {
			return latencyMap[hDNS[i]]/latencyBucket < latencyMap[hDNS[j]]/latencyBucket
		})
		sort.SliceStable(hDoT, func(i, j int) bool {
			return latencyMap[hDoT[i]]/latencyBucket < latencyMap[hDoT[j]]/latencyBucket
		})
		latencyLock.RUnlock()
	}

	var upstreams []string
	var dotServerName string
	var distinctDoTHosts []string
	if cfg.PreferEncrypted {
		for _, u := range hDoT {
			host, _ := splitAddr(u, "853")
			if net.ParseIP(host) == nil {
				found := false
				for _, h := range distinctDoTHosts {
					if h == host {
						found = true
						break
					}
				}
				if !found {
					distinctDoTHosts = append(distinctDoTHosts, host)
				}
			}
		}
		for _, u := range hDoT {
			host, port := splitAddr(u, "853")
			if len(distinctDoTHosts) > 1 && net.ParseIP(host) == nil {
				upstreams = append(upstreams, "tls://"+net.JoinHostPort(host, port))
			} else {
				ip := resolveHost(host)
				upstreams = append(upstreams, "tls://"+net.JoinHostPort(ip, port))
			}
		}
		if len(distinctDoTHosts) == 1 {
			dotServerName = distinctDoTHosts[0]
		}
	}

	if !cfg.PreferEncrypted || len(hDoT) == 0 {
		for _, u := range hDNS {
			host, port := splitAddr(u, "53")
			ip := resolveHost(host)
			upstreams = append(upstreams, net.JoinHostPort(ip, port))
		}
	}

	if len(upstreams) == 0 {
		upstreams = []string{"8.8.8.8", "1.1.1.1"}
	}

	upstreamStr := strings.Join(upstreams, " ")

	policyVal := ""
	if cfg.UseFastestUpstream {
		if cfg.SmartSelectionPolicy == "random" {
			policyVal = "random"
		} else if cfg.SmartSelectionPolicy == "broadcast" {
			// CoreDNS forward plugin supports random, round_robin, and sequential (not broadcast)
			policyVal = "random"
			if len(distinctDoTHosts) > 1 {
				dotServerName = ""
			}
		} else {
			policyVal = "sequential"
		}
	}

	if peerAddr := getActivePeerOffloadAddr(); peerAddr != "" && cfg.ClusterPeerOffloadEnabled {
		peerUpstreams := []string{peerAddr}
		for _, u := range hDNS {
			host, port := splitAddr(u, "53")
			ip := resolveHost(host)
			peerUpstreams = append(peerUpstreams, net.JoinHostPort(ip, port))
		}
		if len(peerUpstreams) == 1 {
			peerUpstreams = append(peerUpstreams, "1.1.1.1:53", "8.8.8.8:53")
		}
		upstreamStr = strings.Join(peerUpstreams, " ")
		policyVal = "sequential"
		dotServerName = ""
	}

	certFile := os.Getenv("CERT_FILE")
	if certFile == "" {
		certFile = "/ssl/fullchain.pem"
	}
	keyFile := os.Getenv("KEY_FILE")
	if keyFile == "" {
		keyFile = "/ssl/privkey.pem"
	}

	// Only enable encrypted listeners if certificates exist
	hasCerts := false
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			hasCerts = true
		}
	}

	dnsPort := os.Getenv("DNS_PORT")
	if dnsPort == "" {
		dnsPort = "53"
	}
	dotPort := os.Getenv("DOT_PORT")
	if dotPort == "" {
		dotPort = "853"
	}
	internalDOHPort := os.Getenv("INTERNAL_DOH_PORT")
	if internalDOHPort == "" {
		internalDOHPort = "5553"
	}
	internalEnginePort := getInternalEnginePort()
	internalPolicyPort := os.Getenv("INTERNAL_POLICY_PORT")
	if internalPolicyPort == "" {
		internalPolicyPort = policyProxyPort
	}
	internalPolicyLANPort := os.Getenv("INTERNAL_POLICY_LAN_PORT")
	if internalPolicyLANPort == "" {
		internalPolicyLANPort = policyProxyLANPort
	}
	internalPolicyTailnetPort := os.Getenv("INTERNAL_POLICY_TAILNET_PORT")
	if internalPolicyTailnetPort == "" {
		internalPolicyTailnetPort = policyProxyTailnetPort
	}
	enablePolicyViews := true
	if os.Getenv("DISABLE_POLICY_PROXY") == "true" {
		internalPolicyPort = internalEnginePort
		enablePolicyViews = false
	}

	data := CorefileData{
		DNSPort:                   dnsPort,
		DOTPort:                   dotPort,
		InternalDOHPort:           internalDOHPort,
		InternalEnginePort:        internalEnginePort,
		InternalPolicyPort:        internalPolicyPort,
		InternalPolicyLANPort:     internalPolicyLANPort,
		InternalPolicyTailnetPort: internalPolicyTailnetPort,
		EnablePolicyViews:         enablePolicyViews,
		DNSSEC:                    cfg.DNSSECEnabled,
		ServeStale:                cfg.ServeStale,
		Upstreams:                 upstreamStr,
		TLSServerName:             dotServerName,
		Policy:                    policyVal,
		HostsPath:                 CombinedHostsPath,
		GeoACLRules:               getGeoACLRules(cfg),
		LANViewExpr:               buildLANViewExpr(cfg.LANExtraCIDRs),
		CertFile:                  certFile,
		KeyFile:                   keyFile,
		FilteringEnabled:          cfg.FilteringEnabled,
		HasCerts:                  hasCerts,
		RateLimitRate:             cfg.RateLimitRate,
		RateLimitBurst:            cfg.RateLimitBurst,
		RoutingBlocks:             getRoutingZoneBlocks(cfg, dnsPort, dotPort, internalDOHPort, hasCerts, certFile, keyFile),
		TemplateBlocks:            getTemplateBlocks(cfg),
	}

	var buf bytes.Buffer
	if err := corefileTmpl.Execute(&buf, data); err != nil {
		slog.Error("Error executing Corefile template", "error", err)
		return false
	}

	newBytes := buf.Bytes()
	if existing, err := os.ReadFile(CorefilePath); err == nil && bytes.Equal(existing, newBytes) {
		return false
	}

	if err := atomicWriteFile(CorefilePath, newBytes); err != nil {
		slog.Error("Error writing Corefile", "error", err)
		return false
	}
	return true
}

func defaultLANCIDRs() []string {
	ipv4CIDR := func(a, b, c, d byte, bits int) string {
		return (&net.IPNet{IP: net.IPv4(a, b, c, d), Mask: net.CIDRMask(bits, 32)}).String()
	}
	return []string{
		ipv4CIDR(192, 168, 0, 0, 16),
		ipv4CIDR(10, 0, 0, 0, 8),
		ipv4CIDR(172, 16, 0, 0, 12),
		"fc00::/7",
		"fe80::/10",
	}
}

func buildLANViewExpr(extra []string) string {
	cidrs := defaultLANCIDRs()
	seen := make(map[string]bool, len(cidrs))
	for _, c := range cidrs {
		seen[c] = true
	}
	candidates := append([]string{}, extra...)
	if env := strings.TrimSpace(os.Getenv("LAN_EXTRA_CIDRS")); env != "" {
		candidates = append(candidates, strings.Split(env, ",")...)
	}
	for _, raw := range candidates {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			slog.Warn("Ignoring invalid LAN extra CIDR", "cidr", c, "error", err)
			continue
		}
		norm := ipNet.String()
		if !seen[norm] {
			seen[norm] = true
			cidrs = append(cidrs, norm)
		}
	}
	parts := make([]string, len(cidrs))
	for i, c := range cidrs {
		parts[i] = fmt.Sprintf("incidr(client_ip(), '%s')", c)
	}
	return strings.Join(parts, " || ")
}

// syncContainerResolvConf keeps the container's /etc/resolv.conf aligned with the UI-configured
// plain DNS upstreams (excluding loopback/Tailnet self-IPs so CoreDNS never loops back into itself).
func syncContainerResolvConf(cfg *Config) {
	if testMode || cfg == nil {
		return
	}
	// Never overwrite resolv.conf in Home Assistant addon environment or when supervisor is present
	if os.Getenv("SUPERVISOR_TOKEN") != "" || os.Getenv("HASSIO_TOKEN") != "" {
		return
	}
	if _, err := os.Stat("/data/options.json"); err == nil {
		return
	}
	if os.Getenv("DISABLE_RESOLV_SYNC") == "true" {
		return
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		return
	}
	// Preserve Docker embedded DNS (127.0.0.11) and internal search domains
	if existing, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		sExisting := string(existing)
		if strings.Contains(sExisting, "127.0.0.11") || strings.Contains(sExisting, "local.hass.io") {
			return
		}
	}
	var sb strings.Builder
	sb.WriteString("# Automatically managed from ShieldDNS UI Upstreams\n")
	count := 0
	for _, u := range cfg.Upstreams {
		host, _ := splitAddr(strings.TrimSpace(u), "53")
		parsed := net.ParseIP(host)
		if parsed == nil || parsed.IsLoopback() || parsed.IsUnspecified() || IsPrivateOrTailnetIP(host) {
			continue
		}
		sb.WriteString("nameserver " + host + "\n")
		count++
	}
	if count == 0 {
		return
	}
	sb.WriteString("options timeout:2 attempts:2\n")
	desired := []byte(sb.String())
	if existing, err := os.ReadFile("/etc/resolv.conf"); err == nil && bytes.Equal(existing, desired) {
		return
	}
	_ = os.WriteFile("/etc/resolv.conf", desired, 0644)
}
