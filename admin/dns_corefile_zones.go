package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
)

func getRoutingZoneBlocks(cfg *Config, dnsPort, dotPort, dohPort string, hasCerts bool, certFile, keyFile string) string {
	if cfg == nil {
		return ""
	}

	var sb strings.Builder

	// Local PTR / Reverse DNS Upstreams (e.g. 192.168.178.1, 192.168.1.1)
	if len(cfg.LocalPTRUpstreams) > 0 {
		var ptrUpstreams []string
		for _, u := range cfg.LocalPTRUpstreams {
			host, port := splitAddr(u, "53")
			ip := resolveHost(host)
			ptrUpstreams = append(ptrUpstreams, net.JoinHostPort(ip, port))
		}
		if len(ptrUpstreams) > 0 {
			upstreamStr := strings.Join(ptrUpstreams, " ")
			for _, zone := range []string{"in-addr.arpa", "ip6.arpa"} {
				sb.WriteString(fmt.Sprintf("%s:%s {\n", zone, dnsPort))
				sb.WriteString("    cache 300\n")
				sb.WriteString(fmt.Sprintf("    forward . %s {\n        health_check 5s\n    }\n", upstreamStr))
				sb.WriteString("    errors\n}\n\n")

				if hasCerts {
					sb.WriteString(fmt.Sprintf("tls://%s:%s {\n    tls %s %s\n", zone, dotPort, certFile, keyFile))
					sb.WriteString("    cache 300\n")
					sb.WriteString(fmt.Sprintf("    forward . %s {\n        health_check 5s\n    }\n", upstreamStr))
					sb.WriteString("    errors\n}\n\n")

					sb.WriteString(fmt.Sprintf("https://%s:%s {\n    tls %s %s\n", zone, dohPort, certFile, keyFile))
					sb.WriteString("    cache 300\n")
					sb.WriteString(fmt.Sprintf("    forward . %s {\n        health_check 5s\n    }\n", upstreamStr))
					sb.WriteString("    errors\n}\n\n")

					sb.WriteString(fmt.Sprintf("quic://%s:%s {\n    tls %s %s\n", zone, dotPort, certFile, keyFile))
					sb.WriteString("    quic {\n        max_streams 50\n        worker_pool_size 256\n    }\n")
					sb.WriteString("    cache 300\n")
					sb.WriteString(fmt.Sprintf("    forward . %s {\n        health_check 5s\n    }\n", upstreamStr))
					sb.WriteString("    errors\n}\n\n")
				}
			}
		}
	}

	type routingTarget struct {
		upstreams     []string
		tlsServerName string
	}
	zoneTargets := make(map[string]routingTarget)

	for _, rule := range cfg.RoutingRules {
		if !rule.Enabled {
			continue
		}

		matchDomain := strings.TrimSpace(rule.Match)
		if rule.MatchType == "client_ip" || matchDomain == "" || !isValidDomain(matchDomain) {
			continue
		}
		// CoreDNS expects normalized root without wildcards in zone names
		matchDomain = strings.ToLower(strings.Trim(strings.TrimPrefix(matchDomain, "*."), "."))

		var upstreams []string
		var tlsServerName string
		switch rule.Target {
		case "host":
			h := strings.TrimSpace(rule.HostTarget)
			if h != "" {
				host, port := splitAddr(h, "53")
				ip := resolveHost(host)
				upstreams = append(upstreams, net.JoinHostPort(ip, port))
			}
		case "wireguard":
			wgTarget := strings.TrimSpace(rule.WireGuardConfig)
			if wgTarget == "" {
				wgTarget = strings.TrimSpace(cfg.WireGuardGateway)
			}
			if wgTarget != "" {
				host, port := splitAddr(wgTarget, "53")
				ip := resolveHost(host)
				upstreams = append(upstreams, net.JoinHostPort(ip, port))
			}
		case "nextdns":
			if isNextDNSQuotaExceeded(cfg) {
				slog.Warn("NextDNS monthly quota exceeded; skipping rule routing to NextDNS", "rule_id", rule.ID, "match", rule.Match)
				continue
			}
			profileID := strings.TrimSpace(rule.HostTarget)
			if profileID == "" {
				profileID = strings.TrimSpace(cfg.NextDNSProfileID)
			}
			if profileID != "" {
				upstreams = []string{"tls://45.90.28.0:853", "tls://45.90.30.0:853"}
				tlsServerName = fmt.Sprintf("%s.dns.nextdns.io", profileID)
			}
		case "vpn", "geo_proxy":
			// Only emit a pure DNS forward zone if SNI Geo-Proxy IP is not active and VPNDNSUpstream is configured
			if GetEffectiveGeoProxyIP(cfg) == "" {
				vpnDNS := strings.TrimSpace(cfg.VPNDNSUpstream)
				if vpnDNS != "" {
					host, port := splitAddr(vpnDNS, "53")
					ip := resolveHost(host)
					upstreams = append(upstreams, net.JoinHostPort(ip, port))
				}
			}
		default: // "default" or unrecognized
			continue
		}

		if len(upstreams) > 0 {
			zoneTargets[matchDomain] = routingTarget{upstreams: upstreams, tlsServerName: tlsServerName}
		}
	}

	// Automatic NextDNS routing for YouTube and Reddit ad-free playback (falls back to standard ShieldDNS / Geo-Proxy if monthly quota is exceeded)
	if nextProfile := strings.TrimSpace(cfg.NextDNSProfileID); nextProfile != "" && !isNextDNSQuotaExceeded(cfg) {
		nextUpstreams := []string{"tls://45.90.28.0:853", "tls://45.90.30.0:853"}
		nextSNI := fmt.Sprintf("%s.dns.nextdns.io", nextProfile)

		if cfg.NextDNSYouTube {
			for _, d := range defaultYouTubeGeoDomains {
				dom := strings.ToLower(strings.Trim(strings.TrimPrefix(d, "*."), "."))
				// Exclude googlevideo.com from NextDNS SNI-proxy rewriting so video chunks stream
				// directly from local Google Edge CDNs instead of throttling through NextDNS's Tirana proxy.
				if dom == "googlevideo.com" {
					continue
				}
				if _, exists := zoneTargets[dom]; !exists && isValidDomain(dom) {
					zoneTargets[dom] = routingTarget{upstreams: nextUpstreams, tlsServerName: nextSNI}
				}
			}
		}
		if cfg.NextDNSReddit {
			for _, d := range defaultRedditGeoDomains {
				dom := strings.ToLower(strings.Trim(strings.TrimPrefix(d, "*."), "."))
				if _, exists := zoneTargets[dom]; !exists && isValidDomain(dom) {
					zoneTargets[dom] = routingTarget{upstreams: nextUpstreams, tlsServerName: nextSNI}
				}
			}
		}
	}

	if len(zoneTargets) == 0 {
		return strings.TrimSpace(sb.String())
	}

	sortedDomains := make([]string, 0, len(zoneTargets))
	for d := range zoneTargets {
		sortedDomains = append(sortedDomains, d)
	}
	sort.Strings(sortedDomains)

	// Group domains sharing the same upstream target into a single internal engine block
	// so hosts/log/GeoACL run uniformly on external listeners without 60+ redundant TLS/QUIC blocks.
	type targetGroupKey struct {
		upstreamStr   string
		tlsServerName string
	}
	groupedDomains := make(map[targetGroupKey][]string)
	var groupKeys []targetGroupKey
	for _, matchDomain := range sortedDomains {
		target := zoneTargets[matchDomain]
		k := targetGroupKey{
			upstreamStr:   strings.Join(target.upstreams, " "),
			tlsServerName: target.tlsServerName,
		}
		if _, exists := groupedDomains[k]; !exists {
			groupKeys = append(groupKeys, k)
		}
		groupedDomains[k] = append(groupedDomains[k], matchDomain)
	}

	negTTL := cfg.NegativeCacheTTLSeconds
	if negTTL < 0 {
		negTTL = 300
	}
	enginePort := getInternalEnginePort()
	for _, k := range groupKeys {
		domains := groupedDomains[k]
		zoneHeaders := make([]string, 0, len(domains))
		for _, d := range domains {
			zoneHeaders = append(zoneHeaders, fmt.Sprintf("%s:%s", d, enginePort))
		}
		sb.WriteString(strings.Join(zoneHeaders, " ") + " {\n")
		sb.WriteString("    bind 127.0.0.1\n")
		if cfg.DNSSECEnabled && !strings.Contains(k.tlsServerName, "nextdns.io") {
			sb.WriteString("    dnssec\n")
		}
		sb.WriteString("    metadata\n")
		sb.WriteString("    cache 3600 {\n        success 20000\n        denial 1000\n        prefetch 1 1m 10%\n        serve_stale 1h\n    }\n")
		for _, d := range domains {
			// Suppress HTTPS/SVCB (type 65) for geo/NextDNS zones to prevent HTTP/3 direct handshake bypass and NextDNS FORMERR
			sb.WriteString(fmt.Sprintf("    template IN HTTPS %s {\n        rcode NOERROR\n", d))
			if negTTL > 0 {
				sb.WriteString(fmt.Sprintf("        authority \"%s %d IN SOA ns.shielddns.local. hostmaster.shielddns.local. 1 3600 600 86400 %d\"\n", d, negTTL, negTTL))
			}
			sb.WriteString("    }\n")
		}
		sb.WriteString(fmt.Sprintf("    forward . %s {\n        health_check 10s\n        expire 60s\n        max_concurrent 1000\n        policy sequential\n", k.upstreamStr))
		if k.tlsServerName != "" {
			sb.WriteString(fmt.Sprintf("        tls_servername %s\n", k.tlsServerName))
		}
		sb.WriteString("    }\n")
		sb.WriteString("    errors\n}\n\n")
	}

	return strings.TrimSpace(sb.String())
}

func getTemplateBlocks(cfg *Config) string {
	if cfg == nil {
		return ""
	}

	var sb strings.Builder

	negTTL := cfg.NegativeCacheTTLSeconds
	if negTTL < 0 {
		negTTL = 300
	}
	// 1. SmartDNS / Geo-Proxy Redirection Blocks (YouTube Ad-Free & VPN Geo-Routed Domains)
	geoZonesSet := make(map[string]bool)
	geoIP := GetEffectiveGeoProxyIP(cfg)
	if geoIP != "" {
		geoZones := GetGeoRoutedZones(cfg)
		for _, zone := range geoZones {
			geoZonesSet[zone] = true
			parsedGeo := net.ParseIP(geoIP)
			if parsedGeo != nil && parsedGeo.To4() == nil {
				sb.WriteString(fmt.Sprintf("    template IN AAAA %s {\n", zone))
				sb.WriteString(fmt.Sprintf("        answer \"{{ .Name }} 60 IN AAAA %s\"\n", geoIP))
				sb.WriteString("    }\n")
				sb.WriteString(fmt.Sprintf("    template IN A %s {\n        rcode NOERROR\n", zone))
				if negTTL > 0 {
					sb.WriteString(fmt.Sprintf("        authority \"%s %d IN SOA ns.shielddns.local. hostmaster.shielddns.local. 1 3600 600 86400 %d\"\n", zone, negTTL, negTTL))
				}
				sb.WriteString("    }\n")
			} else {
				sb.WriteString(fmt.Sprintf("    template IN A %s {\n", zone))
				sb.WriteString(fmt.Sprintf("        answer \"{{ .Name }} 60 IN A %s\"\n", geoIP))
				sb.WriteString("    }\n")
				// Suppress AAAA and HTTPS (type 65 / QUIC) so Smart TVs & mobile apps connect via IPv4 TLS:443 to the SNI Geo-Proxy
				sb.WriteString(fmt.Sprintf("    template IN AAAA %s {\n        rcode NOERROR\n", zone))
				if negTTL > 0 {
					sb.WriteString(fmt.Sprintf("        authority \"%s %d IN SOA ns.shielddns.local. hostmaster.shielddns.local. 1 3600 600 86400 %d\"\n", zone, negTTL, negTTL))
				}
				sb.WriteString("    }\n")
			}
			sb.WriteString(fmt.Sprintf("    template IN HTTPS %s {\n        rcode NOERROR\n", zone))
			if negTTL > 0 {
				sb.WriteString(fmt.Sprintf("        authority \"%s %d IN SOA ns.shielddns.local. hostmaster.shielddns.local. 1 3600 600 86400 %d\"\n", zone, negTTL, negTTL))
			}
			sb.WriteString("    }\n")
		}
	}

	// Suppress HTTPS/SVCB (type 65) for core YouTube CDN & Innertube API domains to prevent >1s Android retry stalls
	for _, d := range []string{"youtubei.googleapis.com", "ytimg.com", "ggpht.com", "gvt1.com", "gvt2.com", "googlevideo.com", "s.youtube.com"} {
		if !geoZonesSet[d] {
			sb.WriteString(fmt.Sprintf("    template IN HTTPS %s {\n        rcode NOERROR\n", d))
			if negTTL > 0 {
				sb.WriteString(fmt.Sprintf("        authority \"%s %d IN SOA ns.shielddns.local. hostmaster.shielddns.local. 1 3600 600 86400 %d\"\n", d, negTTL, negTTL))
			}
			sb.WriteString("    }\n")
		}
	}

	if cfg.PolicyProxyFastMappings && os.Getenv("DISABLE_POLICY_PROXY") != "true" {
		return sb.String()
	}

	if len(cfg.CustomMappings) == 0 {
		return sb.String()
	}

	type wildcardEntry struct {
		pattern  string
		apexZone string
		ip       string
	}
	var wildcards []wildcardEntry
	for domain, ip := range cfg.CustomMappings {
		d := strings.ToLower(strings.TrimSpace(domain))
		if strings.HasPrefix(d, "*.") || strings.HasPrefix(d, "*") {
			apex := strings.TrimPrefix(d, "*.")
			apex = strings.TrimPrefix(apex, "*")
			apex = strings.Trim(apex, ".")
			if apex != "" {
				wildcards = append(wildcards, wildcardEntry{
					pattern:  d,
					apexZone: apex,
					ip:       strings.TrimSpace(ip),
				})
			}
		}
	}

	sort.Slice(wildcards, func(i, j int) bool {
		return len(wildcards[i].apexZone) > len(wildcards[j].apexZone)
	})

	writeMappingTemplate := func(domain, ip string, isWildcardApex bool) {
		parsed := net.ParseIP(ip)
		if parsed == nil || !isValidDomain(domain) {
			return
		}
		escaped := regexp.QuoteMeta(strings.ToLower(strings.Trim(domain, ".")))
		isIPv6 := parsed.To4() == nil
		typeStr := "A"
		if isIPv6 {
			typeStr = "AAAA"
		}
		sb.WriteString(fmt.Sprintf("    template IN %s %s {\n", typeStr, domain))
		if !isWildcardApex {
			sb.WriteString(fmt.Sprintf("        match ^%s\\.$\n", escaped))
			sb.WriteString("        fallthrough\n")
		}
		sb.WriteString(fmt.Sprintf("        answer \"{{ .Name }} 60 IN %s %s\"\n", typeStr, ip))
		sb.WriteString("    }\n")
		if !isIPv6 && !isWildcardApex {
			sb.WriteString(fmt.Sprintf("    template IN AAAA %s {\n        match ^%s\\.$\n        rcode NOERROR\n    }\n", domain, escaped))
			sb.WriteString(fmt.Sprintf("    template IN HTTPS %s {\n        match ^%s\\.$\n        rcode NOERROR\n    }\n", domain, escaped))
		}
	}

	handledExact := make(map[string]bool)

	for _, wc := range wildcards {
		var exacts []struct{ domain, ip string }
		for domain, ip := range cfg.CustomMappings {
			d := strings.ToLower(strings.TrimSpace(domain))
			if strings.HasPrefix(d, "*") {
				continue
			}
			d = strings.Trim(d, ".")
			if d == wc.apexZone || strings.HasSuffix(d, "."+wc.apexZone) {
				if !handledExact[d] {
					exacts = append(exacts, struct{ domain, ip string }{domain: d, ip: strings.TrimSpace(ip)})
					handledExact[d] = true
				}
			}
		}

		sort.Slice(exacts, func(i, j int) bool {
			return exacts[i].domain < exacts[j].domain
		})

		for _, ex := range exacts {
			writeMappingTemplate(ex.domain, ex.ip, false)
		}
		writeMappingTemplate(wc.apexZone, wc.ip, true)
	}

	var remainingExacts []struct{ domain, ip string }
	for domain, ip := range cfg.CustomMappings {
		d := strings.ToLower(strings.TrimSpace(domain))
		if strings.HasPrefix(d, "*") {
			continue
		}
		d = strings.Trim(d, ".")
		if d != "" && !handledExact[d] {
			remainingExacts = append(remainingExacts, struct{ domain, ip string }{domain: d, ip: strings.TrimSpace(ip)})
			handledExact[d] = true
		}
	}
	sort.Slice(remainingExacts, func(i, j int) bool {
		return remainingExacts[i].domain < remainingExacts[j].domain
	})
	for _, ex := range remainingExacts {
		writeMappingTemplate(ex.domain, ex.ip, false)
	}

	return sb.String()
}
