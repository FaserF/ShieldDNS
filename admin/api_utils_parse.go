package main

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"
)

// AdblockRule contains parsed components of an Adblock/AdGuard syntax rule
type AdblockRule struct {
	Domain      string   // Normalized domain or regex pattern
	IsAllowlist bool     // True if @@ rule
	IsImportant bool     // True if $important modifier present
	IsDNSRule   bool     // True if $dnsrewrite or standard domain rule
	IsRegex     bool     // True if /regex/
	ClientIP    string   // Client IP or subnet from $client modifier
	Modifiers   []string // List of modifiers like important, all, cname, etc.
}

// isBrowserModifier returns true if the modifier is browser/content-specific
// and cannot be evaluated at the DNS level.
func isBrowserModifier(mod string) bool {
	mod = strings.ToLower(strings.TrimSpace(mod))
	if mod == "important" || mod == "~important" || mod == "badfilter" {
		return false
	}
	if strings.HasPrefix(mod, "client=") || strings.HasPrefix(mod, "ctag=") ||
		strings.HasPrefix(mod, "dnstype=") || strings.HasPrefix(mod, "dnsrewrite=") {
		return false
	}
	return true
}

// ParseAdblockRule parses AdGuard / AdBlock Plus DNS filter rules:
// - @@||example.com^ (exception/allowlist)
// - ||example.com^ (block domain and all subdomains)
// - ||example.com^$important,badfilter,dnstype=...
// - ||example.com^$client='192.168.1.108'
// - |http://example.com| or |https://example.com/
// - standard domains, hosts lines, dnsmasq lines
func ParseAdblockRule(raw string) *AdblockRule {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
		return nil
	}

	// Skip HTML/CSS cosmetic rules from browser adblockers (##, #@#, #?#, #$#, #@$#, #%#, #@%#, $$)
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") ||
		strings.Contains(line, "#?#") || strings.Contains(line, "#$#") ||
		strings.Contains(line, "#@$#") || strings.Contains(line, "#%#") ||
		strings.Contains(line, "#@%#") || strings.Contains(line, "$$") {
		return nil
	}

	rule := &AdblockRule{}

	// 1. Exception rule check (@@)
	if strings.HasPrefix(line, "@@") {
		rule.IsAllowlist = true
		line = strings.TrimPrefix(line, "@@")
	}

	// 2. Extract modifiers after '$'
	if idx := strings.Index(line, "$"); idx != -1 {
		modifiersStr := line[idx+1:]
		line = line[:idx]
		for _, mod := range strings.Split(modifiersStr, ",") {
			mod = strings.TrimSpace(mod)
			if mod == "" {
				continue
			}
			lowMod := strings.ToLower(mod)
			if isBrowserModifier(lowMod) {
				// Browser-specific modifier (e.g. $domain=..., $image, $script, $3p)
				// cannot be enforced at DNS level. Discarding prevents global allowlist
				// leakage (e.g. @@...$domain=...) or false-positive global blocks.
				return nil
			}
			rule.Modifiers = append(rule.Modifiers, lowMod)
			if strings.EqualFold(mod, "important") {
				rule.IsImportant = true
			}
			// Parse $client='192.0.2.10' or $client=192.0.2.10
			if strings.HasPrefix(lowMod, "client=") {
				clientVal := mod[len("client="):]
				clientVal = strings.Trim(clientVal, "'\" ")
				rule.ClientIP = clientVal
			}
		}
	}

	// 3. Handle regexp /pattern/
	if len(line) > 2 && strings.HasPrefix(line, "/") && strings.HasSuffix(line, "/") && line[1] != '/' && line[1] != '\\' {
		rule.IsRegex = true
		rule.Domain = line[1 : len(line)-1]
		return rule
	}

	// URL-level subpath rules (e.g. "||example.com/banner.gif" or "domain.com/path")
	// cannot be enforced at DNS level. Discard unless it's a domain-only rule with optional protocol/root slash.
	checkLine := line
	if strings.HasPrefix(checkLine, "||") {
		checkLine = strings.TrimPrefix(checkLine, "||")
	}
	if strings.HasPrefix(checkLine, "|") {
		checkLine = strings.Trim(checkLine, "|")
	}
	if strings.HasPrefix(checkLine, "https://") {
		checkLine = strings.TrimPrefix(checkLine, "https://")
	} else if strings.HasPrefix(checkLine, "http://") {
		checkLine = strings.TrimPrefix(checkLine, "http://")
	}
	if strings.HasSuffix(checkLine, "^") {
		checkLine = strings.TrimSuffix(checkLine, "^")
	}
	if strings.HasSuffix(checkLine, "/") {
		checkLine = strings.TrimSuffix(checkLine, "/")
	}
	if strings.Contains(checkLine, "/") {
		return nil
	}

	// 4. Handle ||domain^ or ||domain
	if strings.HasPrefix(line, "||") {
		content := strings.TrimPrefix(line, "||")
		if idx := strings.Index(content, "^"); idx != -1 {
			content = content[:idx]
		}
		rule.Domain = NormalizeDomain(content)
		if rule.Domain != "" {
			rule.IsDNSRule = true
			return rule
		}
		return nil
	}

	// 5. Handle |http:// or |https:// prefixes
	if strings.HasPrefix(line, "|") {
		content := strings.Trim(line, "|")
		rule.Domain = NormalizeDomain(content)
		if rule.Domain != "" {
			rule.IsDNSRule = true
			return rule
		}
		return nil
	}

	// 6. Handle ^ separator at end
	if strings.HasSuffix(line, "^") {
		content := strings.TrimSuffix(line, "^")
		rule.Domain = NormalizeDomain(content)
		if rule.Domain != "" {
			rule.IsDNSRule = true
			return rule
		}
		return nil
	}

	// 7. Standard normalize fallback
	d := NormalizeDomain(line)
	if d != "" {
		rule.Domain = d
		rule.IsDNSRule = true
		return rule
	}

	return nil
}

// isValidListURL checks if a URL is safe to fetch blocklists from.
// Only HTTPS and file:// are permitted. Plain HTTP is rejected to prevent
// man-in-the-middle attacks on blocklist downloads.
func isValidListURL(rawURL string) bool {
	if testMode {
		return true
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}

	// file:// URLs are handled separately with path-restriction checks in processList
	if strings.HasPrefix(rawURL, "file://") {
		return true
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}

	// Only HTTPS is allowed – plain HTTP is insecure for blocklist downloads
	if parsed.Scheme != "https" {
		return false
	}

	host := parsed.Hostname()
	if host == "" {
		return false
	}

	// Block loopback / private ranges by IP
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return false
		}
	} else {
		// Block well-known internal hostnames
		hostLower := strings.ToLower(host)
		if hostLower == "localhost" || strings.HasSuffix(hostLower, ".local") || strings.HasSuffix(hostLower, ".internal") || strings.HasSuffix(hostLower, ".lan") {
			return false
		}

		// Resolve the hostname to check resolved IP addresses (prevents SSRF via DNS rebinding)
		ips, err := lookupListHostIPs(host)
		if err != nil {
			return false // Block if host cannot be resolved
		}
		for _, ip := range ips {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				return false
			}
		}
	}

	return true
}

var listURLBootstrapDNS = []string{"1.1.1.1:53", "9.9.9.9:53"}

func lookupListHostIPs(host string) ([]net.IP, error) {
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	for _, server := range listURLBootstrapDNS {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(dCtx, "udp", server)
			},
		}
		addrs, bErr := r.LookupIPAddr(ctx, host)
		cancel()
		if bErr == nil && len(addrs) > 0 {
			out := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP)
			}
			return out, nil
		}
		err = bErr
	}
	return nil, err
}
