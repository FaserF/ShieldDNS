package main

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type clientAbuseCounters struct {
	sync.Mutex
	domainTimes   map[string][]time.Time
	allQueryTimes []time.Time
	nxdomainTimes []time.Time
	tldCounts     map[string][]time.Time
	dgaTimes      []time.Time
}

var (
	abuseMu       sync.Mutex
	abuseCounters = make(map[string]*clientAbuseCounters)
)

// analyzeQuery is the entry point for the abuse detection engine.
// It checks the query against four patterns: domain flood, rate limit, NXDOMAIN flood, and TLD scan.
func analyzeQuery(clientIP, domain, status string) {
	// 1. Get or create counter (with global lock only for map access)
	abuseMu.Lock()
	counters, exists := abuseCounters[clientIP]
	if !exists {
		counters = &clientAbuseCounters{
			domainTimes: make(map[string][]time.Time),
			tldCounts:   make(map[string][]time.Time),
		}
		abuseCounters[clientIP] = counters
	}
	abuseMu.Unlock()

	// 2. Perform client-specific analysis with per-client lock
	counters.Lock()
	defer counters.Unlock()

	now := time.Now()

	// Fast check: is already blocked?
	configLock.RLock()
	isBlocked := false
	for _, c := range config.BlockedClients {
		if c == clientIP {
			isBlocked = true
			break
		}
	}
	configLock.RUnlock()
	if isBlocked {
		return
	}

	// --- 1. Total Query Rate Limit (>= 10000 queries / 60s) ---
	counters.allQueryTimes = append(counters.allQueryTimes, now)
	counters.allQueryTimes = pruneWindow(counters.allQueryTimes, now, 60*time.Second)
	if len(counters.allQueryTimes) >= 10000 {
		go blockClientAuto(clientIP, "Abuse: Query Rate Limit Exceeded (>10000/min)")
		return // Blocked, we can stop analysis for this query
	}

	// --- 2. Single Domain Flood (>= 3000 queries / 60s) ---
	if !isInfrastructureDomain(domain) {
		counters.domainTimes[domain] = append(counters.domainTimes[domain], now)
		counters.domainTimes[domain] = pruneWindow(counters.domainTimes[domain], now, 60*time.Second)
		if len(counters.domainTimes[domain]) >= 3000 {
			go blockClientAuto(clientIP, "Abuse: Single Domain Flood (>3000 queries/min)")
			return
		}
	}

	// --- 3. NXDOMAIN Flood (>= 3000 / 60s) ---
	if status == "NXDOMAIN" {
		counters.nxdomainTimes = append(counters.nxdomainTimes, now)
		counters.nxdomainTimes = pruneWindow(counters.nxdomainTimes, now, 60*time.Second)
		if len(counters.nxdomainTimes) >= 3000 {
			go blockClientAuto(clientIP, "Abuse: NXDOMAIN Flood (>3000 failed lookups/min)")
			return
		}
	}

	// --- 4. Special TLD Scan (>= 5000 unique subdomains/queries targeting one TLD, and that TLD covers >= 95% of total queries in 5 min) ---
	tld := extractTLD(domain)
	if tld != "" && !isInfrastructureDomain(domain) {
		counters.tldCounts[tld] = append(counters.tldCounts[tld], now)
		counters.tldCounts[tld] = pruneWindow(counters.tldCounts[tld], now, 5*time.Minute)

		// For TLD checks, we need total queries in the last 5 mins.
		total5m := 0
		for _, times := range counters.tldCounts {
			total5m += len(times)
		}

		if len(counters.tldCounts[tld]) >= 5000 && float64(len(counters.tldCounts[tld]))/float64(total5m) >= 0.95 {
			go blockClientAuto(clientIP, "Abuse: TLD Scan Detected (>95% queries to single TLD)")
			return
		}
	}

	// --- 5. DGA Detection (High Entropy Subdomains) ---
	configLock.RLock()
	dgaThreshold := config.AbuseDGAThreshold
	dgaMinLen := config.AbuseDGAMinLen
	configLock.RUnlock()

	// Focus on subdomains longer than dgaMinLen chars with high entropy
	parts := strings.Split(domain, ".")
	if len(parts) >= 2 {
		sub := parts[0]

		// Bypass DGA check for internal domains and common high-provider/infra domains
		bypass := false
		suffix := strings.ToLower(domain)
		if isInfrastructureDomain(suffix) {
			bypass = true
		} else {
			for _, b := range []string{
				".local", ".lan", ".home.arpa", "duckdns.org",
				"no-ip.org", "dyndns.org", "dynamic-dns.net",
			} {
				if strings.HasSuffix(suffix, b) {
					bypass = true
					break
				}
			}
		}

		if !bypass && len(sub) > dgaMinLen && !isLikelyFalsePositiveDGALabel(sub) && CalculateEntropy(sub) > dgaThreshold {
			counters.dgaTimes = append(counters.dgaTimes, now)
			counters.dgaTimes = pruneWindow(counters.dgaTimes, now, 5*time.Minute)
			if len(counters.dgaTimes) >= 50 {
				go blockClientAuto(clientIP, "Abuse: DGA Detected (high-entropy subdomain pattern)")
				return
			}
		}
	}

	// --- 6. DNS Rebinding Attack Detection ---
	if isRebindingDomain(domain) {
		go func() {
			blockClientAuto(clientIP, "Abuse: DNS Rebinding Attack Attempt ("+domain+")")
			SendSecurityWebhook("dns_rebinding", "DNS-Rebinding Angriff abgewehrt", map[string]interface{}{
				"client_ip": clientIP,
				"domain":    domain,
				"reason":    "Client queried dynamic DNS rebinding payload",
			})
		}()
		return
	}
}

func pruneWindow(times []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(times) == 0 {
		return times
	}
	cutoff := now.Add(-window)

	// Fast path: if the oldest entry is within the window, nothing to prune
	if !times[0].Before(cutoff) {
		return times
	}

	// Find first index that is AFTER the cutoff
	idx := -1
	for i, t := range times {
		if t.After(cutoff) {
			idx = i
			break
		}
	}

	if idx == -1 {
		return nil
	}
	return times[idx:]
}

func extractTLD(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return ""
	}

	last := parts[len(parts)-1]
	secondLast := parts[len(parts)-2]

	// Handle common two-part TLDs (e.g., co.uk, gv.at, com.br)
	// This is a heuristic; for perfect accuracy one would need the Public Suffix List
	twoPartTLDs := map[string]bool{
		"co": true, "com": true, "net": true, "org": true, "gov": true, "gv": true, "ac": true, "edu": true,
	}

	if len(parts) >= 3 && twoPartTLDs[secondLast] && len(last) == 2 {
		return secondLast + "." + last
	}

	return last
}

func blockClientAuto(ip, reason string) {
	configLock.RLock()
	bpIP := config.BlockPageIP
	whitelist := config.AutoblockWhitelist
	configLock.RUnlock()

	if IsPrivateOrTailnetIP(ip) || IsCriticalIP(ip, bpIP, whitelist) {
		slog.Debug("Skipping auto-block for critical/private IP", "ip", ip, "reason", reason)
		return
	}
	if !testMode {
		slog.Warn("Abuse Detection triggered", "ip", ip, "reason", reason)
	}

	cc := GetCountryCodeCached(ip)

	// If the IP was already in the malicious intelligence feed, append it to the reason
	// to make it clear why the block was triggered/escalated.
	if IsMaliciousIP(ip) {
		if !strings.Contains(reason, "Malicious") {
			reason += " (Malicious Source)"
		}
	}

	configLock.Lock()
	if config.BlockedClients == nil {
		config.BlockedClients = []string{}
	}
	if config.BlockedClientsInfo == nil {
		config.BlockedClientsInfo = make(map[string]BlockedClientInfo)
	}

	// Check if already blocked (to be safe against race conditions since analyzeQuery spans a goroutine)
	for _, c := range config.BlockedClients {
		if c == ip {
			configLock.Unlock()
			return
		}
	}

	config.BlockedClients = append(config.BlockedClients, ip)
	config.BlockedClientsInfo[ip] = BlockedClientInfo{
		Reason:      reason,
		BlockedAt:   time.Now(),
		Auto:        true,
		CountryCode: cc,
	}

	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config in auto-block", "ip", ip, "error", err)
	}
	RecordAbuseBlock()
	configLock.Unlock()

	ReloadPolicySnapshot() // Instantly apply ACL update in-memory without restarting CoreDNS
	go updateCorefile()    // Write blocked client to CoreDNS ACL to drop at edge socket

	go SendSecurityWebhook("client_blocked", "Automatischer Client-Block", map[string]interface{}{
		"client_ip": ip,
		"reason":    reason,
		"country":   cc,
		"auto":      true,
	})
}

func isRebindingDomain(domain string) bool {
	d := strings.ToLower(domain)
	if strings.HasSuffix(d, ".rebind.network") ||
		strings.HasSuffix(d, ".rbndr.us") ||
		strings.HasSuffix(d, ".make-me-a-rebind.net") {
		return true
	}
	if strings.Contains(d, ".nip.io") || strings.Contains(d, ".sslip.io") {
		parts := strings.Split(d, ".")
		for _, p := range parts {
			if ip := net.ParseIP(p); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				return true
			}
			dotted := strings.ReplaceAll(p, "-", ".")
			if ip := net.ParseIP(dotted); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				return true
			}
		}
	}
	return false
}

func startAbuseCleanup(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()

			abuseMu.Lock()
			for ip, counters := range abuseCounters {
				// 1. Prune nested domain counters and remove empty ones
				for domain, dTimes := range counters.domainTimes {
					counters.domainTimes[domain] = pruneWindow(dTimes, now, 10*time.Minute)
					if len(counters.domainTimes[domain]) == 0 {
						delete(counters.domainTimes, domain)
					}
				}

				// 2. Prune TLD counters
				for tld, tTimes := range counters.tldCounts {
					counters.tldCounts[tld] = pruneWindow(tTimes, now, 10*time.Minute)
					if len(counters.tldCounts[tld]) == 0 {
						delete(counters.tldCounts, tld)
					}
				}

				// 3. Prune general counters
				counters.allQueryTimes = pruneWindow(counters.allQueryTimes, now, 10*time.Minute)
				counters.nxdomainTimes = pruneWindow(counters.nxdomainTimes, now, 10*time.Minute)
				counters.dgaTimes = pruneWindow(counters.dgaTimes, now, 10*time.Minute)

				// 4. If no activity at all in last 10 mins, remove the client from map
				if len(counters.allQueryTimes) == 0 && len(counters.domainTimes) == 0 && len(counters.nxdomainTimes) == 0 && len(counters.dgaTimes) == 0 {
					delete(abuseCounters, ip)
				}
			}
			abuseMu.Unlock()

			// 5. Auto-expiration of automatically blocked clients (TTL: 2 hours)
			// and retroactive purge of any critical/private/internal IPs from blocklist
			configLock.Lock()
			autoTTL := 2 * time.Hour
			changed := false
			if config.BlockedClientsInfo != nil && len(config.BlockedClients) > 0 {
				newBlocked := make([]string, 0, len(config.BlockedClients))
				bpIP := config.BlockPageIP
				wl := config.AutoblockWhitelist

				for _, ip := range config.BlockedClients {
					if IsCriticalIP(ip, bpIP, wl) {
						delete(config.BlockedClientsInfo, ip)
						changed = true
						slog.Info("Unblocked critical IP from blocklist during abuse cleanup", "ip", ip)
						continue
					}
					info, ok := config.BlockedClientsInfo[ip]
					if ok && info.Auto {
						if IsPrivateOrTailnetIP(ip) || time.Since(info.BlockedAt) > autoTTL {
							delete(config.BlockedClientsInfo, ip)
							changed = true
							slog.Info("Auto-blocked client IP purged/expired", "ip", ip, "duration", time.Since(info.BlockedAt))
							continue
						}
					}
					newBlocked = append(newBlocked, ip)
				}
				if changed {
					config.BlockedClients = newBlocked
					if err := saveConfigNoLock(); err != nil {
						slog.Error("Failed to save config after auto-block cleanup", "error", err)
					}
				}
			}
			configLock.Unlock()

			if changed {
				ReloadPolicySnapshot()
			}
		}
	}
}

func isInfrastructureDomain(domain string) bool {
	infraSuffixes := []string{
		"google.com", "googleapis.com", "gstatic.com", "googlevideo.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "gvt3.com", "1e100.net", "run.app",
		"apple.com", "icloud.com", "mzstatic.com", "apple-dns.net",
		"microsoft.com", "office.com", "office365.com", "windows.com", "live.com", "outlook.com", "msftncsi.com", "windows.net", "visualstudio.com", "azureedge.net", "trafficmanager.net",
		"amazon.com", "amazonaws.com", "amzn.to", "cloudfront.net", "a2z.com",
		"cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "workers.dev",
		"akamai.net", "akamaized.net", "akadns.net", "edgekey.net", "edgesuite.net",
		"fastly.net", "fastly-edge.com",
		"github.com", "githubusercontent.com",
		"spotify.com", "scdn.co",
		"whatsapp.com", "whatsapp.net",
		"meta.com", "facebook.com", "fbcdn.net",
		"instagram.com", "snapchat.com",
		"datadoghq.com", "epicgames.com",
	}
	d := strings.ToLower(domain)
	configLock.RLock()
	adminDom := strings.ToLower(strings.TrimSpace(config.AdminDomain))
	configLock.RUnlock()
	if adminDom != "" && (d == adminDom || strings.HasSuffix(d, "."+adminDom)) {
		return true
	}
	for _, s := range infraSuffixes {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// isLikelyFalsePositiveDGALabel filters out legitimate multi-word hyphenated service
// labels (e.g. cloud endpoints, telemetry relays) and long hex device/session hashes
// that naturally have high Shannon entropy without being DGA malware domains.
func isLikelyFalsePositiveDGALabel(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	if l == "" {
		return true
	}
	// Multi-segment hyphenated service names (e.g. "ohttp-relay-safebrowsing-android")
	if strings.Count(l, "-") >= 2 {
		return true
	}
	// Long pure hexadecimal IDs (e.g. AWS IoT/Minerva device hashes, UUID-like tokens)
	if len(l) >= 32 {
		allHex := true
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	return false
}

var (
	publicFloodMu        sync.Mutex
	publicDomainTimes    = make(map[string][]time.Time)
	publicClientTimes    = make(map[string][]time.Time)
	publicFloodLastPurge = time.Now()
)

// CheckPublicQueryFlood inspects queries from public (non-LAN, non-Tailnet) IPs to prevent
// distributed DNS reflection/amplification attacks (e.g. TXT/ANY floods targeting united.com, wisc.edu).
func CheckPublicQueryFlood(clientIP string, domain string, qType uint16) (drop bool, refuse bool) {
	isLocalForward := (clientIP == "127.0.0.1" || clientIP == "::1" || clientIP == "")
	if !isLocalForward && IsPrivateOrTailnetIP(clientIP) {
		return false, false // Private, Tailnet clients are never limited
	}

	d := strings.ToLower(domain)
	isInfra := isInfrastructureDomain(d)

	// 1. Enforce RFC 8482: Public ANY queries must be refused to prevent large response reflection
	if qType == dns.TypeANY {
		if !isInfra {
			return false, true
		}
	}

	now := time.Now()
	publicFloodMu.Lock()
	defer publicFloodMu.Unlock()

	// Periodic purge every 60 seconds
	if now.Sub(publicFloodLastPurge) > 60*time.Second {
		cutoff := now.Add(-10 * time.Second)
		for k, times := range publicDomainTimes {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(publicDomainTimes, k)
			}
		}
		for k, times := range publicClientTimes {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(publicClientTimes, k)
			}
		}
		publicFloodLastPurge = now
	}

	// 2. Per-client public rate limit (>40 queries / 2s -> block and refuse)
	if !isLocalForward {
		cTimes := append(publicClientTimes[clientIP], now)
		cTimes = pruneWindow(cTimes, now, 2*time.Second)
		publicClientTimes[clientIP] = cTimes
		if len(cTimes) > 80 {
			go blockClientAuto(clientIP, "Abuse: Public Query Rate Limit Exceeded (>40 qps)")
			return false, true
		}
	}

	// 3. Global per-domain amplification flood check across all forwarded queries
	if !isInfra {
		dTimes := append(publicDomainTimes[d], now)
		dTimes = pruneWindow(dTimes, now, 5*time.Second)
		publicDomainTimes[d] = dTimes

		// Stricter limit for TXT queries (classic amplification vector)
		if qType == dns.TypeTXT {
			if len(dTimes) > 50 { // >10 qps for TXT
				return true, false // Drop to silence amplification
			}
			if len(dTimes) > 20 {
				return false, true // Refuse
			}
		} else {
			if len(dTimes) > 200 { // >40 qps for general types
				return true, false
			}
			if len(dTimes) > 100 { // >20 qps
				return false, true
			}
		}
	}

	return false, false
}
