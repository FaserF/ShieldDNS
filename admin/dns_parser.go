package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func parseLogLine(line string) {
	// 1. Strip common prefixes added by CoreDNS or system logging
	for {
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		found := false
		for _, p := range []string{"[INFO]", "[DEBUG]", "[ERROR]", "[CoreDNS]", "[CoreDNS-ERR]"} {
			if strings.HasPrefix(line, p) {
				line, found = strings.TrimSpace(strings.TrimPrefix(line, p)), true
				break
			}
		}
		if !found && len(line) > 10 && line[0] == '[' && line[9] == ']' {
			line, found = strings.TrimSpace(line[10:]), true
		}
		if !found {
			break
		}
	}
	if line == "" {
		return
	}

	// 2. Identification & Field Extraction using a robust field-based approach
	// FORMAT A (Custom): remote type name rcode rflags duration "user-agent" "x-real-ip"
	// FORMAT B (Default): remote:port - id "query_info" rcode rflags size duration

	var remote, qType, qDomain, rcode, rflags, durationStr, userAgent, realIP string

	// Extract quoted parts first as they are most likely metadata or query_info
	quotes := extractQuotes(line)

	if len(quotes) >= 1 {
		firstQuoteIdx := strings.Index(line, "\"")
		prefix := strings.TrimSpace(line[:firstQuoteIdx])
		pFields := strings.Fields(prefix)

		if strings.Contains(prefix, " - ") && len(pFields) >= 3 {
			// FORMAT B (Default CoreDNS format)
			remote = pFields[0]
			qFields := strings.Fields(quotes[0]) // "query_info" usually is "TYPE CLASS NAME +flags"
			if len(qFields) >= 3 {
				qType = qFields[0]
				qDomain = NormalizeDomain(qFields[2])
			}

			// Suffix after the last quote
			lastQuoteIdx := strings.LastIndex(line, "\"")
			suffix := strings.TrimSpace(line[lastQuoteIdx+1:])
			sFields := strings.Fields(suffix)
			if len(sFields) >= 3 {
				rcode = sFields[0]
				rflags = sFields[1]
				durationStr = sFields[len(sFields)-1]
			}
			userAgent = "-"
		} else if len(pFields) >= 6 {
			// FORMAT A (ShieldDNS specific custom format)
			remote = pFields[0]
			qType = pFields[1]
			qDomain = NormalizeDomain(pFields[2])
			rcode = pFields[3]
			rflags = pFields[4]
			durationStr = pFields[5]

			userAgent = quotes[0]
			if len(quotes) >= 2 {
				realIP = quotes[1]
			}
		}
	}

	if qType == "" || qDomain == "" || rcode == "" {
		return
	}

	// Extract Client IP
	clientIP := remote
	if host, _, err := net.SplitHostPort(remote); err == nil {
		clientIP = host
	}

	// Prefer X-Real-IP if provided by Nginx (metadata plugin)
	if realIP != "" && realIP != "-" && realIP != "none" && realIP != "{>X-Real-IP}" {
		clientIP = realIP
	}

	if !strings.Contains(rflags, "qr") {
		return
	}
	isLocal := clientIP == "127.0.0.1" || clientIP == "::1"
	sigKey := qDomain + "|" + qType
	nowSig := time.Now()
	recentQueriesLock.Lock()
	if sig, ok := recentQueries[sigKey]; ok && nowSig.Sub(sig.time) < 2*time.Second && isLocal {
		recentQueriesLock.Unlock()
		return
	}
	recentQueries[sigKey] = querySignature{ip: clientIP, time: nowSig}
	recentQueriesLock.Unlock()

	// Rename local IP for better UX if we don't have a real forwarded IP
	if isLocal && (realIP == "" || realIP == "-" || realIP == "none" || realIP == "{>X-Real-IP}") {
		clientIP = "DoH Proxy"
	}

	// Filter out internal health checks (the watchdog) from statistics and logs.
	// We only show these if they come from actual external clients.
	if (qDomain == "shielddns-maleware.test" || qDomain == "google.com") && clientIP == "DoH Proxy" {
		return
	}

	slog.Debug("Parsed Query", "type", qType, "domain", qDomain, "client", clientIP, "duration", durationStr)

	// Update latest User-Agent for this IP with throttling
	if userAgent != "" && userAgent != "-" && userAgent != "none" && userAgent != "{>User-Agent}" {
		oldUA, _ := ipToUA.Swap(clientIP, userAgent)
		shouldPersist := oldUA == nil || oldUA.(string) != userAgent
		if !shouldPersist {
			last, ok := lastUAUpdate.Load(clientIP)
			shouldPersist = !ok || time.Since(last.(time.Time)) > time.Hour
		}
		if shouldPersist {
			saveClientUA(clientIP, userAgent)
			lastUAUpdate.Store(clientIP, time.Now())
		}
	}

	duration := 0.0
	if strings.HasSuffix(durationStr, "s") {
		if d, err := time.ParseDuration(durationStr); err == nil {
			duration = float64(d.Microseconds()) / 1000.0 // in ms
		}
	} else if durationStr != "" {
		// Try as raw float (seconds)
		if f, err := strconv.ParseFloat(durationStr, 64); err == nil {
			duration = f * 1000.0 // convert s to ms
		}
	}

	isBlocked := EngineIsDomainBlocked(qDomain)

	// Client-specific filter rules override ($client modifier) using lock-free PolicySnapshot when available
	if snap := policySnapshotPtr.Load(); snap != nil {
		if allowMap := snap.clientAllow[clientIP]; allowMap != nil && matchesDomainOrParent(qDomain, allowMap) {
			isBlocked = false
		} else if blockMap := snap.clientBlock[clientIP]; blockMap != nil && matchesDomainOrParent(qDomain, blockMap) {
			isBlocked = true
		}
	} else {
		configLock.RLock()
		for _, cr := range config.ClientRules {
			if cr.ClientIP != clientIP {
				continue
			}
			normCR := strings.ToLower(strings.TrimSpace(cr.Domain))
			if qDomain == normCR || strings.HasSuffix(qDomain, "."+normCR) {
				isBlocked = !cr.IsAllowlist
				break
			}
		}
		configLock.RUnlock()
	}

	status := StatusAllowed
	if isBlocked {
		status = StatusBlocked
	}

	// ACL / Client / Geo Blocking check
	// CoreDNS acl plugin returns REFUSED for blocked clients/CIDRs
	if rcode == "REFUSED" {
		isClientBlocked := false

		// Check if it was blocked by the automated malicious IP intelligence feed
		if IsMaliciousIP(clientIP) {
			isBlocked = true
			status = StatusBlockedMalicious
			isClientBlocked = true
		}

		// Check if it was a specifically blocked client IP (Manual block has highest priority)
		configLock.RLock()
		for _, bip := range config.BlockedClients {
			if bip == clientIP {
				isBlocked = true
				status = StatusBlockedClient
				isClientBlocked = true
				break
			}
		}
		configLock.RUnlock()

		if !isClientBlocked {
			// Upstream resolvers routinely return REFUSED for private/local reverse DNS lookups (.in-addr.arpa / .ip6.arpa);
			// do not misclassify those as local policy blocks.
			isReverseLookup := strings.HasSuffix(qDomain, ".in-addr.arpa") || strings.HasSuffix(qDomain, ".ip6.arpa")
			if !isReverseLookup {
				isBlocked = true
				status = StatusBlockedPolicy
			}
		}
	}

	// Heuristic for Cache Hit: Very low latency (< 1.5ms) and valid response.
	// In local container environments, 5ms is often too high for a real cache hit threshold.
	hasAA := strings.Contains(rflags, "aa")
	latencyThreshold := 2.5
	if isLocal || clientIP == "DoH Proxy" {
		latencyThreshold = 5.0
	}
	isCacheHit := !isBlocked && (hasAA || (duration > 0 && duration < latencyThreshold))

	// Update memory stats for real-time dashboard (Atomic for core counters)
	atomic.AddInt64(&stats.TotalQueries, 1)
	if isBlocked {
		atomic.AddInt64(&stats.BlockedQueries, 1)
	}
	if isCacheHit {
		atomic.AddInt64(&stats.CacheHits, 1)
	}
	statsLock.Lock()
	if duration > 0 {
		if stats.AverageLatency == 0 {
			stats.AverageLatency = duration
		} else {
			stats.AverageLatency = (stats.AverageLatency*99 + duration) / 100
		}
	}
	if stats.QueryTypes == nil {
		stats.QueryTypes = make(map[string]int64)
	}
	stats.QueryTypes[qType]++
	if stats.TopCountries == nil {
		stats.TopCountries = make(map[string]int64)
	}
	if cc := GetCountryCodeCached(clientIP); cc != "" && cc != "-" {
		stats.TopCountries[cc]++
	}
	statsLock.Unlock()

	configLock.RLock()
	alias := config.ClientAliases[clientIP]
	anonymizeIP := config.AnonymizeClientIPs
	privacyLevel := config.PrivacyLevel
	sloLatMs := config.SLOTargetLatencyMs
	configLock.RUnlock()
	if sloLatMs <= 0 {
		sloLatMs = 50.0
	}
	if alias == "" {
		if mdnsHost := GetMDNSHostname(clientIP); mdnsHost != "" {
			alias = mdnsHost
		}
	}

	loggedClientIP := clientIP
	if anonymizeIP && privacyLevel == 0 {
		loggedClientIP = AnonymizeIP(clientIP)
	}

	q := Query{
		Time:        time.Now(),
		Domain:      qDomain,
		Type:        qType,
		Status:      status,
		ClientIP:    loggedClientIP,
		ClientAlias: alias,
		IsCacheHit:  isCacheHit,
		DurationMs:  duration,
		CountryCode: GetCountryCodeCached(clientIP),
		RCode:       rcode,
	}

	// Record real-time metrics, QPS, Flow, Latency Heatmap & SLO
	RecordQuery(q)
	TrackNextDNSQuery(qDomain)
	decisionLabel := "allowed"
	if isBlocked {
		decisionLabel = "blocked"
	} else if isCacheHit {
		decisionLabel = "cached"
	}
	RecordFlowAndSLO("", decisionLabel, "coredns", rcode, duration)
	if rcode == "SERVFAIL" || duration > sloLatMs {
		RecordSLOOffender(loggedClientIP, qDomain)
	}
	EmitQueryToSIEM(q)

	shouldLog := ApplyPrivacyLevel(&q, privacyLevel, clientIP)
	if shouldLog && status == "Blocked (Client IP)" {
		if !allowBlockedIPLogSample(clientIP) {
			shouldLog = false
		}
	}
	if shouldLog && !isInfrastructureDomain(qDomain) {
		if !allowDomainFloodLogSample(qDomain) {
			shouldLog = false
		}
	}
	if shouldLog {
		bufferLock.Lock()
		// Bound logBuffer to max 5000 items to protect PostgreSQL connection pool and memory under external floods
		if len(logBuffer) < 5000 {
			logBuffer = append(logBuffer, q)
		}
		bufferLock.Unlock()
	}

	// Feed query to Abuse Detection Engine and SSE broadcast
	select {
	case abuseChan <- abuseJob{ip: clientIP, domain: qDomain, status: status}:
	default:
	}
	select {
	case sseChan <- q:
	default:
	}
}

type abuseJob struct{ ip, domain, status string }

var abuseChan = make(chan abuseJob, 1000)

func startAbuseAnalyzer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-abuseChan:
			configLock.RLock()
			enabled := config.AbuseDetectionEnabled
			configLock.RUnlock()
			if enabled {
				analyzeQuery(job.ip, job.domain, job.status)
			}
		}
	}
}

type rateLimitEntry struct {
	Count      int
	LastAccess time.Time
	mu         sync.Mutex
}

var (
	dohRateLimits          sync.Map // IP -> *rateLimitEntry
	blockedClientLogSample sync.Map // clientIP -> int64 unix timestamp
	domainLogSample        sync.Map // domain -> *domainSampleEntry
	logSampleSweeps        atomic.Uint64
)

type domainSampleEntry struct {
	sync.Mutex
	lastSec int64
	count   int
}

func maybeSweepLogMaps(now time.Time) {
	if logSampleSweeps.Add(1)&511 != 0 {
		return
	}
	cutoff := now.Unix() - 120
	dohRateLimits.Range(func(k, v interface{}) bool {
		e := v.(*rateLimitEntry)
		e.mu.Lock()
		stale := now.Sub(e.LastAccess) > 2*time.Minute
		e.mu.Unlock()
		if stale {
			dohRateLimits.Delete(k)
		}
		return true
	})
	blockedClientLogSample.Range(func(k, v interface{}) bool {
		if v.(int64) < cutoff {
			blockedClientLogSample.Delete(k)
		}
		return true
	})
	domainLogSample.Range(func(k, v interface{}) bool {
		e := v.(*domainSampleEntry)
		e.Lock()
		stale := e.lastSec < cutoff
		e.Unlock()
		if stale {
			domainLogSample.Delete(k)
		}
		return true
	})
}

func allowDomainFloodLogSample(domain string) bool {
	now := time.Now()
	maybeSweepLogMaps(now)
	nowSec := now.Unix()
	val, _ := domainLogSample.LoadOrStore(domain, &domainSampleEntry{lastSec: nowSec})
	entry := val.(*domainSampleEntry)
	entry.Lock()
	defer entry.Unlock()
	if entry.lastSec != nowSec {
		entry.lastSec, entry.count = nowSec, 1
		return true
	}
	entry.count++
	return entry.count <= 10 || entry.count%50 == 0
}

func allowBlockedIPLogSample(ip string) bool {
	now := time.Now().Unix()
	if val, loaded := blockedClientLogSample.Load(ip); loaded {
		if now-val.(int64) < 30 {
			return false
		}
	}
	blockedClientLogSample.Store(ip, now)
	return true
}

// DoHRateLimitMiddleware prevents DoS on the DoH proxy endpoint
func DoHRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := r.Header.Get("X-Real-IP")
		if clientIP == "" {
			clientIP, _, _ = net.SplitHostPort(r.RemoteAddr)
		}

		if clientIP == "" || clientIP == "127.0.0.1" || clientIP == "::1" {
			next.ServeHTTP(w, r)
			return
		}

		now := time.Now()
		maybeSweepLogMaps(now)
		v, _ := dohRateLimits.LoadOrStore(clientIP, &rateLimitEntry{LastAccess: now})
		entry := v.(*rateLimitEntry)

		entry.mu.Lock()
		// Simple fixed-window rate limit: X requests per 1 second
		if now.Sub(entry.LastAccess) > 1*time.Second {
			entry.Count = 1
			entry.LastAccess = now
		} else {
			entry.Count++
		}
		currentCount := entry.Count
		entry.mu.Unlock()

		configLock.RLock()
		limit := config.DoHRateLimit
		configLock.RUnlock()

		if currentCount > limit {
			if !testMode {
				slog.Warn("DoH Rate limit exceeded", "ip", clientIP, "limit", limit)
			}
			http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		// Proactively harvest User-Agent and Metadata for the client info dashboard
		ua := r.Header.Get("User-Agent")
		if ua != "" && ua != "-" && ua != "none" {
			oldUA, _ := ipToUA.Swap(clientIP, ua)
			if oldUA == nil || oldUA.(string) != ua {
				// Record seen clients for dashboard usage
				go func(ip, userAgent string) {
					saveClientUA(ip, userAgent)
				}(clientIP, ua)
			}
		}

		next.ServeHTTP(w, r)
	})
}
