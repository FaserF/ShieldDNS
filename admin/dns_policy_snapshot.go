package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"

	"time"

	"github.com/miekg/dns"
)

// ReloadPolicySnapshot compiles the current Config and active schedule states into an atomic snapshot.
func ReloadPolicySnapshot() {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()
	if cfg == nil {
		return
	}

	now := time.Now()
	snap := compilePolicySnapshot(cfg, now)
	policySnapshotPtr.Store(snap)
}

func compilePolicySnapshot(cfg *Config, now time.Time) *PolicySnapshot {
	enginePort := getInternalEnginePort()
	negTTL := uint32(300)
	if cfg.NegativeCacheTTLSeconds >= 0 {
		negTTL = uint32(cfg.NegativeCacheTTLSeconds)
	}
	exactMap, wildMap := compileCustomMappings(cfg)
	snap := &PolicySnapshot{
		activeSchedules:         make(map[string]ScheduleRule),
		autoPTR:                 make(map[string]string),
		clientBlock:             make(map[string]map[string]struct{}),
		clientAllow:             make(map[string]map[string]struct{}),
		clientUpstreams:         make(map[string]string),
		blockedClients:          make(map[string]struct{}),
		clusterRole:             cfg.ClusterRole,
		clusterInstanceType:     cfg.ClusterInstanceType,
		cnameCloaking:           cfg.CNAMECloakingEnabled,
		filteringEnabled:        cfg.FilteringEnabled,
		filterAAAA:              cfg.FilterAAAA,
		filterAAAADomains:       append([]string(nil), cfg.FilterAAAADomains...),
		blockPageIP:             cfg.BlockPageIP,
		globalSafeSearch:        cfg.SafeSearchEnabled,
		globalYTMode:            cfg.YouTubeRestriction,
		localPTRUpstreamsCount:  len(cfg.LocalPTRUpstreams),
		engineAddr:              "127.0.0.1:" + enginePort,
		compiledAt:              now,
		smartBlockEngine:        cfg.SmartBlockEngineEnabled && os.Getenv("DISABLE_POLICY_PROXY") != "true",
		policyProxyFastMappings: cfg.PolicyProxyFastMappings,
		negativeCacheTTL:        negTTL,
		exactMappings:           exactMap,
		wildcardMappings:        wildMap,
		hasSchedules:            len(cfg.Schedules) > 0,
	}

	for _, bc := range cfg.BlockedClients {
		if bc != "" {
			snap.blockedClients[bc] = struct{}{}
		}
	}

	for _, s := range cfg.Schedules {
		if s.Enabled && isScheduleActive(s, now) {
			snap.activeSchedules[s.ID] = s
		}
	}

	for _, g := range cfg.Groups {
		cg := compiledGroup{
			raw:             g,
			ips:             make(map[string]struct{}),
			macs:            make(map[string]struct{}),
			blockedExact:    make(map[string]struct{}),
			allowedExact:    make(map[string]struct{}),
			blockedServices: make(map[string]struct{}),
		}
		for _, m := range g.Members {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			if strings.Contains(m, "/") {
				if _, ipNet, err := net.ParseCIDR(m); err == nil {
					cg.cidrs = append(cg.cidrs, ipNet)
				}
			} else if strings.Count(m, ":") == 5 && net.ParseIP(m) == nil {
				cg.macs[strings.ToLower(m)] = struct{}{}
			} else {
				cg.ips[m] = struct{}{}
			}
		}
		for _, d := range g.CustomBlocked {
			cg.blockedExact[normalizePolicyDomain(d)] = struct{}{}
		}
		for _, d := range g.CustomAllowed {
			cg.allowedExact[normalizePolicyDomain(d)] = struct{}{}
		}
		for _, svc := range g.BlockedServices {
			cg.blockedServices[strings.ToLower(strings.TrimSpace(svc))] = struct{}{}
		}
		snap.groups = append(snap.groups, cg)
	}

	for _, rec := range cfg.LocalRecords {
		dom := normalizePolicyDomain(rec.Domain)
		if dom == "" || !localRecordMatchesNodeScope(rec, cfg) {
			continue
		}
		clientNets, err := parseClientSubnets(rec.ClientSubnets)
		if err != nil {
			slog.Warn("Skipping local record with invalid client_subnets", "domain", dom, "error", err)
			continue
		}
		isWild := strings.HasPrefix(dom, "*.")
		snap.localRecords = append(snap.localRecords, compiledLocalRecord{
			raw:        rec,
			domain:     dom,
			isWildcard: isWild,
			clientNets: clientNets,
		})
		if cfg.AutoPTR && !isWild && len(clientNets) == 0 && (strings.EqualFold(rec.Type, "A") || strings.EqualFold(rec.Type, "AAAA")) {
			if arpa, err := dns.ReverseAddr(strings.TrimSpace(rec.Value)); err == nil {
				snap.autoPTR[strings.ToLower(arpa)] = dns.Fqdn(dom)
			}
		}
	}
	if cfg.AutoPTR {
		for dom, val := range cfg.CustomMappings {
			norm := normalizePolicyDomain(dom)
			if norm == "" || strings.HasPrefix(norm, "*.") {
				continue
			}
			if arpa, err := dns.ReverseAddr(strings.TrimSpace(val)); err == nil {
				snap.autoPTR[strings.ToLower(arpa)] = dns.Fqdn(norm)
			}
		}
	}

	for _, sm := range cfg.SplitMappings {
		dom := normalizePolicyDomain(sm.Domain)
		parsed := net.ParseIP(strings.TrimSpace(sm.TargetIP))
		if dom == "" || parsed == nil {
			continue
		}
		isWild := strings.HasPrefix(dom, "*.")
		isIPv6 := parsed.To4() == nil
		scope := strings.ToLower(strings.TrimSpace(sm.Scope))
		if scope == "" {
			scope = "private_or_tailnet"
		}
		smCopy := sm
		smCopy.Domain = dom
		smCopy.TargetIP = parsed.String()
		smCopy.Scope = scope
		snap.splitMappings = append(snap.splitMappings, compiledSplitMapping{
			raw:        smCopy,
			domain:     dom,
			isWildcard: isWild,
			parsedIP:   parsed,
			isIPv6:     isIPv6,
		})
	}

	for _, cr := range cfg.ClientRules {
		dom := normalizePolicyDomain(cr.Domain)
		if dom == "" || cr.ClientIP == "" {
			continue
		}
		target := snap.clientBlock
		if cr.IsAllowlist {
			target = snap.clientAllow
		}
		if target[cr.ClientIP] == nil {
			target[cr.ClientIP] = make(map[string]struct{})
		}
		target[cr.ClientIP][dom] = struct{}{}
	}

	for _, qr := range cfg.QuickRules {
		if qr.ExpiresAt != nil && now.After(*qr.ExpiresAt) {
			continue
		}
		dom := strings.TrimSpace(qr.Domain)
		if strings.HasPrefix(dom, "/") && strings.HasSuffix(dom, "/") && len(dom) > 2 {
			pattern := dom[1 : len(dom)-1]
			if re, err := regexp.Compile(pattern); err == nil {
				snap.regexRules = append(snap.regexRules, compiledRegexRule{
					pattern:     pattern,
					re:          re,
					isAllowlist: qr.IsAllowlist,
					groupID:     qr.GroupID,
					clientIP:    qr.ClientIP,
					expiresAt:   qr.ExpiresAt,
				})
			}
			continue
		}
		norm := normalizePolicyDomain(dom)
		if norm == "" {
			continue
		}
		snap.quickRules = append(snap.quickRules, compiledQuickRule{
			domain:      strings.TrimPrefix(norm, "*."),
			isWildcard:  strings.HasPrefix(norm, "*."),
			isAllowlist: qr.IsAllowlist,
			groupID:     qr.GroupID,
			clientIP:    qr.ClientIP,
			expiresAt:   qr.ExpiresAt,
		})
	}

	for _, rr := range cfg.RoutingRules {
		if rr.Enabled && rr.MatchType == "client_ip" && rr.Match != "" && rr.HostTarget != "" {
			snap.clientUpstreams[strings.TrimSpace(rr.Match)] = strings.TrimSpace(rr.HostTarget)
		}
	}

	return snap
}

func normalizePolicyDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimSuffix(d, ".")
	return d
}

// isScheduleActive checks whether a ScheduleRule is active at the given time.
func isScheduleActive(s ScheduleRule, now time.Time) bool {
	if !s.Enabled {
		return false
	}
	loc := time.Local
	if s.Timezone != "" && !strings.EqualFold(s.Timezone, "Local") {
		if loaded, err := time.LoadLocation(s.Timezone); err == nil {
			loc = loaded
		}
	}
	localNow := now.In(loc)

	startMin, ok1 := parseHHMM(s.StartTime)
	endMin, ok2 := parseHHMM(s.EndTime)
	if !ok1 || !ok2 {
		return false
	}
	curMin := localNow.Hour()*60 + localNow.Minute()

	// Check day-of-week. For overnight windows (start > end), if we're in the post-midnight tail,
	// check yesterday's weekday as well.
	dayAllowed := func(wd time.Weekday) bool {
		if len(s.Days) == 0 {
			return true
		}
		code := weekdayCode(wd)
		for _, d := range s.Days {
			if strings.EqualFold(strings.TrimSpace(d), code) {
				return true
			}
		}
		return false
	}

	if startMin <= endMin {
		return dayAllowed(localNow.Weekday()) && curMin >= startMin && curMin < endMin
	}
	// Overnight window (e.g., 22:00 -> 07:00)
	if curMin >= startMin {
		return dayAllowed(localNow.Weekday())
	}
	if curMin < endMin {
		yesterday := localNow.AddDate(0, 0, -1).Weekday()
		return dayAllowed(yesterday)
	}
	return false
}

func parseHHMM(val string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(val), ":")
	if len(parts) != 2 {
		return 0, false
	}
	var h, m int
	if _, err := fmt.Sscanf(parts[0], "%d", &h); err != nil || h < 0 || h > 23 {
		return 0, false
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &m); err != nil || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func weekdayCode(wd time.Weekday) string {
	switch wd {
	case time.Monday:
		return "mon"
	case time.Tuesday:
		return "tue"
	case time.Wednesday:
		return "wed"
	case time.Thursday:
		return "thu"
	case time.Friday:
		return "fri"
	case time.Saturday:
		return "sat"
	case time.Sunday:
		return "sun"
	}
	return ""
}

func (s *PolicySnapshot) matchGroup(clientIP string) *compiledGroup {
	if s == nil || clientIP == "" {
		return nil
	}
	// 1. Exact IP match
	for i := range s.groups {
		if _, ok := s.groups[i].ips[clientIP]; ok {
			return &s.groups[i]
		}
	}
	// 2. Most-specific CIDR match
	ip := net.ParseIP(clientIP)
	if ip != nil {
		var best *compiledGroup
		bestOnes := -1
		for i := range s.groups {
			for _, cidr := range s.groups[i].cidrs {
				if cidr.Contains(ip) {
					ones, _ := cidr.Mask.Size()
					if ones > bestOnes {
						bestOnes = ones
						best = &s.groups[i]
					}
				}
			}
		}
		if best != nil {
			return best
		}
	}
	return nil
}

func (s *PolicySnapshot) matchFilterAAAADomain(qName string) bool {
	if s == nil {
		return false
	}
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qName)), ".")
	if clean == "" {
		return false
	}
	// Built-in mitigation for Google Cloud Code / Antigravity / Gemini Code Assist endpoints,
	// Google OAuth / APIs / assets, YouTube playback, and Reddit CDN / Fastly endpoints which suffer from IPv6 PMTU stalls on residential WAN
	if clean == "google.com" || strings.HasSuffix(clean, ".google.com") ||
		clean == "gstatic.com" || strings.HasSuffix(clean, ".gstatic.com") ||
		clean == "googleapis.com" || strings.HasSuffix(clean, ".googleapis.com") ||
		clean == "googleusercontent.com" || strings.HasSuffix(clean, ".googleusercontent.com") ||
		clean == "google" || strings.HasSuffix(clean, ".google") ||
		clean == "gvt1.com" || strings.HasSuffix(clean, ".gvt1.com") ||
		clean == "gvt2.com" || strings.HasSuffix(clean, ".gvt2.com") ||
		clean == "ggpht.com" || strings.HasSuffix(clean, ".ggpht.com") ||
		clean == "youtube.com" || strings.HasSuffix(clean, ".youtube.com") ||
		clean == "youtu.be" || strings.HasSuffix(clean, ".youtu.be") ||
		clean == "yt.be" || strings.HasSuffix(clean, ".yt.be") ||
		clean == "ytimg.com" || strings.HasSuffix(clean, ".ytimg.com") ||
		clean == "youtubekids.com" || strings.HasSuffix(clean, ".youtubekids.com") ||
		clean == "youtube-nocookie.com" || strings.HasSuffix(clean, ".youtube-nocookie.com") ||
		clean == "googlevideo.com" || strings.HasSuffix(clean, ".googlevideo.com") ||
		clean == "reddit.com" || strings.HasSuffix(clean, ".reddit.com") ||
		clean == "redd.it" || strings.HasSuffix(clean, ".redd.it") ||
		clean == "redditmedia.com" || strings.HasSuffix(clean, ".redditmedia.com") ||
		clean == "redditstatic.com" || strings.HasSuffix(clean, ".redditstatic.com") ||
		clean == "localhost" || strings.HasSuffix(clean, ".localhost") || strings.HasPrefix(clean, "localhost.") {
		return true
	}
	for _, d := range s.filterAAAADomains {
		cd := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*."), ".")
		if cd != "" && (clean == cd || strings.HasSuffix(clean, "."+cd)) {
			return true
		}
	}
	return false
}
