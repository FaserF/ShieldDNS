package main

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// EvaluateDNSQuery evaluates policy rules (groups, schedules, local records, client rules, regex, SafeSearch)
// for a given DNS request and client IP. Returns a direct DNS response if handled locally, or nil to forward.
func EvaluateDNSQuery(req *dns.Msg, clientIP string) (*dns.Msg, PolicyDecision) {
	dec := PolicyDecision{Action: "forward", Status: StatusAllowed}
	if req == nil || len(req.Question) == 0 {
		return nil, dec
	}
	snap := policySnapshotPtr.Load()
	if snap == nil {
		ReloadPolicySnapshot()
		snap = policySnapshotPtr.Load()
		if snap == nil {
			return nil, dec
		}
	}

	q := req.Question[0]
	qName := normalizePolicyDomain(q.Name)
	qTypeStr := dns.TypeToString[q.Qtype]
	now := time.Now()

	grp := snap.matchGroup(clientIP)
	if grp != nil {
		dec.GroupID = grp.raw.ID
		dec.GroupName = grp.raw.Name
		dec.FilterAAAA = grp.raw.FilterAAAA
		if len(grp.raw.Upstreams) > 0 {
			dec.Upstream = grp.raw.Upstreams[0]
		}
	}

	// Check client_ip routing override
	if up, ok := snap.clientUpstreams[clientIP]; ok && up != "" {
		dec.Upstream = up
	}

	// 1. Local Records & Auto-PTR (always honored, including RFC 6761 localhost & Split-Horizon)
	if resp := snap.matchLocalRecord(req, clientIP, qName, q.Qtype, dec.FilterAAAA); resp != nil {
		dec.Action = "local"
		dec.Reason = "Local DNS record"
		return resp, dec
	}

	// 1b. Client-Aware Split-DNS Mappings (Tailnet/Private LAN vs Public)
	if resp, reason := snap.matchSplitMapping(req, qName, q.Qtype, clientIP); resp != nil {
		dec.Action = "local"
		dec.Reason = reason
		return resp, dec
	}

	// 1c. O(1) Custom Mappings (Policy Proxy Fast Mappings with RFC 2308 AAAA/HTTPS suppression)
	if resp := snap.matchCustomMapping(req, qName, q.Qtype); resp != nil {
		dec.Action = "local"
		dec.Reason = "Custom DNS mapping"
		return resp, dec
	}

	// 1d. Fast local NXDOMAIN for RFC1918 private PTR queries when no local PTR upstream is configured
	if q.Qtype == dns.TypePTR && snap.localPTRUpstreamsCount == 0 && isPrivateReverseZone(qName) {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeNameError)
		resp.Authoritative = true
		resp.RecursionAvailable = req.RecursionDesired
		attachNegativeCacheSOA(resp, q.Name, snap.negativeCacheTTL)
		dec.Action = "local"
		dec.Reason = "RFC1918 private PTR fast NXDOMAIN"
		return resp, dec
	}

	// 2. FilterAAAA for group, global config, or domain match (with RFC 2308 negative cache SOA)
	if q.Qtype == dns.TypeAAAA && (dec.FilterAAAA || snap.filterAAAA || snap.matchFilterAAAADomain(qName)) {
		resp := buildNODATAReply(req, snap.negativeCacheTTL)
		dec.Action = "block"
		dec.Status = StatusBlockedPolicy
		dec.Reason = "FilterAAAA enabled"
		return resp, dec
	}

	if !snap.filteringEnabled {
		return nil, dec
	}

	// 3. Active Schedules for group
	if grp != nil {
		for _, sid := range grp.raw.ScheduleIDs {
			if sched, ok := snap.activeSchedules[sid]; ok {
				if sched.Action == "block_all" {
					dec.Action = "block"
					dec.Status = StatusBlockedPolicy
					dec.ScheduleID = sched.ID
					dec.ScheduleName = sched.Name
					dec.Reason = fmt.Sprintf("Schedule '%s' (block_all)", sched.Name)
					return buildBlockedReply(req, snap.blockPageIP), dec
				}
				if sched.Action == "blocked_services" && matchesAnyService(qName, sched.BlockedServices) {
					dec.Action = "block"
					dec.Status = StatusBlockedPolicy
					dec.ScheduleID = sched.ID
					dec.ScheduleName = sched.Name
					dec.Reason = fmt.Sprintf("Schedule '%s' service block", sched.Name)
					return buildBlockedReply(req, snap.blockPageIP), dec
				}
			}
		}
	}

	// 4. Per-Client Allow/Block rules
	if clientIP != "" {
		if allowMap := snap.clientAllow[clientIP]; allowMap != nil && matchesDomainOrParent(qName, allowMap) {
			dec.Action = "allow"
			dec.Reason = "Client allow rule"
			return nil, dec
		}
		if blockMap := snap.clientBlock[clientIP]; blockMap != nil && matchesDomainOrParent(qName, blockMap) {
			dec.Action = "block"
			dec.Status = StatusBlockedPolicy
			dec.Reason = "Client block rule"
			return buildBlockedReply(req, snap.blockPageIP), dec
		}
	}

	// 5. Group Custom Allow/Block & Group Blocked Services
	if grp != nil {
		if matchesDomainOrParent(qName, grp.allowedExact) {
			dec.Action = "allow"
			dec.Reason = fmt.Sprintf("Group '%s' allow rule", grp.raw.Name)
			return nil, dec
		}
		if matchesDomainOrParent(qName, grp.blockedExact) {
			dec.Action = "block"
			dec.Status = StatusBlockedPolicy
			dec.Reason = fmt.Sprintf("Group '%s' block rule", grp.raw.Name)
			return buildBlockedReply(req, snap.blockPageIP), dec
		}
		if len(grp.raw.BlockedServices) > 0 && matchesAnyService(qName, grp.raw.BlockedServices) {
			dec.Action = "block"
			dec.Status = StatusBlockedPolicy
			dec.Reason = fmt.Sprintf("Group '%s' blocked service", grp.raw.Name)
			return buildBlockedReply(req, snap.blockPageIP), dec
		}
	}

	// 6. QuickRules (exact, wildcard, regex with TTL)
	groupID := ""
	if grp != nil {
		groupID = grp.raw.ID
	}
	for _, qr := range snap.quickRules {
		if qr.expiresAt != nil && now.After(*qr.expiresAt) {
			continue
		}
		if qr.clientIP != "" && qr.clientIP != clientIP {
			continue
		}
		if qr.groupID != "" && qr.groupID != groupID {
			continue
		}
		matched := false
		if qr.isWildcard {
			matched = qName == qr.domain || strings.HasSuffix(qName, "."+qr.domain)
		} else {
			matched = qName == qr.domain
		}
		if matched {
			if qr.isAllowlist {
				dec.Action = "allow"
				dec.Reason = "Quick allow rule"
				return nil, dec
			}
			dec.Action = "block"
			dec.Status = StatusBlockedPolicy
			dec.Reason = "Quick block rule"
			return buildBlockedReply(req, snap.blockPageIP), dec
		}
	}
	for _, rr := range snap.regexRules {
		if rr.expiresAt != nil && now.After(*rr.expiresAt) {
			continue
		}
		if rr.clientIP != "" && rr.clientIP != clientIP {
			continue
		}
		if rr.groupID != "" && rr.groupID != groupID {
			continue
		}
		if rr.re.MatchString(qName) {
			if rr.isAllowlist {
				dec.Action = "allow"
				dec.Reason = fmt.Sprintf("Regex allow /%s/", rr.pattern)
				return nil, dec
			}
			dec.Action = "block"
			dec.Status = StatusBlockedPolicy
			dec.Reason = fmt.Sprintf("Regex block /%s/", rr.pattern)
			return buildBlockedReply(req, snap.blockPageIP), dec
		}
	}

	// 6b. Global Smart BlockEngine lookup (Zero-GC in-memory blocklist + allowlist precedence)
	if snap.smartBlockEngine {
		if eng := activeBlockEngine.Load(); eng != nil {
			if blocked, _, _, _ := eng.Check(qName); blocked {
				dec.Action = "block"
				dec.Status = StatusBlocked
				dec.Reason = "Blocklist (Smart Engine)"
				return buildBlockedReplyWithSOA(req, snap.blockPageIP, snap.negativeCacheTTL), dec
			}
		}
	}

	// 7. Group-level SafeSearch override (when group overrides global)
	if grp != nil && grp.raw.SafeSearchEnabled != nil && *grp.raw.SafeSearchEnabled {
		ytMode := grp.raw.YouTubeRestriction
		if ytMode == "" {
			ytMode = snap.globalYTMode
		}
		if _, _, targetIP, matched := GetSafeSearchMatch(qName, &Config{
			SafeSearchEnabled:  true,
			YouTubeRestriction: ytMode,
		}); matched && targetIP != "" {
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
				dec.Action = "safesearch"
				dec.Reason = fmt.Sprintf("Group '%s' SafeSearch (%s)", grp.raw.Name, qTypeStr)
				return buildIPReply(req, targetIP), dec
			}
		}
	}

	return nil, dec
}

// InspectUpstreamCNAMEs checks Answer-section CNAME targets for CNAME cloaking against blocklists/group rules.
func InspectUpstreamCNAMEs(resp *dns.Msg, clientIP string) (string, bool) {
	snap := policySnapshotPtr.Load()
	if snap == nil || !snap.cnameCloaking || !snap.filteringEnabled || resp == nil {
		return "", false
	}
	for _, rr := range resp.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target := normalizePolicyDomain(cname.Target)
		if target == "" {
			continue
		}
		if isDomainBlockedByLists(target) {
			return target, true
		}
		if clientIP != "" && snap.clientBlock[clientIP] != nil && matchesDomainOrParent(target, snap.clientBlock[clientIP]) {
			return target, true
		}
	}
	return "", false
}

func isDomainBlockedByLists(domain string) bool {
	return EngineIsDomainBlocked(domain)
}

func matchesDomainOrParent(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	cur := domain
	for cur != "" {
		if _, ok := set[cur]; ok {
			return true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return false
}

func matchesAnyService(domain string, serviceIDs []string) bool {
	for _, sid := range serviceIDs {
		for _, p := range DefaultServicePresets {
			if strings.EqualFold(p.ID, sid) {
				for _, sd := range p.Domains {
					sd = normalizePolicyDomain(sd)
					if domain == sd || strings.HasSuffix(domain, "."+sd) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (r compiledLocalRecord) matchesClient(clientIP net.IP) bool {
	if len(r.clientNets) == 0 {
		return true
	}
	if clientIP == nil {
		return false
	}
	for _, ipNet := range r.clientNets {
		if ipNet.Contains(clientIP) {
			return true
		}
	}
	return false
}

func (s *PolicySnapshot) matchLocalRecord(req *dns.Msg, clientIP string, qName string, qType uint16, filterAAAA bool) *dns.Msg {
	// RFC 6761 Special-Use Domain Names: localhost, *.localhost, and search-suffix localhost.* loopback resolution
	if qName == "localhost" || strings.HasSuffix(qName, ".localhost") || strings.HasPrefix(qName, "localhost.") {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		resp.RecursionAvailable = req.RecursionDesired
		qFqdn := req.Question[0].Name
		switch qType {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
				A:   net.IPv4(127, 0, 0, 1),
			})
		case dns.TypeAAAA:
			if s == nil || (!filterAAAA && !s.filterAAAA && !s.matchFilterAAAADomain(qName)) {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 3600},
					AAAA: net.IPv6loopback,
				})
			}
		}
		return resp
	}

	// RFC 6761 reverse PTR loopback
	if qType == dns.TypePTR && (qName == "1.0.0.127.in-addr.arpa" || qName == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa") {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		resp.RecursionAvailable = req.RecursionDesired
		resp.Answer = append(resp.Answer, &dns.PTR{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 3600},
			Ptr: "localhost.",
		})
		return resp
	}

	// Auto-PTR lookup
	if qType == dns.TypePTR {
		if target, ok := s.autoPTR[strings.ToLower(dns.Fqdn(qName))]; ok {
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Authoritative = true
			resp.RecursionAvailable = req.RecursionDesired
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300},
				Ptr: target,
			})
			return resp
		}
	}

	parsedClientIP := net.ParseIP(strings.TrimSpace(clientIP))
	var exactScoped, exactDefault, wildScoped, wildDefault []compiledLocalRecord
	for _, rec := range s.localRecords {
		domainMatched := false
		if rec.isWildcard {
			base := strings.TrimPrefix(rec.domain, "*.")
			domainMatched = qName == base || strings.HasSuffix(qName, "."+base)
		} else {
			domainMatched = qName == rec.domain
		}
		if !domainMatched || !rec.matchesClient(parsedClientIP) {
			continue
		}
		isScoped := len(rec.clientNets) > 0
		switch {
		case !rec.isWildcard && isScoped:
			exactScoped = append(exactScoped, rec)
		case !rec.isWildcard:
			exactDefault = append(exactDefault, rec)
		case isScoped:
			wildScoped = append(wildScoped, rec)
		default:
			wildDefault = append(wildDefault, rec)
		}
	}
	var matched []compiledLocalRecord
	switch {
	case len(exactScoped) > 0:
		matched = exactScoped
	case len(exactDefault) > 0:
		matched = exactDefault
	case len(wildScoped) > 0:
		matched = wildScoped
	default:
		matched = wildDefault
	}
	if len(matched) == 0 {
		return nil
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = req.RecursionDesired
	qFqdn := req.Question[0].Name

	for _, rec := range matched {
		ttl := rec.raw.TTL
		if ttl == 0 {
			ttl = 300
		}
		rType := strings.ToUpper(strings.TrimSpace(rec.raw.Type))
		switch rType {
		case "A":
			if qType == dns.TypeA {
				if ip := net.ParseIP(rec.raw.Value).To4(); ip != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
						A:   ip,
					})
				}
			}
		case "AAAA":
			if qType == dns.TypeAAAA {
				if ip := net.ParseIP(rec.raw.Value).To16(); ip != nil && ip.To4() == nil {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
						AAAA: ip,
					})
				}
			}
		case "CNAME":
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
				Target: dns.Fqdn(rec.raw.Value),
			})
		case "TXT":
			if qType == dns.TypeTXT {
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
					Txt: []string{rec.raw.Value},
				})
			}
		case "MX":
			if qType == dns.TypeMX {
				pref := rec.raw.Priority
				if pref == 0 {
					pref = 10
				}
				resp.Answer = append(resp.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: ttl},
					Preference: pref,
					Mx:         dns.Fqdn(rec.raw.Value),
				})
			}
		case "SRV":
			if qType == dns.TypeSRV {
				resp.Answer = append(resp.Answer, &dns.SRV{
					Hdr:      dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl},
					Priority: rec.raw.Priority,
					Weight:   rec.raw.Weight,
					Port:     rec.raw.Port,
					Target:   dns.Fqdn(rec.raw.Value),
				})
			}
		case "PTR":
			if qType == dns.TypePTR {
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
					Ptr: dns.Fqdn(rec.raw.Value),
				})
			}
		}
	}

	if len(resp.Answer) == 0 {
		hasMatchingTypeRecord := false
		hasIPv4Record := false
		for _, rec := range matched {
			rt := strings.ToUpper(strings.TrimSpace(rec.raw.Type))
			if rt == "A" {
				hasIPv4Record = true
			}
			if (qType == dns.TypeA && rt == "A") || (qType == dns.TypeAAAA && rt == "AAAA") {
				hasMatchingTypeRecord = true
			}
		}
		if hasIPv4Record && !hasMatchingTypeRecord && (qType == dns.TypeAAAA || qType == dns.TypeHTTPS || qType == dns.TypeSVCB) {
			attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
			return resp
		}
		return nil
	}
	return resp
}

func isTailnetClientIP(ipStr string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return false
	}
	if tailnetV4Net != nil && tailnetV4Net.Contains(parsed) {
		return true
	}
	return tailnetV6Net != nil && tailnetV6Net.Contains(parsed)
}

func (s *PolicySnapshot) isSplitScopeActive(scope, clientIP string) bool {
	switch scope {
	case "tailnet_only":
		return isTailnetClientIP(clientIP)
	case "replica_only":
		return s.clusterRole == "replica"
	case "private_or_tailnet", "":
		if IsPrivateOrTailnetIP(clientIP) {
			return true
		}
		return s.clusterRole == "replica" && (s.clusterInstanceType == "private" || s.clusterInstanceType == "hybrid")
	default:
		return false
	}
}

func (s *PolicySnapshot) matchSplitMapping(req *dns.Msg, qName string, qType uint16, clientIP string) (*dns.Msg, string) {
	if s == nil || len(s.splitMappings) == 0 {
		return nil, ""
	}
	for _, sm := range s.splitMappings {
		matched := false
		if sm.isWildcard {
			base := strings.TrimPrefix(sm.domain, "*.")
			matched = qName == base || strings.HasSuffix(qName, "."+base)
		} else {
			matched = qName == sm.domain
		}
		if !matched || !s.isSplitScopeActive(sm.raw.Scope, clientIP) {
			continue
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		resp.RecursionAvailable = req.RecursionDesired
		qFqdn := req.Question[0].Name
		if !sm.isIPv6 {
			if qType == dns.TypeA {
				if ip4 := sm.parsedIP.To4(); ip4 != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   ip4,
					})
				}
				return resp, "Split-DNS mapping (" + sm.raw.Scope + ")"
			}
			// Suppress AAAA and HTTPS (Type 65) so dual-stack clients don't leak to public/Cloudflare IPv6
			if qType == dns.TypeAAAA || qType == dns.TypeHTTPS {
				attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
				return resp, "Split-DNS IPv6/HTTPS suppression (" + sm.raw.Scope + ")"
			}
			return nil, ""
		}
		if qType == dns.TypeAAAA {
			if ip6 := sm.parsedIP.To16(); ip6 != nil {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: ip6,
				})
			}
			return resp, "Split-DNS mapping (" + sm.raw.Scope + ")"
		}
		if qType == dns.TypeHTTPS {
			attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
			return resp, "Split-DNS HTTPS suppression (" + sm.raw.Scope + ")"
		}
		return nil, ""
	}
	return nil, ""
}

func buildBlockedReply(req *dns.Msg, blockPageIP string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = req.RecursionDesired
	if len(req.Question) == 0 {
		return resp
	}
	q := req.Question[0]
	if blockPageIP != "" && q.Qtype == dns.TypeA {
		if ip := net.ParseIP(blockPageIP).To4(); ip != nil {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   ip,
			})
			return resp
		}
	}
	if q.Qtype == dns.TypeA {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4zero,
		})
	} else if q.Qtype == dns.TypeAAAA {
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.IPv6zero,
		})
	} else {
		resp.SetRcode(req, dns.RcodeNameError)
	}
	return resp
}

func buildIPReply(req *dns.Msg, ipStr string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = req.RecursionDesired
	if len(req.Question) == 0 {
		return resp
	}
	q := req.Question[0]
	if ip := net.ParseIP(ipStr); ip != nil {
		if ip4 := ip.To4(); ip4 != nil && q.Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   ip4,
			})
		} else if ip.To4() == nil && q.Qtype == dns.TypeAAAA {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
				AAAA: ip,
			})
		}
	}
	return resp
}

func isPrivateReverseZone(qName string) bool {
	if strings.HasSuffix(qName, ".10.in-addr.arpa") || qName == "10.in-addr.arpa" ||
		strings.HasSuffix(qName, ".168.192.in-addr.arpa") || qName == "168.192.in-addr.arpa" {
		return true
	}
	if strings.HasSuffix(qName, ".172.in-addr.arpa") {
		for o := 16; o <= 31; o++ {
			suffix := fmt.Sprintf(".%d.172.in-addr.arpa", o)
			if strings.HasSuffix(qName, suffix) {
				return true
			}
		}
	}
	return false
}
