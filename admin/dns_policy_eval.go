package main

import (
	"fmt"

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
		if _, targetIP, _, matched := GetSafeSearchMatch(qName, &Config{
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
		if clientIP != "" {
			if allowMap := snap.clientAllow[clientIP]; allowMap != nil && matchesDomainOrParent(target, allowMap) {
				continue
			}
			if grp := snap.matchGroup(clientIP); grp != nil && matchesDomainOrParent(target, grp.allowedExact) {
				continue
			}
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
