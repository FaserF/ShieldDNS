package main

import (
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

type compiledMappingTarget struct {
	ip     net.IP
	isIPv6 bool
}

type compiledWildcardMapping struct {
	apex   string
	target compiledMappingTarget
}

func compileCustomMappings(cfg *Config) (map[string]compiledMappingTarget, []compiledWildcardMapping) {
	if cfg == nil || len(cfg.CustomMappings) == 0 {
		return nil, nil
	}

	skipZones := make(map[string]bool)
	if GetEffectiveGeoProxyIP(cfg) != "" {
		for _, z := range GetGeoRoutedZones(cfg) {
			nz := normalizePolicyDomain(strings.TrimPrefix(z, "*."))
			if nz != "" {
				skipZones[nz] = true
			}
		}
	}
	if strings.TrimSpace(cfg.NextDNSProfileID) != "" && !isNextDNSQuotaExceeded(cfg) {
		for _, p := range getNextDNSDomainPatterns(cfg) {
			skipZones[normalizePolicyDomain(p)] = true
		}
	}
	for _, rr := range cfg.RoutingRules {
		if rr.Enabled && rr.MatchType != "client_ip" && rr.Target != "default" && rr.Target != "" {
			nz := normalizePolicyDomain(strings.TrimPrefix(rr.Match, "*."))
			if nz != "" {
				skipZones[nz] = true
			}
		}
	}

	isSkipped := func(dom string) bool {
		if len(skipZones) == 0 {
			return false
		}
		cur := dom
		for cur != "" {
			if skipZones[cur] {
				return true
			}
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot+1 >= len(cur) {
				break
			}
			cur = cur[dot+1:]
		}
		return false
	}

	exact := make(map[string]compiledMappingTarget)
	var wildcards []compiledWildcardMapping

	for rawDom, rawIP := range cfg.CustomMappings {
		d := normalizePolicyDomain(rawDom)
		parsed := net.ParseIP(strings.TrimSpace(rawIP))
		if d == "" || parsed == nil {
			continue
		}
		isWild := false
		if strings.HasPrefix(d, "*.") {
			isWild = true
			d = strings.TrimPrefix(d, "*.")
		} else if strings.HasPrefix(d, "*") {
			isWild = true
			d = strings.TrimPrefix(d, "*")
		}
		d = strings.Trim(d, ".")
		if d == "" || isSkipped(d) {
			continue
		}
		tgt := compiledMappingTarget{
			ip:     parsed,
			isIPv6: parsed.To4() == nil,
		}
		if isWild {
			wildcards = append(wildcards, compiledWildcardMapping{apex: d, target: tgt})
		} else {
			exact[d] = tgt
		}
	}

	sort.Slice(wildcards, func(i, j int) bool {
		if len(wildcards[i].apex) != len(wildcards[j].apex) {
			return len(wildcards[i].apex) > len(wildcards[j].apex)
		}
		return wildcards[i].apex < wildcards[j].apex
	})

	return exact, wildcards
}

func (s *PolicySnapshot) matchCustomMapping(req *dns.Msg, qName string, qType uint16) *dns.Msg {
	if s == nil || !s.policyProxyFastMappings {
		return nil
	}
	var tgt compiledMappingTarget
	found := false
	if t, ok := s.exactMappings[qName]; ok {
		tgt = t
		found = true
	} else {
		for _, wc := range s.wildcardMappings {
			if qName == wc.apex || strings.HasSuffix(qName, "."+wc.apex) {
				tgt = wc.target
				found = true
				break
			}
		}
	}
	if !found {
		return nil
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = req.RecursionDesired
	qFqdn := req.Question[0].Name

	if !tgt.isIPv6 {
		if qType == dns.TypeA {
			if ip4 := tgt.ip.To4(); ip4 != nil {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   ip4,
				})
			}
			return resp
		}
		if qType == dns.TypeAAAA || qType == dns.TypeHTTPS || qType == dns.TypeSVCB {
			attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
			return resp
		}
		return nil
	}

	if qType == dns.TypeAAAA {
		if ip6 := tgt.ip.To16(); ip6 != nil {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: qFqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: ip6,
			})
		}
		return resp
	}
	if qType == dns.TypeA || qType == dns.TypeHTTPS || qType == dns.TypeSVCB {
		attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
		return resp
	}
	return nil
}
