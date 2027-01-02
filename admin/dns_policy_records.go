package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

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
		hasAddressRecord := false
		for _, rec := range matched {
			rt := strings.ToUpper(strings.TrimSpace(rec.raw.Type))
			if rt == "A" || rt == "AAAA" {
				hasAddressRecord = true
			}
			if (qType == dns.TypeA && rt == "A") || (qType == dns.TypeAAAA && rt == "AAAA") {
				hasMatchingTypeRecord = true
			}
		}
		if hasAddressRecord && !hasMatchingTypeRecord && (qType == dns.TypeA || qType == dns.TypeAAAA || qType == dns.TypeHTTPS || qType == dns.TypeSVCB) {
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
			// Suppress AAAA, HTTPS (Type 65), and SVCB (Type 64) so dual-stack clients don't leak to public/Cloudflare IPv6
			if qType == dns.TypeAAAA || qType == dns.TypeHTTPS || qType == dns.TypeSVCB {
				attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
				return resp, "Split-DNS IPv6/HTTPS/SVCB suppression (" + sm.raw.Scope + ")"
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
		if qType == dns.TypeHTTPS || qType == dns.TypeSVCB {
			attachNegativeCacheSOA(resp, qFqdn, s.negativeCacheTTL)
			return resp, "Split-DNS HTTPS/SVCB suppression (" + sm.raw.Scope + ")"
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
