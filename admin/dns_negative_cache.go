package main

import (
	"net"

	"github.com/miekg/dns"
)

// buildSyntheticSOA builds an RFC 2308 negative-caching SOA record so downstream
// resolvers (dnsmasq, hassio_dns, systemd-resolved) cache NODATA / NXDOMAIN responses.
func buildSyntheticSOA(zone string, ttl uint32) *dns.SOA {
	if ttl == 0 {
		ttl = 300
	}
	z := dns.Fqdn(zone)
	if z == "" || z == "." {
		z = "."
	}
	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   z,
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		Ns:      "ns.shielddns.local.",
		Mbox:    "hostmaster.shielddns.local.",
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  ttl,
	}
}

// attachNegativeCacheSOA attaches a synthetic RFC 2308 SOA record to empty/NODATA responses.
func attachNegativeCacheSOA(resp *dns.Msg, qName string, ttl uint32) {
	if resp == nil || ttl == 0 || len(resp.Answer) > 0 || len(resp.Ns) > 0 {
		return
	}
	resp.Ns = append(resp.Ns, buildSyntheticSOA(qName, ttl))
}

// buildNODATAReply constructs an authoritative NOERROR NODATA reply with RFC 2308 SOA caching.
func buildNODATAReply(req *dns.Msg, ttl uint32) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = req.RecursionDesired
	if len(req.Question) > 0 && ttl > 0 {
		attachNegativeCacheSOA(resp, req.Question[0].Name, ttl)
	}
	return resp
}

// buildBlockedReplyWithSOA builds a blocked DNS response with RFC 2308 SOA caching for non-A/AAAA types.
func buildBlockedReplyWithSOA(req *dns.Msg, blockPageIP string, negTTL uint32) *dns.Msg {
	resp := buildBlockedReply(req, blockPageIP)
	if resp == nil || len(req.Question) == 0 {
		return resp
	}
	q := req.Question[0]
	if q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB {
		resp.Rcode = dns.RcodeSuccess
		resp.Authoritative = true
		resp.Answer = nil
		attachNegativeCacheSOA(resp, q.Name, negTTL)
	} else if len(resp.Answer) == 0 && negTTL > 0 {
		attachNegativeCacheSOA(resp, q.Name, negTTL)
	}
	return resp
}

func isIPv4Addr(ip net.IP) bool {
	return ip != nil && ip.To4() != nil
}
