package main

import (
	"testing"

	"github.com/miekg/dns"
)

func TestBuildNegativeCacheSOA(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("hermes.tailnet.fabiseitz.de.", dns.TypeAAAA)

	resp := buildNODATAReply(req, 300)
	if resp == nil {
		t.Fatal("expected non-nil NODATA reply")
	}
	if resp.Rcode != dns.RcodeSuccess || !resp.Authoritative || len(resp.Answer) != 0 {
		t.Fatalf("unexpected NODATA header: rcode=%d aa=%v answers=%d", resp.Rcode, resp.Authoritative, len(resp.Answer))
	}
	if len(resp.Ns) != 1 {
		t.Fatalf("expected 1 synthetic SOA in authority section, got %d", len(resp.Ns))
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("expected *dns.SOA, got %T", resp.Ns[0])
	}
	if soa.Minttl != 300 || soa.Hdr.Ttl != 300 {
		t.Fatalf("expected SOA TTL/Minttl 300, got ttl=%d minttl=%d", soa.Hdr.Ttl, soa.Minttl)
	}

	noSOA := buildNODATAReply(req, 0)
	if len(noSOA.Ns) != 0 {
		t.Fatalf("expected 0 authority records when negTTL=0, got %d", len(noSOA.Ns))
	}
}

func TestBlockedReplyWithSOA(t *testing.T) {
	reqHTTPS := new(dns.Msg)
	reqHTTPS.SetQuestion("ads.tracker.example.", dns.TypeHTTPS)
	resp := buildBlockedReplyWithSOA(reqHTTPS, "0.0.0.0", 240)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || len(resp.Ns) != 1 {
		t.Fatalf("expected NOERROR + 1 SOA for blocked HTTPS query, got rcode=%d ans=%d ns=%d", resp.Rcode, len(resp.Answer), len(resp.Ns))
	}

	reqAAAA := new(dns.Msg)
	reqAAAA.SetQuestion("ads.tracker.example.", dns.TypeAAAA)
	respAAAA := buildBlockedReplyWithSOA(reqAAAA, "0.0.0.0", 240)
	if len(respAAAA.Ns) != 1 && len(respAAAA.Answer) == 0 {
		t.Fatalf("expected SOA on empty blocked AAAA reply")
	}
}
