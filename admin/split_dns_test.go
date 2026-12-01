package main

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func buildDNSQuery(domain string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true
	return m
}

func TestSplitDNS_PrivateOrTailnetScope(t *testing.T) {
	cfg := &Config{
		FilteringEnabled:    true,
		ClusterRole:         "primary",
		ClusterInstanceType: "public",
		SplitMappings: []SplitMapping{
			{Domain: "jellyfin.fabiseitz.de", TargetIP: "100.64.0.1", Scope: "private_or_tailnet"},
			{Domain: "*.internal.example.com", TargetIP: "100.64.0.2", Scope: "tailnet_only"},
			{Domain: "replica.example.com", TargetIP: "192.168.1.10", Scope: "replica_only"},
		},
	}
	snap := compilePolicySnapshot(cfg, time.Now())
	policySnapshotPtr.Store(snap)
	defer policySnapshotPtr.Store(nil)

	// 1. Tailnet client -> A returns 100.64.0.1
	resp, dec := EvaluateDNSQuery(buildDNSQuery("jellyfin.fabiseitz.de", dns.TypeA), "100.64.0.5")
	if resp == nil || len(resp.Answer) != 1 {
		t.Fatalf("expected 1 A answer for tailnet client, got %+v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "100.64.0.1" {
		t.Fatalf("expected 100.64.0.1, got %v", resp.Answer[0])
	}
	if dec.Action != "local" {
		t.Fatalf("expected action=local, got %s", dec.Action)
	}

	// 2. Tailnet client -> AAAA & HTTPS suppressed (empty NOERROR) to prevent Cloudflare IPv6 leak
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS} {
		r, _ := EvaluateDNSQuery(buildDNSQuery("jellyfin.fabiseitz.de", qt), "100.64.0.5")
		if r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Fatalf("expected empty NOERROR for qtype %d, got %+v", qt, r)
		}
	}

	// 3. Home LAN client -> private_or_tailnet matches, tailnet_only does NOT match
	rLAN, _ := EvaluateDNSQuery(buildDNSQuery("jellyfin.fabiseitz.de", dns.TypeA), "192.168.1.85")
	if rLAN == nil || len(rLAN.Answer) != 1 {
		t.Fatalf("expected LAN client to match private_or_tailnet, got %+v", rLAN)
	}
	rLAN2, _ := EvaluateDNSQuery(buildDNSQuery("app.internal.example.com", dns.TypeA), "192.168.1.85")
	if rLAN2 != nil {
		t.Fatalf("expected LAN client NOT to match tailnet_only, got %+v", rLAN2)
	}

	// 4. Tailnet client matches wildcard tailnet_only
	rTailWild, _ := EvaluateDNSQuery(buildDNSQuery("app.internal.example.com", dns.TypeA), "100.64.0.9")
	if rTailWild == nil || len(rTailWild.Answer) != 1 {
		t.Fatalf("expected tailnet client to match *.internal.example.com, got %+v", rTailWild)
	}

	// 5. Public mobile client (no Tailnet) -> skips split mappings, forwards to upstream
	rPub, decPub := EvaluateDNSQuery(buildDNSQuery("jellyfin.fabiseitz.de", dns.TypeA), "8.8.8.8")
	if rPub != nil || decPub.Action != "forward" {
		t.Fatalf("expected public client to forward, got resp=%+v action=%s", rPub, decPub.Action)
	}

	// 6. Replica node honors replica_only and private_or_tailnet even when client IP is unknown/public
	cfgReplica := cfg.Clone()
	cfgReplica.ClusterRole = "replica"
	cfgReplica.ClusterInstanceType = "hybrid"
	policySnapshotPtr.Store(compilePolicySnapshot(cfgReplica, time.Now()))

	rRep, _ := EvaluateDNSQuery(buildDNSQuery("replica.example.com", dns.TypeA), "94.31.75.52")
	if rRep == nil || len(rRep.Answer) != 1 {
		t.Fatalf("expected replica node to match replica_only, got %+v", rRep)
	}
}

func TestCorefile_CustomMappingSuppressesAAAAAndHTTPS(t *testing.T) {
	cfg := &Config{
		CustomMappings: map[string]string{
			"jellyfin.lan": "100.64.0.1",
		},
	}
	tmpl := getTemplateBlocks(cfg)
	if !strings.Contains(tmpl, "template IN A jellyfin.lan") {
		t.Fatalf("expected A template for jellyfin.lan, got:\n%s", tmpl)
	}
	if !strings.Contains(tmpl, "template IN AAAA jellyfin.lan") || !strings.Contains(tmpl, "template IN HTTPS jellyfin.lan") {
		t.Fatalf("expected AAAA and HTTPS suppression for IPv4 custom mapping, got:\n%s", tmpl)
	}
}
