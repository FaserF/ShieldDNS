package main

import (
	"testing"

	"github.com/miekg/dns"
)

func TestFastCustomMappingsMatchAndAAAA(t *testing.T) {
	cfg := Config{
		FilteringEnabled:        true,
		PolicyProxyFastMappings: true,
		NegativeCacheTTLSeconds: 300,
		GeoProxyIP: "203.0.113.52",
		RoutingRules: []RoutingRule{
			{ID: "yt", Enabled: true, Match: "youtube.com", Target: "geoproxy"},
		},
		CustomMappings: map[string]string{
			"*.mesh.example.test":  "100.64.10.1",
			"home.mesh.example.test": "100.64.10.2",
			"youtube.com":             "1.2.3.4", // must be skipped because GeoProxy owns youtube.com
		},
	}

	exact, wild := compileCustomMappings(&cfg)
	if _, skipped := exact["youtube.com"]; skipped {
		t.Fatal("expected GeoProxy-owned youtube.com to be skipped from fast custom mappings")
	}

	snap := &PolicySnapshot{
		policyProxyFastMappings: true,
		exactMappings:           exact,
		wildcardMappings:        wild,
		negativeCacheTTL:        300,
	}

	reqExact := new(dns.Msg)
	reqExact.SetQuestion("home.mesh.example.test.", dns.TypeA)
	resp := snap.matchCustomMapping(reqExact, "home.mesh.example.test", dns.TypeA)
	if resp == nil || len(resp.Answer) != 1 {
		t.Fatalf("expected exact A answer for home.mesh.example.test, got %+v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "100.64.10.2" {
		t.Fatalf("expected 100.64.10.2, got %+v", resp.Answer[0])
	}

	reqWild := new(dns.Msg)
	reqWild.SetQuestion("app.mesh.example.test.", dns.TypeA)
	respWild := snap.matchCustomMapping(reqWild, "app.mesh.example.test", dns.TypeA)
	if respWild == nil || len(respWild.Answer) != 1 {
		t.Fatalf("expected wildcard A answer for app.mesh.example.test")
	}
	if a, ok := respWild.Answer[0].(*dns.A); !ok || a.A.String() != "100.64.10.1" {
		t.Fatalf("expected 100.64.10.1, got %+v", respWild.Answer[0])
	}

	reqAAAA := new(dns.Msg)
	reqAAAA.SetQuestion("app.mesh.example.test.", dns.TypeAAAA)
	respAAAA := snap.matchCustomMapping(reqAAAA, "app.mesh.example.test", dns.TypeAAAA)
	if respAAAA == nil || respAAAA.Rcode != dns.RcodeSuccess || len(respAAAA.Answer) != 0 || len(respAAAA.Ns) != 1 {
		t.Fatalf("expected NODATA + synthetic SOA for IPv4-only mapped AAAA query, got %+v", respAAAA)
	}
}
