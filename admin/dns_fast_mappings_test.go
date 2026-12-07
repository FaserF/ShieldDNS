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
		GeoProxyIP: "94.31.75.52",
		RoutingRules: []RoutingRule{
			{ID: "yt", Enabled: true, Match: "youtube.com", Target: "geoproxy"},
		},
		CustomMappings: map[string]string{
			"*.tailnet.fabiseitz.de":  "100.64.0.1",
			"ha.tailnet.fabiseitz.de": "100.64.0.2",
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
	reqExact.SetQuestion("ha.tailnet.fabiseitz.de.", dns.TypeA)
	resp := snap.matchCustomMapping(reqExact, "ha.tailnet.fabiseitz.de", dns.TypeA)
	if resp == nil || len(resp.Answer) != 1 {
		t.Fatalf("expected exact A answer for ha.tailnet.fabiseitz.de, got %+v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "100.64.0.2" {
		t.Fatalf("expected 100.64.0.2, got %+v", resp.Answer[0])
	}

	reqWild := new(dns.Msg)
	reqWild.SetQuestion("hermes.tailnet.fabiseitz.de.", dns.TypeA)
	respWild := snap.matchCustomMapping(reqWild, "hermes.tailnet.fabiseitz.de", dns.TypeA)
	if respWild == nil || len(respWild.Answer) != 1 {
		t.Fatalf("expected wildcard A answer for hermes.tailnet.fabiseitz.de")
	}
	if a, ok := respWild.Answer[0].(*dns.A); !ok || a.A.String() != "100.64.0.1" {
		t.Fatalf("expected 100.64.0.1, got %+v", respWild.Answer[0])
	}

	reqAAAA := new(dns.Msg)
	reqAAAA.SetQuestion("hermes.tailnet.fabiseitz.de.", dns.TypeAAAA)
	respAAAA := snap.matchCustomMapping(reqAAAA, "hermes.tailnet.fabiseitz.de", dns.TypeAAAA)
	if respAAAA == nil || respAAAA.Rcode != dns.RcodeSuccess || len(respAAAA.Answer) != 0 || len(respAAAA.Ns) != 1 {
		t.Fatalf("expected NODATA + synthetic SOA for IPv4-only mapped AAAA query, got %+v", respAAAA)
	}
}
