package main

import "testing"

func TestMergeTopologyEntitiesPriority(t *testing.T) {
	merged := MergeTopologyEntities([]UnifiedDeviceInput{
		{IP: "192.168.178.22", Name: "android-dhcp-22", Source: "fritzbox", Priority: 2},
		{IP: "192.168.178.22", MAC: "aa:bb:cc:11:22:22", Name: "Pixel-DHCP", Source: "openwrt", Priority: 3, Connection: "Wi-Fi 6"},
		{IP: "192.168.178.22", Name: "Pixel-9-Pro", Source: "shielddns", Priority: 5, Queries: 1200, BlockedPct: 31.5},
	})

	if len(merged) != 1 {
		t.Fatalf("expected 1 merged node, got %d", len(merged))
	}
	n := merged[0]
	if n.Label != "Pixel-9-Pro" {
		t.Fatalf("expected priority-5 alias Pixel-9-Pro, got %q", n.Label)
	}
	if n.MAC != "AA:BB:CC:11:22:22" {
		t.Fatalf("expected uppercase MAC, got %q", n.MAC)
	}
	if n.Connection != "Wi-Fi 6" {
		t.Fatalf("expected connection enrichment, got %q", n.Connection)
	}
	if n.Source != "merged" {
		t.Fatalf("expected merged source, got %q", n.Source)
	}
}
