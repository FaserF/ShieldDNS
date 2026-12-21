// Category: Configuration Tests
// Tests for loading configuration, blocklist downloading, parsing adblock/hosts
// formats, and handling config environments.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsLocalOrTailnetHost(t *testing.T) {
	configLock.Lock()
	origTrusted := config.TrustedHostDomains
	config.TrustedHostDomains = []string{".ts.net", "fabiseitz.de"}
	configLock.Unlock()
	defer func() {
		configLock.Lock()
		config.TrustedHostDomains = origTrusted
		configLock.Unlock()
	}()

	tests := []struct {
		host     string
		expected bool
	}{
		{"localhost", true},
		{"localhost:9443", true},
		{"127.0.0.1", true},
		{"127.0.0.1:8090", true},
		{"::1", true},
		{"shielddns.local", true},
		{"router.local", true},
		{"my-node.ts.net", true},
		{"ha.tailnet.fabiseitz.de", true},
		{"oracle-vm.tailnet.fabiseitz.de:9443", true},
		{"100.64.0.1:9443", true},
		{"100.64.0.2", true},
		{"100.127.255.254", true},
		{"192.168.1.100:443", true},
		{"10.0.0.5", true},
		{"172.16.0.1", true},
		{"google.com", false},
		{"attacker.com:9443", false},
		{"evil-fabiseitz.de", false},
		{"100.128.0.1", false},
	}

	for _, tt := range tests {
		got := isLocalOrTailnetHost(tt.host)
		if got != tt.expected {
			t.Errorf("isLocalOrTailnetHost(%q) = %v; want %v", tt.host, got, tt.expected)
		}
	}

	// Verify dynamic runtime configuration changes
	configLock.Lock()
	config.TrustedHostDomains = []string{"custom-company.net"}
	configLock.Unlock()

	if !isLocalOrTailnetHost("app.custom-company.net") {
		t.Errorf("expected app.custom-company.net to be allowed after adding to TrustedHostDomains")
	}
	if isLocalOrTailnetHost("ha.tailnet.fabiseitz.de") {
		t.Errorf("expected ha.tailnet.fabiseitz.de to be rejected after removing from TrustedHostDomains")
	}
}

func TestNormalizeDomain_RobustURLAndSlashHandling(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"www.communicationads.net/", "www.communicationads.net"},
		{"https://www.communicationads.net/deal/123", "www.communicationads.net"},
		{"http://mydealz.digidip.net/?clickref=abc", "mydealz.digidip.net"},
		{"mydealz.digidip.net:443", "mydealz.digidip.net"},
		{"*.digidip.net", "*.digidip.net"},
		{"SHOULD-LOWERCASE.COM", "should-lowercase.com"},
		{"/etc/passwd", ""},
		{"../../../etc/shadow", ""},
		{"invalid domain with spaces.com", ""},
	}

	for _, tt := range tests {
		got := NormalizeDomain(tt.input)
		if got != tt.expected {
			t.Errorf("NormalizeDomain(%q) = %q; want %q", tt.input, got, tt.expected)
		}
	}
}

func TestApplyCurrentRules_SubdomainAllowPruningWildcard(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "shielddns-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	oldCombined := CombinedHostsPath
	oldBlocklist := BlocklistPath
	oldAllowlist := AllowlistPath
	oldMappings := MappingsPath
	CombinedHostsPath = filepath.Join(tmpDir, "combined.hosts")
	BlocklistPath = filepath.Join(tmpDir, "blocklist.hosts")
	AllowlistPath = filepath.Join(tmpDir, "allowlist.hosts")
	MappingsPath = filepath.Join(tmpDir, "mappings.hosts")
	defer func() {
		CombinedHostsPath = oldCombined
		BlocklistPath = oldBlocklist
		AllowlistPath = oldAllowlist
		MappingsPath = oldMappings
	}()

	// Simulate blocklist with parent apex and wildcard
	attribution := map[string][]string{
		"digidip.net":        {"TestBlocklist"},
		"*.digidip.net":      {"TestBlocklist"},
		"static.digidip.net": {"TestBlocklist"},
		"other-bad.com":      {"TestBlocklist"},
	}
	allowAttr := make(map[string][]string)

	// User specifically allowlists subdomain "mydealz.digidip.net"
	allowSet := map[string]struct{}{
		"mydealz.digidip.net":   {},
		"*.mydealz.digidip.net": {},
	}

	applyCurrentRules(attribution, allowAttr, allowSet, nil, nil, nil, "0.0.0.0", false)

	// Parent wildcard must be removed to avoid masking allowlisted subdomain in CoreDNS
	if _, ok := attribution["*.digidip.net"]; ok {
		t.Errorf("Conflicting wildcard '*.digidip.net' was NOT pruned from attribution!")
	}

	// Apex domain and explicit subdomains must remain blocked
	if _, ok := attribution["digidip.net"]; !ok {
		t.Errorf("Apex domain 'digidip.net' was unexpectedly removed from attribution")
	}
	if _, ok := attribution["static.digidip.net"]; !ok {
		t.Errorf("Explicit subdomain 'static.digidip.net' was unexpectedly removed from attribution")
	}

	// Read generated hosts file
	contentBytes, err := os.ReadFile(CombinedHostsPath)
	if err != nil {
		t.Fatalf("failed to read generated hosts file: %v", err)
	}
	content := string(contentBytes)

	if strings.Contains(content, "*.digidip.net") {
		t.Errorf("Generated hosts file contains '*.digidip.net' which blocks allowlisted subdomain")
	}
	if strings.Contains(content, "mydealz.digidip.net") {
		t.Errorf("Generated hosts file unexpectedly blocked 'mydealz.digidip.net'")
	}
	if !strings.Contains(content, "0.0.0.0 digidip.net") {
		t.Errorf("Generated hosts file missing '0.0.0.0 digidip.net'")
	}
}

func TestApplyCurrentRules_ImportantRulePrecedence(t *testing.T) {
	origCombined := CombinedHostsPath
	origBlocklist := BlocklistPath
	tmpDir := t.TempDir()
	CombinedHostsPath = filepath.Join(tmpDir, "shielddns.hosts")
	BlocklistPath = filepath.Join(tmpDir, "blocklist.hosts")
	defer func() {
		CombinedHostsPath = origCombined
		BlocklistPath = origBlocklist
	}()

	attribution := map[string][]string{
		"c.amazon-adsystem.com":   {"Official"},
		"*.c.amazon-adsystem.com": {"Official"},
		"normal-ad.com":           {"NormalList"},
	}
	allowAttr := map[string][]string{
		"c.amazon-adsystem.com": {"ThirdPartyWhitelist"},
		"normal-ad.com":         {"ThirdPartyWhitelist"},
	}
	allowSet := map[string]struct{}{
		"c.amazon-adsystem.com": {},
		"normal-ad.com":         {},
	}
	importantSet := map[string]struct{}{
		"c.amazon-adsystem.com":   {},
		"*.c.amazon-adsystem.com": {},
	}
	customAllowedSet := make(map[string]struct{})

	applyCurrentRules(attribution, allowAttr, allowSet, importantSet, customAllowedSet, nil, "0.0.0.0", false)

	// normal-ad.com should be unblocked by allowSet
	if _, ok := attribution["normal-ad.com"]; ok {
		t.Errorf("Expected normal-ad.com to be allowlisted, but remained blocked")
	}

	// c.amazon-adsystem.com is marked $important and should REMAIN BLOCKED despite being in allowSet
	if _, ok := attribution["c.amazon-adsystem.com"]; !ok {
		t.Errorf("c.amazon-adsystem.com should have remained blocked due to $important flag!")
	}
}

func TestAntiAdblockListParsing(t *testing.T) {
	prevDataDir := DataDir
	DataDir = filepath.Join("..", "official")
	defer func() { DataDir = prevDataDir }()

	list := List{
		Name: "Anti-Adblock & Nag Banner Blocklist",
		URL:  "file://" + filepath.Join(DataDir, "blocklists", "anti-adblock.txt"),
	}
	blockMap := make(map[string][]string)
	importantMap := make(map[string]struct{})

	processList(&list, blockMap, nil, nil, importantMap)

	if list.Entries == 0 {
		t.Fatalf("Expected anti-adblock.txt to yield parsed entries, got 0")
	}
	for _, domain := range []string{"btloader.com", "getadmiral.com", "fundingchoicesmessages.google.com"} {
		if _, ok := blockMap[domain]; !ok {
			t.Errorf("Expected %s to be in blockMap", domain)
		}
		if _, ok := importantMap[domain]; !ok {
			t.Errorf("Expected %s to be marked $important", domain)
		}
	}
}
