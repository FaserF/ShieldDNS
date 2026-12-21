package main

import "testing"

func TestResolveOfficialListRelPath(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/allowlists/default.txt", "allowlists/default.txt"},
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/blocklists/default.txt", "blocklists/default.txt"},
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/blocklists/anti-adblock.txt", "blocklists/anti-adblock.txt"},
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/blocklists/search-ads-hybrid.txt", "blocklists/search-ads-hybrid.txt"},
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/../secret.txt", ""},
		{"https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/unknown/list.txt", ""},
		{"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := resolveOfficialListRelPath(tc.url); got != tc.want {
			t.Errorf("resolveOfficialListRelPath(%q) = %q; want %q", tc.url, got, tc.want)
		}
	}
}
