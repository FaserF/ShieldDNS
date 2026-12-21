package main

import "strings"

func domainMatchesRule(domain, rule string) bool {
	d := NormalizeDomain(domain)
	r := strings.ToLower(strings.TrimSpace(rule))
	r = strings.TrimPrefix(r, "*.")
	r = NormalizeDomain(r)
	if d == "" || r == "" {
		return false
	}
	return d == r || strings.HasSuffix(d, "."+r)
}

func lookupCustomMapping(domain string, mappings map[string]string) (ip, pattern string, ok bool) {
	if len(mappings) == 0 {
		return "", "", false
	}
	if v, found := mappings[domain]; found {
		return v, domain, true
	}
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts); i++ {
		wc := "*." + strings.Join(parts[i:], ".")
		if v, found := mappings[wc]; found {
			return v, wc, true
		}
	}
	return "", "", false
}

func lookupBlockAttribution(domain string) ([]string, bool) {
	lists, _, isImp := EngineGetBlockAttribution(domain)
	return lists, isImp
}

func lookupWildcardMap(domain string, m map[string]string) (string, bool) {
	parts := strings.Split(domain, ".")
	for i := 0; i < len(parts); i++ {
		wc := "*." + strings.Join(parts[i:], ".")
		if v, ok := m[wc]; ok {
			return v, true
		}
	}
	return "", false
}

func appendUniqueString(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func blockActionForIP(blockIP string) string {
	ip := strings.TrimSpace(blockIP)
	if ip == "" || ip == "0.0.0.0" || ip == "::" {
		return "NULL_IP"
	}
	return "CUSTOM_IP"
}
