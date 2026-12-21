package main

import "strings"

// dgaAutoBlockMinConfidence enforces a stricter confidence floor for autonomous
// DGA blocking even when the global AI threshold is lower.
const dgaAutoBlockMinConfidence = 0.92

var nonDGASubstringGuards = []string{
	".sky.as.",
	".apps_prime.video",
	".apps_de.sky.",
}

var nonDGASuffixGuards = []string{
	// Broadcast / SmartTV / ISP apps
	".lp.xcal.tv",
	".sky.zdf",
	// Major CDN / Cloud / Media
	".a2z.com",
	".cloudfront.net",
	".akamaized.net",
	".fastly.net",
	".edgesuite.net",
	".akadns.net",
	".googleapis.com",
	// Reverse-tunnel / DDNS / Tailnet
	".loclx.io",
	".trycloudflare.com",
	".ngrok-free.app",
	".ngrok.io",
	".duckdns.org",
	".localto.net",
	".ts.net",
}

// isGuardedNonDGADomain returns true for known legitimate broadcast, SmartTV,
// CDN, cloud, media, reverse-tunnel, and tailnet domain patterns.
func isGuardedNonDGADomain(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for _, sub := range nonDGASubstringGuards {
		if strings.Contains(d, sub) {
			return true
		}
	}
	for _, sfx := range nonDGASuffixGuards {
		if strings.HasSuffix(d, sfx) || d == strings.TrimPrefix(sfx, ".") {
			return true
		}
	}
	return false
}

// isLikelyFalsePositiveDGALabel filters out legitimate multi-word hyphenated service
// labels (e.g. cloud endpoints, telemetry relays) and long hex device/session hashes
// that naturally have high Shannon entropy without being DGA malware domains.
func isLikelyFalsePositiveDGALabel(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	if l == "" {
		return true
	}
	if strings.Count(l, "-") >= 2 {
		return true
	}
	if len(l) >= 32 {
		allHex := true
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	return false
}

// isLikelyFalsePositiveDGA guards against autonomous AI false-positives on known
// broadcast/SmartTV/CDN/cloud/tunnel domains and pronounceable labels.
func isLikelyFalsePositiveDGA(domain string, confidence float64) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return false
	}
	if isGuardedNonDGADomain(d) && confidence < 0.99 {
		return true
	}
	label := parts[0]
	if isLikelyFalsePositiveDGALabel(label) && confidence < 0.97 {
		return true
	}
	vowels := 0
	digits := 0
	for _, r := range label {
		switch r {
		case 'a', 'e', 'i', 'o', 'u', 'y':
			vowels++
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			digits++
		}
	}
	// Pronounceable, digit-free, reasonably short labels are rarely true DGA
	return digits == 0 && len(label) <= 18 && vowels >= 2 && confidence < dgaAutoBlockMinConfidence
}
