package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"

	"regexp"
	"strconv"
	"strings"
	"sync"
)

var geoCache sync.Map // Cache for GeoIP results (IP -> IPInfo snippet)

var geoInFlight sync.Map // Track active lookups to prevent duplicates

// domainRegex allows standard domains, wildcards (*.domain.com), underscores, and single-label local hostnames.
var domainRegex = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9_]([a-zA-Z0-9-_]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_]([a-zA-Z0-9-_]{0,61}[a-zA-Z0-9_])?$`)

// isValidDomain checks if a string is a valid domain name or IP address.
func isValidDomain(s string) bool {
	if s == "" {
		return false
	}
	// Allow valid IP addresses
	if net.ParseIP(s) != nil {
		return true
	}
	// Check against domain regex
	if len(s) > 253 {
		return false
	}
	// Strict check: no spaces, no newlines, no brackets
	if strings.ContainsAny(s, " \n\r\t{}()<>\\\"'`|") {
		return false
	}

	// Fast path for common domains
	if domainRegex.MatchString(s) {
		return true
	}

	return false
}

// sendJSONError sends a machine-readable error response.
func sendJSONError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// writeJSON serializes data as JSON with the given HTTP status code.
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// isValidUpstream checks if a string is a valid DNS upstream (IP or Hostname).
func isValidUpstream(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	// Strip protocol if present for validation
	clean := s
	if idx := strings.Index(s, "://"); idx != -1 {
		clean = s[idx+3:]
	}

	host := clean
	if strings.Contains(clean, ":") {
		h, port, err := net.SplitHostPort(clean)
		if err != nil {
			return false // Malformed addr:port
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
		host = h
	}

	return isValidDomain(host)
}

// escapeXML prepares a string for safe insertion into an XML attribute or element.
func escapeXML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	s = strings.ReplaceAll(s, "'", "&apos;")
	return s
}

// NormalizeDomain strips protocols, paths, fragments, and trailing dots to return a clean domain in lowercase.
func NormalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}

	// Security: Reject protocol-relative notations (//, /\), path traversal attacks, or relative path notations
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") || (len(s) > 1 && s[0] == '/' && (s[1] == '/' || s[1] == '\\')) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") || strings.Contains(s, "..") {
		return ""
	}

	// Strip protocols (e.g. https://, http://, ftp://)
	if protocolIdx := strings.Index(s, "://"); protocolIdx != -1 {
		s = s[protocolIdx+3:]
	}

	// Strip paths, query strings, and fragments
	if idx := strings.IndexAny(s, "/?#\\"); idx != -1 {
		s = s[:idx]
	}

	// Strip port if present (e.g. domain.com:443 or domain.com:80)
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}

	// Strip trailing dot
	s = strings.TrimSuffix(s, ".")

	// Final safety: Detect any characters that don't belong in a domain.
	// If any invalid character is found, the entire domain is rejected.
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '*') {
			return "" // Reject invalid domains completely
		}
	}
	return s
}

// IsPrivateOrTailnetIP checks if an IP belongs to private RFC1918 networks, link-local, or Tailscale CGNAT.
func IsPrivateOrTailnetIP(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return true
	}
	// Tailscale Carrier Grade NAT range: 100.64.0.0/10 and IPv6 fd7a:115c:a1e0::/48
	_, tailnetSubnet, _ := net.ParseCIDR("100.64.0.0/10")
	if tailnetSubnet != nil && tailnetSubnet.Contains(parsed) {
		return true
	}
	_, tailnetIPv6Subnet, _ := net.ParseCIDR("fd7a:115c:a1e0::/48")
	if tailnetIPv6Subnet != nil && tailnetIPv6Subnet.Contains(parsed) {
		return true
	}
	return false
}

// IsCriticalIP checks if an IP belongs to core infrastructure or explicitly whitelisted subnets that should never be blocked.
func IsCriticalIP(ip string, blockPageIP string, whitelist []string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" || ip == "DoH Proxy" || ip == "127.0.0.1" || ip == "::1" || ip == "localhost" {
		return true
	}

	if ip == blockPageIP {
		return true
	}

	// Always protect well-known public upstream resolvers and local interfaces
	switch ip {
	case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "45.90.28.0", "45.90.30.0", "86.54.11.100":
		return true
	}

	parsed := net.ParseIP(ip)
	if parsed != nil && parsed.IsLoopback() {
		return true
	}

	for _, w := range whitelist {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		if w == ip {
			return true
		}
		if strings.Contains(w, "/") {
			_, ipNet, err := net.ParseCIDR(w)
			if err == nil && parsed != nil && ipNet.Contains(parsed) {
				return true
			}
		}
	}

	return false
}

// extractIPFromLog attempts to parse an IP address from common Go HTTP server error messages.
func extractIPFromLog(msg string) string {
	// Look for "from <ip>:<port>" or "from client <ip>:<port>"
	// Examples:
	// "http: TLS handshake error from 1.2.3.4:123"
	// "http2: server: error reading preface from client 1.2.3.4:123"

	idx := strings.Index(msg, "from ")
	if idx == -1 {
		return ""
	}

	part := msg[idx+5:]
	if strings.HasPrefix(part, "client ") {
		part = part[7:]
	}

	// Find the last colon (it separates IP and Port)
	lastColon := strings.LastIndex(part, ":")
	if lastColon == -1 {
		return ""
	}

	// The IP is between the start and the last colon
	ip := part[:lastColon]

	// Basic validation
	if net.ParseIP(ip) != nil {
		return ip
	}

	return ""
}

func CalculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]float64)
	for _, r := range s {
		counts[r]++
	}
	var entropy float64
	total := float64(len(s))
	for _, count := range counts {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func extractQuotes(s string) []string {
	var quotes []string
	start := -1
	for i, char := range s {
		if char == '"' {
			if start == -1 {
				start = i
			} else {
				quotes = append(quotes, s[start+1:i])
				start = -1
			}
		}
	}
	return quotes
}

// AnonymizeIP masks client IP addresses for privacy compliance (GDPR/DSGVO).
// IPv4: masks the last octet (/24 subnet masking).
// IPv6: masks the lower 64 bits (/64 subnet masking).
func AnonymizeIP(ipStr string) string {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" || ipStr == "DoH Proxy" || ipStr == "localhost" {
		return ipStr
	}

	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return ipStr
	}

	if ipv4 := parsed.To4(); ipv4 != nil {
		// IPv4: Zero the last octet (e.g., 192.168.1.42 -> 192.168.1.0)
		return fmt.Sprintf("%d.%d.%d.0", ipv4[0], ipv4[1], ipv4[2])
	}

	// IPv6: Retain first 64 bits (4 groups of 16-bit hextets), zero out the host identifier
	ipv6 := parsed.To16()
	if ipv6 != nil {
		mask := net.CIDRMask(64, 128)
		masked := ipv6.Mask(mask)
		return masked.String()
	}

	return ipStr
}
