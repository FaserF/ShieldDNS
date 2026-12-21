package main

import (
	"fmt"

	"strings"

	"time"
)

var mcpSystemToolsExtra = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "update_configuration",
			Description: "Update core DNS settings such as upstreams, DoT, serve stale, rate limits, latency intervals, or admin domain.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"upstreams":                map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Standard upstream DNS IPs"},
					"upstream_dot":             map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "DoT upstream server hostnames"},
					"prefer_encrypted":         map[string]interface{}{"type": "boolean", "description": "Prefer encrypted DoT upstreams"},
					"use_fastest_upstream":     map[string]interface{}{"type": "boolean", "description": "Smart upstream selection based on latency"},
					"smart_selection_policy":   map[string]interface{}{"type": "string", "enum": []string{"fastest", "random", "broadcast"}, "description": "Smart upstream policy"},
					"serve_stale":              map[string]interface{}{"type": "boolean", "description": "Serve expired cache entries when upstreams are slow"},
					"dnssec_enabled":           map[string]interface{}{"type": "boolean", "description": "DNSSEC validation"},
					"verify_upstream_tls":      map[string]interface{}{"type": "boolean", "description": "Strict TLS cert verification for upstreams"},
					"routing_rules":            map[string]interface{}{"type": "array", "description": "Routing rules configuration"},
					"local_ptr_upstreams":      map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Local PTR / reverse-DNS upstream servers for LAN IP resolution"},
					"wireguard_gateway":        map[string]interface{}{"type": "string", "description": "Default WireGuard DNS gateway IP"},
					"youtube_adblock_enabled":  map[string]interface{}{"type": "boolean", "description": "Enable NextDNS-style YouTube Ad-Free Geo-Routing (Smart TV & Apps) via Albania/VPN SNI Proxy"},
					"twitch_adblock_enabled":   map[string]interface{}{"type": "boolean", "description": "Enable Twitch Ad-Free HLS/GraphQL Geo-Routing via Albania/VPN SNI Proxy"},
					"reddit_adblock_enabled":   map[string]interface{}{"type": "boolean", "description": "Enable Reddit Promoted Feed Ad-Free Geo-Routing via Albania/VPN SNI Proxy"},
					"spotify_adblock_enabled":  map[string]interface{}{"type": "boolean", "description": "Enable Spotify & SoundCloud Audio Ad-Free Geo-Routing via Albania/VPN SNI Proxy"},
					"social_adblock_enabled":   map[string]interface{}{"type": "boolean", "description": "Enable TikTok, Instagram & X Sponsored Feed Ad-Free Geo-Routing via Albania/VPN SNI Proxy"},
					"smarttv_adblock_enabled":  map[string]interface{}{"type": "boolean", "description": "Enable LG webOS, Samsung Tizen & Fire TV Home Screen Ad-Free Geo-Routing"},
					"vpn_provider":             map[string]interface{}{"type": "string", "description": "VPN / Geo-Routing provider (e.g. 'gluetun', 'privado', 'mullvad', 'nordvpn', 'protonvpn', 'custom_proxy')"},
					"vpn_default_country":      map[string]interface{}{"type": "string", "description": "Default target country code for VPN / Geo-Proxy routing (e.g. 'AL' for Albania)"},
					"vpn_proxy_url":            map[string]interface{}{"type": "string", "description": "Outbound HTTP CONNECT or SOCKS5 proxy URL for Geo-Proxy routing (e.g. 'http://127.0.0.1:8888')"},
					"vpn_dns_upstream":         map[string]interface{}{"type": "string", "description": "Optional DNS upstream inside VPN tunnel (e.g. '127.0.0.1:8053')"},
					"geo_proxy_ip":             map[string]interface{}{"type": "string", "description": "Public/LAN IPv4 returned by DNS for geo-routed domains (defaults to block_page_ip)"},
					"admin_domain":             map[string]interface{}{"type": "string", "description": "Admin UI domain name"},
					"block_page_ip":            map[string]interface{}{"type": "string", "description": "Default IPv4 block page IP"},
					"doh_rate_limit":           map[string]interface{}{"type": "integer", "description": "Max DoH queries per second per client"},
					"retention_days":           map[string]interface{}{"type": "integer", "description": "Query retention in days (1-365)"},
					"doh3_enabled":             map[string]interface{}{"type": "boolean", "description": "Enable DNS-over-HTTP/3 (QUIC) support"},
					"rate_limit_rate":          map[string]interface{}{"type": "integer", "description": "CoreDNS queries/sec limit per client IP (0 = disabled)"},
					"rate_limit_burst":         map[string]interface{}{"type": "integer", "description": "CoreDNS flood burst capacity"},
					"ech_optimization_enabled": map[string]interface{}{"type": "boolean", "description": "Enable HTTPS/SVCB DNS record processing for ECH"},
					"abuse_detection_enabled":  map[string]interface{}{"type": "boolean", "description": "Enable automated abuse and DGA detection"},
					"dns_rebinding_protection": map[string]interface{}{"type": "boolean", "description": "Block DNS responses resolving to RFC1918/private IP ranges"},
					"anonymize_client_ips":     map[string]interface{}{"type": "boolean", "description": "Mask the last octet of client IP addresses in query logs"},
					"debug_mode":               map[string]interface{}{"type": "boolean", "description": "Enable detailed debug logs"},
					"webhook_enabled":          map[string]interface{}{"type": "boolean", "description": "Enable push notifications on threat spikes (client blocks, DNS rebinding, upstream failover)"},
					"webhook_url":              map[string]interface{}{"type": "string", "description": "Webhook endpoint URL (e.g. http://100.64.0.1:8090/api/webhook/shielddns)"},
					"webhook_token":            map[string]interface{}{"type": "string", "description": "Optional Bearer auth token for security webhooks"},
				},
			},
		},
		requiredPerm: "write:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.Lock()

			if ups, ok := args["upstreams"].([]interface{}); ok {
				cleanUps := make([]string, 0)
				for _, u := range ups {
					if s, ok := u.(string); ok && isValidUpstream(strings.TrimSpace(s)) {
						cleanUps = append(cleanUps, strings.TrimSpace(s))
					}
				}
				config.Upstreams = cleanUps
			}
			if dots, ok := args["upstream_dot"].([]interface{}); ok {
				cleanDots := make([]string, 0)
				for _, d := range dots {
					if s, ok := d.(string); ok && isValidUpstream(strings.TrimSpace(s)) {
						cleanDots = append(cleanDots, strings.TrimSpace(s))
					}
				}
				config.UpstreamDoT = cleanDots
			}
			if ptrs, ok := args["local_ptr_upstreams"].([]interface{}); ok {
				cleanPTRs := make([]string, 0)
				for _, p := range ptrs {
					if s, ok := p.(string); ok && isValidUpstream(strings.TrimSpace(s)) {
						cleanPTRs = append(cleanPTRs, strings.TrimSpace(s))
					}
				}
				config.LocalPTRUpstreams = cleanPTRs
			}
			if v, ok := args["prefer_encrypted"].(bool); ok {
				config.PreferEncrypted = v
			}
			if v, ok := args["use_fastest_upstream"].(bool); ok {
				config.UseFastestUpstream = v
			}
			if v, ok := args["smart_selection_policy"].(string); ok && (v == "fastest" || v == "random" || v == "broadcast") {
				config.SmartSelectionPolicy = v
			}
			if v, ok := args["serve_stale"].(bool); ok {
				config.ServeStale = v
			}
			if v, ok := args["dnssec_enabled"].(bool); ok {
				config.DNSSECEnabled = v
			}
			if v, ok := args["verify_upstream_tls"].(bool); ok {
				config.VerifyUpstreamTLS = v
			}
			if v, ok := args["admin_domain"].(string); ok && v != "" {
				config.AdminDomain = v
			}
			if v, ok := args["block_page_ip"].(string); ok && v != "" {
				config.BlockPageIP = v
			}
			if v, ok := args["doh_rate_limit"].(float64); ok && v > 0 {
				config.DoHRateLimit = int(v)
			}
			if v, ok := args["retention_days"].(float64); ok && v > 0 {
				config.RetentionDays = int(v)
			}
			if v, ok := args["abuse_detection_enabled"].(bool); ok {
				config.AbuseDetectionEnabled = v
			}
			if v, ok := args["dns_rebinding_protection"].(bool); ok {
				config.DNSRebindingProtection = v
			}
			if v, ok := args["anonymize_client_ips"].(bool); ok {
				config.AnonymizeClientIPs = v
			}
			if v, ok := args["doh3_enabled"].(bool); ok {
				config.DoH3Enabled = v
			}
			if v, ok := args["rate_limit_rate"].(float64); ok && v >= 0 {
				config.RateLimitRate = int(v)
			}
			if v, ok := args["rate_limit_burst"].(float64); ok && v > 0 {
				config.RateLimitBurst = int(v)
			}
			if v, ok := args["ech_optimization_enabled"].(bool); ok {
				config.ECHOptimizationEnabled = v
			}
			if v, ok := args["debug_mode"].(bool); ok {
				config.DebugMode = v
			}
			if v, ok := args["webhook_enabled"].(bool); ok {
				config.WebhookEnabled = v
			}
			if v, ok := args["webhook_url"].(string); ok {
				config.WebhookURL = strings.TrimSpace(v)
				if config.WebhookURL != "" {
					config.WebhookEnabled = true
				}
			}
			if v, ok := args["webhook_token"].(string); ok {
				config.WebhookToken = strings.TrimSpace(v)
			}
			if v, ok := args["youtube_adblock_enabled"].(bool); ok {
				config.YouTubeAdblockEnabled = v
			}
			if v, ok := args["twitch_adblock_enabled"].(bool); ok {
				config.TwitchAdblockEnabled = v
			}
			if v, ok := args["reddit_adblock_enabled"].(bool); ok {
				config.RedditAdblockEnabled = v
			}
			if v, ok := args["spotify_adblock_enabled"].(bool); ok {
				config.SpotifyAdblockEnabled = v
			}
			if v, ok := args["social_adblock_enabled"].(bool); ok {
				config.SocialAdblockEnabled = v
			}
			if v, ok := args["smarttv_adblock_enabled"].(bool); ok {
				config.SmartTVAdblockEnabled = v
			}
			if v, ok := args["vpn_provider"].(string); ok {
				config.VPNProvider = strings.TrimSpace(v)
			}
			if v, ok := args["vpn_default_country"].(string); ok && strings.TrimSpace(v) != "" {
				config.VPNDefaultCountry = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := args["vpn_proxy_url"].(string); ok {
				config.VPNProxyURL = strings.TrimSpace(v)
			}
			if v, ok := args["vpn_dns_upstream"].(string); ok {
				config.VPNDNSUpstream = strings.TrimSpace(v)
			}
			if v, ok := args["geo_proxy_ip"].(string); ok {
				config.GeoProxyIP = strings.TrimSpace(v)
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			sanitized := config.SanitizedCopy()
			configLock.Unlock()

			updateCorefile()
			restartCoreDNS()

			return map[string]interface{}{
				"success": true,
				"message": "Configuration updated and CoreDNS reloaded",
				"config":  sanitized,
			}, nil
		},
	},

	// 5. Presets, Catalog & Allowlist Management
	{
		tool: mcpTool{
			Name:        "get_catalog_presets",
			Description: "Get the curated catalog of recommended blocklist and allowlist presets with category filters.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			return map[string]interface{}{
				"blocklist_presets": DefaultPresets,
				"allowlist_presets": DefaultAllowlists,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "apply_recommended_presets",
			Description: "Automatically subscribe to and enable all recommended security, malware, and tracking blocklists.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.Lock()
			added := 0
			for _, rec := range DefaultPresets {
				if !rec.IsRecommended {
					continue
				}
				exists := false
				for _, cur := range config.Lists {
					if cur.URL == rec.URL {
						exists = true
						break
					}
				}
				if !exists {
					config.Lists = append(config.Lists, List{
						Name:      rec.Name,
						URL:       rec.URL,
						Enabled:   true,
						Category:  rec.Category,
						UpdatedAt: time.Now(),
					})
					added++
				}
			}
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			go updateBlocklist(nil, false)
			return map[string]interface{}{
				"success":     true,
				"added_lists": added,
				"message":     fmt.Sprintf("Applied %d recommended presets and triggered download", added),
			}, nil
		},
	},
}
