package main

import (
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
)

var mcpSystemTools = []mcpToolDefinition{
	// 3. Geo-Blocking & Threat Intelligence
	{
		tool: mcpTool{
			Name:        "get_geo_block_status",
			Description: "Get currently blocked countries and detected server country.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			blocked := config.BlockedCountries
			serverCountry := config.ServerCountry
			maliciousEnabled := config.MaliciousIPBlockingEnabled
			maliciousInterval := config.MaliciousIPInterval
			configLock.RUnlock()

			return map[string]interface{}{
				"blocked_countries":          blocked,
				"server_country":             serverCountry,
				"detected_server_country":    detectedServerCountry,
				"malicious_blocking_enabled": maliciousEnabled,
				"malicious_update_interval":  maliciousInterval,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_blocked_countries",
			Description: "Set the list of ISO two-letter country codes blocked from resolving through ShieldDNS.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"countries": map[string]interface{}{
						"type":        "array",
						"items":       map[string]interface{}{"type": "string"},
						"description": "List of 2-letter ISO country codes (e.g. ['CN', 'RU', 'KP', 'IR'])",
					},
				},
				"required": []string{"countries"},
			},
		},
		requiredPerm: "write:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			rawCountries, ok := args["countries"].([]interface{})
			if !ok {
				return nil, fmt.Errorf("countries array is required")
			}
			cleanCountries := make([]string, 0, len(rawCountries))
			for _, c := range rawCountries {
				if s, ok := c.(string); ok {
					s = strings.ToUpper(strings.TrimSpace(s))
					if len(s) == 2 {
						// Ensure server country is not blocked
						if detectedServerCountry != "" && strings.EqualFold(s, detectedServerCountry) {
							return nil, fmt.Errorf("cannot block the country where ShieldDNS server is located (%s)", s)
						}
						cleanCountries = append(cleanCountries, s)
					}
				}
			}

			configLock.Lock()
			config.BlockedCountries = cleanCountries
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success":           true,
				"blocked_countries": cleanCountries,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "toggle_malicious_ip_blocking",
			Description: "Configure automated malicious IP threat feed blocking (blocklist.de).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"enabled":  map[string]interface{}{"type": "boolean", "description": "Enable or disable malicious IP blocking"},
					"interval": map[string]interface{}{"type": "integer", "description": "Update interval in hours (1-168)"},
				},
				"required": []string{"enabled"},
			},
		},
		requiredPerm: "write:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			enabled, ok := args["enabled"].(bool)
			if !ok {
				return nil, fmt.Errorf("enabled boolean is required")
			}
			interval := 8
			if iv, ok := args["interval"].(float64); ok && iv >= 1 && iv <= 168 {
				interval = int(iv)
			}

			configLock.Lock()
			config.MaliciousIPBlockingEnabled = enabled
			config.MaliciousIPInterval = interval
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			restartMaliciousUpdater()
			if enabled {
				go syncMaliciousIPs(true)
			}

			return map[string]interface{}{
				"success":        true,
				"enabled":        enabled,
				"interval_hours": interval,
			}, nil
		},
	},

	// 4. System, Diagnostics & Maintenance
	{
		tool: mcpTool{
			Name:        "get_system_diagnostics",
			Description: "Get complete system health, upstream server RTT latencies, CoreDNS status, memory, CPU, and database size.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:diagnostics",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			sysStats := getSystemStats()

			latencyLock.RLock()
			lats := make(map[string]string)
			for k, v := range latencyMap {
				lats[k] = v.String()
			}
			latencyLock.RUnlock()

			healthLock.RLock()
			hUp := make([]string, len(healthyUpstreams))
			copy(hUp, healthyUpstreams)
			hDoT := make([]string, len(healthyDoT))
			copy(hDoT, healthyDoT)
			healthLock.RUnlock()

			configLock.RLock()
			allUpstreams := config.Upstreams
			allDoT := config.UpstreamDoT
			configLock.RUnlock()

			return map[string]interface{}{
				"system":            sysStats,
				"latencies":         lats,
				"healthy_upstreams": hUp,
				"healthy_dot":       hDoT,
				"all_upstreams":     allUpstreams,
				"all_dot":           allDoT,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "recheck_upstreams",
			Description: "Trigger an immediate live latency and reachability test for all configured upstream DNS servers.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "write:maintenance",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			started := make(chan bool, 1)
			go func() {
				started <- checkAll()
			}()
			wasStarted := <-started
			msg := "Upstream health recheck initiated in background"
			if !wasStarted {
				msg = "Upstream health check already running; coalesced request"
			}
			return map[string]interface{}{
				"success": true,
				"started": wasStarted,
				"message": msg,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "get_system_logs",
			Description: "Retrieve recent daemon and CoreDNS system log entries with optional log level or keyword filtering.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"lines":  map[string]interface{}{"type": "integer", "description": "Number of recent log lines to retrieve (default 50, max 500)"},
					"level":  map[string]interface{}{"type": "string", "enum": []string{"all", "error", "warn", "info", "debug"}, "description": "Filter by log level (error, warn, info, debug)"},
					"filter": map[string]interface{}{"type": "string", "description": "Keyword or substring filter (case-insensitive)"},
				},
			},
		},
		requiredPerm: "read:system",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			lines := 50
			if l, ok := args["lines"].(float64); ok && l > 0 {
				lines = int(l)
				if lines > 500 {
					lines = 500
				}
			}
			levelFilter, _ := args["level"].(string)
			keywordFilter, _ := args["filter"].(string)
			levelFilter = strings.ToLower(strings.TrimSpace(levelFilter))
			keywordFilter = strings.ToLower(strings.TrimSpace(keywordFilter))

			systemLogLock.RLock()
			logsCopy := make([]string, len(systemLogBuffer))
			copy(logsCopy, systemLogBuffer)
			systemLogLock.RUnlock()

			filtered := make([]string, 0, len(logsCopy))
			for _, line := range logsCopy {
				lower := strings.ToLower(line)
				if levelFilter != "" && levelFilter != "all" {
					matchLevel := false
					switch levelFilter {
					case "error":
						matchLevel = strings.Contains(lower, "[error]") || strings.Contains(lower, "level=error") || strings.Contains(lower, "fatal")
					case "warn":
						matchLevel = strings.Contains(lower, "[warn") || strings.Contains(lower, "level=warn")
					case "info":
						matchLevel = strings.Contains(lower, "[info]") || strings.Contains(lower, "level=info")
					case "debug":
						matchLevel = strings.Contains(lower, "[debug]") || strings.Contains(lower, "level=debug")
					}
					if !matchLevel {
						continue
					}
				}
				if keywordFilter != "" && !strings.Contains(lower, keywordFilter) {
					continue
				}
				filtered = append(filtered, line)
			}

			start := 0
			if len(filtered) > lines {
				start = len(filtered) - lines
			}
			result := filtered[start:]

			return map[string]interface{}{"total_buffered": len(logsCopy), "matched_lines": len(filtered), "returned_lines": len(result), "logs": result}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "trigger_system_refresh",
			Description: "Trigger a full system refresh: re-downloads all active blocklists, regenerates CoreDNS configuration, flushes cache, and restarts CoreDNS.",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		requiredPerm: "write:maintenance",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			go func() {
				slog.Info("MCP triggered full system refresh")
				updateBlocklist(nil, false)
				syncMaliciousIPs(true)
				updateCorefile()
				restartCoreDNS()
			}()
			return map[string]interface{}{"success": true, "message": "Full system refresh initiated in background"}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "clear_query_logs",
			Description: "Purge all DNS query records and statistics history from the database.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "write:maintenance",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			if err := ClearQueryLogs(); err != nil {
				return nil, fmt.Errorf("failed to clear query logs: %w", err)
			}
			atomic.StoreInt64(&stats.TotalQueries, 0)
			atomic.StoreInt64(&stats.BlockedQueries, 0)
			atomic.StoreInt64(&stats.CacheHits, 0)
			return map[string]interface{}{
				"success": true,
				"message": "Query logs cleared successfully",
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "get_configuration",
			Description: "Read complete sanitized ShieldDNS configuration (upstreams, DoT, security settings, intervals, rules).",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			cfg := config.SanitizedCopy()
			configLock.RUnlock()
			return cfg, nil
		},
	},
}
