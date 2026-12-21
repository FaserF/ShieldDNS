package main

import (
	"fmt"

	"time"
)

var mcpAdminToolsExtra = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "delete_api_token",
			Description: "Revoke and permanently delete an API token by ID.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"id": map[string]interface{}{"type": "string", "description": "Token ID to delete"},
				},
				"required": []string{"id"},
			},
		},
		requiredPerm: "admin:all",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			id, _ := args["id"].(string)
			if id == "" {
				return nil, fmt.Errorf("id is required")
			}

			configLock.Lock()
			defer configLock.Unlock()

			filtered := make([]APIKey, 0, len(config.APIKeys))
			found := false
			for _, k := range config.APIKeys {
				if k.ID == id {
					found = true
					continue
				}
				filtered = append(filtered, k)
			}

			if !found {
				return nil, fmt.Errorf("token with ID %s not found", id)
			}

			config.APIKeys = filtered
			if err := saveConfigNoLock(); err != nil {
				return nil, fmt.Errorf("failed to save config: %w", err)
			}

			return map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Token %s revoked and deleted", id),
			}, nil
		},
	},

	// 8. Backup, Restore & Disaster Recovery
	{
		tool: mcpTool{
			Name:        "create_system_backup",
			Description: "Generate a complete backup snapshot of ShieldDNS configuration, lists, database, and certificates.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"include_database": map[string]interface{}{"type": "boolean", "description": "Whether to include historical query database in backup (default true)"},
					"password":         map[string]interface{}{"type": "string", "description": "Optional AES password for encrypted backup"},
				},
			},
		},
		requiredPerm: "write:maintenance",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			includeDB := true
			if v, ok := args["include_database"].(bool); ok {
				includeDB = v
			}
			password, _ := args["password"].(string)

			zipData, err := GenerateBackupZIP(includeDB)
			if err != nil {
				return nil, fmt.Errorf("failed to generate backup: %w", err)
			}

			if password != "" {
				zipData, err = EncryptBackup(zipData, password)
				if err != nil {
					return nil, fmt.Errorf("failed to encrypt backup: %w", err)
				}
			}

			backupID := fmt.Sprintf("backup_%s", time.Now().Format("20060102_150405"))
			return map[string]interface{}{
				"success":     true,
				"backup_id":   backupID,
				"size_bytes":  len(zipData),
				"encrypted":   password != "",
				"included_db": includeDB,
				"created_at":  time.Now().Format(time.RFC3339),
			}, nil
		},
	},

	// 9. Updates & Versioning
	{
		tool: mcpTool{
			Name:        "check_updates",
			Description: "Check for available ShieldDNS container or CoreDNS updates against the configured update channel.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:system",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			latest := checkVersionsNow()
			configLock.RLock()
			channel := config.UpdateChannel
			autoUpdate := config.AutoUpdateEnabled
			autoHour := config.AutoUpdateHour
			configLock.RUnlock()

			return map[string]interface{}{
				"current_version":     FullVersion,
				"update_channel":      channel,
				"auto_update_enabled": autoUpdate,
				"auto_update_hour":    autoHour,
				"update_info":         latest,
			}, nil
		},
	},

	// 10. Help & Introspection
	{
		tool: mcpTool{
			Name:        "get_help",
			Description: "Get complete operational guidance, API permission matrix, troubleshooting advice, and examples for autonomous agents.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"topic": map[string]interface{}{"type": "string", "enum": []string{"all", "permissions", "troubleshooting", "tools", "architecture"}, "description": "Specific topic to read"},
				},
			},
		},
		requiredPerm: "read:health",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			topic, _ := args["topic"].(string)
			if topic == "" {
				topic = "all"
			}

			return map[string]interface{}{
				"appliance": "ShieldDNS",
				"version":   FullVersion,
				"topic":     topic,
				"permission_matrix": map[string]string{
					"exec:mcp":          "Master permission required to connect to /api/mcp",
					"read:stats":        "Real-time & 24h metrics, QPS, top queries, client analytics",
					"read:logs":         "Query log inspection and domain status checks",
					"write:rules":       "Custom block/allow rules, mappings, client bans/aliases, filtering toggle",
					"read:config":       "Read active sanitized configuration and GeoIP status",
					"write:config":      "Modify DNS settings, filter lists, Geo-blocking, malicious feeds, and autowhitelist",
					"read:diagnostics":  "Upstream latency tests and CoreDNS runtime diagnostics",
					"write:maintenance": "System refresh, cache flush, clear logs, backups, and upstream health recheck",
					"read:system":       "Access daemon terminal logs and update checks",
					"admin:all":         "Full master access (required for API token management)",
				},
				"autonomous_tips": []string{
					"Always check search_domain_status before creating custom rules to see existing list matches.",
					"Use get_system_diagnostics and recheck_upstreams to identify resolving slowness.",
					"Use trigger_system_refresh after updating large blocklists to immediately flush CoreDNS cache.",
					"Use manage_autoblock_whitelist to prevent false-positive bans on critical local servers.",
				},
			}, nil
		},
	},
	// 11. Client Unblock Batch Management
	{
		tool: mcpTool{
			Name:        "unblock_all_clients",
			Description: "Unblock/unban all currently blocked clients, or unblock only automatically banned clients (preserving manual bans).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"only_auto": map[string]interface{}{"type": "boolean", "description": "If true, only clear automatic/abuse bans, keeping manually blocked clients intact. Default false."},
				},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			onlyAuto := false
			if v, ok := args["only_auto"].(bool); ok {
				onlyAuto = v
			}

			configLock.Lock()
			initialCount := len(config.BlockedClients)
			var remainingClients []string
			clearedCount := 0

			if onlyAuto {
				for _, ip := range config.BlockedClients {
					info, ok := config.BlockedClientsInfo[ip]
					if ok && info.Auto {
						delete(config.BlockedClientsInfo, ip)
						clearedCount++
					} else {
						remainingClients = append(remainingClients, ip)
					}
				}
				config.BlockedClients = remainingClients
			} else {
				clearedCount = initialCount
				config.BlockedClients = []string{}
				config.BlockedClientsInfo = make(map[string]BlockedClientInfo)
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()

			return map[string]interface{}{
				"success":       true,
				"cleared_count": clearedCount,
				"only_auto":     onlyAuto,
				"remaining":     len(config.BlockedClients),
				"message":       fmt.Sprintf("Successfully unblocked %d clients", clearedCount),
			}, nil
		},
	},
}
