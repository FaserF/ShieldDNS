package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

var mcpRulesTools = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "list_routing_rules",
			Description: "List all policy-based DNS routing rules (Standard, Specific Host/Master-Slave, WireGuard VPN exit).",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			defer configLock.RUnlock()
			return map[string]interface{}{
				"rules":             config.RoutingRules,
				"wireguard_gateway": config.WireGuardGateway,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_routing_rule",
			Description: "Create or update a policy-based DNS routing rule (targets: 'default', 'host', 'wireguard', 'vpn', 'geo_proxy').",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"name":             map[string]interface{}{"type": "string", "description": "Optional rule label/name"},
					"match":            map[string]interface{}{"type": "string", "description": "Domain name (e.g. 'internal.lan' or 'youtube.com') or client IP/CIDR"},
					"match_type":       map[string]interface{}{"type": "string", "enum": []string{"domain", "client_ip"}, "description": "Type of match criteria (default: auto-detected)"},
					"target":           map[string]interface{}{"type": "string", "enum": []string{"default", "host", "wireguard", "vpn", "geo_proxy"}, "description": "Routing target: 'default', 'host', 'wireguard', 'vpn', or 'geo_proxy'"},
					"host_target":      map[string]interface{}{"type": "string", "description": "Upstream host/IP (e.g. '10.0.0.1:53') when target is 'host'"},
					"wireguard_config": map[string]interface{}{"type": "string", "description": "WireGuard DNS resolver / tunnel endpoint when target is 'wireguard'"},
					"country":          map[string]interface{}{"type": "string", "description": "ISO country code (e.g. 'AL' for Albania) when target is 'vpn' or 'geo_proxy'"},
					"proxy_url":        map[string]interface{}{"type": "string", "description": "Optional custom HTTP/SOCKS5 proxy URL when target is 'vpn' or 'geo_proxy'"},
					"enabled":          map[string]interface{}{"type": "boolean", "description": "Whether rule is enabled (default: true)"},
				},
				"required": []string{"match", "target"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			match, _ := args["match"].(string)
			target, _ := args["target"].(string)
			name, _ := args["name"].(string)
			matchType, _ := args["match_type"].(string)
			hostTarget, _ := args["host_target"].(string)
			wgConfig, _ := args["wireguard_config"].(string)
			country, _ := args["country"].(string)
			proxyURL, _ := args["proxy_url"].(string)
			enabled := true
			if en, ok := args["enabled"].(bool); ok {
				enabled = en
			}

			match = strings.TrimSpace(match)
			if match == "" {
				return nil, fmt.Errorf("match criteria is required")
			}
			if matchType == "" {
				if net.ParseIP(match) != nil || strings.Contains(match, "/") {
					matchType = "client_ip"
				} else {
					matchType = "domain"
				}
			}

			configLock.Lock()
			rule := RoutingRule{
				ID:              match,
				Name:            name,
				Match:           match,
				MatchType:       matchType,
				Target:          target,
				HostTarget:      hostTarget,
				WireGuardConfig: wgConfig,
				Country:         strings.ToUpper(strings.TrimSpace(country)),
				ProxyURL:        strings.TrimSpace(proxyURL),
				Enabled:         enabled,
				CreatedAt:       time.Now().UTC(),
			}

			updated := false
			for i, r := range config.RoutingRules {
				if strings.EqualFold(r.Match, match) {
					config.RoutingRules[i] = rule
					updated = true
					break
				}
			}
			if !updated {
				config.RoutingRules = append(config.RoutingRules, rule)
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			restartCoreDNS()

			return map[string]interface{}{
				"success": true,
				"rule":    rule,
				"message": fmt.Sprintf("Routing rule saved for %s (target: %s)", match, target),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "delete_routing_rule",
			Description: "Delete a policy-based DNS routing rule by match or ID.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"match": map[string]interface{}{"type": "string", "description": "Match criteria (domain or IP) of rule to delete"},
				},
				"required": []string{"match"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			match, _ := args["match"].(string)
			match = strings.TrimSpace(match)
			if match == "" {
				return nil, fmt.Errorf("match is required")
			}

			configLock.Lock()
			var filtered []RoutingRule
			found := false
			for _, r := range config.RoutingRules {
				if strings.EqualFold(r.Match, match) || r.ID == match {
					found = true
					continue
				}
				filtered = append(filtered, r)
			}
			if !found {
				configLock.Unlock()
				return nil, fmt.Errorf("routing rule not found for %s", match)
			}
			config.RoutingRules = filtered
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			restartCoreDNS()

			return map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Routing rule deleted for %s", match),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "toggle_global_filtering",
			Description: "Enable or disable DNS protection and filtering globally (Emergency Kill-Switch).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"enabled": map[string]interface{}{"type": "boolean", "description": "True to enable protection, False to disable"},
				},
				"required": []string{"enabled"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			enabled, ok := args["enabled"].(bool)
			if !ok {
				return nil, fmt.Errorf("enabled (boolean) is required")
			}

			configLock.Lock()
			config.FilteringEnabled = enabled
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success":           true,
				"filtering_enabled": enabled,
				"message":           fmt.Sprintf("Global filtering is now %v", enabled),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "manage_filter_lists",
			Description: "Inspect, enable, disable, add or remove upstream filter blocklists and allowlists.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"action":    map[string]interface{}{"type": "string", "enum": []string{"list", "add", "remove", "toggle"}, "description": "Action to perform"},
					"list_type": map[string]interface{}{"type": "string", "enum": []string{"block", "allow"}, "description": "Type of list: 'block' or 'allow'"},
					"name":      map[string]interface{}{"type": "string", "description": "Name of the list"},
					"url":       map[string]interface{}{"type": "string", "description": "URL of the list (required for 'add')"},
					"enabled":   map[string]interface{}{"type": "boolean", "description": "Enabled status (for 'toggle' or 'add')"},
					"category":  map[string]interface{}{"type": "string", "description": "Optional category (e.g. 'Adware', 'Malware', 'Tracking')"},
				},
				"required": []string{"action"},
			},
		},
		requiredPerm: "write:config",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			action, _ := args["action"].(string)
			listType, _ := args["list_type"].(string)
			if listType == "" {
				listType = "block"
			}

			configLock.Lock()
			defer configLock.Unlock()

			if action == "list" {
				return map[string]interface{}{
					"blocklists": config.Lists,
					"allowlists": config.Allowlists,
				}, nil
			}

			name, _ := args["name"].(string)
			url, _ := args["url"].(string)
			category, _ := args["category"].(string)

			if action == "add" {
				if name == "" || url == "" {
					return nil, fmt.Errorf("name and url are required for action 'add'")
				}
				newList := List{
					Name:      name,
					URL:       url,
					Enabled:   true,
					Category:  category,
					UpdatedAt: time.Now(),
				}
				if en, ok := args["enabled"].(bool); ok {
					newList.Enabled = en
				}

				if listType == "block" {
					config.Lists = append(config.Lists, newList)
				} else {
					config.Allowlists = append(config.Allowlists, newList)
				}
			} else if action == "remove" {
				if name == "" && url == "" {
					return nil, fmt.Errorf("name or url is required to remove a list")
				}
				if listType == "block" {
					filtered := make([]List, 0)
					for _, l := range config.Lists {
						if l.Name != name && l.URL != url {
							filtered = append(filtered, l)
						}
					}
					config.Lists = filtered
				} else {
					filtered := make([]List, 0)
					for _, l := range config.Allowlists {
						if l.Name != name && l.URL != url {
							filtered = append(filtered, l)
						}
					}
					config.Allowlists = filtered
				}
			} else if action == "toggle" {
				enabled, ok := args["enabled"].(bool)
				if !ok {
					return nil, fmt.Errorf("enabled (boolean) is required for 'toggle'")
				}
				target := &config.Lists
				if listType == "allow" {
					target = &config.Allowlists
				}
				found := false
				for i := range *target {
					if (*target)[i].Name == name || (*target)[i].URL == url {
						(*target)[i].Enabled = enabled
						found = true
						break
					}
				}
				if !found {
					return nil, fmt.Errorf("list not found")
				}
			} else {
				return nil, fmt.Errorf("unknown action: %s", action)
			}

			if err := saveConfigNoLock(); err != nil {
				return nil, fmt.Errorf("failed to save configuration: %w", err)
			}
			go updateBlocklist(nil, false)

			return map[string]interface{}{
				"success": true,
				"action":  action,
				"type":    listType,
			}, nil
		},
	},
}
