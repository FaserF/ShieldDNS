package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

var mcpFilteringTools = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "explain_decision",
			Description: "Explain the full DNS decision pipeline for a domain and client IP: shows matching allow/block rules, SafeSearch rewrites, blocked services, routing, upstream, and optional Omniroute AI verdict.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain":    map[string]interface{}{"type": "string", "description": "The domain name to explain"},
					"client_ip": map[string]interface{}{"type": "string", "description": "Optional client IP address"},
					"qtype":     map[string]interface{}{"type": "string", "description": "Query type (e.g. A, AAAA, HTTPS; default A)"},
					"ask_ai":    map[string]interface{}{"type": "boolean", "description": "Whether to also ask Omniroute AI Guardian for semantic threat/safety evaluation"},
				},
				"required": []string{"domain"},
			},
		},
		requiredPerm: "read:logs",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			clientIP, _ := args["client_ip"].(string)
			qtype, _ := args["qtype"].(string)
			askAI, _ := args["ask_ai"].(bool)
			return ExplainResolution(domain, clientIP, qtype, askAI)
		},
	},
	{
		tool: mcpTool{
			Name:        "search_domain_status",
			Description: "Check whether a domain is currently blocked, whitelisted, or resolved normally by any active lists, custom rules, or client-specific rules.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain":    map[string]interface{}{"type": "string", "description": "The domain name to check"},
					"client_ip": map[string]interface{}{"type": "string", "description": "Optional client IP to evaluate client-specific filter rules"},
				},
				"required": []string{"domain"},
			},
		},
		requiredPerm: "read:logs",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			clientIP, _ := args["client_ip"].(string)
			clientIP = strings.TrimSpace(clientIP)
			domain = NormalizeDomain(domain)
			if domain == "" {
				return nil, fmt.Errorf("domain is required")
			}

			// Check client-specific rules first if client_ip provided
			if clientIP != "" {
				configLock.RLock()
				clientRules := append([]ClientRule{}, config.ClientRules...)
				configLock.RUnlock()
				for _, cr := range clientRules {
					if cr.ClientIP == clientIP && (strings.EqualFold(cr.Domain, domain) || strings.HasSuffix(domain, "."+cr.Domain)) {
						return map[string]interface{}{
							"domain":           domain,
							"client_ip":        clientIP,
							"client_rule":      map[string]interface{}{"domain": cr.Domain, "is_allowlist": cr.IsAllowlist},
							"blocked":          !cr.IsAllowlist,
							"allowed":          cr.IsAllowlist,
							"lists":            []string{"Client Rule"},
							"effective_status": cr.IsAllowlist,
						}, nil
					}
				}
			}

			blockAttributionLock.RLock()
			blockLists := blockAttribution[domain]
			blockAttributionLock.RUnlock()

			allowLists := getAllowlistAttribution(domain)

			isBlocked := len(blockLists) > 0
			isAllowed := len(allowLists) > 0

			return map[string]interface{}{
				"domain":           domain,
				"blocked":          isBlocked,
				"lists":            blockLists,
				"allowed":          isAllowed,
				"allowlists":       allowLists,
				"effective_status": (isAllowed || !isBlocked),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "add_custom_rule",
			Description: "Add a domain to the Custom Whitelist (allowed) or Custom Blacklist (blocked), optionally scoped to a specific client IP ($client modifier).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"type":      map[string]interface{}{"type": "string", "enum": []string{"blocked", "allowed"}, "description": "Rule type: 'blocked' or 'allowed'"},
					"domain":    map[string]interface{}{"type": "string", "description": "Domain name to add (e.g. 'ads.example.com' or AdGuard rule format)"},
					"client_ip": map[string]interface{}{"type": "string", "description": "Optional client IP for client-specific filtering ($client='<IP>')"},
				},
				"required": []string{"type", "domain"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			ruleType, _ := args["type"].(string)
			rawDomain, _ := args["domain"].(string)
			clientIP, _ := args["client_ip"].(string)
			clientIP = strings.TrimSpace(clientIP)

			var domain string
			rawTrimmed := strings.TrimSpace(rawDomain)
			if parsedRule := ParseAdblockRule(rawTrimmed); parsedRule != nil && parsedRule.Domain != "" {
				domain = parsedRule.Domain
				if parsedRule.IsAllowlist && ruleType == "blocked" {
					ruleType = "allowed"
				}
				if parsedRule.ClientIP != "" && clientIP == "" {
					clientIP = parsedRule.ClientIP
				}
			} else {
				domain = NormalizeDomain(rawTrimmed)
			}

			if domain == "" || !isValidDomain(domain) {
				return nil, fmt.Errorf("invalid domain format: %s", rawDomain)
			}

			configLock.Lock()
			if clientIP != "" {
				// Client-specific rule
				var cleanClientRules []ClientRule
				for _, cr := range config.ClientRules {
					if !(strings.EqualFold(cr.Domain, domain) && cr.ClientIP == clientIP) {
						cleanClientRules = append(cleanClientRules, cr)
					}
				}
				cleanClientRules = append(cleanClientRules, ClientRule{
					Domain:      domain,
					ClientIP:    clientIP,
					IsAllowlist: (ruleType == "allowed"),
				})
				config.ClientRules = cleanClientRules

				if err := saveConfigNoLock(); err != nil {
					configLock.Unlock()
					return nil, fmt.Errorf("failed to save config: %w", err)
				}
				configLock.Unlock()

				reloadRulesFastNoLock(config.Clone())
				return map[string]interface{}{
					"success":   true,
					"message":   fmt.Sprintf("Added client rule for %s (client: %s, type: %s)", domain, clientIP, ruleType),
					"type":      ruleType,
					"domain":    domain,
					"client_ip": clientIP,
				}, nil
			}
			if ruleType == "blocked" {
				if isTrustedInfrastructureDomain(domain) {
					configLock.Unlock()
					return nil, fmt.Errorf("cannot block trusted infrastructure domain %q", domain)
				}
				for _, d := range config.CustomBlocked {
					if strings.EqualFold(d, domain) {
						configLock.Unlock()
						return map[string]interface{}{"success": true, "message": "Domain already in custom blocklist", "domain": domain}, nil
					}
				}
				config.CustomBlocked = append(config.CustomBlocked, domain)
			} else if ruleType == "allowed" {
				for _, d := range config.CustomAllowed {
					if strings.EqualFold(d, domain) {
						configLock.Unlock()
						return map[string]interface{}{"success": true, "message": "Domain already in custom allowlist", "domain": domain}, nil
					}
				}
				config.CustomAllowed = append(config.CustomAllowed, domain)
			} else {
				configLock.Unlock()
				return nil, fmt.Errorf("invalid type: must be 'blocked' or 'allowed'")
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Added %s to %s list", domain, ruleType),
				"type":    ruleType,
				"domain":  domain,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "remove_custom_rule",
			Description: "Remove a domain from Custom Whitelist or Custom Blacklist, or remove a client-specific rule.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"type":      map[string]interface{}{"type": "string", "enum": []string{"blocked", "allowed"}, "description": "Rule type: 'blocked' or 'allowed'"},
					"domain":    map[string]interface{}{"type": "string", "description": "Domain name to remove"},
					"client_ip": map[string]interface{}{"type": "string", "description": "Optional client IP of client-specific rule to remove"},
				},
				"required": []string{"type", "domain"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			ruleType, _ := args["type"].(string)
			rawDomain, _ := args["domain"].(string)
			clientIP, _ := args["client_ip"].(string)
			clientIP = strings.TrimSpace(clientIP)

			var domain string
			rawTrimmed := strings.TrimSpace(rawDomain)
			if parsedRule := ParseAdblockRule(rawTrimmed); parsedRule != nil && parsedRule.Domain != "" {
				domain = parsedRule.Domain
				if parsedRule.ClientIP != "" && clientIP == "" {
					clientIP = parsedRule.ClientIP
				}
			} else {
				domain = NormalizeDomain(rawTrimmed)
			}

			configLock.Lock()
			if clientIP != "" {
				newClientRules := make([]ClientRule, 0, len(config.ClientRules))
				for _, cr := range config.ClientRules {
					if !(strings.EqualFold(cr.Domain, domain) && cr.ClientIP == clientIP) {
						newClientRules = append(newClientRules, cr)
					}
				}
				config.ClientRules = newClientRules
				if err := saveConfigNoLock(); err != nil {
					configLock.Unlock()
					return nil, fmt.Errorf("failed to save config: %w", err)
				}
				configLock.Unlock()
				reloadRulesFastNoLock(config.Clone())
				return map[string]interface{}{
					"success":   true,
					"message":   fmt.Sprintf("Removed client rule for %s (client: %s)", domain, clientIP),
					"domain":    domain,
					"client_ip": clientIP,
				}, nil
			}

			if ruleType == "blocked" {
				newBlocked := make([]string, 0, len(config.CustomBlocked))
				for _, d := range config.CustomBlocked {
					if !strings.EqualFold(d, domain) {
						newBlocked = append(newBlocked, d)
					}
				}
				config.CustomBlocked = newBlocked
			} else if ruleType == "allowed" {
				newAllowed := make([]string, 0, len(config.CustomAllowed))
				for _, d := range config.CustomAllowed {
					if !strings.EqualFold(d, domain) {
						newAllowed = append(newAllowed, d)
					}
				}
				config.CustomAllowed = newAllowed
			} else {
				configLock.Unlock()
				return nil, fmt.Errorf("invalid type: must be 'blocked' or 'allowed'")
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("Removed %s from %s list", domain, ruleType),
				"type":    ruleType,
				"domain":  domain,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "list_client_rules",
			Description: "List all active client-specific DNS filtering rules ($client modifiers).",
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
				"client_rules": config.ClientRules,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_custom_mapping",
			Description: "Create or update a local DNS override mapping (domain to IP).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain": map[string]interface{}{"type": "string", "description": "Domain name (e.g. 'nas.lan')"},
					"ip":     map[string]interface{}{"type": "string", "description": "IP address target (e.g. '192.168.1.100')"},
				},
				"required": []string{"domain", "ip"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			ip, _ := args["ip"].(string)
			domain = NormalizeDomain(domain)
			ip = strings.TrimSpace(ip)
			if domain == "" || !isValidDomain(domain) {
				return nil, fmt.Errorf("invalid domain")
			}
			if ip == "" {
				return nil, fmt.Errorf("ip is required")
			}

			configLock.Lock()
			if config.CustomMappings == nil {
				config.CustomMappings = make(map[string]string)
			}
			config.CustomMappings[domain] = ip
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success": true,
				"domain":  domain,
				"ip":      ip,
				"message": fmt.Sprintf("Mapping set: %s -> %s", domain, ip),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "remove_custom_mapping",
			Description: "Delete a local DNS override mapping.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain": map[string]interface{}{"type": "string", "description": "Domain name to remove mapping for"},
				},
				"required": []string{"domain"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			domain = NormalizeDomain(domain)

			configLock.Lock()
			if config.CustomMappings != nil {
				delete(config.CustomMappings, domain)
			}
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success": true,
				"domain":  domain,
				"message": fmt.Sprintf("Mapping removed for %s", domain),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "list_local_records",
			Description: "List native local DNS records including Split-Horizon client_subnets and Master/Slave node_scope.",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		requiredPerm: "read:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			recs := append([]LocalRecord(nil), config.LocalRecords...)
			role := config.ClusterRole
			node := config.ClusterNodeName
			configLock.RUnlock()
			if recs == nil {
				recs = []LocalRecord{}
			}
			return map[string]interface{}{"cluster_role": role, "node_name": node, "records": recs}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_local_record",
			Description: "Create or update a native Split-Horizon / Master-Slave local DNS record on the Primary node.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"id":             map[string]interface{}{"type": "string", "description": "Optional record ID to update"},
					"domain":         map[string]interface{}{"type": "string", "description": "Domain or *.wildcard"},
					"type":           map[string]interface{}{"type": "string", "description": "Record type: A, AAAA, CNAME, TXT, MX, SRV, PTR"},
					"value":          map[string]interface{}{"type": "string", "description": "Record target IP or value"},
					"ttl":            map[string]interface{}{"type": "integer", "description": "TTL in seconds (default 300)"},
					"client_subnets": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Split-Horizon client CIDRs/IPs (e.g. ['192.168.1.0/24'])"},
					"node_scope":     map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Master/Slave node names, roles (primary/replica), or instance types (private/hybrid/public)"},
				},
				"required": []string{"domain", "type", "value"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			isReplica := config.ClusterRole == "replica"
			configLock.RUnlock()
			if isReplica {
				return nil, fmt.Errorf("local records must be configured on the Primary (Master) node")
			}
			rec := LocalRecord{
				ID:     strings.TrimSpace(fmt.Sprintf("%v", args["id"])),
				Domain: strings.TrimSpace(strings.ToLower(fmt.Sprintf("%v", args["domain"]))),
				Type:   strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", args["type"]))),
				Value:  strings.TrimSpace(fmt.Sprintf("%v", args["value"])),
			}
			if rec.ID == "<nil>" || rec.ID == "" {
				rec.ID = fmt.Sprintf("lr-%d", time.Now().UnixNano())
			}
			if rec.Domain == "" || rec.Domain == "<nil>" || rec.Type == "" || rec.Type == "<nil>" || rec.Value == "" || rec.Value == "<nil>" {
				return nil, fmt.Errorf("domain, type, and value are required")
			}
			if rawTTL, ok := args["ttl"].(float64); ok && rawTTL > 0 {
				rec.TTL = uint32(rawTTL)
			}
			if rawSubnets, ok := args["client_subnets"].([]interface{}); ok {
				for _, item := range rawSubnets {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						rec.ClientSubnets = append(rec.ClientSubnets, strings.TrimSpace(s))
					}
				}
			}
			if _, err := parseClientSubnets(rec.ClientSubnets); err != nil {
				return nil, fmt.Errorf("invalid client_subnets: %w", err)
			}
			if rawScopes, ok := args["node_scope"].([]interface{}); ok {
				for _, item := range rawScopes {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						rec.NodeScope = append(rec.NodeScope, strings.TrimSpace(s))
					}
				}
			}
			configLock.Lock()
			updated := false
			for i, existing := range config.LocalRecords {
				if existing.ID == rec.ID {
					config.LocalRecords[i] = rec
					updated = true
					break
				}
			}
			if !updated {
				config.LocalRecords = append(config.LocalRecords, rec)
			}
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()
			ReloadPolicySnapshot()
			return map[string]interface{}{"success": true, "record": rec}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "delete_local_record",
			Description: "Delete a native local DNS record by ID on the Primary node.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"id": map[string]interface{}{"type": "string", "description": "Local record ID"},
				},
				"required": []string{"id"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			isReplica := config.ClusterRole == "replica"
			configLock.RUnlock()
			if isReplica {
				return nil, fmt.Errorf("local records must be managed on the Primary (Master) node")
			}
			id, _ := args["id"].(string)
			id = strings.TrimSpace(id)
			if id == "" {
				return nil, fmt.Errorf("id is required")
			}
			configLock.Lock()
			filtered := make([]LocalRecord, 0, len(config.LocalRecords))
			for _, rec := range config.LocalRecords {
				if rec.ID != id {
					filtered = append(filtered, rec)
				}
			}
			config.LocalRecords = filtered
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()
			ReloadPolicySnapshot()
			return map[string]interface{}{"success": true, "deleted_id": id}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_split_mapping",
			Description: "Create or update a client-aware Split-DNS mapping (active only for Tailnet/private LAN or replica scopes).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain":    map[string]interface{}{"type": "string", "description": "Domain or *.wildcard (e.g. 'jellyfin.example.com')"},
					"target_ip": map[string]interface{}{"type": "string", "description": "Target IPv4/IPv6 address (e.g. '100.64.0.1')"},
					"scope":     map[string]interface{}{"type": "string", "description": "Scope: private_or_tailnet (default), tailnet_only, or replica_only"},
				},
				"required": []string{"domain", "target_ip"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			targetIP, _ := args["target_ip"].(string)
			scope, _ := args["scope"].(string)
			domain = NormalizeDomain(domain)
			targetIP = strings.TrimSpace(targetIP)
			scope = strings.ToLower(strings.TrimSpace(scope))
			if scope == "" {
				scope = "private_or_tailnet"
			}
			if domain == "" || !isValidDomain(strings.TrimPrefix(domain, "*.")) {
				return nil, fmt.Errorf("invalid domain")
			}
			parsed := net.ParseIP(targetIP)
			if parsed == nil {
				return nil, fmt.Errorf("invalid target_ip")
			}
			if scope != "private_or_tailnet" && scope != "tailnet_only" && scope != "replica_only" {
				return nil, fmt.Errorf("scope must be private_or_tailnet, tailnet_only, or replica_only")
			}
			entry := SplitMapping{Domain: domain, TargetIP: parsed.String(), Scope: scope}

			configLock.Lock()
			updated := false
			for i, existing := range config.SplitMappings {
				if existing.Domain == domain {
					config.SplitMappings[i] = entry
					updated = true
					break
				}
			}
			if !updated {
				config.SplitMappings = append(config.SplitMappings, entry)
			}
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			ReloadPolicySnapshot()
			return map[string]interface{}{
				"success": true,
				"mapping": entry,
				"message": fmt.Sprintf("Split mapping set: %s -> %s (%s)", domain, entry.TargetIP, scope),
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "remove_split_mapping",
			Description: "Delete a client-aware Split-DNS mapping.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain": map[string]interface{}{"type": "string", "description": "Domain name to remove split mapping for"},
				},
				"required": []string{"domain"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			domain = NormalizeDomain(domain)

			configLock.Lock()
			filtered := make([]SplitMapping, 0, len(config.SplitMappings))
			for _, m := range config.SplitMappings {
				if m.Domain != domain {
					filtered = append(filtered, m)
				}
			}
			config.SplitMappings = filtered
			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			ReloadPolicySnapshot()
			return map[string]interface{}{
				"success": true,
				"domain":  domain,
				"message": fmt.Sprintf("Split mapping removed for %s", domain),
			}, nil
		},
	},
}
