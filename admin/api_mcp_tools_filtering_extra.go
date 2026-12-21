package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

var mcpFilteringToolsExtra = []mcpToolDefinition{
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
