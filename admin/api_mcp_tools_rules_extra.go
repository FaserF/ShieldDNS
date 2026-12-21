package main

import (
	"fmt"

	"strings"
	"time"
)

var mcpRulesToolsExtra = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "block_client_ip",
			Description: "Ban or unban a specific client IP address from querying ShieldDNS.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"client_ip": map[string]interface{}{"type": "string", "description": "Client IP address (e.g. '192.168.1.200')"},
					"block":     map[string]interface{}{"type": "boolean", "description": "True to block/ban, False to unblock/unban"},
					"reason":    map[string]interface{}{"type": "string", "description": "Reason for the ban (optional)"},
				},
				"required": []string{"client_ip", "block"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			clientIP, _ := args["client_ip"].(string)
			clientIP = strings.TrimSpace(clientIP)
			block, ok := args["block"].(bool)
			if clientIP == "" || !ok {
				return nil, fmt.Errorf("client_ip and block boolean are required")
			}
			reason, _ := args["reason"].(string)
			if reason == "" {
				reason = "MCP Admin Action"
			}

			// Disallow blocking loopback/core clients
			if block && (clientIP == "127.0.0.1" || clientIP == "::1" || clientIP == "localhost" || clientIP == "DoH Proxy") {
				return nil, fmt.Errorf("cannot block critical internal client: %s", clientIP)
			}

			configLock.Lock()
			if block {
				alreadyBlocked := false
				for _, b := range config.BlockedClients {
					if b == clientIP {
						alreadyBlocked = true
						break
					}
				}
				if !alreadyBlocked {
					config.BlockedClients = append(config.BlockedClients, clientIP)
				}
				if config.BlockedClientsInfo == nil {
					config.BlockedClientsInfo = make(map[string]BlockedClientInfo)
				}
				config.BlockedClientsInfo[clientIP] = BlockedClientInfo{
					Reason:    reason,
					BlockedAt: time.Now(),
					Auto:      false,
				}
			} else {
				newBlocked := make([]string, 0, len(config.BlockedClients))
				for _, b := range config.BlockedClients {
					if b != clientIP {
						newBlocked = append(newBlocked, b)
					}
				}
				config.BlockedClients = newBlocked
				if config.BlockedClientsInfo != nil {
					delete(config.BlockedClientsInfo, clientIP)
				}
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			updateCorefile()
			return map[string]interface{}{
				"success":   true,
				"client_ip": clientIP,
				"blocked":   block,
				"reason":    reason,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "set_client_alias",
			Description: "Assign a friendly display name/alias to a client IP (e.g. 'Living Room Apple TV').",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"client_ip": map[string]interface{}{"type": "string", "description": "Client IP address"},
					"alias":     map[string]interface{}{"type": "string", "description": "Friendly name to assign (pass empty string to clear)"},
				},
				"required": []string{"client_ip", "alias"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			clientIP, _ := args["client_ip"].(string)
			alias, _ := args["alias"].(string)
			clientIP = strings.TrimSpace(clientIP)
			alias = strings.TrimSpace(alias)
			if clientIP == "" {
				return nil, fmt.Errorf("client_ip is required")
			}

			configLock.Lock()
			if config.ClientAliases == nil {
				config.ClientAliases = make(map[string]string)
			}
			if alias == "" {
				delete(config.ClientAliases, clientIP)
			} else {
				config.ClientAliases[clientIP] = alias
			}

			if err := saveConfigNoLock(); err != nil {
				configLock.Unlock()
				return nil, fmt.Errorf("failed to save config: %w", err)
			}
			configLock.Unlock()

			return map[string]interface{}{
				"success":   true,
				"client_ip": clientIP,
				"alias":     alias,
			}, nil
		},
	},
	{
		tool: mcpTool{
			Name:        "simulate_change",
			Description: "Dry-run a candidate rule or blocked service change against historical query logs over a time window (default 24h) to calculate newly blocked/allowed queries and affected devices.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"action":       map[string]interface{}{"type": "string", "enum": []string{"block_domain", "allow_domain", "toggle_service"}, "description": "Simulation action"},
					"domain":       map[string]interface{}{"type": "string", "description": "Target domain for block_domain / allow_domain"},
					"service_id":   map[string]interface{}{"type": "string", "description": "Service preset ID for toggle_service (e.g. 'tiktok', 'steam')"},
					"client_ip":    map[string]interface{}{"type": "string", "description": "Optional client IP filter"},
					"window_hours": map[string]interface{}{"type": "integer", "description": "Lookback window in hours (default 24)"},
					"ask_ai":       map[string]interface{}{"type": "boolean", "description": "Whether to request an AI blast-radius assessment via Omniroute"},
				},
				"required": []string{"action"},
			},
		},
		requiredPerm: "read:logs",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			action, _ := args["action"].(string)
			domain, _ := args["domain"].(string)
			serviceID, _ := args["service_id"].(string)
			clientIP, _ := args["client_ip"].(string)
			askAI, _ := args["ask_ai"].(bool)
			windowHours := 24
			if wh, ok := args["window_hours"].(float64); ok && wh > 0 {
				windowHours = int(wh)
			}
			return SimulateChange(SimulationRequest{
				Action:      action,
				Domain:      domain,
				ServiceID:   serviceID,
				ClientIP:    clientIP,
				WindowHours: windowHours,
				AskAI:       askAI,
			})
		},
	},
	{
		tool: mcpTool{
			Name:        "plan_rule_change",
			Description: "Stage a proposed DNS rule or blocked service change for human approval in the UI inbox, automatically attaching a 24h traffic simulation.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"action":    map[string]interface{}{"type": "string", "enum": []string{"block_domain", "allow_domain", "toggle_service"}, "description": "Action to stage"},
					"target":    map[string]interface{}{"type": "string", "description": "Domain name or service ID"},
					"client_ip": map[string]interface{}{"type": "string", "description": "Optional client IP scope"},
					"reason":    map[string]interface{}{"type": "string", "description": "Human-readable reason why this change is proposed"},
				},
				"required": []string{"action", "target", "reason"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			action, _ := args["action"].(string)
			target, _ := args["target"].(string)
			clientIP, _ := args["client_ip"].(string)
			reason, _ := args["reason"].(string)
			agentName := "mcp-agent"
			if apiKey != nil && apiKey.Name != "" {
				agentName = "agent:" + apiKey.Name
			}
			return CreateAgentPlan(agentName, action, target, clientIP, reason)
		},
	},
	{
		tool: mcpTool{
			Name:        "apply_plan",
			Description: "Apply a previously staged AgentPlan by plan_id.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"plan_id": map[string]interface{}{"type": "string", "description": "The ID of the pending plan to apply"},
				},
				"required": []string{"plan_id"},
			},
		},
		requiredPerm: "write:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			planID, _ := args["plan_id"].(string)
			return ApplyAgentPlan(planID)
		},
	},
	{
		tool: mcpTool{
			Name:        "list_pending_plans",
			Description: "List staged AI agent rule change plans and their approval status.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			return ListAgentPlans(), nil
		},
	},
}
