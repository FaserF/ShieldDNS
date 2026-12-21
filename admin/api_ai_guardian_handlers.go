package main

import (
	"context"
	"encoding/json"
	"fmt"

	"log/slog"
	"net/http"

	"time"
)

// startAIGuardianWorker runs the background autonomous audit loop.
func startAIGuardianWorker(ctx context.Context) {
	slog.Info("Starting AI Guardian autonomous background worker")

	// Initial delay to let CoreDNS and database initialize
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}

	for {
		configLock.RLock()
		intervalMin := config.AIAuditIntervalMinutes
		enabled := config.AIEnabled
		isReplica := config.ClusterRole == "replica"
		configLock.RUnlock()

		if intervalMin <= 0 {
			intervalMin = 5
		}

		// Replicas receive synced AI rules and policies from Primary; only Primary runs autonomous triage audit
		if enabled && !isReplica {
			if _, err := RunAIGuardianAuditCycle(ctx); err != nil {
				slog.Debug("AI Guardian cycle error", "error", err)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-triggerAIAuditChan:
			slog.Info("AI Guardian audit triggered immediately on-demand")
		case <-time.After(time.Duration(intervalMin) * time.Minute):
		}
	}
}

// HTTP Handler: POST /api/ai/triage
func handleAITriage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Domain   string `json:"domain"`
		ClientIP string `json:"client_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSONError(w, "Invalid JSON request: "+err.Error(), http.StatusBadRequest)
		return
	}

	domain := NormalizeDomain(req.Domain)
	if domain == "" {
		sendJSONError(w, "Domain is required", http.StatusUnprocessableEntity)
		return
	}

	verdict, err := TriageDomainWithAI(r.Context(), domain, req.ClientIP, false)
	if err != nil {
		sendJSONError(w, "AI Triage failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(verdict)
}

// HTTP Handler: POST /api/ai/audit
func handleAITriggerAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	report, err := RunAIGuardianAuditCycle(r.Context())
	if err != nil {
		sendJSONError(w, "AI Audit run failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

// HTTP Handler: GET /api/ai/rules
func handleAIGetRules(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	rules := make([]AIRuleMetadata, 0, len(config.AIRules))
	for _, r := range config.AIRules {
		rules = append(rules, r)
	}
	configLock.RUnlock()

	aiAuditMu.RLock()
	lastReport := AIAuditReport{}
	if len(recentAIAuditReports) > 0 {
		lastReport = recentAIAuditReports[0]
	}
	aiAuditMu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"rules":       rules,
		"last_report": lastReport,
	})
}

// MCP Tools for AI Threat Intelligence
var mcpAITools = []mcpToolDefinition{
	{
		tool: mcpTool{
			Name:        "ai_triage_domain",
			Description: "Analyzes a domain using ShieldDNS AI Guardian (connected to your Omniroute cascade) to classify it into phishing, malware C2, DGA, ad/tracker, false positive, or clean with a confidence score and action recommendation.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"domain": map[string]interface{}{
						"type":        "string",
						"description": "Domain name to analyze (e.g. suspicious-bank-verify.xyz)",
					},
					"client_ip": map[string]interface{}{
						"type":        "string",
						"description": "Optional client IP that queried the domain",
					},
				},
				"required": []string{"domain"},
			},
		},
		requiredPerm: "read:diagnostics",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			domain, _ := args["domain"].(string)
			clientIP, _ := args["client_ip"].(string)
			if domain == "" {
				return nil, fmt.Errorf("domain parameter is required")
			}
			return TriageDomainWithAI(context.Background(), domain, clientIP, false)
		},
	},
	{
		tool: mcpTool{
			Name:        "ai_audit_anomalies",
			Description: "Triggers an immediate autonomous AI Guardian audit of recent DNS traffic. Scans for anomalous high-entropy queries, typosquats, and unblocked ad/telemetry beacons, applying auto-blocking or auto-whitelisting according to ShieldDNS configuration.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"force": map[string]interface{}{
						"type":        "boolean",
						"description": "Force immediate execution even if recently run",
					},
				},
			},
		},
		requiredPerm: "write:maintenance",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			return RunAIGuardianAuditCycle(context.Background())
		},
	},
	{
		tool: mcpTool{
			Name:        "get_ai_rules",
			Description: "Returns all domain rules that were autonomously created or flagged by ShieldDNS AI Guardian, including threat type, confidence score, and justification.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		requiredPerm: "read:rules",
		actionHandler: func(apiKey *APIKey, args map[string]interface{}) (interface{}, error) {
			configLock.RLock()
			defer configLock.RUnlock()
			rules := make([]AIRuleMetadata, 0, len(config.AIRules))
			for _, r := range config.AIRules {
				rules = append(rules, r)
			}
			return map[string]interface{}{
				"rules": rules,
				"count": len(rules),
			}, nil
		},
	},
}
