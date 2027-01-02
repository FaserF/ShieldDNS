package main

import (
	"crypto/subtle"
	"encoding/json"

	"log/slog"

	"net"
	"net/http"
	"net/url"

	"strings"
	"sync"
)

// handleClusterIngestLogs receives a batch of query logs from another cluster node
func handleClusterIngestLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawToken := r.Header.Get("X-API-Key")
	if rawToken == "" {
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			rawToken = strings.TrimPrefix(authHdr, "Bearer ")
		}
	}
	if rawToken == "" {
		http.Error(w, "Missing authentication token", http.StatusUnauthorized)
		return
	}
	tokenHashed := hashToken(rawToken)

	configLock.RLock()
	var authorized = false
	for _, rep := range config.ClusterReplicas {
		if subtle.ConstantTimeCompare([]byte(rep.TokenHash), []byte(tokenHashed)) == 1 {
			authorized = true
			break
		}
	}
	if !authorized {
		for _, k := range config.APIKeys {
			if subtle.ConstantTimeCompare([]byte(k.TokenHash), []byte(tokenHashed)) == 1 && hasPermission(&k, "cluster:sync") {
				authorized = true
				break
			}
		}
	}
	needPromote := authorized && config.ClusterRole != "primary"
	configLock.RUnlock()

	if !authorized {
		http.Error(w, "Forbidden: Invalid token or missing 'cluster:sync' permission", http.StatusForbidden)
		return
	}

	if needPromote {
		configLock.Lock()
		if config.ClusterRole != "primary" {
			config.ClusterRole = "primary"
			slog.Info("Auto-promoted node to primary on replica log ingest")
			_ = saveConfigNoLock()
		}
		configLock.Unlock()
	}

	var payload struct {
		NodeName string  `json:"node_name"`
		Queries  []Query `json:"queries"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if len(payload.Queries) == 0 {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "count": 0})
		return
	}

	for i := range payload.Queries {
		if payload.Queries[i].NodeName == "" {
			payload.Queries[i].NodeName = payload.NodeName
		}
	}

	flushLogs(payload.Queries)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"count":   len(payload.Queries),
	})
}

var (
	lastSyncQueryID          int64
	lastSyncQueryInitialized bool
	lastSyncQueryMu          sync.Mutex
)

// rewriteLoopbackAIURL rewrites loopback AI base URLs (127.0.0.1/localhost/::1) exported by Primary
// to the Primary's reachable hostname so replicas do not hit their own loopback interface.
func rewriteLoopbackAIURL(rawAIURL, primaryURL string) string {
	aiURL := strings.TrimSpace(rawAIURL)
	if aiURL == "" || strings.TrimSpace(primaryURL) == "" {
		return aiURL
	}
	parsedAI, err := url.Parse(aiURL)
	if err != nil {
		return aiURL
	}
	aiHost := parsedAI.Hostname()
	if aiHost != "127.0.0.1" && !strings.EqualFold(aiHost, "localhost") && aiHost != "::1" {
		return aiURL
	}
	parsedPrimary, err := url.Parse(strings.TrimSpace(primaryURL))
	if err != nil {
		return aiURL
	}
	pHost := parsedPrimary.Hostname()
	if pHost == "" || pHost == "127.0.0.1" || strings.EqualFold(pHost, "localhost") || pHost == "::1" {
		return aiURL
	}
	if port := parsedAI.Port(); port != "" {
		parsedAI.Host = net.JoinHostPort(pHost, port)
	} else {
		parsedAI.Host = pHost
	}
	return parsedAI.String()
}
