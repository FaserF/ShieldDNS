package main

import (
	"bytes"
	"context"

	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"net/http"
	"net/url"
	"strings"

	"sync/atomic"
	"time"
)

// handleClusterJoin is called on an unconfigured or configured REPLICA to connect to a primary
func handleClusterJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		PrimaryURL   string `json:"primary_url"`
		APIToken     string `json:"api_token"`
		Name         string `json:"name"`
		InstanceType string `json:"instance_type"`
		FailoverMode bool   `json:"failover_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	req.PrimaryURL = strings.TrimRight(strings.TrimSpace(req.PrimaryURL), "/")
	if req.PrimaryURL == "" || req.APIToken == "" {
		http.Error(w, "Primary URL and API Token are required", http.StatusBadRequest)
		return
	}

	if !strings.HasPrefix(req.PrimaryURL, "http://") && !strings.HasPrefix(req.PrimaryURL, "https://") {
		req.PrimaryURL = "https://" + req.PrimaryURL
	}

	if !isValidRedirectUrl(req.PrimaryURL) {
		http.Error(w, "Invalid Primary URL", http.StatusBadRequest)
		return
	}

	parsedURL, err := url.Parse(req.PrimaryURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" {
		http.Error(w, "Invalid Primary URL", http.StatusBadRequest)
		return
	}

	if req.InstanceType != "public" && req.InstanceType != "private" && req.InstanceType != "hybrid" {
		req.InstanceType = "private"
	}
	if strings.TrimSpace(req.Name) == "" {
		configLock.RLock()
		customNodeName := config.ClusterNodeName
		configLock.RUnlock()
		if strings.TrimSpace(customNodeName) != "" {
			req.Name = strings.TrimSpace(customNodeName)
		} else {
			req.Name = "ShieldDNS Secondary Node"
		}
	} else {
		req.Name = strings.TrimSpace(req.Name)
	}

	// Register with Primary node
	registerPayload, _ := json.Marshal(map[string]interface{}{
		"name":          req.Name,
		"instance_type": req.InstanceType,
		"failover_mode": req.FailoverMode,
	})

	// Ensure host is valid domain or IP and construct target URL from parsed components
	if err := isSafeClusterTarget(parsedURL); err != nil {
		http.Error(w, "Invalid Primary URL: "+err.Error(), http.StatusBadRequest)
		return
	}

	primaryEndpoint := (&url.URL{
		Scheme: parsedURL.Scheme,
		Host:   parsedURL.Host,
		Path:   "/api/cluster/replicas/register",
	}).String()
	if !isValidRedirectUrl(primaryEndpoint) {
		http.Error(w, "Invalid Primary Endpoint URL", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, primaryEndpoint, bytes.NewReader(registerPayload))
	if err != nil {
		http.Error(w, "Failed to create request: "+err.Error(), http.StatusInternalServerError)
		return
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-API-Key", req.APIToken)
	httpReq.Header.Set("X-Shield-Request", "true")

	configLock.RLock()
	verifyTLS := config.VerifyUpstreamTLS
	configLock.RUnlock()

	client := newClusterHTTPClient(8*time.Second, verifyTLS)

	resp, err := client.Do(httpReq)
	if err != nil {
		slog.Error("Cluster join connection failed", "url", primaryEndpoint, "error", err)
		http.Error(w, fmt.Sprintf("Could not connect to Primary ShieldDNS at %s: %v", req.PrimaryURL, err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		http.Error(w, fmt.Sprintf("Primary rejected registration (Status %d): %s", resp.StatusCode, string(body)), resp.StatusCode)
		return
	}

	var regResult struct {
		Success   bool                `json:"success"`
		ReplicaID string              `json:"replica_id"`
		Config    ClusterConfigExport `json:"config"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&regResult); err != nil {
		http.Error(w, "Failed to parse Primary response: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Apply exported config onto this replica
	if err := applyClusterExport(regResult.Config, req.PrimaryURL, req.APIToken, req.InstanceType, req.FailoverMode); err != nil {
		http.Error(w, "Failed to apply synced configuration: "+err.Error(), http.StatusInternalServerError)
		return
	}

	atomic.StoreInt32(&clusterConnLost, 0)
	setClusterLastSyncError("")
	restartClusterSyncLoop()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":       true,
		"replica_id":    regResult.ReplicaID,
		"instance_type": req.InstanceType,
		"message":       "Successfully joined cluster as Replica.",
	})
}

// handleClusterSync triggers an immediate manual pull from the Primary node
func handleClusterSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	configLock.RLock()
	role := config.ClusterRole
	primaryURL := config.ClusterPrimaryURL
	apiToken := config.ClusterPrimaryToken
	instType := config.ClusterInstanceType
	failover := config.ClusterFailoverMode
	configLock.RUnlock()

	if role != "replica" || primaryURL == "" || apiToken == "" {
		http.Error(w, "This node is not configured as a cluster replica", http.StatusBadRequest)
		return
	}

	err := performReplicaSync(primaryURL, apiToken, instType, failover)
	if err != nil {
		atomic.StoreInt32(&clusterConnLost, 1)
		setClusterLastSyncError(err.Error())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   err.Error(),
			"message": "Connection to Primary node lost. Cached settings and fallback password remain active.",
		})
		return
	}

	atomic.StoreInt32(&clusterConnLost, 0)
	setClusterLastSyncError("")
	restartClusterSyncLoop()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Configuration successfully synced from Primary node.",
	})
}

// handleClusterLeave turns this node back into a standalone instance
func handleClusterLeave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	configLock.Lock()
	config.ClusterRole = "standalone"
	config.ClusterPrimaryURL = ""
	config.ClusterPrimaryToken = ""
	config.ClusterFailoverMode = false
	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		http.Error(w, "Failed to update configuration", http.StatusInternalServerError)
		return
	}
	configLock.Unlock()

	atomic.StoreInt32(&clusterConnLost, 0)
	setClusterLastSyncError("")
	restartClusterSyncLoop()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// handleClusterUpdateSettings allows updating cluster options like sync interval or instance type
func handleClusterUpdateSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Role             string            `json:"role"`
		InstanceType     string            `json:"instance_type"`
		NodeName         string            `json:"node_name"`
		LogSharingMode   string            `json:"log_sharing_mode"`
		WorkerDomain     *string           `json:"worker_domain"`
		FailoverMode     *bool             `json:"failover_mode"`
		SyncInterval     *int              `json:"sync_interval"`
		LocalMappings    map[string]string `json:"local_mappings"`
		ExcludedMappings []string          `json:"excluded_mappings"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	configLock.Lock()
	if req.Role != "" {
		config.ClusterRole = req.Role
	}
	if req.InstanceType == "public" || req.InstanceType == "private" || req.InstanceType == "hybrid" {
		config.ClusterInstanceType = req.InstanceType
	}
	if req.NodeName != "" {
		config.ClusterNodeName = strings.TrimSpace(req.NodeName)
	}
	if req.WorkerDomain != nil {
		config.ClusterWorkerDomain = strings.TrimSpace(strings.ToLower(*req.WorkerDomain))
	}
	if req.LogSharingMode == "local_only" || req.LogSharingMode == "push_to_primary" || req.LogSharingMode == "full_sync" {
		config.ClusterLogSharingMode = req.LogSharingMode
	}
	if req.FailoverMode != nil {
		config.ClusterFailoverMode = *req.FailoverMode
	}
	if req.SyncInterval != nil && *req.SyncInterval >= 0 {
		config.ClusterSyncInterval = *req.SyncInterval
	}
	if req.LocalMappings != nil {
		config.ClusterLocalMappings = req.LocalMappings
	}
	if req.ExcludedMappings != nil {
		config.ClusterExcludedMappings = req.ExcludedMappings
	}
	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}
	configLock.Unlock()

	configLock.RLock()
	currentRole := config.ClusterRole
	currentPURL := config.ClusterPrimaryURL
	currentPTok := config.ClusterPrimaryToken
	currentIType := config.ClusterInstanceType
	currentFailover := config.ClusterFailoverMode
	configLock.RUnlock()

	if currentRole == "replica" && currentPURL != "" && currentPTok != "" {
		go func() {
			_ = performReplicaSync(currentPURL, currentPTok, currentIType, currentFailover)
		}()
	}
	restartClusterSyncLoop()

	go updateCorefile()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
