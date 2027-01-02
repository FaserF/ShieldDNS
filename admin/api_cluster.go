package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"

	"log/slog"
	"net"
	"net/http"

	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	clusterConnLost      int32 // atomic: 1 = lost, 0 = healthy
	clusterLastSyncError string
	clusterErrMu         sync.RWMutex
	clusterSyncMu        sync.Mutex
)

func getClusterLastSyncError() string {
	clusterErrMu.RLock()
	defer clusterErrMu.RUnlock()
	return clusterLastSyncError
}

func setClusterLastSyncError(msg string) {
	clusterErrMu.Lock()
	clusterLastSyncError = msg
	clusterErrMu.Unlock()
}

var (
	clusterTransportVerified   = buildClusterTransport(true)
	clusterTransportUnverified = buildClusterTransport(false)
)

func buildClusterTransport(verifyTLS bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err == nil {
				if ip := net.ParseIP(host); ip != nil {
					if ip.Equal(net.ParseIP("169.254.169.254")) || ip.IsLinkLocalUnicast() {
						return nil, fmt.Errorf("connection to metadata/link-local address forbidden: %s", host)
					}
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !verifyTLS},
		MaxIdleConns:    50,
		IdleConnTimeout: 60 * time.Second,
	}
}

// newClusterHTTPClient returns an http.Client reusing shared transports with SSRF protections.
func newClusterHTTPClient(timeout time.Duration, verifyTLS bool) *http.Client {
	tr := clusterTransportUnverified
	if verifyTLS {
		tr = clusterTransportVerified
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

// handleClusterStatus returns current cluster topology & status
func handleClusterStatus(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	role := config.ClusterRole
	instanceType := config.ClusterInstanceType
	nodeName := config.ClusterNodeName
	logSharingMode := config.ClusterLogSharingMode
	if logSharingMode == "" {
		logSharingMode = "local_only"
	}
	primaryURL := config.ClusterPrimaryURL
	syncInterval := config.ClusterSyncInterval
	failoverMode := config.ClusterFailoverMode
	lastSync := config.ClusterLastSync
	replicas := append([]ClusterReplica{}, config.ClusterReplicas...)
	configLock.RUnlock()

	connLost := atomic.LoadInt32(&clusterConnLost) == 1

	type ReplicaInfo struct {
		ID           string    `json:"id"`
		Name         string    `json:"name"`
		URL          string    `json:"url"`
		InstanceType string    `json:"instance_type"`
		CreatedAt    time.Time `json:"created_at"`
		LastSeen     time.Time `json:"last_seen"`
		LastSync     time.Time `json:"last_sync"`
	}

	sanitizedReplicas := make([]ReplicaInfo, len(replicas))
	for i, rep := range replicas {
		sanitizedReplicas[i] = ReplicaInfo{
			ID:           rep.ID,
			Name:         rep.Name,
			URL:          rep.URL,
			InstanceType: rep.InstanceType,
			CreatedAt:    rep.CreatedAt,
			LastSeen:     rep.LastSeen,
			LastSync:     rep.LastSync,
		}
	}

	res := map[string]interface{}{
		"role":              role,
		"instance_type":     instanceType,
		"node_name":         nodeName,
		"log_sharing_mode":  logSharingMode,
		"primary_url":       primaryURL,
		"sync_interval":     syncInterval,
		"failover_mode":     failoverMode,
		"last_sync":         lastSync,
		"worker_domain":     config.ClusterWorkerDomain,
		"connection_lost":   connLost,
		"last_sync_error":   getClusterLastSyncError(),
		"replicas":          sanitizedReplicas,
		"replica_count":     len(replicas),
		"local_mappings":    config.ClusterLocalMappings,
		"excluded_mappings": config.ClusterExcludedMappings,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

// handleClusterConnectionStatus is a lightweight public endpoint to check if replica has connection to primary
func handleClusterConnectionStatus(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	role := config.ClusterRole
	primaryURL := config.ClusterPrimaryURL
	lastSync := config.ClusterLastSync
	configLock.RUnlock()

	connLost := atomic.LoadInt32(&clusterConnLost) == 1

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"role":            role,
		"primary_url":     primaryURL,
		"connection_lost": connLost,
		"last_sync":       lastSync,
		"last_error":      getClusterLastSyncError(),
	})
}

// handleClusterRegisterReplica is called ON PRIMARY by a new or existing replica via API Token
func handleClusterRegisterReplica(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Name         string `json:"name"`
		URL          string `json:"url"`
		InstanceType string `json:"instance_type"`
		FailoverMode bool   `json:"failover_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.InstanceType != "public" && req.InstanceType != "private" && req.InstanceType != "hybrid" {
		req.InstanceType = "private"
	}
	if req.Name == "" {
		req.Name = "ShieldDNS Replica"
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
	var matchedKey *APIKey

	configLock.Lock()
	for _, k := range config.APIKeys {
		if subtle.ConstantTimeCompare([]byte(k.TokenHash), []byte(tokenHashed)) == 1 {
			matchedKey = &k
			break
		}
	}

	if matchedKey == nil || !hasPermission(matchedKey, "cluster:sync") {
		configLock.Unlock()
		http.Error(w, "Forbidden: Invalid token or missing 'cluster:sync' / 'admin:all' permission", http.StatusForbidden)
		return
	}

	if config.ClusterRole != "primary" {
		config.ClusterRole = "primary" // Auto-promote to primary if accepting replicas
	}

	replicaID := fmt.Sprintf("rep-%d", time.Now().UnixNano())
	now := time.Now().UTC()

	// Check if this token was already used by a replica
	foundIdx := -1
	for i, rep := range config.ClusterReplicas {
		if subtle.ConstantTimeCompare([]byte(rep.TokenHash), []byte(tokenHashed)) == 1 {
			foundIdx = i
			replicaID = rep.ID
			break
		}
	}

	newRep := ClusterReplica{
		ID:           replicaID,
		Name:         req.Name,
		URL:          req.URL,
		TokenHash:    tokenHashed,
		InstanceType: req.InstanceType,
		CreatedAt:    now,
		LastSeen:     now,
		LastSync:     now,
	}

	if foundIdx >= 0 {
		newRep.CreatedAt = config.ClusterReplicas[foundIdx].CreatedAt
		config.ClusterReplicas[foundIdx] = newRep
	} else {
		config.ClusterReplicas = append(config.ClusterReplicas, newRep)
	}

	primaryDomain := config.AdminDomain
	if primaryDomain == "" {
		primaryDomain = r.Host
	}
	primaryURL := "https://" + primaryDomain

	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}
	configLock.Unlock()

	// Export tailored config for this replica
	exported := buildClusterConfigExport(req.InstanceType, primaryURL, req.FailoverMode)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":    true,
		"replica_id": replicaID,
		"config":     exported,
	})
}

// handleClusterGetReplicaConfig is called ON PRIMARY by a replica during periodic or manual sync
func handleClusterGetReplicaConfig(w http.ResponseWriter, r *http.Request) {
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

	configLock.Lock()
	var repType = "private"
	var found = false
	reportedName := strings.TrimSpace(r.Header.Get("X-Cluster-Node-Name"))
	reportedShedding := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Cluster-Shedding")), "true")
	now := time.Now().UTC()
	for i, rep := range config.ClusterReplicas {
		if subtle.ConstantTimeCompare([]byte(rep.TokenHash), []byte(tokenHashed)) == 1 {
			config.ClusterReplicas[i].LastSeen = now
			config.ClusterReplicas[i].LastSync = now
			config.ClusterReplicas[i].EmergencyShedding = reportedShedding
			if config.ClusterReplicas[i].DNSTarget == "" && rep.URL != "" {
				config.ClusterReplicas[i].DNSTarget = resolvePeerDNSTarget(rep.URL)
			}
			if reportedName != "" {
				config.ClusterReplicas[i].Name = reportedName
			}
			repType = rep.InstanceType
			found = true
			break
		}
	}
	if found {
		if config.ClusterRole != "primary" {
			config.ClusterRole = "primary"
			slog.Info("Auto-promoted node to primary on replica connection", "replica_type", repType, "reported_name", reportedName)
		}
		_ = saveConfigNoLock()
	}
	primaryDomain := config.AdminDomain
	if primaryDomain == "" {
		primaryDomain = r.Host
	}
	primaryURL := "https://" + primaryDomain
	primaryShedding := config.EmergencySheddingActive
	configLock.Unlock()

	if !found {
		http.Error(w, "Replica not registered or token revoked", http.StatusForbidden)
		return
	}

	if primaryShedding {
		go evaluatePeerOffload()
	}

	exported := buildClusterConfigExport(repType, primaryURL, false)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(exported)
}

// handleClusterRevokeReplica is called ON PRIMARY by Admin to disconnect a replica
func handleClusterRevokeReplica(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "Missing replica id", http.StatusBadRequest)
		return
	}

	configLock.Lock()
	filtered := make([]ClusterReplica, 0, len(config.ClusterReplicas))
	for _, rep := range config.ClusterReplicas {
		if rep.ID != id {
			filtered = append(filtered, rep)
		}
	}
	config.ClusterReplicas = filtered
	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		http.Error(w, "Failed to update config", http.StatusInternalServerError)
		return
	}
	configLock.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
