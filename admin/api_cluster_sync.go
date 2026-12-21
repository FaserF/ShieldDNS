package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// performReplicaSync performs an HTTP GET to retrieve latest exported configuration from Primary
func performReplicaSync(primaryURL, apiToken, instType string, failover bool) error {
	clusterSyncMu.Lock()
	defer clusterSyncMu.Unlock()

	if !isValidRedirectUrl(primaryURL) {
		return fmt.Errorf("invalid or disallowed primary URL: %s", primaryURL)
	}

	parsedURL, err := url.Parse(primaryURL)
	if err != nil {
		return fmt.Errorf("failed to parse primary URL: %w", err)
	}
	if err := isSafeClusterTarget(parsedURL); err != nil {
		return fmt.Errorf("invalid host in primary URL: %w", err)
	}

	endpoint := (&url.URL{
		Scheme: parsedURL.Scheme,
		Host:   parsedURL.Host,
		Path:   "/api/cluster/replicas/sync",
	}).String()

	if !isValidRedirectUrl(endpoint) {
		return fmt.Errorf("invalid cluster sync endpoint: %s", endpoint)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}

	req.Header.Set("X-API-Key", apiToken)
	req.Header.Set("X-Shield-Request", "true")

	configLock.RLock()
	verifyTLS := config.VerifyUpstreamTLS
	localNodeName := config.ClusterNodeName
	localShedding := config.EmergencySheddingActive
	configLock.RUnlock()

	if strings.TrimSpace(localNodeName) != "" {
		req.Header.Set("X-Cluster-Node-Name", strings.TrimSpace(localNodeName))
	}
	if localShedding {
		req.Header.Set("X-Cluster-Shedding", "true")
	} else {
		req.Header.Set("X-Cluster-Shedding", "false")
	}

	client := newClusterHTTPClient(20*time.Second, verifyTLS)

	resp, err := client.Do(req)
	if err != nil {
		// Retry once on transient network error before logging an error
		time.Sleep(2 * time.Second)
		retryReq := req.Clone(ctx)
		resp, err = client.Do(retryReq)
	}
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "context deadline exceeded") {
			slog.Debug("Network error contacting primary (cluster sync)", "error", err)
		} else {
			slog.Error("Network error contacting primary", "error", err)
		}
		return fmt.Errorf("network error contacting primary: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return fmt.Errorf("primary returned HTTP %d: %s", resp.StatusCode, string(b))
	}

	var exp ClusterConfigExport
	if err := json.NewDecoder(resp.Body).Decode(&exp); err != nil {
		return fmt.Errorf("failed to decode primary config: %w", err)
	}

	if err := applyClusterExport(exp, primaryURL, apiToken, instType, failover); err != nil {
		return err
	}

	setPrimaryPeerStatus(exp.PrimaryEmergencyShedding, exp.PrimaryDNSTarget)
	go evaluatePeerOffload()

	// Trigger log synchronization exclusively during regular cluster sync
	go func() {
		if err := SyncClusterLogs(); err != nil {
			slog.Warn("Cluster log sync failed", "error", err)
		}
	}()

	return nil
}

// applyClusterExport updates local configuration with exported values
func applyClusterExport(exp ClusterConfigExport, primaryURL, apiToken, instType string, failover bool) error {
	configLock.Lock()

	mergedMappings := mergeClusterMappings(exp.CustomMappings, config.ClusterLocalMappings, config.ClusterExcludedMappings)

	listsChanged := !listsEqual(config.Lists, exp.Lists) || !listsEqual(config.Allowlists, exp.Allowlists)
	customRulesChanged := config.FilteringEnabled != exp.FilteringEnabled ||
		!slices.Equal(config.CustomBlocked, exp.CustomBlocked) ||
		!slices.Equal(config.CustomAllowed, exp.CustomAllowed) ||
		!slices.Equal(config.BlockedServices, exp.BlockedServices) ||
		config.SafeSearchEnabled != exp.SafeSearchEnabled ||
		config.YouTubeRestriction != exp.YouTubeRestriction ||
		!maps.Equal(config.CustomMappings, mergedMappings)
	maliciousNewlyEnabled := exp.MaliciousIPBlockingEnabled && !config.MaliciousIPBlockingEnabled

	config.ClusterRole = "replica"
	config.ClusterPrimaryURL = primaryURL
	config.ClusterPrimaryToken = apiToken
	config.ClusterInstanceType = instType
	config.ClusterFailoverMode = failover
	config.ClusterLastSync = time.Now().UTC()
	if exp.ClusterLogSharingMode != "" {
		config.ClusterLogSharingMode = exp.ClusterLogSharingMode
	}
	config.ClusterWorkerDomain = exp.ClusterWorkerDomain

	// Password fallback: sync hash if provided
	if exp.AdminPasswordHashed != "" {
		config.AdminPasswordHashed = exp.AdminPasswordHashed
		config.SetupDone = true
	}

	// Overwrite filtering and rule settings from Primary (Always Primary Wins)
	config.FilteringEnabled = exp.FilteringEnabled

	// Preserve local emergency shedding state on replica to protect local node RAM
	mergedLists, hasSuspended, shedLists := mergeClusterListsPreservingShed(config.Lists, exp.Lists, config.EmergencyShedLists)
	config.Lists = mergedLists
	config.EmergencySheddingActive = hasSuspended
	config.EmergencyShedLists = shedLists
	config.Allowlists = exp.Allowlists
	normalizeListPriorities(&config)
	config.CustomBlocked = exp.CustomBlocked
	config.CustomAllowed = exp.CustomAllowed
	config.CustomMappings = mergedMappings
	if exp.SplitMappings != nil {
		config.SplitMappings = append([]SplitMapping(nil), exp.SplitMappings...)
	} else {
		config.SplitMappings = nil
	}
	config.AutoblockWhitelist = exp.AutoblockWhitelist
	config.BlockedCountries = exp.BlockedCountries
	config.SmartSelectionPolicy = exp.SmartSelectionPolicy
	config.ServeStale = exp.ServeStale
	config.DNSSECEnabled = exp.DNSSECEnabled
	config.AbuseDetectionEnabled = exp.AbuseDetectionEnabled
	config.AbuseDGAThreshold = exp.AbuseDGAThreshold
	config.AbuseDGAMinLen = exp.AbuseDGAMinLen
	config.MaliciousIPBlockingEnabled = exp.MaliciousIPBlockingEnabled
	config.MaliciousIPInterval = exp.MaliciousIPInterval
	config.VerifyUpstreamTLS = exp.VerifyUpstreamTLS
	config.PreferEncrypted = exp.PreferEncrypted
	config.DoH3Enabled = exp.DoH3Enabled
	config.RateLimitRate = exp.RateLimitRate
	config.RateLimitBurst = exp.RateLimitBurst
	config.ECHOptimizationEnabled = exp.ECHOptimizationEnabled
	config.DNSRebindingProtection = exp.DNSRebindingProtection
	config.StripECS = exp.StripECS
	if exp.RoutingRules != nil {
		config.RoutingRules = exp.RoutingRules
	}
	if exp.WireGuardGateway != "" {
		config.WireGuardGateway = exp.WireGuardGateway
	}
	config.YouTubeAdblockEnabled = exp.YouTubeAdblockEnabled
	config.TwitchAdblockEnabled = exp.TwitchAdblockEnabled
	config.RedditAdblockEnabled = exp.RedditAdblockEnabled
	config.SpotifyAdblockEnabled = exp.SpotifyAdblockEnabled
	config.SocialAdblockEnabled = exp.SocialAdblockEnabled
	config.SmartTVAdblockEnabled = exp.SmartTVAdblockEnabled
	if exp.BlockedServices != nil {
		config.BlockedServices = exp.BlockedServices
	}
	config.SafeSearchEnabled = exp.SafeSearchEnabled
	if exp.YouTubeRestriction != "" {
		config.YouTubeRestriction = exp.YouTubeRestriction
	}
	if exp.VPNCountryProxies != nil {
		config.VPNCountryProxies = exp.VPNCountryProxies
	}
	if exp.VPNProvider != "" {
		config.VPNProvider = exp.VPNProvider
	}
	if exp.VPNMode != "" {
		config.VPNMode = exp.VPNMode
	}
	if exp.VPNDefaultCountry != "" {
		config.VPNDefaultCountry = exp.VPNDefaultCountry
	}
	if exp.VPNProxyURL != "" {
		config.VPNProxyURL = exp.VPNProxyURL
	}
	if exp.VPNInterface != "" {
		config.VPNInterface = exp.VPNInterface
	}
	if exp.VPNConfigContent != "" {
		config.VPNConfigContent = exp.VPNConfigContent
	}
	if exp.VPNUsername != "" {
		config.VPNUsername = exp.VPNUsername
	}
	if exp.VPNPassword != "" {
		config.VPNPassword = exp.VPNPassword
	}
	if exp.VPNDNSUpstream != "" {
		config.VPNDNSUpstream = exp.VPNDNSUpstream
	}
	if exp.GeoProxyIP != "" {
		config.GeoProxyIP = exp.GeoProxyIP
	}
	if exp.NextDNSProfileID != "" {
		config.NextDNSProfileID = exp.NextDNSProfileID
	}
	if exp.NextDNSAPIKey != "" {
		config.NextDNSAPIKey = exp.NextDNSAPIKey
	}
	if exp.NextDNSMonthlyLimit > 0 {
		config.NextDNSMonthlyLimit = exp.NextDNSMonthlyLimit
	}
	config.NextDNSYouTube = exp.NextDNSYouTube
	config.NextDNSReddit = exp.NextDNSReddit
	if exp.SNIProxyPort > 0 {
		config.SNIProxyPort = exp.SNIProxyPort
	}
	if exp.BlockedClients != nil {
		config.BlockedClients = exp.BlockedClients
	}
	if exp.BlockedClientsInfo != nil {
		config.BlockedClientsInfo = exp.BlockedClientsInfo
	}
	if exp.ClientRules != nil {
		config.ClientRules = exp.ClientRules
	}
	if exp.ClientAliases != nil {
		config.ClientAliases = exp.ClientAliases
	}
	config.MCPServerEnabled = exp.MCPServerEnabled
	if exp.APIKeys != nil {
		config.APIKeys = exp.APIKeys
	}
	if exp.Groups != nil {
		config.Groups = exp.Groups
	}
	if exp.Schedules != nil {
		config.Schedules = exp.Schedules
	}
	if exp.QuickRules != nil {
		config.QuickRules = exp.QuickRules
	}
	if exp.LocalRecords != nil {
		config.LocalRecords = exp.LocalRecords
	}
	if exp.LocalPTRUpstreams != nil {
		config.LocalPTRUpstreams = exp.LocalPTRUpstreams
	}
	config.AutoPTR = exp.AutoPTR
	config.CNAMECloakingEnabled = exp.CNAMECloakingEnabled
	config.FilterAAAA = exp.FilterAAAA
	if exp.FilterAAAADomains != nil {
		config.FilterAAAADomains = exp.FilterAAAADomains
	}
	if exp.TrustedHostDomains != nil {
		config.TrustedHostDomains = exp.TrustedHostDomains
	}
	if exp.AdminDomain != "" {
		config.AdminDomain = exp.AdminDomain
		setAtomicAdminDomain(config.AdminDomain)
	}
	if exp.AIRules != nil {
		config.AIRules = make(map[string]AIRuleMetadata, len(exp.AIRules))
		for k, v := range exp.AIRules {
			config.AIRules[k] = v
		}
	}
	config.AIEnabled = exp.AIEnabled
	if exp.AIBaseURL != "" {
		config.AIBaseURL = rewriteLoopbackAIURL(exp.AIBaseURL, primaryURL)
	}
	if exp.AIModel != "" {
		config.AIModel = exp.AIModel
	}
	if exp.AIAPIKey != "" {
		config.AIAPIKey = exp.AIAPIKey
	}
	if exp.AITimeoutSeconds > 0 {
		config.AITimeoutSeconds = exp.AITimeoutSeconds
	}
	if exp.BlockPageIP != "" {
		config.BlockPageIP = exp.BlockPageIP
	}
	config.SmartBlockEngineEnabled = exp.SmartBlockEngineEnabled
	config.AutoCompressBlocklists = exp.AutoCompressBlocklists
	config.ListCacheEnabled = exp.ListCacheEnabled
	if exp.ListFetchConcurrency > 0 {
		config.ListFetchConcurrency = exp.ListFetchConcurrency
	}
	config.PolicyProxyFastMappings = exp.PolicyProxyFastMappings
	if exp.NegativeCacheTTLSeconds >= 0 {
		config.NegativeCacheTTLSeconds = exp.NegativeCacheTTLSeconds
	}
	config.GeoACLPrivateFastAllow = exp.GeoACLPrivateFastAllow
	config.GeoBlockOnReplicas = exp.GeoBlockOnReplicas
	if exp.ReplicaRetentionDays >= 0 {
		config.ReplicaRetentionDays = exp.ReplicaRetentionDays
	}
	if exp.StatsRefreshIntervalSeconds > 0 {
		config.StatsRefreshIntervalSeconds = exp.StatsRefreshIntervalSeconds
	}
	if exp.NextDNSQuotaSyncIntervalMinutes > 0 {
		config.NextDNSQuotaSyncIntervalMinutes = exp.NextDNSQuotaSyncIntervalMinutes
	}
	if config.MaxQueryRows <= 0 {
		config.MaxQueryRows = 500000
	}
	config.AIAutoBlockThreats = exp.AIAutoBlockThreats
	config.AIAutoBlockAds = exp.AIAutoBlockAds
	config.AIAutoFlagFalsePositives = exp.AIAutoFlagFalsePositives
	if exp.AIConfidenceThreshold > 0 {
		config.AIConfidenceThreshold = exp.AIConfidenceThreshold
	}
	if exp.AIAuditIntervalMinutes > 0 {
		config.AIAuditIntervalMinutes = exp.AIAuditIntervalMinutes
	}

	// Configure DNS Upstream: if failover mode is set, use Primary as first upstream!
	if failover && primaryURL != "" {
		u, err := url.Parse(primaryURL)
		if err == nil {
			primaryHost := u.Hostname()
			if net.ParseIP(primaryHost) != nil {
				// Put Primary as topmost upstream
				config.Upstreams = append([]string{primaryHost}, exp.Upstreams...)
			} else {
				config.Upstreams = exp.Upstreams
			}
		} else {
			config.Upstreams = exp.Upstreams
		}
	} else {
		config.Upstreams = exp.Upstreams
	}
	config.UpstreamDoT = exp.UpstreamDoT

	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		return err
	}
	cfgClone := config.Clone()
	configLock.Unlock()
	ReloadPolicySnapshot()
	InvalidateNextDNSPatternCache()

	attributionEmpty := EngineBlockedDomainCount() == 0

	if !testMode {
		go func(countries []string, maliciousEnabled, maliciousTrigger bool) {
			geoDir := getGeoCacheDir()
			for _, c := range countries {
				cc := strings.ToLower(strings.TrimSpace(c))
				if len(cc) != 2 || cc[0] < 'a' || cc[0] > 'z' || cc[1] < 'a' || cc[1] > 'z' {
					continue
				}
				zonePath := filepath.Join(geoDir, cc+".zone")
				if _, err := os.Stat(zonePath); os.IsNotExist(err) {
					_ = syncCountryIPs(cc)
					time.Sleep(300 * time.Millisecond)
				}
			}
			maliciousMu.RLock()
			maliciousEmpty := len(maliciousIPList) == 0
			maliciousMu.RUnlock()
			if maliciousEnabled && (maliciousTrigger || maliciousEmpty) {
				_ = syncMaliciousIPs(false)
			}
			corefileChanged := updateCorefile()
			dnsCmdLock.Lock()
			coreDNSRunning := dnsCmd != nil && dnsCmd.Process != nil
			dnsCmdLock.Unlock()
			if corefileChanged || !coreDNSRunning {
				restartCoreDNS()
			}
		}(exp.BlockedCountries, exp.MaliciousIPBlockingEnabled, maliciousNewlyEnabled)

		if listsChanged || attributionEmpty {
			go updateBlocklist(nil, false)
		} else if customRulesChanged {
			go reloadRulesFastNoLock(cfgClone)
		}
	}

	return nil
}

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
		if rep.TokenHash == tokenHashed {
			authorized = true
			break
		}
	}
	if !authorized {
		for _, k := range config.APIKeys {
			if k.TokenHash == tokenHashed && hasPermission(&k, "cluster:sync") {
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

