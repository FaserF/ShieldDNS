package main

import (
	"encoding/json"

	"fmt"
	"log/slog"
	"net/http"

	"strings"
)

func handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var newConfig Config
		if err := json.NewDecoder(r.Body).Decode(&newConfig); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Validation for SIEM sinks to prevent path injection
		for _, s := range newConfig.SIEMSinks {
			if err := validateSinkTarget(s.Target, s.Type == "file"); err != nil {
				http.Error(w, fmt.Sprintf("Invalid SIEM sink target: %v", err), http.StatusBadRequest)
				return
			}
		}

		if newConfig.WebhookURL != "" && !isValidRedirectUrl(newConfig.WebhookURL) {
			http.Error(w, "Invalid WebhookURL: must be a valid http or https URL", http.StatusBadRequest)
			return
		}
		if newConfig.ClusterPrimaryURL != "" && !isValidRedirectUrl(newConfig.ClusterPrimaryURL) {
			http.Error(w, "Invalid ClusterPrimaryURL: must be a valid http or https URL", http.StatusBadRequest)
			return
		}
		if newConfig.AIBaseURL != "" && !isValidRedirectUrl(newConfig.AIBaseURL) {
			http.Error(w, "Invalid AIBaseURL: must be a valid http or https URL", http.StatusBadRequest)
			return
		}
		for _, l := range newConfig.Lists {
			if l.URL != "" && !strings.HasPrefix(l.URL, "file://") && !isValidRedirectUrl(l.URL) {
				http.Error(w, "Invalid blocklist URL: must be a valid http or https URL", http.StatusBadRequest)
				return
			}
		}
		for _, l := range newConfig.Allowlists {
			if l.URL != "" && !strings.HasPrefix(l.URL, "file://") && !isValidRedirectUrl(l.URL) {
				http.Error(w, "Invalid allowlist URL: must be a valid http or https URL", http.StatusBadRequest)
				return
			}
		}
		configLock.Lock()
		// Preserve fields that might not be sent in a partial update
		if len(newConfig.BlockedCountries) == 0 {
			newConfig.BlockedCountries = config.BlockedCountries
		}
		if len(newConfig.BlockedClients) == 0 {
			newConfig.BlockedClients = config.BlockedClients
		}
		if len(newConfig.AutoblockWhitelist) == 0 {
			newConfig.AutoblockWhitelist = config.AutoblockWhitelist
		}
		if newConfig.TrustedHostDomains == nil {
			newConfig.TrustedHostDomains = config.TrustedHostDomains
		}
		if len(newConfig.CustomBlocked) == 0 {
			newConfig.CustomBlocked = config.CustomBlocked
		}
		if len(newConfig.CustomAllowed) == 0 {
			newConfig.CustomAllowed = config.CustomAllowed
		}
		if newConfig.CustomMappings == nil {
			newConfig.CustomMappings = config.CustomMappings
		}
		if newConfig.RoutingRules == nil {
			newConfig.RoutingRules = config.RoutingRules
		}
		if newConfig.WireGuardGateway == "" {
			newConfig.WireGuardGateway = config.WireGuardGateway
		}
		if newConfig.VPNProvider == "" {
			newConfig.VPNProvider = config.VPNProvider
		}
		if newConfig.VPNMode == "" {
			newConfig.VPNMode = config.VPNMode
		}
		if newConfig.VPNDefaultCountry == "" {
			newConfig.VPNDefaultCountry = config.VPNDefaultCountry
		}
		if newConfig.VPNCountryProxies == nil {
			newConfig.VPNCountryProxies = config.VPNCountryProxies
		}
		if newConfig.VPNPassword == "" || newConfig.VPNPassword == "********" {
			newConfig.VPNPassword = config.VPNPassword
		}
		if newConfig.NextDNSAPIKey == "" || newConfig.NextDNSAPIKey == "********" {
			newConfig.NextDNSAPIKey = config.NextDNSAPIKey
		}
		if newConfig.NextDNSProfileID == "" && config.NextDNSProfileID != "" {
			newConfig.NextDNSProfileID = config.NextDNSProfileID
		}
		if newConfig.NextDNSMonthlyLimit <= 0 && config.NextDNSMonthlyLimit > 0 {
			newConfig.NextDNSMonthlyLimit = config.NextDNSMonthlyLimit
		}
		if newConfig.SNIProxyPort <= 0 {
			if config.SNIProxyPort > 0 {
				newConfig.SNIProxyPort = config.SNIProxyPort
			} else {
				newConfig.SNIProxyPort = 8444
			}
		}
		if newConfig.LocalPTRUpstreams == nil {
			newConfig.LocalPTRUpstreams = config.LocalPTRUpstreams
		}
		if newConfig.ClientRules == nil {
			newConfig.ClientRules = config.ClientRules
		}
		if newConfig.BlockedServices == nil {
			newConfig.BlockedServices = config.BlockedServices
		}
		if newConfig.YouTubeRestriction == "" {
			newConfig.YouTubeRestriction = config.YouTubeRestriction
		}
		if newConfig.AIRules == nil {
			newConfig.AIRules = config.AIRules
		}

		// Security: Prevent blocking the server's host country
		if detectedServerCountry != "" || newConfig.ServerCountry != "" {
			for _, bc := range newConfig.BlockedCountries {
				if (detectedServerCountry != "" && strings.EqualFold(bc, detectedServerCountry)) ||
					(newConfig.ServerCountry != "" && strings.EqualFold(bc, newConfig.ServerCountry)) {
					http.Error(w, fmt.Sprintf("Cannot block the country where ShieldDNS is running (%s). This country is protected to ensure system accessibility.", bc), http.StatusBadRequest)
					configLock.Unlock()
					return
				}
			}
		}

		// Validate that critical clients are not being blocked manually via config
		for _, bip := range newConfig.BlockedClients {
			if bip == "DoH Proxy" || bip == "127.0.0.1" || bip == "::1" || bip == "localhost" {
				http.Error(w, "Cannot block critical internal clients (DoH Proxy, localhost, loopback). Please remove these entries from the Blocked Clients list.", http.StatusBadRequest)
				configLock.Unlock()
				return
			}
		}
		if newConfig.BlockedClientsInfo == nil {
			newConfig.BlockedClientsInfo = config.BlockedClientsInfo
		}
		if newConfig.ClientAliases == nil {
			newConfig.ClientAliases = config.ClientAliases
		}
		if newConfig.APIKeys == nil {
			newConfig.APIKeys = config.APIKeys
		} else if newConfig.APIKeys != nil && config.APIKeys != nil {
			// Restore masked token hashes
			for i, newKey := range newConfig.APIKeys {
				if newKey.TokenHash == "********" {
					matched := false
					for _, oldKey := range config.APIKeys {
						if oldKey.ID == newKey.ID || (oldKey.Name != "" && oldKey.Name == newKey.Name) {
							newConfig.APIKeys[i].TokenHash = oldKey.TokenHash
							matched = true
							break
						}
					}
					if !matched && i < len(config.APIKeys) && config.APIKeys[i].TokenHash != "********" {
						newConfig.APIKeys[i].TokenHash = config.APIKeys[i].TokenHash
					}
				}
			}
			for _, k := range newConfig.APIKeys {
				if k.TokenHash == "********" {
					newConfig.APIKeys = config.APIKeys
					break
				}
			}
		}
		if len(newConfig.Lists) == 0 {
			newConfig.Lists = config.Lists
		}
		if len(newConfig.Allowlists) == 0 {
			newConfig.Allowlists = config.Allowlists
		}
		if newConfig.AdminPasswordHashed == "" || newConfig.AdminPasswordHashed == "********" {
			newConfig.AdminPasswordHashed = config.AdminPasswordHashed
		}
		if newConfig.LastLogin.IsZero() {
			newConfig.LastLogin = config.LastLogin
		}
		if newConfig.PreviousLogin.IsZero() {
			newConfig.PreviousLogin = config.PreviousLogin
		}
		if !newConfig.SetupDone {
			newConfig.SetupDone = config.SetupDone
		}
		if newConfig.DoHRateLimit == 0 {
			newConfig.DoHRateLimit = config.DoHRateLimit
		}
		if newConfig.RetentionDays == 0 {
			newConfig.RetentionDays = config.RetentionDays
		}
		if newConfig.ListFetchConcurrency <= 0 {
			newConfig.ListFetchConcurrency = config.ListFetchConcurrency
			if newConfig.ListFetchConcurrency <= 0 {
				newConfig.ListFetchConcurrency = 6
			}
		} else if newConfig.ListFetchConcurrency > 32 {
			newConfig.ListFetchConcurrency = 32
		}
		if newConfig.NegativeCacheTTLSeconds < 0 {
			newConfig.NegativeCacheTTLSeconds = 0
		} else if newConfig.NegativeCacheTTLSeconds > 3600 {
			newConfig.NegativeCacheTTLSeconds = 3600
		}
		if newConfig.ReplicaRetentionDays < 0 {
			newConfig.ReplicaRetentionDays = 0
		} else if newConfig.ReplicaRetentionDays > 365 {
			newConfig.ReplicaRetentionDays = 365
		}
		if newConfig.MaxQueryRows < 0 {
			newConfig.MaxQueryRows = 0
		} else if newConfig.MaxQueryRows > 0 && newConfig.MaxQueryRows < 50000 {
			newConfig.MaxQueryRows = 50000
		} else if newConfig.MaxQueryRows > 10000000 {
			newConfig.MaxQueryRows = 10000000
		}
		if newConfig.StatsRefreshIntervalSeconds <= 0 {
			newConfig.StatsRefreshIntervalSeconds = config.StatsRefreshIntervalSeconds
			if newConfig.StatsRefreshIntervalSeconds <= 0 {
				newConfig.StatsRefreshIntervalSeconds = 300
			}
		} else if newConfig.StatsRefreshIntervalSeconds < 30 {
			newConfig.StatsRefreshIntervalSeconds = 30
		} else if newConfig.StatsRefreshIntervalSeconds > 3600 {
			newConfig.StatsRefreshIntervalSeconds = 3600
		}
		if newConfig.NextDNSQuotaSyncIntervalMinutes <= 0 {
			newConfig.NextDNSQuotaSyncIntervalMinutes = config.NextDNSQuotaSyncIntervalMinutes
			if newConfig.NextDNSQuotaSyncIntervalMinutes <= 0 {
				newConfig.NextDNSQuotaSyncIntervalMinutes = 60
			}
		} else if newConfig.NextDNSQuotaSyncIntervalMinutes < 5 {
			newConfig.NextDNSQuotaSyncIntervalMinutes = 5
		} else if newConfig.NextDNSQuotaSyncIntervalMinutes > 1440 {
			newConfig.NextDNSQuotaSyncIntervalMinutes = 1440
		}
		if !newConfig.MFAEnabled {
			newConfig.MFAEnabled = config.MFAEnabled
		}
		if len(newConfig.TOTPConfigs) > 0 {
			for i, nt := range newConfig.TOTPConfigs {
				if nt.Secret == "********" {
					// Find original secret by ID
					for _, ot := range config.TOTPConfigs {
						if ot.ID == nt.ID {
							newConfig.TOTPConfigs[i].Secret = ot.Secret
							break
						}
					}
				}
			}
		} else if config.TOTPConfigs != nil {
			newConfig.TOTPConfigs = config.TOTPConfigs
		}
		if newConfig.WebAuthnCredentials == nil && config.WebAuthnCredentials != nil {
			newConfig.WebAuthnCredentials = config.WebAuthnCredentials
		}
		if newConfig.UpdateChannel == "" {
			newConfig.UpdateChannel = config.UpdateChannel
		}
		if newConfig.AutoUpdateHour < 0 || newConfig.AutoUpdateHour > 23 {
			newConfig.AutoUpdateHour = config.AutoUpdateHour
		}

		// Preserve cluster configuration that is not part of standard settings form
		if len(newConfig.ClusterReplicas) == 0 && len(config.ClusterReplicas) > 0 {
			newConfig.ClusterReplicas = config.ClusterReplicas
		}
		if newConfig.ClusterPrimaryToken == "" && config.ClusterPrimaryToken != "" {
			newConfig.ClusterPrimaryToken = config.ClusterPrimaryToken
		}
		if newConfig.ClusterPrimaryURL == "" && config.ClusterPrimaryURL != "" {
			newConfig.ClusterPrimaryURL = config.ClusterPrimaryURL
		}
		if newConfig.ClusterRole == "" {
			newConfig.ClusterRole = config.ClusterRole
		}
		if newConfig.ClusterInstanceType == "" {
			newConfig.ClusterInstanceType = config.ClusterInstanceType
		}
		if newConfig.ClusterNodeName == "" && config.ClusterNodeName != "" {
			newConfig.ClusterNodeName = config.ClusterNodeName
		}
		if newConfig.ClusterLogSharingMode == "" && config.ClusterLogSharingMode != "" {
			newConfig.ClusterLogSharingMode = config.ClusterLogSharingMode
		}
		if newConfig.ClusterLocalMappings == nil && config.ClusterLocalMappings != nil {
			newConfig.ClusterLocalMappings = config.ClusterLocalMappings
		}
		if newConfig.ClusterExcludedMappings == nil && config.ClusterExcludedMappings != nil {
			newConfig.ClusterExcludedMappings = config.ClusterExcludedMappings
		}
		if newConfig.ClusterWorkerDomain == "" && config.ClusterWorkerDomain != "" {
			newConfig.ClusterWorkerDomain = config.ClusterWorkerDomain
		}
		if newConfig.ClusterWorkerToken == "" && config.ClusterWorkerToken != "" {
			newConfig.ClusterWorkerToken = config.ClusterWorkerToken
		}

		// Security: Validate Upstreams and UpstreamDoT for malicious injections
		validatedUpstreams := make([]string, 0, len(newConfig.Upstreams))
		for _, u := range newConfig.Upstreams {
			u = strings.TrimSpace(u)
			if isValidUpstream(u) {
				validatedUpstreams = append(validatedUpstreams, u)
			} else if u != "" {
				http.Error(w, "Invalid Upstream DNS format detected: "+u, http.StatusBadRequest)
				configLock.Unlock()
				return
			}
		}
		newConfig.Upstreams = validatedUpstreams

		validatedDoT := make([]string, 0, len(newConfig.UpstreamDoT))
		for _, u := range newConfig.UpstreamDoT {
			u = strings.TrimSpace(u)
			if isValidUpstream(u) {
				validatedDoT = append(validatedDoT, u)
			} else if u != "" {
				http.Error(w, "Invalid Upstream DoT format detected: "+u, http.StatusBadRequest)
				configLock.Unlock()
				return
			}
		}
		newConfig.UpstreamDoT = validatedDoT

		var cleanBlocked []string
		for _, b := range newConfig.CustomBlocked {
			if s := NormalizeDomain(b); s != "" && isValidDomain(s) {
				cleanBlocked = append(cleanBlocked, s)
			}
		}
		newConfig.CustomBlocked = cleanBlocked

		var cleanAllowed []string
		for _, a := range newConfig.CustomAllowed {
			if s := NormalizeDomain(a); s != "" && isValidDomain(s) {
				cleanAllowed = append(cleanAllowed, s)
			}
		}
		newConfig.CustomAllowed = cleanAllowed

		// If this node is a cluster replica, enforce read-only for settings mastered on Primary
		if config.ClusterRole == "replica" {
			newConfig.FilteringEnabled, newConfig.Lists, newConfig.Allowlists = config.FilteringEnabled, config.Lists, config.Allowlists
			newConfig.CustomBlocked, newConfig.CustomAllowed, newConfig.CustomMappings = config.CustomBlocked, config.CustomAllowed, config.CustomMappings
			newConfig.AutoblockWhitelist, newConfig.BlockedCountries = config.AutoblockWhitelist, config.BlockedCountries
			newConfig.SmartSelectionPolicy, newConfig.ServeStale, newConfig.DNSSECEnabled = config.SmartSelectionPolicy, config.ServeStale, config.DNSSECEnabled
			newConfig.AbuseDetectionEnabled, newConfig.AbuseDGAThreshold, newConfig.AbuseDGAMinLen = config.AbuseDetectionEnabled, config.AbuseDGAThreshold, config.AbuseDGAMinLen
			newConfig.MaliciousIPBlockingEnabled, newConfig.MaliciousIPInterval = config.MaliciousIPBlockingEnabled, config.MaliciousIPInterval
			newConfig.VerifyUpstreamTLS, newConfig.PreferEncrypted, newConfig.DoH3Enabled = config.VerifyUpstreamTLS, config.PreferEncrypted, config.DoH3Enabled
			newConfig.RateLimitRate, newConfig.RateLimitBurst, newConfig.DoHRateLimit = config.RateLimitRate, config.RateLimitBurst, config.DoHRateLimit
			newConfig.ECHOptimizationEnabled, newConfig.DNSRebindingProtection, newConfig.StripECS = config.ECHOptimizationEnabled, config.DNSRebindingProtection, config.StripECS
			newConfig.RoutingRules, newConfig.WireGuardGateway = config.RoutingRules, config.WireGuardGateway
			newConfig.YouTubeAdblockEnabled, newConfig.VPNProvider, newConfig.VPNDefaultCountry = config.YouTubeAdblockEnabled, config.VPNProvider, config.VPNDefaultCountry
			newConfig.BlockedServices, newConfig.SafeSearchEnabled, newConfig.YouTubeRestriction = config.BlockedServices, config.SafeSearchEnabled, config.YouTubeRestriction
			newConfig.VPNProxyURL, newConfig.VPNDNSUpstream, newConfig.GeoProxyIP, newConfig.SNIProxyPort = config.VPNProxyURL, config.VPNDNSUpstream, config.GeoProxyIP, config.SNIProxyPort
			newConfig.NextDNSProfileID, newConfig.NextDNSAPIKey, newConfig.NextDNSMonthlyLimit = config.NextDNSProfileID, config.NextDNSAPIKey, config.NextDNSMonthlyLimit
			newConfig.NextDNSYouTube, newConfig.NextDNSReddit = config.NextDNSYouTube, config.NextDNSReddit
			newConfig.Upstreams, newConfig.UpstreamDoT = config.Upstreams, config.UpstreamDoT
			newConfig.SmartBlockEngineEnabled, newConfig.AutoCompressBlocklists = config.SmartBlockEngineEnabled, config.AutoCompressBlocklists
			newConfig.ListCacheEnabled, newConfig.ListFetchConcurrency = config.ListCacheEnabled, config.ListFetchConcurrency
			newConfig.PolicyProxyFastMappings, newConfig.NegativeCacheTTLSeconds = config.PolicyProxyFastMappings, config.NegativeCacheTTLSeconds
			newConfig.GeoACLPrivateFastAllow, newConfig.GeoBlockOnReplicas = config.GeoACLPrivateFastAllow, config.GeoBlockOnReplicas
			newConfig.CNAMECloakingEnabled = config.CNAMECloakingEnabled
			newConfig.NextDNSQuotaSyncIntervalMinutes = config.NextDNSQuotaSyncIntervalMinutes
			if newConfig.WebhookURL == "" && config.WebhookURL != "" {
				newConfig.WebhookURL = config.WebhookURL
				newConfig.WebhookToken = config.WebhookToken
				newConfig.WebhookEnabled = config.WebhookEnabled
			}
		}

		if newConfig.EmergencyShedLists == nil {
			newConfig.EmergencyShedLists = config.EmergencyShedLists
			newConfig.EmergencySheddingActive = config.EmergencySheddingActive
		}
		normalizeListPriorities(&newConfig)

		configHold := config
		config = newConfig
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save config in handleConfig", "error", err)
			config = configHold
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("Failed to save configuration: %v", err)})
			configLock.Unlock()
			return
		}
		configLock.Unlock()

		// If malicious settings changed, restart the background worker
		if config.MaliciousIPInterval != configHold.MaliciousIPInterval ||
			config.MaliciousIPBlockingEnabled != configHold.MaliciousIPBlockingEnabled {
			restartMaliciousUpdater()
			// If it was just enabled, trigger an immediate sync
			if config.MaliciousIPBlockingEnabled && !configHold.MaliciousIPBlockingEnabled {
				go syncMaliciousIPs(true)
			}
		}

		updateCorefile()
		restartCoreDNS() // Ensure Corefile changes (ACL) are applied
		ReloadPolicySnapshot()
		InvalidateNextDNSPatternCache()
		if config.SmartBlockEngineEnabled != configHold.SmartBlockEngineEnabled ||
			config.AutoCompressBlocklists != configHold.AutoCompressBlocklists {
			go reloadRulesFastNoLock(config.Clone())
		}
		RecordAnnotation("config", "admin", "System configuration saved")
		go syncNativeVPN(config.Clone())
		initWebAuthn() // Update WebAuthn RPID if domain changed

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(config.SanitizedCopy())
		return
	}

	configLock.Lock() // Use write lock to allow retrofit
	defer configLock.Unlock()

	changed := RetrofitBlockedClientsInfo()
	if changed {
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save config in handleConfig (retrofit)", "error", err)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config.SanitizedCopy())
}
