package main

import (
	"encoding/json"

	"log"
	"log/slog"

	"os"
	"path/filepath"
	"strings"
)

func initPaths() {
	if dd := os.Getenv("DATA_DIR"); dd != "" {
		DataDir = dd
	} else {
		// Backward compatibility: If old path exists but new one doesn't, fallback to old path
		if _, err := os.Stat("/etc/shielddns/config.json"); err == nil {
			if _, errNew := os.Stat("/data/config.json"); os.IsNotExist(errNew) {
				DataDir = "/etc/shielddns"
				slog.Info("Legacy data directory detected", "path", DataDir)
			}
		}
	}
	ConfigPath = filepath.Join(DataDir, "config.json")
	BlocklistPath = filepath.Join(DataDir, "blocklist.hosts")
	AllowlistPath = filepath.Join(DataDir, "allowlist.hosts")
	MappingsPath = filepath.Join(DataDir, "mappings.hosts")
	DBPath = filepath.Join(DataDir, "queries.db")
	CombinedHostsPath = filepath.Join(DataDir, "shielddns.hosts")
	geoCacheDir = filepath.Join(DataDir, "geo")
	listCacheDir = filepath.Join(DataDir, "list_cache")

	if cp := os.Getenv("COREFILE_PATH"); cp != "" {
		CorefilePath = cp
	} else {
		CorefilePath = filepath.Join(DataDir, "Corefile")
	}
}

var DefaultAutoblockWhitelist = []string{
	"127.0.0.1", "::1", "100.64.0.0/10",
	"61.8.128.0/19", "109.40.0.0/14", "94.31.0.0/16", "178.24.0.0/14", "80.187.0.0/16",
}

var DefaultTrustedHostDomains = []string{".ts.net"}

func loadConfig() {
	configLock.Lock()
	defer configLock.Unlock()

	// 1. Initialize with current defaults
	config = Config{
		Upstreams:                       []string{"86.54.11.100", "1.1.1.1", "9.9.9.9", "8.8.8.8", "1.0.0.1"},
		UpstreamDoT:                     []string{"unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"},
		PreferEncrypted:                 true,
		FilteringEnabled:                true,
		RetentionDays:                   7,
		AdminDomain:                     "shielddns.local",
		BlockPageIP:                     "0.0.0.0",
		Lists:                           DefaultPresets,
		Allowlists:                      DefaultAllowlists,
		LatencyTestInterval:             10,
		SmartSelectionPolicy:            "fastest",
		DiagnosticsRefreshInterval:      30, // Default to 30s
		ServeStale:                      true,
		DNSSECEnabled:                   true,
		SignMobileConfig:                true,
		VerifyUpstreamTLS:               true,
		AbuseDetectionEnabled:           true,
		AbuseDGAThreshold:               3.8,
		AbuseDGAMinLen:                  8,
		IntegrationHA:                   true,
		IntegrationOpenWrt:              false,
		IntegrationFritzBox:             false,
		CustomMappings:                  map[string]string{"fritz.box": "192.168.178.1", "openwrt.lan": "192.168.1.1", "router.miwifi.com": "192.168.31.1"},
		MaliciousIPBlockingEnabled:      true,
		MaliciousIPInterval:             8,
		DoHRateLimit:                    50,
		DoH3Enabled:                     true,
		RateLimitRate:                   100, // 100 queries/sec per client IP
		RateLimitBurst:                  250, // 250 burst allowance
		ECHOptimizationEnabled:          true,
		AutoblockWhitelist:              append([]string{}, DefaultAutoblockWhitelist...),
		TrustedHostDomains:              append([]string{}, DefaultTrustedHostDomains...),
		AutoUpdateEnabled:               false,
		AutoUpdateHour:                  3,
		UpdateChannel:                   "stable",
		MCPServerEnabled:                false,
		OIDCProviderName:                "SSO via OIDC",
		MCPAuthMode:                     "hybrid",
		MCPOIDCDefaultScope:             "shielddns:read",
		AnonymizeClientIPs:              false,
		DNSRebindingProtection:          false,
		StripECS:                        false,
		ClusterRole:                     "standalone",
		ClusterInstanceType:             "private",
		ClusterPrimaryURL:               "",
		ClusterPrimaryToken:             "",
		ClusterSyncInterval:             0,
		ClusterFailoverMode:             false,
		ClusterReplicas:                 []ClusterReplica{},
		ClusterPeerOffloadEnabled:       true,
		RoutingRules:                    []RoutingRule{},
		WireGuardGateway:                "",
		BlockedServices:                 []string{},
		SafeSearchEnabled:               false,
		YouTubeRestriction:              "none",
		YouTubeAdblockEnabled:           false,
		VPNProvider:                     "gluetun",
		VPNDefaultCountry:               "AL",
		VPNProxyURL:                     "",
		VPNDNSUpstream:                  "",
		GeoProxyIP:                      "",
		SNIProxyPort:                    8444,
		WebhookEnabled:                  false,
		WebhookURL:                      "",
		WebhookToken:                    "",
		AIEnabled:                       false,
		AIBaseURL:                       "http://127.0.0.1:20128/v1",
		AIAPIKey:                        "",
		AIModel:                         "security-threat-cascade",
		AITimeoutSeconds:                15,
		AIAutoBlockThreats:              true,
		AIAutoBlockAds:                  false,
		AIAutoFlagFalsePositives:        true,
		AIConfidenceThreshold:           0.80,
		AIAuditIntervalMinutes:          5,
		AIRules:                         make(map[string]AIRuleMetadata),
		SmartBlockEngineEnabled:         true,
		AutoCompressBlocklists:          true,
		ListCacheEnabled:                true,
		ListFetchConcurrency:            6,
		PolicyProxyFastMappings:         true,
		NegativeCacheTTLSeconds:         300,
		GeoACLPrivateFastAllow:          true,
		GeoBlockOnReplicas:              false,
		ReplicaRetentionDays:            3,
		MaxQueryRows:                    2000000,
		StatsRefreshIntervalSeconds:     300,
		NextDNSQuotaSyncIntervalMinutes: 60,
	}

	isNew := false
	file, err := os.ReadFile(ConfigPath)
	if err == nil {
		// This will overwrite defaults with values from file
		if err := json.Unmarshal(file, &config); err != nil {
			slog.Error("CRITICAL: Failed to parse config.json. The file might be corrupted. To prevent data loss, ShieldDNS will not start with an invalid config.", "error", err)
			// Create a backup of the corrupted file for the user to rescue
			backupPath := ConfigPath + ".corrupted"
			os.WriteFile(backupPath, file, 0644)
			slog.Info("A backup of the corrupted config has been saved", "path", backupPath)
			log.Fatal("ShieldDNS stopped to protect your configuration. Please check config.json or restore from config.json.corrupted.")
		}
		if config.Lists == nil {
			config.Lists = []List{}
		}
		if config.Allowlists == nil {
			config.Allowlists = []List{}
		}
		if config.DoHRateLimit == 0 {
			config.DoHRateLimit = 50
		}
		if config.AutoblockWhitelist == nil {
			config.AutoblockWhitelist = append([]string{}, DefaultAutoblockWhitelist...)
		}
		if config.TrustedHostDomains == nil {
			config.TrustedHostDomains = append([]string{}, DefaultTrustedHostDomains...)
		}
		if config.UpdateChannel == "" {
			config.UpdateChannel = "stable"
		}
		if config.ClusterRole == "" {
			config.ClusterRole = "standalone"
		}
		if config.ClusterRole == "replica" && config.ClusterSyncInterval <= 0 {
			config.ClusterSyncInterval = 5
		}
		if config.ClusterInstanceType == "" {
			config.ClusterInstanceType = "private"
		}
		if config.ClusterReplicas == nil {
			config.ClusterReplicas = []ClusterReplica{}
		}
		if config.BlockedServices == nil {
			config.BlockedServices = []string{}
		}
		if config.YouTubeRestriction == "" {
			config.YouTubeRestriction = "none"
		}
		if config.AIRules == nil {
			config.AIRules = make(map[string]AIRuleMetadata)
		}
		if config.AIBaseURL == "" {
			config.AIBaseURL = "http://127.0.0.1:20128/v1"
		}
		if config.AIModel == "" {
			config.AIModel = "security-threat-cascade"
		}
		if config.AITimeoutSeconds <= 0 {
			config.AITimeoutSeconds = 15
		}
		if config.AIConfidenceThreshold <= 0 {
			config.AIConfidenceThreshold = 0.80
		}
		if config.AIAuditIntervalMinutes <= 0 {
			config.AIAuditIntervalMinutes = 5
		}

		// Self-healing: Strip any trusted infrastructure domains from CustomBlocked and AIRules (block action)
		if len(config.CustomBlocked) > 0 {
			sanitizedBlocked := make([]string, 0, len(config.CustomBlocked))
			for _, d := range config.CustomBlocked {
				if isTrustedInfrastructureDomainLocked(d, config.AdminDomain) {
					slog.Warn("Removed trusted infrastructure domain from CustomBlocked", "domain", d)
				} else {
					sanitizedBlocked = append(sanitizedBlocked, d)
				}
			}
			config.CustomBlocked = sanitizedBlocked
		}
		for d, meta := range config.AIRules {
			if isTrustedInfrastructureDomainLocked(d, config.AdminDomain) && meta.Action == "block" {
				delete(config.AIRules, d)
				slog.Warn("Removed trusted infrastructure domain from AIRules", "domain", d)
			}
		}

		// Ensure trusted domain fabiseitz.de is included
		hasFabi := false
		for _, td := range config.TrustedHostDomains {
			if strings.EqualFold(strings.TrimSpace(td), "fabiseitz.de") {
				hasFabi = true
				break
			}
		}
		if !hasFabi {
			config.TrustedHostDomains = append(config.TrustedHostDomains, "fabiseitz.de")
		}

		// Ensure default FilterAAAADomains include Google APIs, OAuth, and Reddit CDN domains to prevent IPv6 PMTU stalls
		defaultAAAADomains := []string{
			"*.google.com", "*.gstatic.com", "*.google", "*.googleapis.com", "*.googleusercontent.com",
			"*.gvt1.com", "*.gvt2.com", "*.ggpht.com", "*.youtube.com", "*.youtu.be", "*.googlevideo.com",
			"ytimg.com", "*.ytimg.com", "youtubekids.com", "*.youtubekids.com", "yt.be", "youtube-nocookie.com", "*.youtube-nocookie.com",
			"reddit.com", "redd.it", "preview.redd.it", "i.redd.it", "redditmedia.com", "redditstatic.com",
			"localhost", "*.localhost",
		}
		for _, defDom := range defaultAAAADomains {
			hasDom := false
			for _, d := range config.FilterAAAADomains {
				if strings.EqualFold(strings.TrimSpace(d), defDom) {
					hasDom = true
					break
				}
			}
			if !hasDom {
				config.FilterAAAADomains = append(config.FilterAAAADomains, defDom)
			}
		}
	} else {
		isNew = true
		slog.Info("Creating default config", "path", ConfigPath)
	}

	// 3. Check environment variables for overrides ONLY on initial setup
	// This ensures that settings configured via the UI remain persistent across restarts.
	if isNew {
		if envDNS := os.Getenv("UPSTREAM_DNS"); envDNS != "" {
			parts := strings.Fields(strings.ReplaceAll(envDNS, ",", " "))
			if len(parts) > 0 {
				config.Upstreams = parts
			}
		}
		if envDoT := os.Getenv("UPSTREAM_DOT"); envDoT != "" {
			parts := strings.Fields(strings.ReplaceAll(envDoT, ",", " "))
			if len(parts) > 0 {
				config.UpstreamDoT = parts
			}
		}
		if envBlockIP := os.Getenv("BLOCK_PAGE_IP"); envBlockIP != "" {
			config.BlockPageIP = strings.TrimSpace(envBlockIP)
		}
	}

	// Webhook environment overrides (allows direct container environment injection)
	if envWebhookURL := os.Getenv("WEBHOOK_URL"); envWebhookURL != "" {
		config.WebhookURL = strings.TrimSpace(envWebhookURL)
		config.WebhookEnabled = true
	}
	if envWebhookToken := os.Getenv("WEBHOOK_TOKEN"); envWebhookToken != "" {
		config.WebhookToken = strings.TrimSpace(envWebhookToken)
	}
	if envWebhookEnabled := os.Getenv("WEBHOOK_ENABLED"); envWebhookEnabled != "" {
		config.WebhookEnabled = strings.ToLower(envWebhookEnabled) == "true" || envWebhookEnabled == "1"
	}

	// Universal AI environment overrides
	if envAIURL := os.Getenv("AI_BASE_URL"); envAIURL != "" {
		config.AIBaseURL = strings.TrimSpace(envAIURL)
	}
	if envAIKey := os.Getenv("AI_API_KEY"); envAIKey != "" {
		config.AIAPIKey = strings.TrimSpace(envAIKey)
	}
	if envAIModel := os.Getenv("AI_MODEL"); envAIModel != "" {
		config.AIModel = strings.TrimSpace(envAIModel)
	}
	if envAIEnabled := os.Getenv("AI_ENABLED"); envAIEnabled != "" {
		config.AIEnabled = strings.ToLower(envAIEnabled) == "true" || envAIEnabled == "1"
	}
	if envMCP := os.Getenv("MCP_SERVER_ENABLED"); envMCP != "" {
		config.MCPServerEnabled = strings.ToLower(envMCP) == "true" || envMCP == "1"
	}
	if envOIDCEnabled := os.Getenv("OIDC_ENABLED"); envOIDCEnabled != "" {
		config.OIDCEnabled = strings.ToLower(envOIDCEnabled) == "true" || envOIDCEnabled == "1"
	}
	if envOIDCForce := os.Getenv("OIDC_FORCE_SSO"); envOIDCForce != "" {
		config.OIDCForceSSO = strings.ToLower(envOIDCForce) == "true" || envOIDCForce == "1"
	}
	if v := os.Getenv("OIDC_PROVIDER_NAME"); v != "" {
		config.OIDCProviderName = strings.TrimSpace(v)
	}
	if v := os.Getenv("OIDC_ISSUER_URL"); v != "" {
		config.OIDCIssuerURL = strings.TrimSpace(v)
	}
	if v := os.Getenv("OIDC_CLIENT_ID"); v != "" {
		config.OIDCClientID = strings.TrimSpace(v)
	}
	if v := os.Getenv("OIDC_CLIENT_SECRET"); v != "" {
		config.OIDCClientSecret = strings.TrimSpace(v)
	}
	if v := os.Getenv("OIDC_REDIRECT_URI"); v != "" {
		config.OIDCRedirectURL = strings.TrimSpace(v)
	}
	if v := os.Getenv("OIDC_ALLOWED_USERS"); v != "" {
		var users []string
		for _, item := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				users = append(users, trimmed)
			}
		}
		if len(users) > 0 {
			config.OIDCAllowedUsers = users
		}
	}
	if v := os.Getenv("OIDC_USER_MAPPING"); v != "" {
		if parsed := parseOIDCUserMappingEnv(v); len(parsed) > 0 {
			config.OIDCUserMapping = parsed
		}
	}
	if v := os.Getenv("MCP_AUTH_MODE"); v != "" {
		config.MCPAuthMode = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("MCP_RESOURCE_URI"); v != "" {
		config.MCPResourceURI = strings.TrimSpace(v)
	}
	if v := os.Getenv("MCP_OIDC_DEFAULT_SCOPE"); v != "" {
		config.MCPOIDCDefaultScope = strings.TrimSpace(v)
	}

	// If it was newly created, save the config immediately after env overrides
	if isNew {
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save initial default config", "error", err)
		}
	}

	// 4. Prepend official lists if missing
	ensureOfficialLists()

	// 4b. Ensure intelligent list priorities
	normalizeListPriorities(&config)

	// 5. Final Sanitization & Constraints
	if len(config.Upstreams) == 0 {
		config.Upstreams = []string{"86.54.11.100", "1.1.1.1", "9.9.9.9", "8.8.8.8", "1.0.0.1"}
	}
	if len(config.UpstreamDoT) == 0 {
		config.UpstreamDoT = []string{"unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"}
	}
	// Limit to max 5
	if len(config.Upstreams) > 5 {
		config.Upstreams = config.Upstreams[:5]
	}
	if len(config.UpstreamDoT) > 5 {
		config.UpstreamDoT = config.UpstreamDoT[:5]
	}

	// Sanitize upstreams strings
	for i, u := range config.Upstreams {
		config.Upstreams[i] = strings.Trim(u, " ,")
	}
	for i, u := range config.UpstreamDoT {
		config.UpstreamDoT[i] = strings.Trim(u, " ,")
	}

	if config.AdminDomain == "" {
		config.AdminDomain = "shielddns.local"
	}
	if config.BlockPageIP == "" {
		config.BlockPageIP = "0.0.0.0"
	}
	if config.LatencyTestInterval == 0 {
		config.LatencyTestInterval = 10
	}
	if config.SmartSelectionPolicy == "" {
		config.SmartSelectionPolicy = "fastest"
	}
	if config.DiagnosticsRefreshInterval == 0 {
		config.DiagnosticsRefreshInterval = 30
	}
	if config.CustomMappings == nil {
		config.CustomMappings = make(map[string]string)
	}
	if config.AbuseDGAThreshold == 0 {
		config.AbuseDGAThreshold = 3.8
	}
	if config.AbuseDGAMinLen == 0 {
		config.AbuseDGAMinLen = 8
	}
	if config.VPNDefaultCountry == "" {
		config.VPNDefaultCountry = "AL"
	}
	if config.SNIProxyPort <= 0 {
		config.SNIProxyPort = 8444
	}
	if config.RetentionDays <= 0 {
		config.RetentionDays = 7
	}
	if config.ListFetchConcurrency <= 0 {
		config.ListFetchConcurrency = 6
	} else if config.ListFetchConcurrency > 32 {
		config.ListFetchConcurrency = 32
	}
	if config.NegativeCacheTTLSeconds < 0 {
		config.NegativeCacheTTLSeconds = 300
	} else if config.NegativeCacheTTLSeconds > 3600 {
		config.NegativeCacheTTLSeconds = 3600
	}
	if config.ReplicaRetentionDays < 0 {
		config.ReplicaRetentionDays = 3
	} else if config.ReplicaRetentionDays > 365 {
		config.ReplicaRetentionDays = 365
	}
	if config.MaxQueryRows < 0 {
		config.MaxQueryRows = 0
	}
	if config.StatsRefreshIntervalSeconds <= 0 {
		config.StatsRefreshIntervalSeconds = 300
	} else if config.StatsRefreshIntervalSeconds < 30 {
		config.StatsRefreshIntervalSeconds = 30
	} else if config.StatsRefreshIntervalSeconds > 3600 {
		config.StatsRefreshIntervalSeconds = 3600
	}
	if config.NextDNSQuotaSyncIntervalMinutes <= 0 {
		config.NextDNSQuotaSyncIntervalMinutes = 60
	} else if config.NextDNSQuotaSyncIntervalMinutes < 5 {
		config.NextDNSQuotaSyncIntervalMinutes = 5
	} else if config.NextDNSQuotaSyncIntervalMinutes > 1440 {
		config.NextDNSQuotaSyncIntervalMinutes = 1440
	}
	debugModeEnabled.Store(config.DebugMode)
}
