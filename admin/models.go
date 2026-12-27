package main

import "time"

const (
	StatusAllowed          = "Allowed"
	StatusBlocked          = "Blocked"
	StatusBlockedPolicy    = "Blocked (Policy)"
	StatusBlockedClient    = "Blocked (Client IP)"
	StatusBlockedMalicious = "Blocked (Threat Intelligence)"
)

type Config struct {
	Upstreams                  []string                     `json:"upstreams"`
	UpstreamDoT                []string                     `json:"upstream_dot"`
	PreferEncrypted            bool                         `json:"prefer_encrypted"`
	UseFastestUpstream         bool                         `json:"use_fastest_upstream"`
	RetentionDays              int                          `json:"retention_days"`
	Lists                      []List                       `json:"lists"`
	Allowlists                 []List                       `json:"allowlists"`
	CustomBlocked              []string                     `json:"custom_blocked"`
	CustomAllowed              []string                     `json:"custom_allowed"`
	CustomMappings             map[string]string            `json:"custom_mappings"`
	SplitMappings              []SplitMapping               `json:"split_mappings,omitempty"`
	AutoblockWhitelist         []string                     `json:"autoblock_whitelist"`
	SetupDone                  bool                         `json:"setup_done"`
	AdminPasswordHashed        string                       `json:"admin_password_hashed"`
	APIKeys                    []APIKey                     `json:"api_keys"`
	FilteringEnabled           bool                         `json:"filtering_enabled"`
	AdminDomain                string                       `json:"admin_domain"` // e.g. dns.example.org
	TrustedHostDomains         []string                     `json:"trusted_host_domains"`
	BlockPageIP                string                       `json:"block_page_ip"` // IP of the ShieldDNS server
	LatencyTestInterval        int                          `json:"latency_test_interval"`
	SmartSelectionPolicy       string                       `json:"smart_selection_policy"` // "fastest" or "random"
	DiagnosticsRefreshInterval int                          `json:"diagnostics_refresh_interval"`
	ServeStale                 bool                         `json:"serve_stale"`
	DNSSECEnabled              bool                         `json:"dnssec_enabled"`
	BlockedCountries           []string                     `json:"blocked_countries"`
	BlockedClients             []string                     `json:"blocked_clients"`
	BlockedClientsInfo         map[string]BlockedClientInfo `json:"blocked_clients_info"`
	AbuseDetectionEnabled      bool                         `json:"abuse_detection_enabled"`
	AbuseDGAThreshold          float64                      `json:"abuse_dga_threshold"`
	AbuseDGAMinLen             int                          `json:"abuse_dga_min_len"`
	ClientAliases              map[string]string            `json:"client_aliases"`
	MaliciousIPBlockingEnabled bool                         `json:"malicious_ip_blocking_enabled"`
	MaliciousIPInterval        int                          `json:"malicious_ip_interval"`
	SignMobileConfig           bool                         `json:"sign_mobileconfig"`
	VerifyUpstreamTLS          bool                         `json:"verify_upstream_tls"`
	IntegrationHA              bool                         `json:"integration_ha"`
	IntegrationOpenWrt         bool                         `json:"integration_openwrt"`
	IntegrationFritzBox        bool                         `json:"integration_fritzbox"`
	DoHRateLimit               int                          `json:"doh_rate_limit"`
	DoH3Enabled                bool                         `json:"doh3_enabled"`
	RateLimitRate              int                          `json:"rate_limit_rate"`          // queries per second per client IP (0 = disabled)
	RateLimitBurst             int                          `json:"rate_limit_burst"`         // burst allowance
	ECHOptimizationEnabled     bool                         `json:"ech_optimization_enabled"` // optimize HTTPS/SVCB DNS records for ECH
	DebugMode                  bool                         `json:"debug_mode"`
	ServerCountry              string                       `json:"server_country"`
	LastLogin                  time.Time                    `json:"last_login"`
	PreviousLogin              time.Time                    `json:"previous_login"`
	MFAEnabled                 bool                         `json:"mfa_enabled"`
	TOTPConfigs                []TOTPConfig                 `json:"totp_configs"`
	WebAuthnCredentials        []WebAuthnCredential         `json:"webauthn_credentials"`
	AutoUpdateEnabled          bool                         `json:"auto_update_enabled"`
	AutoUpdateHour             int                          `json:"auto_update_hour"`
	UpdateChannel              string                       `json:"update_channel"`
	MCPServerEnabled           bool                         `json:"mcp_server_enabled"`
	AnonymizeClientIPs         bool                         `json:"anonymize_client_ips"`
	DNSRebindingProtection     bool                         `json:"dns_rebinding_protection"`
	StripECS                   bool                         `json:"strip_ecs"`
	ClusterRole                string                       `json:"cluster_role"`             // "standalone", "primary", "replica"
	ClusterInstanceType        string                       `json:"cluster_instance_type"`    // "private", "public", "hybrid"
	ClusterNodeName            string                       `json:"cluster_node_name"`        // human-readable node name
	ClusterWorkerDomain        string                       `json:"cluster_worker_domain"`    // e.g. "worker.domain.de" (Cloudflare worker frontend/dispatcher)
	ClusterWorkerToken         string                       `json:"cluster_worker_token"`     // Dedicated least-privilege token for Cloudflare worker proxy
	ClusterLogSharingMode      string                       `json:"cluster_log_sharing_mode"` // "local_only", "push_to_primary", "full_sync"
	ClusterPrimaryURL          string                       `json:"cluster_primary_url"`
	ClusterPrimaryToken        string                       `json:"cluster_primary_token"`
	ClusterSyncInterval        int                          `json:"cluster_sync_interval"` // minutes (0 = manual only)
	ClusterFailoverMode        bool                         `json:"cluster_failover_mode"`
	ClusterLastSync            time.Time                    `json:"cluster_last_sync"`
	ClusterReplicas            []ClusterReplica             `json:"cluster_replicas"`
	ClusterLocalMappings       map[string]string            `json:"cluster_local_mappings,omitempty"`
	ClusterExcludedMappings    []string                     `json:"cluster_excluded_mappings,omitempty"`
	ClusterPeerOffloadEnabled  bool                         `json:"cluster_peer_offload_enabled"`
	ClusterPeerDNSTarget       string                       `json:"cluster_peer_dns_target,omitempty"`
	RoutingRules               []RoutingRule                `json:"routing_rules"`
	WireGuardGateway           string                       `json:"wireguard_gateway"`
	YouTubeAdblockEnabled      bool                         `json:"youtube_adblock_enabled"`
	TwitchAdblockEnabled       bool                         `json:"twitch_adblock_enabled"`
	RedditAdblockEnabled       bool                         `json:"reddit_adblock_enabled"`
	SpotifyAdblockEnabled      bool                         `json:"spotify_adblock_enabled"`
	SocialAdblockEnabled       bool                         `json:"social_adblock_enabled"`
	SmartTVAdblockEnabled      bool                         `json:"smarttv_adblock_enabled"`
	BlockedServices            []string                     `json:"blocked_services"`
	SafeSearchEnabled          bool                         `json:"safesearch_enabled"`
	YouTubeRestriction         string                       `json:"youtube_restriction"`
	VPNProvider                string                       `json:"vpn_provider,omitempty"`
	VPNMode                    string                       `json:"vpn_mode,omitempty"` // "proxy", "native_openvpn", "native_wireguard", "interface", "tailscale"
	VPNDefaultCountry          string                       `json:"vpn_default_country,omitempty"`
	VPNProxyURL                string                       `json:"vpn_proxy_url,omitempty"`
	VPNCountryProxies          map[string]string            `json:"vpn_country_proxies,omitempty"`
	VPNInterface               string                       `json:"vpn_interface,omitempty"`
	VPNConfigContent           string                       `json:"vpn_config_content,omitempty"`
	VPNUsername                string                       `json:"vpn_username,omitempty"`
	VPNPassword                string                       `json:"vpn_password,omitempty"`
	VPNDNSUpstream             string                       `json:"vpn_dns_upstream,omitempty"`
	GeoProxyIP                 string                       `json:"geo_proxy_ip,omitempty"`
	SNIProxyPort               int                          `json:"sni_proxy_port,omitempty"`
	NextDNSProfileID           string                       `json:"nextdns_profile_id,omitempty"`
	NextDNSAPIKey              string                       `json:"nextdns_api_key,omitempty"`
	NextDNSMonthlyLimit        int                          `json:"nextdns_monthly_limit,omitempty"`
	NextDNSYouTube             bool                         `json:"nextdns_youtube,omitempty"`
	NextDNSReddit              bool                         `json:"nextdns_reddit,omitempty"`
	LocalPTRUpstreams          []string                     `json:"local_ptr_upstreams"`
	LANExtraCIDRs              []string                     `json:"lan_extra_cidrs,omitempty"`
	ClientRules                []ClientRule                 `json:"client_rules"`
	WebhookEnabled             bool                         `json:"webhook_enabled"`
	WebhookURL                 string                       `json:"webhook_url"`
	WebhookToken               string                       `json:"webhook_token"`
	DatabaseURL                string                       `json:"database_url,omitempty"`
	RAMProtectionEnabled       bool                         `json:"ram_protection_enabled"`
	MaxRAMBudgetMB             int                          `json:"max_ram_budget_mb"`
	RAMSafetyBufferMB          int                          `json:"ram_safety_buffer_mb"`
	EmergencySheddingActive    bool                         `json:"emergency_shedding_active"`
	EmergencyShedLists         []string                     `json:"emergency_shed_lists"`
	AIEnabled                  bool                         `json:"ai_enabled"`
	AIBaseURL                  string                       `json:"ai_base_url"`
	AIAPIKey                   string                       `json:"ai_api_key"`
	AIModel                    string                       `json:"ai_model"`
	AITimeoutSeconds           int                          `json:"ai_timeout_seconds"`
	AIAutoBlockThreats         bool                         `json:"ai_auto_block_threats"`
	AIAutoBlockAds             bool                         `json:"ai_auto_block_ads"`
	AIAutoFlagFalsePositives   bool                         `json:"ai_auto_flag_false_positives"`
	AIConfidenceThreshold      float64                      `json:"ai_confidence_threshold"`
	AIAuditIntervalMinutes     int                          `json:"ai_audit_interval_minutes"`
	AIRules                    map[string]AIRuleMetadata    `json:"ai_rules"`
	// Performance & self-optimization knobs (all UI-configurable)
	SmartBlockEngineEnabled         bool `json:"smart_block_engine_enabled"`
	AutoCompressBlocklists          bool `json:"auto_compress_blocklists"`
	ListCacheEnabled                bool `json:"list_cache_enabled"`
	ListFetchConcurrency            int  `json:"list_fetch_concurrency"`
	PolicyProxyFastMappings         bool `json:"policy_proxy_fast_mappings"`
	NegativeCacheTTLSeconds         int  `json:"negative_cache_ttl_seconds"`
	GeoACLPrivateFastAllow          bool `json:"geo_acl_private_fast_allow"`
	GeoBlockOnReplicas              bool `json:"geo_block_on_replicas"`
	ReplicaRetentionDays            int  `json:"replica_retention_days"`
	MaxQueryRows                    int  `json:"max_query_rows"`
	StatsRefreshIntervalSeconds     int  `json:"stats_refresh_interval_seconds"`
	NextDNSQuotaSyncIntervalMinutes int  `json:"nextdns_quota_sync_interval_minutes"`
	// TelltaleDNS-inspired Policy, Privacy, Observability, SIEM & Cluster Ops
	Groups                []ClientGroup    `json:"groups,omitempty"`
	Schedules             []ScheduleRule   `json:"schedules,omitempty"`
	LocalRecords          []LocalRecord    `json:"local_records,omitempty"`
	QuickRules            []QuickRule      `json:"quick_rules,omitempty"`
	AutoPTR               bool             `json:"auto_ptr"`
	FilterAAAA            bool             `json:"filter_aaaa,omitempty"`
	FilterAAAADomains     []string         `json:"filter_aaaa_domains,omitempty"`
	CNAMECloakingEnabled  bool             `json:"cname_cloaking_enabled"`
	PrivacyLevel          int              `json:"privacy_level"` // 0=full, 1=hash_domains+anon_ip, 2=hide_domains_ips, 3=counters_only
	SIEMSinks             []SIEMSinkConfig `json:"siem_sinks,omitempty"`
	OTLPEndpoint          string           `json:"otlp_endpoint,omitempty"`
	OTLPIntervalSeconds   int              `json:"otlp_interval_seconds,omitempty"`
	SLOTargetAvailability float64          `json:"slo_target_availability,omitempty"`
	SLOTargetLatencyMs    float64          `json:"slo_target_latency_ms,omitempty"`
	MaintenanceMode       bool             `json:"maintenance_mode"`
	MaintenanceReason     string           `json:"maintenance_reason,omitempty"`
	// Multi-App Integrations & Refresh Intervals
	OpenWrt          OpenWrtIntegrationConfig  `json:"openwrt,omitempty"`
	FritzBox         FritzBoxIntegrationConfig `json:"fritzbox,omitempty"`
	RefreshIntervals RefreshIntervalsConfig    `json:"refresh_intervals,omitempty"`
	// Optional OIDC SSO & MCP OAuth 2.1 Resource Server
	OIDCEnabled         bool              `json:"oidc_enabled"`
	OIDCForceSSO        bool              `json:"oidc_force_sso"`
	OIDCProviderName    string            `json:"oidc_provider_name,omitempty"`
	OIDCIssuerURL       string            `json:"oidc_issuer_url,omitempty"`
	OIDCClientID        string            `json:"oidc_client_id,omitempty"`
	OIDCClientSecret    string            `json:"oidc_client_secret,omitempty"`
	OIDCRedirectURL     string            `json:"oidc_redirect_url,omitempty"`
	OIDCAllowedUsers    []string          `json:"oidc_allowed_users,omitempty"`
	OIDCUserMapping     map[string]string `json:"oidc_user_mapping,omitempty"`
	MCPAuthMode         string            `json:"mcp_auth_mode,omitempty"`
	MCPResourceURI      string            `json:"mcp_resource_uri,omitempty"`
	MCPOIDCDefaultScope string            `json:"mcp_oidc_default_scope,omitempty"`
}

// OpenWrtIntegrationConfig stores connection settings and opt-in encrypted credentials for OpenWrt (uapi).
type OpenWrtIntegrationConfig struct {
	Enabled         bool   `json:"enabled"`
	BaseURL         string `json:"base_url"`
	AuthMode        string `json:"auth_mode"` // "bearer" or "basic"
	Username        string `json:"username,omitempty"`
	EncryptedSecret string `json:"encrypted_secret,omitempty"`
	SaveCredentials bool   `json:"save_credentials"`
	VerifyTLS       bool   `json:"verify_tls"`
	HasCredentials  bool   `json:"has_credentials,omitempty"`
}

// FritzBoxIntegrationConfig stores connection settings and opt-in encrypted credentials for Fritz!Box.
type FritzBoxIntegrationConfig struct {
	Enabled         bool   `json:"enabled"`
	BaseURL         string `json:"base_url"`
	Username        string `json:"username,omitempty"`
	EncryptedSecret string `json:"encrypted_secret,omitempty"`
	SaveCredentials bool   `json:"save_credentials"`
	VerifyTLS       bool   `json:"verify_tls"`
	HasCredentials  bool   `json:"has_credentials,omitempty"`
}

// RefreshIntervalsConfig defines configurable polling intervals (seconds; 0 = manual/on-open only).
type RefreshIntervalsConfig struct {
	ShieldDNS int `json:"shielddns_sec"`
	OpenWrt   int `json:"openwrt_sec"`
	FritzBox  int `json:"fritzbox_sec"`
	Topology  int `json:"topology_sec"`
}

// ClientGroup defines a named policy group for clients matched by IP, CIDR/VLAN, or MAC.
type ClientGroup struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Members            []string `json:"members"` // IPs, CIDRs (VLANs), or MAC addresses
	Lists              []string `json:"lists,omitempty"`
	BlockedServices    []string `json:"blocked_services,omitempty"`
	SafeSearchEnabled  *bool    `json:"safesearch_enabled,omitempty"`
	YouTubeRestriction string   `json:"youtube_restriction,omitempty"`
	CustomBlocked      []string `json:"custom_blocked,omitempty"`
	CustomAllowed      []string `json:"custom_allowed,omitempty"`
	FilterAAAA         bool     `json:"filter_aaaa,omitempty"`
	Upstreams          []string `json:"upstreams,omitempty"`
	ScheduleIDs        []string `json:"schedule_ids,omitempty"`
}

// ScheduleRule defines a time-based policy window.
type ScheduleRule struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Days            []string `json:"days"`       // "mon","tue","wed","thu","fri","sat","sun" (empty = every day)
	StartTime       string   `json:"start_time"` // "HH:MM" 24h
	EndTime         string   `json:"end_time"`   // "HH:MM" 24h (supports overnight e.g. 22:00 -> 07:00)
	Timezone        string   `json:"timezone"`   // IANA timezone, e.g. "Europe/Berlin" or "Local"
	Action          string   `json:"action"`     // "block_all", "blocked_services", "lists"
	BlockedServices []string `json:"blocked_services,omitempty"`
	Lists           []string `json:"lists,omitempty"`
	Enabled         bool     `json:"enabled"`
}

// LocalRecord defines a general authoritative local DNS record or rewrite.
// SplitMapping defines a client-aware split-DNS override (active only for matching client/node scopes).
type SplitMapping struct {
	Domain   string `json:"domain"`
	TargetIP string `json:"target_ip"`
	Scope    string `json:"scope"` // "private_or_tailnet", "tailnet_only", "replica_only"
}

type LocalRecord struct {
	ID            string   `json:"id"`
	Domain        string   `json:"domain"`
	Type          string   `json:"type"` // A, AAAA, CNAME, TXT, MX, SRV, PTR
	Value         string   `json:"value"`
	TTL           uint32   `json:"ttl,omitempty"`
	Priority      uint16   `json:"priority,omitempty"`
	Weight        uint16   `json:"weight,omitempty"`
	Port          uint16   `json:"port,omitempty"`
	ClientSubnets []string `json:"client_subnets,omitempty"` // Split-Horizon: CIDR or IP list; empty = all clients
	NodeScope     []string `json:"node_scope,omitempty"`     // Master/Slave scope: node names, roles (primary/replica), or instance types (private/hybrid/public); empty = all nodes
}

// QuickRule defines an optional expiring or regex-capable domain rule.
type QuickRule struct {
	ID          string     `json:"id"`
	Domain      string     `json:"domain"` // exact, *.wildcard, or /regex/
	IsAllowlist bool       `json:"is_allowlist"`
	GroupID     string     `json:"group_id,omitempty"`
	ClientIP    string     `json:"client_ip,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// SIEMSinkConfig configures an external log/event sink (File, Syslog, Webhook).
type SIEMSinkConfig struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"` // "file", "syslog", "webhook"
	Enabled  bool   `json:"enabled"`
	Target   string `json:"target"`             // file path, host:port, or HTTP URL
	Protocol string `json:"protocol,omitempty"` // syslog: "udp", "tcp", "tls"
	Token    string `json:"token,omitempty"`    // bearer token for webhook
}

type AIRuleMetadata struct {
	Domain     string    `json:"domain"`
	Action     string    `json:"action"`      // "block" or "allow"
	ThreatType string    `json:"threat_type"` // "phishing", "malware_c2", "dga", "ad_tracker", "telemetry", "false_positive"
	Confidence float64   `json:"confidence"`
	Reason     string    `json:"reason"`
	Model      string    `json:"model"`
	CreatedAt  time.Time `json:"created_at"`
	Source     string    `json:"source"` // "ai_autonomous", "ai_manual", "hermes_mcp"
}

type ClientRule struct {
	Domain      string `json:"domain"`
	ClientIP    string `json:"client_ip"`
	IsAllowlist bool   `json:"is_allowlist"`
}

type RoutingRule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name,omitempty"`
	Match           string    `json:"match"`                      // domain name or client IP/CIDR
	MatchType       string    `json:"match_type"`                 // "domain" or "client_ip"
	Target          string    `json:"target"`                     // "default", "host", "wireguard", "vpn", "geo_proxy", "nextdns"
	HostTarget      string    `json:"host_target,omitempty"`      // host or host:port for mode B
	WireGuardConfig string    `json:"wireguard_config,omitempty"` // endpoint/interface for mode C
	Country         string    `json:"country,omitempty"`          // ISO country code or country name (e.g. "AL", "Albania") for mode D
	ProxyURL        string    `json:"proxy_url,omitempty"`        // optional custom HTTP/SOCKS5 proxy URL for mode D
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
}
