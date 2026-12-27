package main

import (
	"os/exec"
	"sync"
	"time"
)

type ClusterReplica struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	URL               string    `json:"url"`
	TokenHash         string    `json:"token_hash"`
	InstanceType      string    `json:"instance_type"` // "private" or "public"
	EmergencyShedding bool      `json:"emergency_shedding,omitempty"`
	DNSTarget         string    `json:"dns_target,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	LastSeen          time.Time `json:"last_seen"`
	LastSync          time.Time `json:"last_sync"`
}

type ClusterConfigExport struct {
	PrimaryURL                      string                       `json:"primary_url"`
	PrimaryEmergencyShedding        bool                         `json:"primary_emergency_shedding,omitempty"`
	PrimaryDNSTarget                string                       `json:"primary_dns_target,omitempty"`
	AdminPasswordHashed             string                       `json:"admin_password_hashed,omitempty"`
	ClusterWorkerDomain             string                       `json:"cluster_worker_domain,omitempty"`
	ClusterLogSharingMode           string                       `json:"cluster_log_sharing_mode,omitempty"`
	FilteringEnabled                bool                         `json:"filtering_enabled"`
	Lists                           []List                       `json:"lists"`
	Allowlists                      []List                       `json:"allowlists"`
	CustomBlocked                   []string                     `json:"custom_blocked"`
	CustomAllowed                   []string                     `json:"custom_allowed"`
	CustomMappings                  map[string]string            `json:"custom_mappings"`
	SplitMappings                   []SplitMapping               `json:"split_mappings,omitempty"`
	AutoblockWhitelist              []string                     `json:"autoblock_whitelist"`
	BlockedCountries                []string                     `json:"blocked_countries"`
	SmartSelectionPolicy            string                       `json:"smart_selection_policy"`
	ServeStale                      bool                         `json:"serve_stale"`
	DNSSECEnabled                   bool                         `json:"dnssec_enabled"`
	AbuseDetectionEnabled           bool                         `json:"abuse_detection_enabled"`
	AbuseDGAThreshold               float64                      `json:"abuse_dga_threshold"`
	AbuseDGAMinLen                  int                          `json:"abuse_dga_min_len"`
	MaliciousIPBlockingEnabled      bool                         `json:"malicious_ip_blocking_enabled"`
	MaliciousIPInterval             int                          `json:"malicious_ip_interval"`
	VerifyUpstreamTLS               bool                         `json:"verify_upstream_tls"`
	PreferEncrypted                 bool                         `json:"prefer_encrypted"`
	Upstreams                       []string                     `json:"upstreams"`
	UpstreamDoT                     []string                     `json:"upstream_dot"`
	DoHRateLimit                    int                          `json:"doh_rate_limit"`
	DoH3Enabled                     bool                         `json:"doh3_enabled"`
	RateLimitRate                   int                          `json:"rate_limit_rate"`
	RateLimitBurst                  int                          `json:"rate_limit_burst"`
	ECHOptimizationEnabled          bool                         `json:"ech_optimization_enabled"`
	DNSRebindingProtection          bool                         `json:"dns_rebinding_protection"`
	StripECS                        bool                         `json:"strip_ecs"`
	RoutingRules                    []RoutingRule                `json:"routing_rules,omitempty"`
	WireGuardGateway                string                       `json:"wireguard_gateway,omitempty"`
	YouTubeAdblockEnabled           bool                         `json:"youtube_adblock_enabled"`
	TwitchAdblockEnabled            bool                         `json:"twitch_adblock_enabled"`
	RedditAdblockEnabled            bool                         `json:"reddit_adblock_enabled"`
	SpotifyAdblockEnabled           bool                         `json:"spotify_adblock_enabled"`
	SocialAdblockEnabled            bool                         `json:"social_adblock_enabled"`
	SmartTVAdblockEnabled           bool                         `json:"smarttv_adblock_enabled"`
	BlockedServices                 []string                     `json:"blocked_services"`
	SafeSearchEnabled               bool                         `json:"safesearch_enabled"`
	YouTubeRestriction              string                       `json:"youtube_restriction"`
	VPNProvider                     string                       `json:"vpn_provider,omitempty"`
	VPNMode                         string                       `json:"vpn_mode,omitempty"` // "proxy", "native_openvpn", "native_wireguard", "interface", "tailscale"
	VPNDefaultCountry               string                       `json:"vpn_default_country,omitempty"`
	VPNProxyURL                     string                       `json:"vpn_proxy_url,omitempty"`
	VPNCountryProxies               map[string]string            `json:"vpn_country_proxies,omitempty"`
	VPNInterface                    string                       `json:"vpn_interface,omitempty"`
	VPNConfigContent                string                       `json:"vpn_config_content,omitempty"`
	VPNUsername                     string                       `json:"vpn_username,omitempty"`
	VPNPassword                     string                       `json:"vpn_password,omitempty"`
	VPNDNSUpstream                  string                       `json:"vpn_dns_upstream,omitempty"`
	GeoProxyIP                      string                       `json:"geo_proxy_ip,omitempty"`
	SNIProxyPort                    int                          `json:"sni_proxy_port,omitempty"`
	NextDNSProfileID                string                       `json:"nextdns_profile_id,omitempty"`
	NextDNSAPIKey                   string                       `json:"nextdns_api_key,omitempty"`
	NextDNSMonthlyLimit             int                          `json:"nextdns_monthly_limit,omitempty"`
	NextDNSYouTube                  bool                         `json:"nextdns_youtube,omitempty"`
	NextDNSReddit                   bool                         `json:"nextdns_reddit,omitempty"`
	RAMProtectionEnabled            bool                         `json:"ram_protection_enabled,omitempty"`
	MaxRAMBudgetMB                  int                          `json:"max_ram_budget_mb,omitempty"`
	RAMSafetyBufferMB               int                          `json:"ram_safety_buffer_mb,omitempty"`
	BlockedClients                  []string                     `json:"blocked_clients,omitempty"`
	BlockedClientsInfo              map[string]BlockedClientInfo `json:"blocked_clients_info,omitempty"`
	ClientRules                     []ClientRule                 `json:"client_rules,omitempty"`
	ClientAliases                   map[string]string            `json:"client_aliases,omitempty"`
	Groups                          []ClientGroup                `json:"groups,omitempty"`
	Schedules                       []ScheduleRule               `json:"schedules,omitempty"`
	QuickRules                      []QuickRule                  `json:"quick_rules,omitempty"`
	LocalRecords                    []LocalRecord                `json:"local_records,omitempty"`
	LocalPTRUpstreams               []string                     `json:"local_ptr_upstreams,omitempty"`
	LANExtraCIDRs                   []string                     `json:"lan_extra_cidrs,omitempty"`
	AutoPTR                         bool                         `json:"auto_ptr,omitempty"`
	CNAMECloakingEnabled            bool                         `json:"cname_cloaking_enabled,omitempty"`
	AdminDomain                     string                       `json:"admin_domain,omitempty"`
	TrustedHostDomains              []string                     `json:"trusted_host_domains,omitempty"`
	FilterAAAA                      bool                         `json:"filter_aaaa,omitempty"`
	FilterAAAADomains               []string                     `json:"filter_aaaa_domains,omitempty"`
	MCPServerEnabled                bool                         `json:"mcp_server_enabled"`
	AIEnabled                       bool                         `json:"ai_enabled,omitempty"`
	AIBaseURL                       string                       `json:"ai_base_url,omitempty"`
	AIModel                         string                       `json:"ai_model,omitempty"`
	AIRules                         map[string]AIRuleMetadata    `json:"ai_rules,omitempty"`
	AIAutoBlockThreats              bool                         `json:"ai_auto_block_threats,omitempty"`
	AIAutoBlockAds                  bool                         `json:"ai_auto_block_ads,omitempty"`
	AIAutoFlagFalsePositives        bool                         `json:"ai_auto_flag_false_positives,omitempty"`
	AIConfidenceThreshold           float64                      `json:"ai_confidence_threshold,omitempty"`
	AIAuditIntervalMinutes          int                          `json:"ai_audit_interval_minutes,omitempty"`
	AIAPIKey                        string                       `json:"ai_api_key,omitempty"`
	AITimeoutSeconds                int                          `json:"ai_timeout_seconds,omitempty"`
	BlockPageIP                     string                       `json:"block_page_ip,omitempty"`
	SmartBlockEngineEnabled         bool                         `json:"smart_block_engine_enabled"`
	AutoCompressBlocklists          bool                         `json:"auto_compress_blocklists"`
	ListCacheEnabled                bool                         `json:"list_cache_enabled"`
	ListFetchConcurrency            int                          `json:"list_fetch_concurrency,omitempty"`
	PolicyProxyFastMappings         bool                         `json:"policy_proxy_fast_mappings"`
	NegativeCacheTTLSeconds         int                          `json:"negative_cache_ttl_seconds"`
	GeoACLPrivateFastAllow          bool                         `json:"geo_acl_private_fast_allow"`
	GeoBlockOnReplicas              bool                         `json:"geo_block_on_replicas"`
	ReplicaRetentionDays            int                          `json:"replica_retention_days"`
	StatsRefreshIntervalSeconds     int                          `json:"stats_refresh_interval_seconds,omitempty"`
	NextDNSQuotaSyncIntervalMinutes int                          `json:"nextdns_quota_sync_interval_minutes,omitempty"`
	APIKeys                         []APIKey                     `json:"api_keys,omitempty"`
	VersionInfo                     *VersionInfo                 `json:"version_info,omitempty"`
	Timestamp                       time.Time                    `json:"timestamp"`
}

type BlockedClientInfo struct {
	Reason      string    `json:"reason"`
	BlockedAt   time.Time `json:"blocked_at"`
	Auto        bool      `json:"auto"`
	CountryCode string    `json:"country_code"`
}

type APIKey struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	TokenHash   string    `json:"token_hash"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsed    time.Time `json:"last_used"`
}

type TOTPConfig struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Secret    string    `json:"secret"`
	CreatedAt time.Time `json:"created_at"`
}

type WebAuthnCredential struct {
	ID              []byte        `json:"id"`
	PublicKey       []byte        `json:"public_key"`
	AttestationType string        `json:"attestation_type"`
	Transport       []string      `json:"transport"`
	Authenticator   Authenticator `json:"authenticator"`
	UserPresent     bool          `json:"user_present"`
	UserVerified    bool          `json:"user_verified"`
	BackupEligible  bool          `json:"backup_eligible"`
	BackupState     bool          `json:"backup_state"`
	Name            string        `json:"name"`
	CreatedAt       time.Time     `json:"created_at"`
}

type Authenticator struct {
	AAGUID       []byte `json:"aaguid"`
	SignCount    uint32 `json:"sign_count"`
	CloneWarning bool   `json:"clone_warning"`
}

type List struct {
	Name               string    `json:"name"`
	URL                string    `json:"url"`
	Enabled            bool      `json:"enabled"`
	Category           string    `json:"category,omitempty"`
	IsRecommended      bool      `json:"is_recommended"`
	Priority           string    `json:"priority,omitempty"` // "high", "normal", "low"
	EmergencySuspended bool      `json:"emergency_suspended,omitempty"`
	Entries            int       `json:"entries"`
	UpdatedAt          time.Time `json:"updated_at"`
	RemoteUpdatedAt    time.Time `json:"remote_updated_at"`
	// Smart compression metrics (filled by BlockEngine)
	UniqueEntries   int     `json:"unique_entries,omitempty"`
	SubsumedEntries int     `json:"subsumed_entries,omitempty"`
	OverlapPercent  float64 `json:"overlap_percent,omitempty"`
	DuplicateOf     string  `json:"duplicate_of,omitempty"`
	CacheStatus     string  `json:"cache_status,omitempty"`
	ContentSHA256   string  `json:"content_sha256,omitempty"`
}

type Stats struct {
	TotalQueries         int64            `json:"total_queries"`
	BlockedQueries       int64            `json:"blocked_queries"`
	CacheHits            int64            `json:"cache_hits"`
	AverageLatency       float64          `json:"average_latency"` // in milliseconds
	UniqueClients        int              `json:"unique_clients"`
	QueryTypes           map[string]int64 `json:"query_types"`
	Version              string           `json:"version"`
	LatestVersion        string           `json:"latest_version,omitempty"`
	UpdateAvailable      bool             `json:"update_available"`
	UpdateSource         string           `json:"update_source,omitempty"`
	UpdateStale          bool             `json:"update_stale,omitempty"`
	UpdateReleaseURL     string           `json:"update_release_url,omitempty"`
	UpdateChangelog      string           `json:"update_changelog,omitempty"`
	CoreDNSVersion       string           `json:"coredns_version"`
	LatestCoreDNSVersion string           `json:"latest_coredns_version,omitempty"`
	AlpineVersion        string           `json:"alpine_version"`
	LatestAlpineVersion  string           `json:"latest_alpine_version,omitempty"`
	// Enhanced Stats
	UptimeSeconds           int64            `json:"uptime_seconds"`
	DBSizeMB                float64          `json:"db_size_mb"`
	RAMUsedMB               float64          `json:"ram_used_mb"`
	RAMTotalMB              float64          `json:"ram_total_mb"`
	RAMAvailableMB          float64          `json:"ram_available_mb"`
	RAMBudgetMB             float64          `json:"ram_budget_mb"`
	RAMSafetyBufferMB       float64          `json:"ram_safety_buffer_mb"`
	CoreDNSEstimatedMB      float64          `json:"coredns_estimated_mb"`
	RAMPressureLevel        string           `json:"ram_pressure_level,omitempty"`
	EmergencySheddingActive bool             `json:"emergency_shedding_active"`
	EmergencyShedLists      []string         `json:"emergency_shed_lists,omitempty"`
	PeerOffloadTarget       string           `json:"peer_offload_target,omitempty"`
	RAMWarning              string           `json:"ram_warning,omitempty"`
	CPUUsage                float64          `json:"cpu_usage"`
	NumAutoBlocked          int              `json:"num_auto_blocked"`
	ActiveQPS               float64          `json:"active_qps"`
	BlockedDomains          int64            `json:"blocked_domains"`
	CoreDNSAlive            bool             `json:"coredns_alive"`
	TopCountries            map[string]int64 `json:"top_countries"`
	BlockEngineRAMMB        float64          `json:"block_engine_ram_mb,omitempty"`
	SubsumedDomains         int64            `json:"subsumed_domains,omitempty"`

	// Internal Cache Metadata
	LastUpdate time.Time `json:"-"`
}

type Query struct {
	ID          int64     `json:"id,omitempty"`
	Time        time.Time `json:"time"`
	Domain      string    `json:"domain"`
	Type        string    `json:"type"`
	Status      string    `json:"status"`
	ClientIP    string    `json:"client_ip"`
	ClientAlias string    `json:"client_alias,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	IsCacheHit  bool      `json:"is_cache_hit"`
	DurationMs  float64   `json:"duration_ms"`
	CountryCode string    `json:"country_code"`
	NodeName    string    `json:"node_name,omitempty"`
	GroupID     string    `json:"group_id,omitempty"`
	RCode       string    `json:"rcode,omitempty"`
	Upstream    string    `json:"upstream,omitempty"`
}

type HourStats struct {
	Time    time.Time `json:"time"`
	Total   int64     `json:"total"`
	Blocked int64     `json:"blocked"`
	Allowed int64     `json:"allowed"`
}

type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

type ClientStats struct {
	Total      int64            `json:"total"`
	Blocked    int64            `json:"blocked"`
	QueryTypes map[string]int64 `json:"query_types"`
	Timeline   []HourStats      `json:"timeline"` // 24 entries
}

type DomainStats struct {
	Total        int64   `json:"total"`
	Blocked      int64   `json:"blocked"`
	ClientsCount int     `json:"clients_count"`
	History      []Query `json:"history"`
}

type ClientCount struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

var (
	config     Config
	configLock sync.RWMutex
	stats      Stats
	statsLock  sync.RWMutex
	dnsCmd     *exec.Cmd
	dnsCmdLock sync.Mutex

	sessionStore sync.Map // token -> Session
	sessionLock  sync.RWMutex

	// Health monitoring
	healthyUpstreams []string
	healthyDoT       []string
	healthLock       sync.RWMutex

	// Log Buffering
	logBuffer  []Query
	bufferLock sync.Mutex

	// Login Throttling
	loginFailures = make(map[string]int)
	failureLock   sync.Mutex

	// SSE Logging
	sseClients = make(map[chan Query]struct{})
	sseLock    sync.Mutex

	// Latency Tracking
	latencyMap  = make(map[string]time.Duration)
	latencyLock sync.RWMutex

	// Blocklist & Allowlist Attribution
	blockAttribution         = make(map[string][]string)
	blockAttributionLock     sync.RWMutex
	allowAttribution         = make(map[string][]string)
	allowAttributionLock     sync.RWMutex
	importantAttribution     = make(map[string]struct{})
	importantAttributionLock sync.RWMutex

	// Client info caches
	ipToUA       sync.Map // IP -> User-Agent string
	lastUAUpdate sync.Map // IP -> time.Time of last DB persist
)

type Session struct {
	Token       string    `json:"token"`
	RemoteIP    string    `json:"remote_ip"`
	UserAgent   string    `json:"user_agent"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	MFAVerified bool      `json:"mfa_verified"`
	Username    string    `json:"username,omitempty"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	OIDCSub     string    `json:"oidc_sub,omitempty"`
}

var (
	DataDir           = "/data"
	ConfigPath        = "/data/config.json"
	BlocklistPath     = "/data/blocklist.hosts"
	AllowlistPath     = "/data/allowlist.hosts"
	MappingsPath      = "/data/mappings.hosts"
	CorefilePath      = "/data/Corefile"
	DBPath            = "/data/queries.db"
	CombinedHostsPath = "/data/shielddns.hosts"
)

const CookieName = "shielddns_session"
