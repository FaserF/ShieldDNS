package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"

	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

func setupRouter() *http.ServeMux {
	mux := http.NewServeMux()

	// Internal DNS-over-HTTPS (DoH) Proxy to CoreDNS
	mux.Handle("/dns-query", DoHRateLimitMiddleware(newDoHProxy()))

	// Auth API (Public but CSRF protected mutations)
	mux.HandleFunc("/api/auth-status", handleAuthStatus)
	mux.HandleFunc("/api/setup", handleSetup)
	mux.HandleFunc("/api/login", handleLogin)
	mux.HandleFunc("/api/logout", handleLogout)
	mux.HandleFunc("/api/mobileconfig", handleMobileConfig)
	mux.HandleFunc("/api/qr", handleQR)

	// Protected API (Authenticated + AuthZ + CSRF)
	mux.Handle("/api/stats", authMiddleware(http.HandlerFunc(handleStats)))
	mux.Handle("/api/stats/history", authMiddleware(http.HandlerFunc(handleStatsHistory)))
	mux.Handle("/api/system-logs", authMiddleware(http.HandlerFunc(handleSystemLogs)))
	mux.Handle("/api/events", authMiddleware(http.HandlerFunc(handleEvents)))
	mux.Handle("/api/diagnostics", authMiddleware(http.HandlerFunc(handleDiagnostics)))
	mux.Handle("/api/diagnostics/recheck", authMiddleware(http.HandlerFunc(handleRecheckUpstreams)))
	mux.Handle("/api/ip-info", authMiddleware(http.HandlerFunc(handleIPInfo)))
	mux.HandleFunc("/api/presets", handlePresets)
	mux.HandleFunc("/api/presets/allow", handlePresetAllowlists)
	mux.Handle("/api/lists/priority", authMiddleware(http.HandlerFunc(handleSetListPriority)))
	mux.Handle("/api/memory/capacity", authMiddleware(http.HandlerFunc(handleMemoryCapacity)))
	mux.Handle("/api/memory/shedding/restore", authMiddleware(http.HandlerFunc(handleRestoreShedLists)))
	mux.HandleFunc("/api/countries", handleGetCountries)
	mux.Handle("/api/system/high-risk-countries", authMiddleware(http.HandlerFunc(handleHighRiskCountries)))
	mux.Handle("/api/system/server-country", authMiddleware(http.HandlerFunc(handleServerCountry)))
	mux.Handle("/api/clients", authMiddleware(http.HandlerFunc(handleGetAllClients)))
	mux.Handle("/api/clients/identities", authMiddleware(http.HandlerFunc(handleAllClientIdentities)))
	mux.Handle("/api/client/identity", authMiddleware(http.HandlerFunc(handleClientIdentity)))
	mux.Handle("/api/metrics", authMiddleware(http.HandlerFunc(handleMetrics)))

	mux.Handle("/api/config", authMiddleware(http.HandlerFunc(handleConfig)))
	mux.Handle("/api/refresh", authMiddleware(http.HandlerFunc(handleRefresh)))
	mux.Handle("/api/queries", authMiddleware(http.HandlerFunc(handleQueries)))
	mux.Handle("/api/system/full-reload", authMiddleware(http.HandlerFunc(handleFullReload)))
	mux.Handle("/api/system/check-version", authMiddleware(http.HandlerFunc(handleCheckVersion)))
	mux.Handle("/api/system/update", authMiddleware(http.HandlerFunc(handleSystemUpdate)))
	mux.Handle("/api/system/support-package", authMiddleware(http.HandlerFunc(handleSupportPackage)))
	mux.Handle("/api/annotations", authMiddleware(http.HandlerFunc(handleAnnotations)))
	mux.Handle("/api/history", authMiddleware(http.HandlerFunc(handleHistory)))
	mux.Handle("/api/search", authMiddleware(http.HandlerFunc(handleSearch)))
	mux.Handle("/api/ad-audit", authMiddleware(http.HandlerFunc(handleAdAudit)))
	mux.Handle("/api/top-blocked", authMiddleware(http.HandlerFunc(handleTopBlocked)))
	mux.Handle("/api/top-clients", authMiddleware(http.HandlerFunc(handleTopClients)))
	mux.Handle("/api/client/top-domains", authMiddleware(http.HandlerFunc(handleTopDomainsForClient)))
	mux.Handle("/api/client/top-blocked", authMiddleware(http.HandlerFunc(handleClientTopBlocked)))
	mux.Handle("/api/client/stats", authMiddleware(http.HandlerFunc(handleClientStats)))
	mux.Handle("/api/client/alias", authMiddleware(http.HandlerFunc(handleClientAlias)))
	mux.Handle("/api/client/block", authMiddleware(http.HandlerFunc(handleClientBlock)))
	mux.Handle("/api/export", authMiddleware(http.HandlerFunc(handleExport)))
	mux.Handle("/api/backup", authMiddleware(http.HandlerFunc(handleBackup)))
	mux.Handle("/api/restore", authMiddleware(http.HandlerFunc(handleRestore)))
	mux.Handle("/api/logs/clear", authMiddleware(http.HandlerFunc(handleClearLogs)))
	mux.Handle("/api/change-password", authMiddleware(http.HandlerFunc(handleChangePassword)))

	// MFA API
	mux.HandleFunc("/api/mfa/challenge", handleMFAChallenge)
	mux.Handle("/api/mfa/totp/setup", authMiddleware(http.HandlerFunc(handleTOTPSetup)))
	mux.HandleFunc("/api/mfa/totp/verify", handleTOTPVerify)
	mux.Handle("/api/mfa/disable", authMiddleware(http.HandlerFunc(handleMFADisable)))
	mux.Handle("/api/mfa/delete", authMiddleware(http.HandlerFunc(handleMFADelete)))
	mux.Handle("/api/mfa/webauthn/register/start", authMiddleware(http.HandlerFunc(handleWebAuthnRegisterStart)))
	mux.Handle("/api/mfa/webauthn/register/finish", authMiddleware(http.HandlerFunc(handleWebAuthnRegisterFinish)))
	mux.HandleFunc("/api/mfa/webauthn/login/start", handleWebAuthnLoginStart)
	mux.HandleFunc("/api/mfa/webauthn/login/finish", handleWebAuthnLoginFinish)

	mux.Handle("/api/tokens", authMiddleware(http.HandlerFunc(handleGetTokens)))
	mux.Handle("/api/tokens/create", authMiddleware(http.HandlerFunc(handleCreateToken)))
	mux.Handle("/api/tokens/update", authMiddleware(http.HandlerFunc(handleUpdateToken)))
	mux.Handle("/api/tokens/delete", authMiddleware(http.HandlerFunc(handleDeleteToken)))

	// Cluster & Federation API
	mux.Handle("/api/cluster/status", authMiddleware(http.HandlerFunc(handleClusterStatus)))
	mux.HandleFunc("/api/cluster/connection-status", handleClusterConnectionStatus)
	mux.HandleFunc("/api/cluster/join", func(w http.ResponseWriter, r *http.Request) {
		configLock.RLock()
		configured := config.SetupDone || config.AdminPasswordHashed != ""
		configLock.RUnlock()
		if configured {
			authMiddleware(http.HandlerFunc(handleClusterJoin)).ServeHTTP(w, r)
			return
		}
		handleClusterJoin(w, r)
	})
	mux.Handle("/api/cluster/sync", authMiddleware(http.HandlerFunc(handleClusterSync)))
	mux.Handle("/api/cluster/leave", authMiddleware(http.HandlerFunc(handleClusterLeave)))
	mux.Handle("/api/cluster/settings", authMiddleware(http.HandlerFunc(handleClusterUpdateSettings)))
	mux.HandleFunc("/api/cluster/replicas/register", handleClusterRegisterReplica)
	mux.HandleFunc("/api/cluster/replicas/sync", handleClusterGetReplicaConfig)
	mux.Handle("/api/cluster/replicas/revoke", authMiddleware(http.HandlerFunc(handleClusterRevokeReplica)))
	mux.HandleFunc("/api/cluster/logs/ingest", handleClusterIngestLogs)
	mux.Handle("/api/cluster/worker-script", authMiddleware(http.HandlerFunc(handleClusterWorkerScript)))
	mux.Handle("/api/cluster/maintenance", authMiddleware(http.HandlerFunc(handleClusterMaintenance)))
	mux.Handle("/api/cluster/compare", authMiddleware(http.HandlerFunc(handleClusterCompare)))

	// Groups, Schedules, Local DNS Records & Quick Rules
	mux.Handle("/api/groups", authMiddleware(http.HandlerFunc(handleGroups)))
	mux.Handle("/api/schedules", authMiddleware(http.HandlerFunc(handleSchedules)))
	mux.Handle("/api/local-records", authMiddleware(http.HandlerFunc(handleLocalRecords)))
	mux.Handle("/api/rules/split-mappings", authMiddleware(http.HandlerFunc(handleSplitMappings)))
	mux.Handle("/api/quick-rules", authMiddleware(http.HandlerFunc(handleQuickRules)))

	// Observability: Flow, Heatmaps, SLO & Client Timeline
	mux.Handle("/api/stats/flow", authMiddleware(http.HandlerFunc(handleStatsFlow)))
	mux.Handle("/api/stats/heatmap", authMiddleware(http.HandlerFunc(handleStatsHeatmap)))
	mux.Handle("/api/stats/latency-heatmap", authMiddleware(http.HandlerFunc(handleStatsLatencyHeatmap)))
	mux.Handle("/api/stats/slo", authMiddleware(http.HandlerFunc(handleStatsSLO)))
	mux.Handle("/api/client/timeline", authMiddleware(http.HandlerFunc(handleClientTimeline)))

	// Tamper-Evident Security Audit Log
	mux.Handle("/api/audit", authMiddleware(http.HandlerFunc(handleAuditLog)))
	mux.Handle("/api/audit/verify", authMiddleware(http.HandlerFunc(handleAuditVerify)))

	// Agent Plan / Apply Workflow API
	mux.Handle("/api/agent/plans", authMiddleware(http.HandlerFunc(handleListAgentPlans)))
	mux.Handle("/api/agent/plans/create", authMiddleware(http.HandlerFunc(handleCreateAgentPlan)))
	mux.Handle("/api/agent/plans/apply", authMiddleware(http.HandlerFunc(handleApplyAgentPlan)))
	mux.Handle("/api/agent/plans/discard", authMiddleware(http.HandlerFunc(handleDiscardAgentPlan)))

	// OIDC & RFC 9728 OAuth 2.0 Protected Resource Metadata
	mux.HandleFunc("/api/auth/oidc/config", handleOIDCConfig)
	mux.HandleFunc("/api/auth/oidc/login", handleOIDCLogin)
	mux.HandleFunc("/api/auth/oidc/callback", handleOIDCCallback)
	mux.HandleFunc("/.well-known/oauth-protected-resource", handleOAuthProtectedResource)
	mux.HandleFunc("/.well-known/oauth-protected-resource/", handleOAuthProtectedResource)

	// MCP (Model Context Protocol) API
	mux.HandleFunc("/api/mcp", handleMCP)

	// AI Threat Intelligence & Guardian API
	mux.Handle("/api/ai/triage", authMiddleware(http.HandlerFunc(handleAITriage)))
	mux.Handle("/api/ai/audit", authMiddleware(http.HandlerFunc(handleAITriggerAudit)))
	mux.Handle("/api/ai/rules", authMiddleware(http.HandlerFunc(handleAIGetRules)))

	// Behavioral Anomalies & Beaconing API
	mux.Handle("/api/anomalies", authMiddleware(http.HandlerFunc(handleGetAnomalies)))
	mux.Handle("/api/anomalies/acknowledge", authMiddleware(http.HandlerFunc(handleAcknowledgeAnomaly)))
	mux.Handle("/api/anomalies/mute", authMiddleware(http.HandlerFunc(handleMuteAnomaly)))

	mux.Handle("/api/domain/stats", authMiddleware(http.HandlerFunc(handleDomainStats)))
	mux.Handle("/api/domain/clients", authMiddleware(http.HandlerFunc(handleDomainClients)))
	mux.Handle("/api/explain", authMiddleware(http.HandlerFunc(handleExplainDecision)))

	mux.Handle("/api/filtering/toggle", authMiddleware(http.HandlerFunc(handleToggleFiltering)))
	mux.Handle("/api/filtering/status", authMiddleware(http.HandlerFunc(handleFilteringStatus)))
	mux.Handle("/api/rules/add", authMiddleware(http.HandlerFunc(handleRuleAdd)))
	mux.Handle("/api/rules/remove", authMiddleware(http.HandlerFunc(handleRuleRemove)))
	mux.Handle("/api/rules/simulate", authMiddleware(http.HandlerFunc(handleSimulateChange)))
	mux.Handle("/api/services/catalog", authMiddleware(http.HandlerFunc(handleServicesCatalog)))
	mux.Handle("/api/services/update", authMiddleware(http.HandlerFunc(handleServicesUpdate)))
	mux.Handle("/api/routing/rules", authMiddleware(http.HandlerFunc(handleRoutingRules)))
	mux.Handle("/api/routing/nextdns-status", authMiddleware(http.HandlerFunc(handleNextDNSStatus)))
	mux.Handle("/api/vpn/status", authMiddleware(http.HandlerFunc(handleVPNStatus)))
	mux.Handle("/api/reset", authMiddleware(http.HandlerFunc(handleReset)))
	mux.Handle("/api/config/reset-lists", authMiddleware(http.HandlerFunc(handleResetLists)))

	// Multi-App Launcher, OpenWrt (uapi + netui), Fritz!Box & Unified Topology
	mux.Handle("/api/apps/status", authMiddleware(http.HandlerFunc(handleAppsStatus)))
	mux.Handle("/api/integrations", authMiddleware(http.HandlerFunc(handleSaveIntegrations)))
	mux.Handle("/api/topology", authMiddleware(http.HandlerFunc(handleUnifiedTopology)))
	mux.Handle("/api/openwrt/login", authMiddleware(http.HandlerFunc(handleOpenWrtLogin)))
	mux.Handle("/api/openwrt/overview", authMiddleware(http.HandlerFunc(handleOpenWrtOverview)))
	mux.Handle("/api/openwrt/apply", authMiddleware(http.HandlerFunc(handleOpenWrtApply)))
	mux.Handle("/api/openwrt/confirm", authMiddleware(http.HandlerFunc(handleOpenWrtConfirm)))
	mux.Handle("/api/openwrt/revert", authMiddleware(http.HandlerFunc(handleOpenWrtRevert)))
	mux.Handle("/api/openwrt/proxy/", authMiddleware(http.HandlerFunc(handleOpenWrtUAPIProxy)))
	mux.Handle("/api/fritzbox/login", authMiddleware(http.HandlerFunc(handleFritzLogin)))
	mux.Handle("/api/fritzbox/overview", authMiddleware(http.HandlerFunc(handleFritzOverview)))
	mux.Handle("/api/fritzbox/data", authMiddleware(http.HandlerFunc(handleFritzDataProxy)))

	// Public API
	mux.HandleFunc("/api/block-info", handleBlockInfo)

	// Public Test Page API (no auth required)
	startProbeCleanup(appCtx)
	mux.HandleFunc("/api/public/dns-probe-new", handleDNSProbeNew)
	mux.HandleFunc("/api/public/dns-probe-run", handleDNSProbeRun)
	mux.HandleFunc("/api/public/dns-probe-status", handleDNSProbeStatus)
	mux.HandleFunc("/api/public/test-info", handlePublicTestInfo)
	mux.HandleFunc("/api/public/my-ip-status", handlePublicMyIPStatus)
	mux.HandleFunc("/api/public/request-unblock", handlePublicRequestUnblock)

	// Health
	mux.HandleFunc("/api/health/live", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})
	mux.Handle("/api/health", authMiddleware(http.HandlerFunc(handleHealth)))

	// Static Files from Embedded FS
	setupStaticHandlers(mux)

	return mux
}

type retryTransport struct {
	transport  http.RoundTripper
	maxRetries int
	retryDelay time.Duration
}

func (r *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var resp *http.Response
	var err error

	for i := 0; i <= r.maxRetries; i++ {
		resp, err = r.transport.RoundTrip(req)
		if err == nil {
			return resp, nil
		}

		if i < r.maxRetries {
			time.Sleep(r.retryDelay)
		}
	}
	return nil, err
}

// newDoHProxy creates a reverse proxy to forward /dns-query requests to the internal CoreDNS DoH port.
func newDoHProxy() http.Handler {
	internalPort := os.Getenv("INTERNAL_DOH_PORT")
	if internalPort == "" {
		internalPort = "5553"
	}
	target, _ := url.Parse("https://127.0.0.1:" + internalPort)

	proxy := httputil.NewSingleHostReverseProxy(target)

	// Internal proxy to CoreDNS running on loopback 127.0.0.1:5553.
	// Traffic is strictly local IPC within the container. Since public TLS certificates
	// contain domain DNS SANs and not IP SANs for 127.0.0.1, we dynamically extract
	// the certificate's primary DNSName as ServerName so TLS verification succeeds cleanly.
	certFile := os.Getenv("CERT_FILE")
	if certFile == "" {
		certFile = "/ssl/fullchain.pem"
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if certBytes, err := os.ReadFile(certFile); err == nil && len(certBytes) > 0 {
		block, _ := pem.Decode(certBytes)
		if block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				if len(cert.DNSNames) > 0 {
					tlsConfig.ServerName = cert.DNSNames[0]
				} else if cert.Subject.CommonName != "" {
					tlsConfig.ServerName = cert.Subject.CommonName
				}
			}
		}
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(certBytes) {
			tlsConfig.RootCAs = pool
		}
	}

	baseTransport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
	}

	proxy.Transport = &retryTransport{
		transport:  baseTransport,
		maxRetries: 3,
		retryDelay: 50 * time.Millisecond,
	}

	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		// Suppress error logging if it's just a temporary connection refusal, timeout, or client cancellation
		errStr := err.Error()
		if strings.Contains(errStr, "connection refused") || strings.Contains(errStr, "i/o timeout") || strings.Contains(errStr, "context canceled") || strings.Contains(errStr, "client disconnected") {
			slog.Debug("DoH Proxy client request aborted or temporary unavailability", "error", err)
		} else {
			slog.Error("DoH Proxy Error", "target", target.String(), "error", err)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("ShieldDNS Error: DNS engine (CoreDNS) unreachable. Please check logs."))
	}

	return proxy
}
