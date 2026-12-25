package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

var (
	Version        = "v1.13.16"
	Subversion = "0"
	CommitID   = ""
)

var (
	FullVersion  string
	CacheVersion string
	appCtx       context.Context
	appCancel    context.CancelFunc
	testMode     = false
)

func init() {
	// Construct version strings
	vBase := strings.TrimPrefix(Version, "v")
	FullVersion = Version
	CacheVersion = vBase

	if Subversion != "0" && Subversion != "" {
		FullVersion += "." + Subversion
		CacheVersion += "." + Subversion
	}

	if CommitID != "" {
		FullVersion += " (" + CommitID + ")"
	}

	appCtx, appCancel = context.WithCancel(context.Background())
}

func main() {
	auditURL := flag.String("audit-url", "", "Analyze a webpage URL for leaked ad/popunder/redirect domains and exit")
	auditJSON := flag.Bool("audit-json", false, "Output -audit-url results as JSON")
	flag.Parse()

	if *auditURL != "" {
		res, err := AuditAdPage(context.Background(), *auditURL, true)
		if err != nil {
			log.Fatalf("ad-audit failed: %v", err)
		}
		if *auditJSON {
			data, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(data))
		} else {
			fmt.Printf("Target: %s (HTTP %d)\n", res.TargetURL, res.HTTPStatus)
			fmt.Printf("Blocked: %d | Leaked: %d | Redirect chains: %d | First-party scripts: %d\n",
				len(res.BlockedDomains), len(res.LeakedDomains), len(res.RedirectChains), len(res.FirstPartyScripts))
			for _, r := range res.SuggestedRules {
				fmt.Printf("Suggested rule: %s\n", r)
			}
		}
		return
	}

	initLogging()
	slog.Info("ShieldDNS Backend starting", "version", FullVersion)

	initServices()
	initAuditLogTable()
	StartPolicyProxy()
	StartPassiveMDNSListener(appCtx)
	StartSIEMSinks(appCtx)
	startWorkers()

	initWebAuthn()

	mux := setupRouter()

	// Apply Ingress Middleware to strip X-Ingress-Path from HA
	finalHandler := ingressMiddleware(securityHeadersMiddleware(csrfMiddleware(mux)))

	// Base server configuration
	adminPort := os.Getenv("ADMIN_PORT")
	if adminPort == "" {
		adminPort = "443"
	}

	ingressPort := os.Getenv("INGRESS_PORT")

	// Capture cert paths for primary server
	certFile := os.Getenv("CERT_FILE")
	if certFile == "" {
		certFile = "/ssl/fullchain.pem"
	}
	keyFile := os.Getenv("KEY_FILE")
	if keyFile == "" {
		keyFile = "/ssl/privkey.pem"
	}

	// 1. Primary Server (Admin UI + DoH)
	primaryServer := &http.Server{
		Addr:              ":" + adminPort,
		Handler:           finalHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // Disable timeout for SSE support
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(&LogWriter{}, "", 0),
		TLSConfig: &tls.Config{
			MinVersion:               tls.VersionTLS12,
			PreferServerCipherSuites: true,
		},
	}

	// 2. HTTP/3 Server (DoH3 on port 443 UDP, alongside HTTP/2 on TCP)
	var h3Server *http3.Server
	configLock.RLock()
	doh3Active := config.DoH3Enabled
	configLock.RUnlock()

	if doh3Active && adminPort == "443" && certFile != "" && keyFile != "" {
		h3Server = &http3.Server{
			Addr:    ":443",
			Handler: finalHandler,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
			},
		}
		// Wrap handler to advertise HTTP/3 support via Alt-Svc header
		primaryServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := h3Server.SetQUICHeaders(w.Header()); err != nil {
				slog.Debug("Failed to set QUIC headers", "error", err)
			}
			finalHandler.ServeHTTP(w, r)
		})
		go func() {
			slog.Info("HTTP/3 DoH server starting", "port", "443", "mode", "QUIC/UDP")
			if err := h3Server.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				slog.Error("HTTP/3 server stopped", "error", err)
			}
		}()
	}

	go func() {
		if adminPort != "443" {
			slog.Info("Primary Admin server starting", "port", adminPort, "mode", "HTTP")
			if err := primaryServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("Primary server stopped", "error", err)
			}
		} else {
			slog.Info("Primary Admin server starting", "port", "443", "mode", "HTTPS + SNI Geo-Proxy")
			rawLn, err := net.Listen("tcp", primaryServer.Addr)
			if err != nil {
				slog.Error("Primary server failed to listen on :443", "error", err)
				return
			}
			muxLn := NewSNIMuxListener(rawLn)
			if err := primaryServer.ServeTLS(muxLn, certFile, keyFile); err != nil && err != http.ErrServerClosed {
				slog.Error("Primary server stopped", "error", err)
			}
		}
	}()

	// Start dedicated SNI Geo-Proxy listener (default :8444) for reverse-proxy / non-443 setups
	go startSNIProxyServer(appCtx)
	go syncNativeVPN(config.Clone())

	// 2. Optional Ingress Server (Home Assistant internal access)
	var auxiliaryServer *http.Server
	if ingressPort != "" && ingressPort != adminPort {
		auxiliaryServer = &http.Server{
			Addr:              ":" + ingressPort,
			Handler:           finalHandler, // Shared handler for both ports
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      0, // Disable timeout for SSE support
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			slog.Info("Ingress secondary server starting", "port", ingressPort)
			if err := auxiliaryServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("Ingress server stopped", "error", err)
			}
		}()
	}

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	<-stop
	slog.Info("Shutting down ShieldDNS...")

	// Cancel context to stop workers
	appCancel()

	// Give servers time to shut down
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := primaryServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("Primary server shutdown error", "error", err)
	}
	if auxiliaryServer != nil {
		if err := auxiliaryServer.Shutdown(shutdownCtx); err != nil {
			slog.Error("Ingress server shutdown error", "error", err)
		}
	}
	if h3Server != nil {
		if err := h3Server.Shutdown(shutdownCtx); err != nil {
			slog.Error("HTTP/3 server shutdown error", "error", err)
		}
	}

	// Final log flush
	bufferLock.Lock()
	if len(logBuffer) > 0 {
		flushLogs(logBuffer)
	}
	bufferLock.Unlock()

	if db != nil {
		db.Close()
	}
	slog.Info("Goodbye!")
}

func initLogging() {
	handlerOpts := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}
	if os.Getenv("DEBUG") == "true" {
		handlerOpts.Level = slog.LevelDebug
		debugModeEnabled.Store(true)
	}

	uiHandler := NewSlogUIHandler(os.Stdout, handlerOpts)
	slog.SetDefault(slog.New(uiHandler))

	// Bridge legacy standard log usage into slog
	log.SetOutput(&LogWriter{})
	log.SetFlags(0)
}

func initServices() {
	stats.QueryTypes = make(map[string]int64)
	stats.CoreDNSAlive = true
	initPaths()
	loadConfig()
	initGeo()
	initMalicious()

	// Initialize SQLite
	initDB()
	initMetrics()

	// Ensure hosts file exists before CoreDNS starts to prevent listener failures
	if _, err := os.Stat(CombinedHostsPath); os.IsNotExist(err) {
		slog.Info("Creating initial empty hosts file")
		os.MkdirAll(filepath.Dir(CombinedHostsPath), 0755)
		os.WriteFile(CombinedHostsPath, []byte("# Initial ShieldDNS hosts file\n127.0.0.1 localhost\n::1 localhost\n"), 0644)
	}
}

func startWorkers() {
	// Populate statistics from DB asynchronously so HTTP/DNS listeners start immediately
	go initializeStatsFromDB()

	// Start background updater tickers
	go startBackgroundUpdater(appCtx)
	go startMaliciousUpdater(appCtx)
	go startMetadataUpdater(appCtx)
	go StartQPSWorker(appCtx)

	// Seed healthy upstreams and launch CoreDNS + blocklist downloads asynchronously
	// so HTTP/Ingress healthcheck listeners start without waiting on upstream DNS lookups.
	healthLock.Lock()
	if len(healthyUpstreams) == 0 && len(config.Upstreams) > 0 {
		healthyUpstreams = append([]string(nil), config.Upstreams...)
	}
	if len(healthyDoT) == 0 && len(config.UpstreamDoT) > 0 {
		healthyDoT = append([]string(nil), config.UpstreamDoT...)
	}
	healthLock.Unlock()

	// Sequential execution prevents multiple concurrent CoreDNS restarts or duplicate blocklist runs
	go func() {
		// Warm BlockEngine from local list_cache in <1s before network sync
		hydrateBlockEngineFromCache(nil)
		updateCorefile()
		go startCoreDNS(appCtx)

		updateBlocklist(nil, false)
		syncMaliciousIPs(false)
		if updateCorefile() {
			restartCoreDNS()
		}
		slog.Info("ShieldDNS Ready: Blocklists and Threat Intelligence loaded")

		// Ensure CoreDNS is running if not already started
		go startCoreDNS(appCtx)

		// Start cluster replica sync after initial blocklist & CoreDNS bootstrap to avoid startup races/OOM
		restartClusterSyncLoop()
	}()

	// Start health and monitoring
	go startHealthChecker(appCtx)
	go startDNSWatchdog(appCtx)
	go startMemoryWatchdog(appCtx)
	go startNextDNSQuotaWatchdog(appCtx)
	go detectServerCountry()

	startAuthWorkers()
	startDNSWorkers(appCtx)
	go startDBWorker(appCtx)
	go startLogWorker(appCtx)
	go startAbuseCleanup(appCtx)
	go startAIGuardianWorker(appCtx)
}

var (
	clusterSyncCancelMu sync.Mutex
	clusterSyncCancel   context.CancelFunc
)

func restartClusterSyncLoop() {
	clusterSyncCancelMu.Lock()
	defer clusterSyncCancelMu.Unlock()
	if clusterSyncCancel != nil {
		clusterSyncCancel()
		clusterSyncCancel = nil
	}
	configLock.RLock()
	role := config.ClusterRole
	pURL := config.ClusterPrimaryURL
	configLock.RUnlock()
	if role != "replica" || pURL == "" {
		return
	}
	ctx, cancel := context.WithCancel(appCtx)
	clusterSyncCancel = cancel
	go startClusterReplicaSync(ctx)
}

func startClusterReplicaSync(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}

	configLock.RLock()
	role := config.ClusterRole
	pURL := config.ClusterPrimaryURL
	pTok := config.ClusterPrimaryToken
	iType := config.ClusterInstanceType
	failover := config.ClusterFailoverMode
	interval := config.ClusterSyncInterval
	configLock.RUnlock()

	if role != "replica" || pURL == "" || pTok == "" {
		return
	}

	slog.Info("Cluster replica: starting background sync with Primary", "primary", pURL)
	if err := performReplicaSync(pURL, pTok, iType, failover); err != nil {
		atomic.StoreInt32(&clusterConnLost, 1)
		setClusterLastSyncError(err.Error())
		slog.Warn("Cluster replica initial sync failed: continuing with cached configuration", "error", err)
	} else {
		atomic.StoreInt32(&clusterConnLost, 0)
		setClusterLastSyncError("")
		slog.Info("Cluster replica initial sync succeeded")
	}

	// Periodic sync with adaptive retry backoff
	syncInterval := interval
	if syncInterval <= 0 {
		syncInterval = 5
	}
	baseInterval := time.Duration(syncInterval) * time.Minute
	currentInterval := baseInterval

	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(currentInterval):
			configLock.RLock()
			currRole := config.ClusterRole
			currPURL := config.ClusterPrimaryURL
			currPTok := config.ClusterPrimaryToken
			currIType := config.ClusterInstanceType
			currFailover := config.ClusterFailoverMode
			configLock.RUnlock()

			if currRole != "replica" || currPURL == "" {
				return
			}
			if err := performReplicaSync(currPURL, currPTok, currIType, currFailover); err != nil {
				// Retry once after brief pause (10s) before alerting to absorb transient Primary restarts/deployments
				time.Sleep(10 * time.Second)
				if retryErr := performReplicaSync(currPURL, currPTok, currIType, currFailover); retryErr != nil {
					wasLost := atomic.SwapInt32(&clusterConnLost, 1)
					setClusterLastSyncError(retryErr.Error())
					slog.Warn("Cluster periodic sync failed", "error", retryErr, "retry_in", currentInterval*2)
					if currentInterval < 10*time.Minute {
						currentInterval *= 2
					}
					if wasLost == 0 {
						SendSecurityWebhook("cluster_failover", "Cluster Primary unreachable: Operating in replica failover mode", map[string]interface{}{
							"severity":    "warning",
							"primary_url": currPURL,
							"error":       retryErr.Error(),
						})
					}
				} else {
					wasLost := atomic.SwapInt32(&clusterConnLost, 0)
					setClusterLastSyncError("")
					currentInterval = baseInterval
					if wasLost == 1 {
						slog.Info("Cluster connection restored, interval reset to base", "interval", baseInterval)
						SendSecurityWebhook("cluster_recovered", "Cluster Primary restored: Replica sync healthy", map[string]interface{}{
							"severity":    "info",
							"primary_url": currPURL,
						})
					}
				}
			} else {
				wasLost := atomic.SwapInt32(&clusterConnLost, 0)
				setClusterLastSyncError("")
				currentInterval = baseInterval
				if wasLost == 1 {
					slog.Info("Cluster connection restored, interval reset to base", "interval", baseInterval)
					SendSecurityWebhook("cluster_recovered", "Cluster Primary restored: Replica sync healthy", map[string]interface{}{
						"severity":    "info",
						"primary_url": currPURL,
					})
				}
			}
		}
	}
}
