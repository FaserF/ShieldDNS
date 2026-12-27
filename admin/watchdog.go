package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"
)

var coreDNSHealthURL = "http://127.0.0.1:8082/health"

func checkLocalCoreDNSHealth(ctx context.Context) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, coreDNSHealthURL, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// startDNSWatchdog periodically checks if CoreDNS is actually responding to queries.
func startDNSWatchdog(ctx context.Context) {
	if testMode {
		return
	}
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	failureCount := 0

	slog.Info("DNS Health Watchdog started")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Do not run health checks before CoreDNS has started for the first time
			// (e.g., while initial blocklists are still downloading).
			if !coreDNSEverStarted.Load() {
				continue
			}

			dnsPort := os.Getenv("DNS_PORT")
			if dnsPort == "" {
				dnsPort = "53"
			}
			dnsAddr := net.JoinHostPort("127.0.0.1", dnsPort)

			// Try to resolve a known stable domain to verify connectivity.
			// Using a malware domain for health checks is risky because a successful block
			// (NXDOMAIN) would be interpreted as a failure by LookupHost.
			checkOnce := func(proto string) error {
				r := &net.Resolver{
					PreferGo: true,
					Dial: func(dialCtx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: 5 * time.Second}
						return d.DialContext(dialCtx, proto, dnsAddr)
					},
				}
				checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				_, err := r.LookupHost(checkCtx, "google.com")
				return err
			}

			err := checkOnce("udp")
			if err != nil {
				// Retry once via TCP after a brief pause to avoid false warnings during UDP bursts or CoreDNS reload
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				err = checkOnce("tcp")
			}

			if err != nil {
				if checkLocalCoreDNSHealth(ctx) {
					slog.Warn("External DNS check failed while local CoreDNS health is OK; skipping restart",
						"target", dnsAddr, "local_health", "ok", "error", err)
					continue
				}
				failureCount++
				slog.Warn("DNS health check failed", "target", dnsAddr, "local_health", "fail", "error", err, "failures", failureCount)

				// Critical failure: CoreDNS might be hung or crashed
				if failureCount >= 3 {
					statsLock.Lock()
					stats.CoreDNSAlive = false
					statsLock.Unlock()

					slog.Error("DNS health check failed 3 consecutive times. Initiating CoreDNS restart...")
					forceRestartCoreDNS()
					failureCount = 0 // Reset after restart attempt

					// Extra wait to allow restart to settle
					select {
					case <-ctx.Done():
						return
					case <-time.After(10 * time.Second):
					}
				}
			} else {
				if failureCount > 0 {
					slog.Info("DNS health check recovered")
				}
				failureCount = 0

				statsLock.Lock()
				stats.CoreDNSAlive = true
				statsLock.Unlock()
			}
		}
	}
}

// startNextDNSQuotaWatchdog periodically evaluates NextDNS quota state changes and triggers CoreDNS reload if needed.
func startNextDNSQuotaWatchdog(ctx context.Context) {
	if testMode {
		return
	}
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			CheckNextDNSQuotaTransition()
		}
	}
}
