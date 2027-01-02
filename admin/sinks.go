package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	siemChan                = make(chan Query, 2048)
	siemDroppedTotal        atomic.Int64
	siemOnce                sync.Once
	siemAllowPrivateForTest atomic.Bool // used exclusively by unit tests with httptest.Server
	siemHTTPClient          = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var d net.Dialer
				if siemAllowPrivateForTest.Load() {
					return d.DialContext(ctx, network, addr)
				}
				if ip := net.ParseIP(host); ip != nil {
					if isDisallowedSinkIP(ip) {
						return nil, fmt.Errorf("target IP is disallowed: %s", ip.String())
					}
					return d.DialContext(ctx, network, addr)
				}
				ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("sink DNS resolution failed for %s", host)
				}
				for _, ip := range ips {
					if isDisallowedSinkIP(ip) {
						return nil, fmt.Errorf("target URL resolves to disallowed IP")
					}
				}
				var lastErr error
				for _, ip := range ips {
					conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if dialErr == nil {
						return conn, nil
					}
					lastErr = dialErr
				}
				return nil, lastErr
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return validateSinkTarget(req.URL.String(), false)
		},
	}
)

func isDisallowedSinkIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || IsPrivateOrTailnetIP(ip.String())
}

func resolveSinkPath(absPath string) string {
	cur := absPath
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// StartSIEMSinks starts the background SIEM dispatcher and optional OTLP/HTTP metrics exporter.
func StartSIEMSinks(ctx context.Context) {
	siemOnce.Do(func() {
		go runSIEMDispatcher(ctx)
		go runOTLPExporter(ctx)
	})
}

func validateSinkTarget(target string, isFile bool) error {
	target = strings.TrimSpace(target)
	if isFile {
		safeDir := "/var/log/shielddns/"
		absPath, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		absPath = resolveSinkPath(absPath)
		if !strings.HasPrefix(absPath, safeDir) {
			return fmt.Errorf("file path outside of safe directory: %s", target)
		}
		return nil
	}

	host := target
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("invalid sink URL: %s", target)
		}
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	if siemAllowPrivateForTest.Load() {
		return nil
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || lowerHost == "metadata.google.internal" {
		return fmt.Errorf("target host resolves to disallowed IP")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isDisallowedSinkIP(ip) {
			return fmt.Errorf("target URL resolves to disallowed IP")
		}
		return nil
	}
	// Catch alternate integer/hex/octal IPv4 encodings by requiring real DNS check or rejecting numeric-only labels.
	if isNumericOnlyHost(host) {
		return fmt.Errorf("target URL uses disallowed numeric IP encoding")
	}
	return nil
}

func isNumericOnlyHost(host string) bool {
	if host == "" {
		return false
	}
	parts := strings.Split(host, ".")
	last := parts[len(parts)-1]
	if strings.HasPrefix(strings.ToLower(last), "0x") {
		return true
	}
	allDigits := true
	for _, r := range last {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	return allDigits
}

// EmitQueryToSIEM non-blockingly enqueues a Query to configured SIEM sinks.
func EmitQueryToSIEM(q Query) {
	configLock.RLock()
	hasSinks := false
	for _, s := range config.SIEMSinks {
		if s.Enabled && s.Target != "" {
			hasSinks = true
			break
		}
	}
	configLock.RUnlock()
	if !hasSinks {
		return
	}
	select {
	case siemChan <- q:
	default:
		siemDroppedTotal.Add(1)
	}
}

func runSIEMDispatcher(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var batch []Query
	flush := func() {
		if len(batch) == 0 {
			return
		}
		configLock.RLock()
		sinks := append([]SIEMSinkConfig(nil), config.SIEMSinks...)
		configLock.RUnlock()

		for _, s := range sinks {
			if !s.Enabled || s.Target == "" {
				continue
			}
			switch s.Type {
			case "file":
				writeFileSink(s.Target, batch)
			case "syslog":
				sendSyslogSink(s.Target, s.Protocol, batch)
			case "webhook":
				sendWebhookSink(s.Target, s.Token, batch)
			}
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case q := <-siemChan:
			batch = append(batch, q)
			if len(batch) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func writeFileSink(path string, batch []Query) {
	if err := validateSinkTarget(path, true); err != nil {
		slog.Error("SIEM file sink target invalid", "path", path, "error", err)
		return
	}
	cleanPath := filepath.Clean(path)
	if strings.Contains(cleanPath, "..") {
		slog.Error("SIEM file sink path traversal rejected", "path", cleanPath)
		return
	}
	_ = os.MkdirAll(filepath.Dir(cleanPath), 0o750)
	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		slog.Debug("SIEM file sink open failed", "path", path, "error", err)
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, q := range batch {
		_ = enc.Encode(q)
	}
}

func formatRFC5424Syslog(q Query) string {
	b, _ := json.Marshal(q)
	return fmt.Sprintf("<14>1 %s shielddns dns-query - - - %s\n", q.Time.UTC().Format(time.RFC3339), string(b))
}

func sendSyslogSink(target, proto string, batch []Query) {
	if proto == "" {
		proto = "udp"
	}
	var conn net.Conn
	var err error
	if proto == "tls" {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", target, &tls.Config{MinVersion: tls.VersionTLS12})
	} else {
		conn, err = net.DialTimeout(proto, target, 3*time.Second)
	}
	if err != nil {
		slog.Debug("SIEM syslog sink dial failed", "target", target, "error", err)
		return
	}
	defer conn.Close()
	for _, q := range batch {
		_, _ = conn.Write([]byte(formatRFC5424Syslog(q)))
	}
}

func sendWebhookSink(targetURL, token string, batch []Query) {
	if err := validateSinkTarget(targetURL, false); err != nil {
		slog.Error("SIEM webhook sink target invalid", "url", targetURL, "error", err)
		return
	}
	parsedTarget, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return
	}
	var buf bytes.Buffer
	for _, q := range batch {
		b, err := json.Marshal(q)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	req, err := http.NewRequest(http.MethodPost, parsedTarget.String(), &buf)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if token != "" && token != "********" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := siemHTTPClient.Do(req)
	if err != nil {
		slog.Debug("SIEM webhook sink failed", "url", targetURL, "error", err)
		return
	}
	_ = resp.Body.Close()
}

func runOTLPExporter(ctx context.Context) {
	for {
		configLock.RLock()
		endpoint := config.OTLPEndpoint
		interval := config.OTLPIntervalSeconds
		configLock.RUnlock()

		if interval <= 0 {
			interval = 30
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(interval) * time.Second):
		}

		if endpoint == "" {
			continue
		}
		pushOTLPMetrics(endpoint)
	}
}

func pushOTLPMetrics(endpoint string) {
	if err := validateSinkTarget(endpoint, false); err != nil {
		slog.Error("OTLP exporter target invalid", "endpoint", endpoint, "error", err)
		return
	}
	statsLock.RLock()
	tot := stats.TotalQueries
	blk := stats.BlockedQueries
	hits := stats.CacheHits
	avgLat := stats.AverageLatency
	statsLock.RUnlock()

	nowNs := fmt.Sprintf("%d", time.Now().UnixNano())
	payload := map[string]interface{}{
		"resourceMetrics": []map[string]interface{}{
			{
				"resource": map[string]interface{}{
					"attributes": []map[string]interface{}{
						{"key": "service.name", "value": map[string]string{"stringValue": "shielddns"}},
					},
				},
				"scopeMetrics": []map[string]interface{}{
					{
						"scope": map[string]string{"name": "shielddns.dns"},
						"metrics": []map[string]interface{}{
							{
								"name": "shielddns.queries.total",
								"sum": map[string]interface{}{
									"dataPoints":             []map[string]interface{}{{"asInt": fmt.Sprintf("%d", tot), "timeUnixNano": nowNs}},
									"isMonotonic":            true,
									"aggregationTemporality": 2,
								},
							},
							{
								"name": "shielddns.queries.blocked",
								"sum": map[string]interface{}{
									"dataPoints":             []map[string]interface{}{{"asInt": fmt.Sprintf("%d", blk), "timeUnixNano": nowNs}},
									"isMonotonic":            true,
									"aggregationTemporality": 2,
								},
							},
							{
								"name": "shielddns.queries.cache_hits",
								"sum": map[string]interface{}{
									"dataPoints":             []map[string]interface{}{{"asInt": fmt.Sprintf("%d", hits), "timeUnixNano": nowNs}},
									"isMonotonic":            true,
									"aggregationTemporality": 2,
								},
							},
							{
								"name": "shielddns.query.latency_ms",
								"gauge": map[string]interface{}{
									"dataPoints": []map[string]interface{}{{"asDouble": avgLat, "timeUnixNano": nowNs}},
								},
							},
						},
					},
				},
			},
		},
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	parsedEndpoint, err := url.Parse(strings.TrimRight(strings.TrimSpace(endpoint), "/") + "/v1/metrics")
	if err != nil || (parsedEndpoint.Scheme != "http" && parsedEndpoint.Scheme != "https") || parsedEndpoint.Host == "" {
		return
	}
	req, err := http.NewRequest(http.MethodPost, parsedEndpoint.String(), bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := siemHTTPClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
