package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OpenWrtTx represents a transactional UCI/uapi change with NetUI-style 30s rollback safety.
type OpenWrtTx struct {
	TxID      string         `json:"tx_id"`
	Timestamp time.Time      `json:"timestamp"`
	Actor     string         `json:"actor"`
	Summary   string         `json:"summary"`
	External  bool           `json:"external"`
	CanUndo   bool           `json:"can_undo"`
	Confirmed bool           `json:"confirmed"`
	ExpiresAt time.Time      `json:"expires_at,omitempty"`
	Snapshot  map[string]any `json:"snapshot,omitempty"`
}

// OpenWrtAuditFinding represents a NetUI-style security or performance audit issue.
type OpenWrtAuditFinding struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediable  bool   `json:"remediable"`
	Fixed       bool   `json:"fixed"`
}

var (
	openwrtStateMu      sync.RWMutex
	openwrtSessionToken string
	openwrtTxHistory    []OpenWrtTx
	openwrtPendingTx    *OpenWrtTx
)

func getOpenWrtCredentials() (baseURL, authMode, username, secret string, verifyTLS bool, ok bool) {
	configLock.RLock()
	cfg := config.OpenWrt
	enabled := cfg.Enabled || config.IntegrationOpenWrt
	configLock.RUnlock()

	if !enabled || cfg.BaseURL == "" {
		return "", "", "", "", false, false
	}

	if cfg.EncryptedSecret != "" {
		if dec, err := DecryptSecret(cfg.EncryptedSecret); err == nil && dec != "" {
			return strings.TrimRight(cfg.BaseURL, "/"), cfg.AuthMode, cfg.Username, dec, cfg.VerifyTLS, true
		}
	}

	openwrtStateMu.RLock()
	tok := openwrtSessionToken
	openwrtStateMu.RUnlock()
	if tok != "" {
		return strings.TrimRight(cfg.BaseURL, "/"), "bearer", cfg.Username, tok, cfg.VerifyTLS, true
	}

	return strings.TrimRight(cfg.BaseURL, "/"), cfg.AuthMode, cfg.Username, "", cfg.VerifyTLS, false
}

func callOpenWrtUAPI(method, path string, payload any) (map[string]any, int, error) {
	baseURL, authMode, username, secret, verifyTLS, ok := getOpenWrtCredentials()
	if !ok {
		return nil, http.StatusUnauthorized, fmt.Errorf("openwrt credentials missing or integration disabled")
	}

	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if authMode == "basic" && username != "" {
		req.SetBasicAuth(username, secret)
	} else if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !verifyTLS}, //nolint:gosec // user-configurable router self-signed TLS
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("uapi request failed: %w", err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if len(rawResp) == 0 {
		return map[string]any{}, resp.StatusCode, nil
	}

	var parsed map[string]any
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return map[string]any{"raw": string(rawResp)}, resp.StatusCode, nil
	}
	return parsed, resp.StatusCode, nil
}

// evaluateOpenWrtAudit inspects UCI firewall/wireless/sqm configs for NetUI-style risks.
func evaluateOpenWrtAudit(wireless map[string]any, firewall map[string]any, sqm map[string]any) []OpenWrtAuditFinding {
	findings := []OpenWrtAuditFinding{}

	if wireless != nil {
		raw, _ := json.Marshal(wireless)
		s := string(raw)
		if strings.Contains(s, `"wps_pushbutton":"1"`) || strings.Contains(s, `"wps":true`) {
			findings = append(findings, OpenWrtAuditFinding{
				ID:          "wps_enabled",
				Severity:    "medium",
				Title:       "WPS Push-Button Enabled",
				Description: "Disable WPS on wireless interfaces to prevent PIN brute-force attacks.",
				Remediable:  true,
			})
		}
	}

	if firewall != nil && sqm != nil {
		fwRaw, _ := json.Marshal(firewall)
		sqmRaw, _ := json.Marshal(sqm)
		if strings.Contains(string(fwRaw), `"flow_offloading":"1"`) && strings.Contains(string(sqmRaw), `"enabled":"1"`) {
			findings = append(findings, OpenWrtAuditFinding{
				ID:          "hw_offload_sqm",
				Severity:    "high",
				Title:       "Flow Offloading Bypasses SQM",
				Description: "Hardware/software flow offloading is active alongside SQM QoS.",
				Remediable:  true,
			})
		}
	}

	return findings
}

func handleOpenWrtLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
		Save     bool   `json:"save"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	secret := req.Token
	if secret == "" {
		secret = req.Password
	}
	openwrtStateMu.Lock()
	openwrtSessionToken = secret
	openwrtStateMu.Unlock()

	if req.Save && secret != "" {
		if enc, err := EncryptSecret(secret); err == nil {
			configLock.Lock()
			config.OpenWrt.EncryptedSecret = enc
			config.OpenWrt.SaveCredentials = true
			if req.Username != "" {
				config.OpenWrt.Username = req.Username
			}
			saveConfig()
			configLock.Unlock()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"status": "authenticated"})
}

func handleOpenWrtOverview(w http.ResponseWriter, r *http.Request) {
	sys, code, err := callOpenWrtUAPI(http.MethodGet, "/api/v3/ubus/system/info", nil)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error(), "needs_login": code == http.StatusUnauthorized})
		return
	}
	leases, _, _ := callOpenWrtUAPI(http.MethodGet, "/api/v3/ubus/luci-rpc/getDHCPLeases", nil)
	ifaces, _, _ := callOpenWrtUAPI(http.MethodGet, "/api/v3/uci/network", nil)
	wifi, _, _ := callOpenWrtUAPI(http.MethodGet, "/api/v3/uci/wireless", nil)
	fw, _, _ := callOpenWrtUAPI(http.MethodGet, "/api/v3/uci/firewall", nil)
	sqm, _, _ := callOpenWrtUAPI(http.MethodGet, "/api/v3/uci/sqm", nil)

	openwrtStateMu.RLock()
	history := append([]OpenWrtTx(nil), openwrtTxHistory...)
	pending := openwrtPendingTx
	openwrtStateMu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"system":         sys,
		"leases":         leases,
		"network":        ifaces,
		"wireless":       wifi,
		"firewall":       fw,
		"sqm":            sqm,
		"audit_findings": evaluateOpenWrtAudit(wifi, fw, sqm),
		"history":        history,
		"pending_tx":     pending,
	})
}

func handleOpenWrtUAPIProxy(w http.ResponseWriter, r *http.Request) {
	targetPath := strings.TrimPrefix(r.URL.Path, "/api/openwrt/proxy")
	if targetPath == "" || !strings.HasPrefix(targetPath, "/api/v3/") {
		http.Error(w, "invalid uapi path", http.StatusBadRequest)
		return
	}
	var payload any
	if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
	}
	data, code, err := callOpenWrtUAPI(r.Method, targetPath, payload)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error(), "needs_login": code == http.StatusUnauthorized})
		return
	}
	writeJSON(w, code, data)
}

func handleOpenWrtApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Summary    string         `json:"summary"`
		Operations []any          `json:"operations"`
		Rollback   bool           `json:"rollback_guard"`
		Snapshot   map[string]any `json:"snapshot"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	res, code, err := callOpenWrtUAPI(http.MethodPost, "/api/v3/batch", map[string]any{"operations": req.Operations})
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}

	tx := OpenWrtTx{
		TxID:      fmt.Sprintf("tx-%d", time.Now().Unix()),
		Timestamp: time.Now().UTC(),
		Actor:     "ShieldDNS",
		Summary:   req.Summary,
		CanUndo:   true,
		Confirmed: !req.Rollback,
		Snapshot:  req.Snapshot,
	}
	if req.Rollback {
		tx.ExpiresAt = time.Now().UTC().Add(30 * time.Second)
	}

	openwrtStateMu.Lock()
	openwrtTxHistory = append([]OpenWrtTx{tx}, openwrtTxHistory...)
	if len(openwrtTxHistory) > 50 {
		openwrtTxHistory = openwrtTxHistory[:50]
	}
	if req.Rollback {
		txCopy := tx
		openwrtPendingTx = &txCopy
		time.AfterFunc(30*time.Second, func() {
			openwrtStateMu.Lock()
			defer openwrtStateMu.Unlock()
			if openwrtPendingTx != nil && openwrtPendingTx.TxID == txCopy.TxID && !openwrtPendingTx.Confirmed {
				openwrtPendingTx = nil
			}
		})
	}
	openwrtStateMu.Unlock()

	writeJSON(w, code, map[string]any{"result": res, "transaction": tx})
}

func handleOpenWrtConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	openwrtStateMu.Lock()
	if openwrtPendingTx != nil {
		openwrtPendingTx.Confirmed = true
		openwrtPendingTx = nil
	}
	openwrtStateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true})
}

func handleOpenWrtRevert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	openwrtStateMu.Lock()
	openwrtPendingTx = nil
	openwrtStateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"reverted": true})
}
