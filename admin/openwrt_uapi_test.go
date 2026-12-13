package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenWrtUAPIClientAndAudit(t *testing.T) {
	t.Setenv("SHIELDDNS_VAULT_KEY", "openwrt-test-key-1234567890")

	fixtureRaw, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "openwrt_uapi.json"))
	if err != nil {
		t.Fatalf("failed reading shared fixture: %v", err)
	}
	var fixture map[string]any
	if err := json.Unmarshal(fixtureRaw, &fixture); err != nil {
		t.Fatalf("invalid fixture json: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer uapi-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v3/ubus/system/info" {
			_ = json.NewEncoder(w).Encode(fixture["system"])
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	enc, err := EncryptSecret("uapi-test-token")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	configLock.Lock()
	prev := config.OpenWrt
	config.OpenWrt = OpenWrtIntegrationConfig{
		Enabled:         true,
		BaseURL:         srv.URL,
		AuthMode:        "bearer",
		EncryptedSecret: enc,
		SaveCredentials: true,
	}
	configLock.Unlock()
	defer func() {
		configLock.Lock()
		config.OpenWrt = prev
		configLock.Unlock()
	}()

	data, code, err := callOpenWrtUAPI(http.MethodGet, "/api/v3/ubus/system/info", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("callOpenWrtUAPI failed: code=%d err=%v", code, err)
	}
	if data["hostname"] != "OpenWrt-AP-Office" {
		t.Fatalf("unexpected hostname: %v", data["hostname"])
	}

	findings := evaluateOpenWrtAudit(
		map[string]any{"wps_pushbutton": "1"},
		map[string]any{"flow_offloading": "1"},
		map[string]any{"enabled": "1"},
	)
	if len(findings) != 2 {
		t.Fatalf("expected 2 audit findings, got %d", len(findings))
	}
}
