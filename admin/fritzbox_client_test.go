package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFritzPBKDF2AndDataLua(t *testing.T) {
	t.Setenv("SHIELDDNS_VAULT_KEY", "fritz-test-key-1234567890")

	fixtureRaw, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "fritzbox.json"))
	if err != nil {
		t.Fatalf("failed reading fritzbox fixture: %v", err)
	}
	var fixture map[string]any
	if err := json.Unmarshal(fixtureRaw, &fixture); err != nil {
		t.Fatalf("invalid fixture json: %v", err)
	}

	resp := computeFritzResponse("2$6000$aabbccdd$6$11223344", "secret123")
	if !strings.HasPrefix(resp, "11223344$") || len(resp) != 9+64 {
		t.Fatalf("unexpected pbkdf2 response format: %q", resp)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login_sid.lua" {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<SessionInfo><SID>0000000000000000</SID><Challenge>2$100$aabb$100$ccdd</Challenge><BlockTime>0</BlockTime></SessionInfo>`))
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<SessionInfo><SID>deadbeef12345678</SID><Challenge></Challenge><BlockTime>0</BlockTime></SessionInfo>`))
			return
		}
		if r.URL.Path == "/data.lua" {
			_ = json.NewEncoder(w).Encode(fixture)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	enc, err := EncryptSecret("secret123")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	configLock.Lock()
	prev := config.FritzBox
	config.FritzBox = FritzBoxIntegrationConfig{
		Enabled:         true,
		BaseURL:         srv.URL,
		Username:        "admin",
		EncryptedSecret: enc,
		SaveCredentials: true,
	}
	configLock.Unlock()
	fritzMu.Lock()
	fritzSessionSID = ""
	fritzMu.Unlock()
	defer func() {
		configLock.Lock()
		config.FritzBox = prev
		configLock.Unlock()
	}()

	data, code, err := callFritzDataLua("overview", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("callFritzDataLua failed: code=%d err=%v", code, err)
	}
	sys, _ := data["system"].(map[string]any)
	if sys["model"] != "FRITZ!Box 7590 AX" {
		t.Fatalf("unexpected model: %v", sys["model"])
	}
}
