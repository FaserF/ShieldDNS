package main

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsValidUpstream_PortBounds(t *testing.T) {
	valid := []string{"1.1.1.1", "1.1.1.1:53", "tls://dns.example.com:853", "dns.example.com"}
	for _, u := range valid {
		if !isValidUpstream(u) {
			t.Errorf("expected isValidUpstream(%q) == true", u)
		}
	}
	invalid := []string{"1.1.1.1:0", "1.1.1.1:65536", "1.1.1.1:abc", "tls://dns.example.com:99999"}
	for _, u := range invalid {
		if isValidUpstream(u) {
			t.Errorf("expected isValidUpstream(%q) == false", u)
		}
	}
}

func TestHandleLogout_EnforcesPostAndSameSite(t *testing.T) {
	rrGet := httptest.NewRecorder()
	handleLogout(rrGet, httptest.NewRequest(http.MethodGet, "/api/logout", nil))
	if rrGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET logout, got %d", rrGet.Code)
	}

	tok := "logout-regression-token"
	sessionStore.Store(tok, Session{Token: tok, ExpiresAt: time.Now().Add(time.Hour)})
	reqPost := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	reqPost.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	rrPost := httptest.NewRecorder()
	handleLogout(rrPost, reqPost)
	if rrPost.Code != http.StatusOK {
		t.Fatalf("expected 200 for POST logout, got %d", rrPost.Code)
	}
	if _, found := sessionStore.Load(tok); found {
		t.Error("expected session to be deleted after POST logout")
	}
	var clearCookie *http.Cookie
	for _, c := range rrPost.Result().Cookies() {
		if c.Name == CookieName {
			clearCookie = c
		}
	}
	if clearCookie == nil || clearCookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected clearing cookie with SameSiteLaxMode, got %+v", clearCookie)
	}
}

func TestVerifyRS256JWT_RejectsEncKeyFutureNBFEmptySub(t *testing.T) {
	priv, jwks := generateTestRSAKey(t)
	issuer := "https://idp.example.test"
	aud := []string{"shielddns-test"}
	now := time.Now()

	encJWKS := jwkSet{Keys: []jwkKey{jwks.Keys[0]}}
	encJWKS.Keys[0].Use = "enc"
	validTok := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss": issuer, "aud": aud[0], "sub": "alice", "exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, err := verifyRS256JWT(validTok, issuer, aud, encJWKS); err == nil {
		t.Error("expected error when JWK use=enc")
	}

	futureNBF := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss": issuer, "aud": aud[0], "sub": "alice",
		"nbf": now.Add(10 * time.Minute).Unix(), "exp": now.Add(20 * time.Minute).Unix(),
	})
	if _, err := verifyRS256JWT(futureNBF, issuer, aud, jwks); err == nil {
		t.Error("expected error for future nbf")
	}

	emptySub := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss": issuer, "aud": aud[0], "sub": "   ", "exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, err := verifyRS256JWT(emptySub, issuer, aud, jwks); err == nil {
		t.Error("expected error for empty sub")
	}
}

func TestRebind_EscapedQuotesAndUTF8(t *testing.T) {
	origDriver := dbDriver
	dbDriver = "postgres"
	defer func() { dbDriver = origDriver }()

	q := "SELECT * FROM queries WHERE domain = 'it''s?café' AND client_ip = ? AND type = ?"
	got := rebind(q)
	want := "SELECT * FROM queries WHERE domain = 'it''s?café' AND client_ip = $1 AND type = $2"
	if got != want {
		t.Fatalf("rebind mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestSimulateChange_ToggleServiceUnblocksWhenAlreadyBlocked(t *testing.T) {
	cleanupDB := setupSimTestDB(t)
	defer cleanupDB()

	configLock.Lock()
	origCfg := config
	config = Config{BlockedServices: []string{"tiktok"}}
	configLock.Unlock()
	defer func() {
		configLock.Lock()
		config = origCfg
		configLock.Unlock()
	}()

	flushLogs([]Query{
		{Time: time.Now().UTC().Add(-time.Hour), Domain: "api.tiktok.com", Type: "A", Status: StatusBlocked, ClientIP: "192.0.2.10"},
	})

	res, err := SimulateChange(SimulationRequest{
		Action:      "toggle_service",
		ServiceID:   "tiktok",
		WindowHours: 24,
	})
	if err != nil {
		t.Fatalf("SimulateChange failed: %v", err)
	}
	if res.NewlyAllowed != 1 || res.NewlyBlocked != 0 {
		t.Fatalf("expected NewlyAllowed=1 NewlyBlocked=0, got allowed=%d blocked=%d", res.NewlyAllowed, res.NewlyBlocked)
	}
	if !strings.Contains(res.SummarySentence, "Would allow") {
		t.Errorf("expected unblock summary, got %q", res.SummarySentence)
	}
}

func TestSplitDNS_SuppressesSVCBAndLocalRecordNODATA(t *testing.T) {
	snap := &PolicySnapshot{
		negativeCacheTTL: 60,
		localRecords: []compiledLocalRecord{
			{raw: LocalRecord{Domain: "nas.example.test", Type: "A", Value: "192.0.2.50"}, domain: "nas.example.test"},
		},
		splitMappings: []compiledSplitMapping{
			{raw: SplitMapping{Domain: "app.example.test", TargetIP: "192.0.2.60", Scope: "private_or_tailnet"}, domain: "app.example.test", parsedIP: net.ParseIP("192.0.2.60")},
		},
	}

	reqSVCB := new(dns.Msg)
	reqSVCB.SetQuestion("app.example.test.", dns.TypeSVCB)
	resp, reason := snap.matchSplitMapping(reqSVCB, "app.example.test", dns.TypeSVCB, net.IPv4(10, 0, 0, 2).String())
	if resp == nil || len(resp.Answer) != 0 || !strings.Contains(reason, "SVCB") {
		t.Fatalf("expected SVCB NODATA suppression, got resp=%v reason=%q", resp, reason)
	}

	reqAAAA := new(dns.Msg)
	reqAAAA.SetQuestion("nas.example.test.", dns.TypeAAAA)
	localResp := snap.matchLocalRecord(reqAAAA, "192.0.2.1", "nas.example.test", dns.TypeAAAA, false)
	if localResp == nil || localResp.Rcode != dns.RcodeSuccess || len(localResp.Answer) != 0 || len(localResp.Ns) == 0 {
		t.Fatalf("expected authoritative NODATA with SOA for missing AAAA, got %+v", localResp)
	}
}

func TestDialSOCKS5_RejectsOversizedInputs(t *testing.T) {
	longHost := strings.Repeat("a", 256) + ".example"
	if _, err := dialSOCKS5("127.0.0.1:1080", net.JoinHostPort(longHost, "443"), nil, time.Second); err == nil {
		t.Error("expected error for hostname > 255 bytes")
	}
	longCred := url.UserPassword(strings.Repeat("u", 256), "pw")
	if _, err := dialSOCKS5("127.0.0.1:1080", "example.com:443", longCred, time.Second); err == nil {
		t.Error("expected error for username > 255 bytes")
	}
}

func TestHandleSystemBackup_RejectsQueryPasswordAndAcceptsHeader(t *testing.T) {
	zipMagic := []byte{'P', 'K', 0x03, 0x04}

	// Query param ?password= must be ignored (returns unencrypted ZIP).
	rrQuery := httptest.NewRecorder()
	handleBackup(rrQuery, httptest.NewRequest(http.MethodGet, "/api/system/backup?type=config&password=secret", nil))
	if rrQuery.Code != http.StatusOK {
		t.Fatalf("expected 200 for query backup, got %d: %s", rrQuery.Code, rrQuery.Body.String())
	}
	if !bytes.HasPrefix(rrQuery.Body.Bytes(), zipMagic) {
		t.Fatalf("expected unencrypted ZIP when only ?password= is supplied, got prefix %q", rrQuery.Body.Bytes()[:min(16, rrQuery.Body.Len())])
	}

	// X-Backup-Password-B64 with UTF-8 password encrypts properly.
	const utf8Pwd = "pässwörd🔒"
	reqB64 := httptest.NewRequest(http.MethodGet, "/api/system/backup?type=config", nil)
	reqB64.Header.Set("X-Backup-Password-B64", base64.StdEncoding.EncodeToString([]byte(utf8Pwd)))
	rrB64 := httptest.NewRecorder()
	handleBackup(rrB64, reqB64)
	if rrB64.Code != http.StatusOK {
		t.Fatalf("expected 200 for X-Backup-Password-B64 backup, got %d: %s", rrB64.Code, rrB64.Body.String())
	}
	dec, err := DecryptBackup(rrB64.Body.Bytes(), utf8Pwd)
	if err != nil {
		t.Fatalf("DecryptBackup failed for X-Backup-Password-B64 payload: %v", err)
	}
	if !bytes.HasPrefix(dec, zipMagic) {
		t.Fatalf("expected decrypted payload to start with ZIP magic, got %q", dec[:min(16, len(dec))])
	}

	// Invalid base64 returns 400.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/system/backup?type=config", nil)
	reqBad.Header.Set("X-Backup-Password-B64", "!!!")
	rrBad := httptest.NewRecorder()
	handleBackup(rrBad, reqBad)
	if rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid X-Backup-Password-B64, got %d", rrBad.Code)
	}
}
