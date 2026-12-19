package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func generateTestRSAKey(t *testing.T) (*rsa.PrivateKey, jwkSet) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	nB64 := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	return priv, jwkSet{
		Keys: []jwkKey{{
			Kty: "RSA",
			Kid: "test-kid-1",
			Alg: "RS256",
			Use: "sig",
			N:   nB64,
			E:   eB64,
		}},
	}
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, claims map[string]interface{}) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "test-kid-1"})
	payJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCLoginAndCallback(t *testing.T) {
	priv, jwks := generateTestRSAKey(t)
	issuer := "https://ha.example.test/oidc"

	configLock.Lock()
	config.OIDCEnabled = true
	config.OIDCForceSSO = false
	config.OIDCProviderName = "Home Assistant"
	config.OIDCIssuerURL = issuer
	config.OIDCClientID = "shielddns-client"
	config.OIDCClientSecret = "REDACTED_SECRET_82603"
	config.OIDCRedirectURL = "https://dns.example.test/api/auth/oidc/callback"
	configLock.Unlock()

	origDisco := fetchOIDCDiscoveryFn
	origJWKS := fetchOIDCJWKSFn
	origExch := exchangeOIDCCodeFn
	defer func() {
		fetchOIDCDiscoveryFn = origDisco
		fetchOIDCJWKSFn = origJWKS
		exchangeOIDCCodeFn = origExch
	}()

	fetchOIDCDiscoveryFn = func(iss string) (oidcDiscovery, error) {
		return oidcDiscovery{
			Issuer:                issuer,
			AuthorizationEndpoint: issuer + "/authorize",
			TokenEndpoint:         issuer + "/token",
			JWKSURI:               issuer + "/jwks",
		}, nil
	}
	fetchOIDCJWKSFn = func(uri string) (jwkSet, error) {
		return jwks, nil
	}

	// 1. Config endpoint
	req := httptest.NewRequest("GET", "/api/auth/oidc/config", nil)
	rr := httptest.NewRecorder()
	handleOIDCConfig(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"enabled":true`) {
		t.Fatalf("unexpected config response %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Login endpoint
	req = httptest.NewRequest("GET", "/api/auth/oidc/login", nil)
	rr = httptest.NewRecorder()
	handleOIDCLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed %d: %s", rr.Code, rr.Body.String())
	}
	var loginBody map[string]string
	json.Unmarshal(rr.Body.Bytes(), &loginBody)
	u, _ := url.Parse(loginBody["url"])
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("expected S256 PKCE, got %s", q.Get("code_challenge_method"))
	}
	state := q.Get("state")
	nonce := q.Get("nonce")

	// 3. Callback endpoint
	exchangeOIDCCodeFn = func(tokenEndpoint, clientID, clientSecret, redirectURI, code, verifier string) (string, error) {
		return signTestRS256JWT(t, priv, map[string]interface{}{
			"iss":   issuer,
			"aud":   "shielddns-client",
			"sub":   "fabian",
			"nonce": nonce,
			"iat":   time.Now().Unix(),
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
		}), nil
	}

	req = httptest.NewRequest("GET", "/api/auth/oidc/callback?code=abc&state="+url.QueryEscape(state), nil)
	rr = httptest.NewRecorder()
	handleOIDCCallback(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d: %s", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Fatalf("expected session cookie to be set")
	}
}

func TestOIDCUserMappingAndAllowlist(t *testing.T) {
	mapped, ok := resolveOIDCUser(
		map[string]interface{}{"preferred_username": "fabian", "sub": "ha-123"},
		[]string{"Fabian"},
		map[string]string{"fabian": "Fabian"},
	)
	if !ok || mapped != "Fabian" {
		t.Fatalf("expected allowed user Fabian, got %q (ok=%v)", mapped, ok)
	}

	if _, ok := resolveOIDCUser(
		map[string]interface{}{"preferred_username": "intruder", "sub": "ha-999"},
		[]string{"Fabian"},
		map[string]string{"fabian": "Fabian"},
	); ok {
		t.Fatalf("expected unauthorized user to be rejected")
	}

	parsed := parseOIDCUserMappingEnv("fabian=Fabian, ha-user:admin")
	if parsed["fabian"] != "Fabian" || parsed["ha-user"] != "admin" {
		t.Fatalf("unexpected mapping parse result: %+v", parsed)
	}
}

func TestMCPOAuthProtectedResourceAndScopeEnforcement(t *testing.T) {
	setupMCPTestEnvironment()
	priv, jwks := generateTestRSAKey(t)
	issuer := "https://ha.example.test/oidc"
	resourceURI := "https://dns.example.test/api/mcp"

	configLock.Lock()
	config.OIDCEnabled = true
	config.OIDCIssuerURL = issuer
	config.MCPAuthMode = "hybrid"
	config.MCPResourceURI = resourceURI
	config.MCPOIDCDefaultScope = "shielddns:read"
	configLock.Unlock()

	origDisco := fetchOIDCDiscoveryFn
	origJWKS := fetchOIDCJWKSFn
	defer func() {
		fetchOIDCDiscoveryFn = origDisco
		fetchOIDCJWKSFn = origJWKS
	}()

	fetchOIDCDiscoveryFn = func(iss string) (oidcDiscovery, error) {
		return oidcDiscovery{Issuer: issuer, JWKSURI: issuer + "/jwks"}, nil
	}
	fetchOIDCJWKSFn = func(uri string) (jwkSet, error) {
		return jwks, nil
	}

	// 1. Metadata endpoint
	rr := httptest.NewRecorder()
	handleOAuthProtectedResource(rr, httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), resourceURI) {
		t.Fatalf("unexpected PRM response %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Unauthenticated request returns 401 + WWW-Authenticate
	rr = httptest.NewRecorder()
	handleMCP(rr, httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected 401 with WWW-Authenticate, got %d (%q)", rr.Code, rr.Header().Get("WWW-Authenticate"))
	}

	// 3. Wrong audience rejected
	wrongAud := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss":   issuer,
		"aud":   "https://other.example.test/mcp",
		"sub":   "fabian",
		"scope": "shielddns:write",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	})
	req := httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+wrongAud)
	rr = httptest.NewRecorder()
	handleMCP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong aud, got %d", rr.Code)
	}

	// 4. Read-only scope allows ping/tools/list (only read tools) and blocks write tool
	readTok := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss":   issuer,
		"aud":   resourceURI,
		"sub":   "fabian",
		"scope": "openid shielddns:read",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	})
	req = httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_custom_rule","arguments":{"domain":"bad.example","type":"block"}}}`))
	req.Header.Set("Authorization", "Bearer "+readTok)
	rr = httptest.NewRecorder()
	handleMCP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Permission Denied") {
		t.Fatalf("expected Permission Denied for read token on write tool, got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. Write scope grants admin:all
	writeTok := signTestRS256JWT(t, priv, map[string]interface{}{
		"iss":   issuer,
		"aud":   resourceURI,
		"sub":   "fabian",
		"scope": "openid shielddns:write",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	})
	req = httptest.NewRequest("POST", "/api/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+writeTok)
	rr = httptest.NewRecorder()
	handleMCP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "add_custom_rule") {
		t.Fatalf("expected write tools in tools/list, got %d: %s", rr.Code, rr.Body.String())
	}
}
