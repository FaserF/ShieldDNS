package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"

	"net/http"
	"net/url"
	"strings"

	"time"
)

func handleOIDCConfig(w http.ResponseWriter, r *http.Request) {
	enabled, forceSSO, providerName, issuer, clientID, _, _ := getOIDCSnapshot()
	configLock.RLock()
	hasMapping := len(config.OIDCUserMapping) > 0
	hasAllowlist := len(config.OIDCAllowedUsers) > 0
	configLock.RUnlock()
	active := enabled && issuer != "" && clientID != ""
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"enabled":              active,
		"force_sso":            forceSSO && active,
		"seamless_sso":         active,
		"issuer_url":           issuer,
		"provider_name":        providerName,
		"user_mapping_enabled": hasMapping,
		"allowlist_enabled":    hasAllowlist,
	})
}

func handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	enabled, _, _, issuer, clientID, _, redirectURL := getOIDCSnapshot()
	if !enabled || issuer == "" || clientID == "" {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	disco, err := fetchOIDCDiscoveryFn(issuer)
	if err != nil || disco.AuthorizationEndpoint == "" {
		http.Error(w, "OIDC discovery failed", http.StatusBadGateway)
		return
	}
	if redirectURL == "" {
		redirectURL = resolveExternalBaseURL(r) + "/api/auth/oidc/callback"
	}
	state, err := randomURLSafe(24)
	if err != nil {
		http.Error(w, "Failed to generate OIDC state", http.StatusInternalServerError)
		return
	}
	verifier, err := randomURLSafe(32)
	if err != nil {
		http.Error(w, "Failed to generate OIDC verifier", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLSafe(24)
	if err != nil {
		http.Error(w, "Failed to generate OIDC nonce", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	now := time.Now()
	pruneExpiredOIDCStates(now)
	oidcStateStore.Store(state, oidcStateEntry{
		CodeVerifier: verifier,
		Nonce:        nonce,
		ExpiresAt:    now.Add(10 * time.Minute),
	})

	u, err := url.Parse(disco.AuthorizationEndpoint)
	if err != nil {
		http.Error(w, "Invalid authorization endpoint", http.StatusBadGateway)
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURL)
	q.Set("scope", "openid profile email groups")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"url": u.String()})
}

func handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		http.Error(w, "OIDC error: "+errParam, http.StatusBadRequest)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		http.Error(w, "Missing OIDC code or state", http.StatusBadRequest)
		return
	}
	rawEntry, ok := oidcStateStore.LoadAndDelete(state)
	if !ok {
		http.Error(w, "Invalid or expired OIDC state", http.StatusBadRequest)
		return
	}
	entry := rawEntry.(oidcStateEntry)
	if time.Now().After(entry.ExpiresAt) {
		http.Error(w, "Expired OIDC state", http.StatusBadRequest)
		return
	}

	enabled, _, _, issuer, clientID, clientSecret, redirectURL := getOIDCSnapshot()
	if !enabled || issuer == "" || clientID == "" {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	if redirectURL == "" {
		redirectURL = resolveExternalBaseURL(r) + "/api/auth/oidc/callback"
	}

	disco, err := fetchOIDCDiscoveryFn(issuer)
	if err != nil || disco.TokenEndpoint == "" || disco.JWKSURI == "" {
		http.Error(w, "OIDC discovery failed", http.StatusBadGateway)
		return
	}
	idToken, err := exchangeOIDCCodeFn(disco.TokenEndpoint, clientID, clientSecret, redirectURL, code, entry.CodeVerifier)
	if err != nil {
		http.Error(w, "OIDC token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	jwks, err := fetchOIDCJWKSFn(disco.JWKSURI)
	if err != nil {
		http.Error(w, "OIDC JWKS fetch failed", http.StatusBadGateway)
		return
	}
	claims, err := verifyRS256JWT(idToken, issuer, []string{clientID}, jwks)
	if err != nil {
		http.Error(w, "OIDC ID token verification failed: "+err.Error(), http.StatusUnauthorized)
		return
	}
	nonceClaim, _ := claims["nonce"].(string)
	if entry.Nonce == "" || nonceClaim == "" || subtle.ConstantTimeCompare([]byte(nonceClaim), []byte(entry.Nonce)) != 1 {
		http.Error(w, "OIDC nonce mismatch", http.StatusUnauthorized)
		return
	}

	configLock.RLock()
	allowedUsers := append([]string(nil), config.OIDCAllowedUsers...)
	userMapping := make(map[string]string, len(config.OIDCUserMapping))
	for k, v := range config.OIDCUserMapping {
		userMapping[k] = v
	}
	configLock.RUnlock()

	mappedUser, allowed := resolveOIDCUser(claims, allowedUsers, userMapping)
	if !allowed {
		http.Redirect(w, r, "/admin/?oidc_error=unauthorized_user", http.StatusFound)
		return
	}
	subClaim, _ := claims["sub"].(string)

	// Create authenticated admin session (same cookie mechanism as handleLogin)
	sessToken := generateToken()
	sess := Session{
		Token:       sessToken,
		RemoteIP:    getClientIP(r),
		UserAgent:   r.UserAgent(),
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(SessionDuration),
		MFAVerified: true,
		Username:    mappedUser,
		AuthMethod:  "oidc",
		OIDCSub:     subClaim,
	}
	sessionStore.Store(sessToken, sess)

	isSecure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    sessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		MaxAge:   int(SessionDuration.Seconds()),
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/admin/", http.StatusFound)
}

// handleOAuthProtectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP.
func handleOAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	_, _, _, issuer, _, _, _ := getOIDCSnapshot()
	authServers := []string{}
	if issuer != "" {
		authServers = append(authServers, issuer)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"resource":                 resolveMCPResourceURI(r),
		"authorization_servers":    authServers,
		"scopes_supported":         []string{"shielddns:read", "shielddns:write"},
		"bearer_methods_supported": []string{"header"},
	})
}

func verifyShieldDNSMCPBearer(r *http.Request) (*APIKey, bool) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if strings.Count(token, ".") != 2 {
		return nil, false
	}

	enabled, _, _, issuer, _, _, _ := getOIDCSnapshot()
	if !enabled || issuer == "" {
		return nil, false
	}
	disco, err := fetchOIDCDiscoveryFn(issuer)
	if err != nil || disco.JWKSURI == "" {
		return nil, false
	}
	jwks, err := fetchOIDCJWKSFn(disco.JWKSURI)
	if err != nil {
		return nil, false
	}
	resourceURI := resolveMCPResourceURI(r)
	claims, err := verifyRS256JWT(token, issuer, []string{resourceURI}, jwks)
	if err != nil {
		return nil, false
	}

	configLock.RLock()
	defaultScope := config.MCPOIDCDefaultScope
	configLock.RUnlock()
	if defaultScope == "" {
		defaultScope = "shielddns:read"
	}

	scopeStr, _ := claims["scope"].(string)
	scopes := make(map[string]bool)
	for _, s := range strings.Fields(scopeStr) {
		scopes[s] = true
	}

	isWrite := scopes["shielddns:write"] || scopes["admin"]
	if !isWrite && !scopes["shielddns:read"] && defaultScope == "shielddns:write" {
		isWrite = true
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		sub = "oidc-user"
	}
	perms := []string{"exec:mcp", "read:stats", "read:rules", "read:logs", "read:diagnostics", "read:config", "read:system", "read:health"}
	if isWrite {
		perms = []string{"admin:all", "exec:mcp"}
	}

	return &APIKey{
		ID:          "oidc:" + sub,
		Name:        "OIDC (" + sub + ")",
		Permissions: perms,
	}, true
}
