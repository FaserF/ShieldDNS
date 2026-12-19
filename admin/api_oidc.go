package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwkSet struct {
	Keys []jwkKey `json:"keys"`
}

type oidcStateEntry struct {
	CodeVerifier string
	Nonce        string
	ExpiresAt    time.Time
}

type oidcCacheEntry[T any] struct {
	Value     T
	ExpiresAt time.Time
}

var (
	oidcStateStore     sync.Map // state -> oidcStateEntry
	oidcDiscoveryCache sync.Map // issuer -> oidcCacheEntry[oidcDiscovery]
	oidcJWKSCache      sync.Map // jwks_uri -> oidcCacheEntry[jwkSet]
	oidcHTTPClient     = &http.Client{Timeout: 10 * time.Second}
)

// Hookable for unit tests
var (
	fetchOIDCDiscoveryFn = defaultFetchOIDCDiscovery
	fetchOIDCJWKSFn      = defaultFetchOIDCJWKS
	exchangeOIDCCodeFn   = defaultExchangeOIDCCode
)

func getOIDCSnapshot() (enabled bool, forceSSO bool, providerName, issuer, clientID, clientSecret, redirectURL string) {
	configLock.RLock()
	defer configLock.RUnlock()
	providerName = config.OIDCProviderName
	if providerName == "" {
		providerName = "SSO via OIDC"
	}
	return config.OIDCEnabled, config.OIDCForceSSO, providerName, strings.TrimRight(config.OIDCIssuerURL, "/"), config.OIDCClientID, config.OIDCClientSecret, config.OIDCRedirectURL
}

func resolveExternalBaseURL(r *http.Request) string {
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if xfProto := r.Header.Get("X-Forwarded-Proto"); xfProto != "" {
		proto = strings.Split(xfProto, ",")[0]
	}
	host := r.Host
	if xfHost := r.Header.Get("X-Forwarded-Host"); xfHost != "" {
		host = strings.Split(xfHost, ",")[0]
	}
	return fmt.Sprintf("%s://%s", strings.TrimSpace(proto), strings.TrimSpace(host))
}

func resolveMCPResourceURI(r *http.Request) string {
	configLock.RLock()
	configured := strings.TrimSpace(config.MCPResourceURI)
	configLock.RUnlock()
	if configured != "" {
		return configured
	}
	return resolveExternalBaseURL(r) + "/api/mcp"
}

func defaultFetchOIDCDiscovery(issuer string) (oidcDiscovery, error) {
	now := time.Now()
	if cached, ok := oidcDiscoveryCache.Load(issuer); ok {
		entry := cached.(oidcCacheEntry[oidcDiscovery])
		if now.Before(entry.ExpiresAt) {
			return entry.Value, nil
		}
	}
	parsedIssuer, err := url.Parse(strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration")
	if err != nil || (parsedIssuer.Scheme != "http" && parsedIssuer.Scheme != "https") || parsedIssuer.Host == "" {
		return oidcDiscovery{}, fmt.Errorf("invalid OIDC issuer URL")
	}
	resp, err := oidcHTTPClient.Get(parsedIssuer.String())
	if err != nil {
		return oidcDiscovery{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcDiscovery{}, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return oidcDiscovery{}, err
	}
	oidcDiscoveryCache.Store(issuer, oidcCacheEntry[oidcDiscovery]{Value: d, ExpiresAt: now.Add(5 * time.Minute)})
	return d, nil
}

func defaultFetchOIDCJWKS(jwksURI string) (jwkSet, error) {
	now := time.Now()
	if cached, ok := oidcJWKSCache.Load(jwksURI); ok {
		entry := cached.(oidcCacheEntry[jwkSet])
		if now.Before(entry.ExpiresAt) {
			return entry.Value, nil
		}
	}
	parsedJWKS, err := url.Parse(jwksURI)
	if err != nil || (parsedJWKS.Scheme != "http" && parsedJWKS.Scheme != "https") || parsedJWKS.Host == "" {
		return jwkSet{}, fmt.Errorf("invalid OIDC JWKS URI")
	}
	resp, err := oidcHTTPClient.Get(parsedJWKS.String())
	if err != nil {
		return jwkSet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return jwkSet{}, fmt.Errorf("jwks returned HTTP %d", resp.StatusCode)
	}
	var set jwkSet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return jwkSet{}, err
	}
	oidcJWKSCache.Store(jwksURI, oidcCacheEntry[jwkSet]{Value: set, ExpiresAt: now.Add(5 * time.Minute)})
	return set, nil
}

func defaultExchangeOIDCCode(tokenEndpoint, clientID, clientSecret, redirectURI, code, codeVerifier string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {codeVerifier},
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	resp, err := oidcHTTPClient.PostForm(tokenEndpoint, form)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint HTTP %d: %s", resp.StatusCode, string(body))
	}
	var tokResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil || tokResp.IDToken == "" {
		return "", errors.New("token response missing id_token")
	}
	return tokResp.IDToken, nil
}

func verifyRS256JWT(rawToken, expectedIssuer string, expectedAudiences []string, jwks jwkSet) (map[string]interface{}, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid jwt header json")
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}

	var matchedKey *jwkKey
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.Kty != "RSA" {
			continue
		}
		if hdr.Kid == "" || k.Kid == hdr.Kid {
			matchedKey = k
			break
		}
	}
	if matchedKey == nil {
		return nil, errors.New("matching jwk not found")
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(matchedKey.N)
	if err != nil {
		return nil, errors.New("invalid jwk n")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(matchedKey.E)
	if err != nil {
		return nil, errors.New("invalid jwk e")
	}
	eInt := 0
	for _, b := range eBytes {
		eInt = (eInt << 8) | int(b)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: eInt,
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid jwt signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, errors.New("invalid jwt signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload")
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt payload json")
	}

	// Expiry check (allow 30s clock skew)
	expVal, ok := claims["exp"].(float64)
	if !ok || time.Now().Unix() > int64(expVal)+30 {
		return nil, errors.New("jwt expired")
	}

	// Issuer check
	iss, _ := claims["iss"].(string)
	if expectedIssuer != "" && strings.TrimRight(iss, "/") != strings.TrimRight(expectedIssuer, "/") {
		return nil, fmt.Errorf("jwt issuer mismatch: got %q", iss)
	}

	// Audience check
	if len(expectedAudiences) > 0 {
		audOK := false
		switch v := claims["aud"].(type) {
		case string:
			for _, expAud := range expectedAudiences {
				if v == expAud {
					audOK = true
					break
				}
			}
		case []interface{}:
			for _, item := range v {
				s, _ := item.(string)
				for _, expAud := range expectedAudiences {
					if s == expAud {
						audOK = true
						break
					}
				}
			}
		}
		if !audOK {
			return nil, errors.New("jwt audience mismatch")
		}
	}

	return claims, nil
}

func randomURLSafe(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseOIDCUserMappingEnv(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			out := make(map[string]string, len(m))
			for k, v := range m {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k != "" && v != "" {
					out[k] = v
				}
			}
			return out
		}
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		sep := "="
		if !strings.Contains(pair, "=") && strings.Contains(pair, ":") {
			sep = ":"
		}
		parts := strings.SplitN(pair, sep, 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			if k != "" && v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func resolveOIDCUser(claims map[string]interface{}, allowedUsers []string, userMapping map[string]string) (string, bool) {
	candidates := []string{}
	for _, key := range []string{"preferred_username", "name", "email", "sub"} {
		if v, _ := claims[key].(string); strings.TrimSpace(v) != "" {
			candidates = append(candidates, strings.TrimSpace(v))
		}
	}
	if len(candidates) == 0 {
		return "", false
	}

	mappedUser := candidates[0]
	for _, c := range candidates {
		cLow := strings.ToLower(c)
		for src, dst := range userMapping {
			if strings.ToLower(strings.TrimSpace(src)) == cLow && strings.TrimSpace(dst) != "" {
				mappedUser = strings.TrimSpace(dst)
				break
			}
		}
	}

	if len(allowedUsers) > 0 {
		allowed := false
		for _, a := range allowedUsers {
			aLow := strings.ToLower(strings.TrimSpace(a))
			if aLow == "" {
				continue
			}
			if aLow == "*" || aLow == strings.ToLower(mappedUser) {
				allowed = true
				break
			}
			for _, c := range candidates {
				if strings.ToLower(c) == aLow {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			return "", false
		}
	}

	return mappedUser, true
}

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
	state := randomURLSafe(24)
	verifier := randomURLSafe(32)
	nonce := randomURLSafe(24)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	oidcStateStore.Store(state, oidcStateEntry{
		CodeVerifier: verifier,
		Nonce:        nonce,
		ExpiresAt:    time.Now().Add(10 * time.Minute),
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
	if nonceClaim, _ := claims["nonce"].(string); nonceClaim != entry.Nonce {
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
