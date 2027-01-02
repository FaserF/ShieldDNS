package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/skip2/go-qrcode"
)

type pendingTOTPEntry struct {
	secret    string
	expiresAt time.Time
}

type mfaFailEntry struct {
	count   int
	resetAt time.Time
}

var (
	// Temporary store for registration secrets until they are verified
	pendingTOTPSecrets sync.Map // sessionToken -> pendingTOTPEntry
	totpReplayGuard    sync.Map // secret:code -> time.Time (expiry)
	mfaFailMu          sync.Mutex
	mfaFailures        = make(map[string]mfaFailEntry)
)

const (
	pendingTOTPTTL  = 10 * time.Minute
	totpReplayTTL   = 90 * time.Second
	mfaMaxFailures  = 5
	mfaFailureReset = 5 * time.Minute
)

func prunePendingTOTPSecrets(now time.Time) {
	pendingTOTPSecrets.Range(func(key, val interface{}) bool {
		if entry, ok := val.(pendingTOTPEntry); !ok || now.After(entry.expiresAt) {
			pendingTOTPSecrets.Delete(key)
		}
		return true
	})
}

func isMFAValidSession(sess Session, r *http.Request) bool {
	if sess.ExpiresAt.IsZero() || !time.Now().Before(sess.ExpiresAt) {
		return false
	}
	if sess.RemoteIP != "" && sess.RemoteIP != getClientIP(r) {
		return false
	}
	if sess.UserAgent != "" && sess.UserAgent != r.UserAgent() {
		return false
	}
	return true
}

func pruneMFAFailuresLocked(now time.Time) {
	for k, e := range mfaFailures {
		if now.After(e.resetAt) {
			delete(mfaFailures, k)
		}
	}
}

func checkMFARateLimit(key string) bool {
	now := time.Now()
	mfaFailMu.Lock()
	defer mfaFailMu.Unlock()
	pruneMFAFailuresLocked(now)
	entry, ok := mfaFailures[key]
	if !ok || now.After(entry.resetAt) {
		return true
	}
	return entry.count < mfaMaxFailures
}

func recordMFAFailure(key string) {
	now := time.Now()
	mfaFailMu.Lock()
	defer mfaFailMu.Unlock()
	pruneMFAFailuresLocked(now)
	entry, ok := mfaFailures[key]
	if !ok || now.After(entry.resetAt) {
		mfaFailures[key] = mfaFailEntry{count: 1, resetAt: now.Add(mfaFailureReset)}
		return
	}
	entry.count++
	mfaFailures[key] = entry
}

func clearMFAFailures(key string) {
	mfaFailMu.Lock()
	delete(mfaFailures, key)
	mfaFailMu.Unlock()
}

func checkAndRecordTOTPReplay(secret, code string) bool {
	now := time.Now()
	totpReplayGuard.Range(func(k, v interface{}) bool {
		if exp, ok := v.(time.Time); !ok || now.After(exp) {
			totpReplayGuard.Delete(k)
		}
		return true
	})
	key := secret + ":" + code
	_, loaded := totpReplayGuard.LoadOrStore(key, now.Add(totpReplayTTL))
	return !loaded
}

func rotateMFASession(w http.ResponseWriter, r *http.Request, oldToken string, sess Session) {
	newToken := generateToken()
	sess.Token = newToken
	sess.MFAVerified = true
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = time.Now().Add(SessionDuration)
	}
	sessionStore.Store(newToken, sess)
	if oldToken != "" && oldToken != newToken {
		sessionStore.Delete(oldToken)
		pendingTOTPSecrets.Delete(oldToken)
	}
	isSecure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    newToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		MaxAge:   int(SessionDuration.Seconds()),
		SameSite: http.SameSiteLaxMode,
	})
}

func handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	configLock.RLock()
	if config.ClusterRole == "replica" {
		configLock.RUnlock()
		http.Error(w, "Forbidden: Multi-Factor Authentication is managed centrally on the Primary node", http.StatusForbidden)
		return
	}
	configLock.RUnlock()

	// 1. Authenticate (Session must be valid)
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	val, found := sessionStore.Load(cookie.Value)
	if !found || !isMFAValidSession(val.(Session), r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// 2. Generate new TOTP Secret
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "ShieldDNS",
		AccountName: "admin",
	})
	if err != nil {
		http.Error(w, "Failed to generate TOTP secret", http.StatusInternalServerError)
		return
	}

	secret := key.Secret()
	now := time.Now()
	prunePendingTOTPSecrets(now)
	pendingTOTPSecrets.Store(cookie.Value, pendingTOTPEntry{
		secret:    secret,
		expiresAt: now.Add(pendingTOTPTTL),
	})

	// 3. Generate QR Code as PNG
	qr, err := qrcode.Encode(key.URL(), qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"secret": secret,
		"qr":     fmt.Sprintf("data:image/png;base64,%s", base64.StdEncoding.EncodeToString(qr)),
	})
}

func handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Code   string `json:"code"`
		Secret string `json:"secret"`
		Name   string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	cookie, err := r.Cookie(CookieName)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	sessVal, found := sessionStore.Load(cookie.Value)
	if !found {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	sess := sessVal.(Session)
	if !isMFAValidSession(sess, r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	rateKey := getClientIP(r)
	if !checkMFARateLimit(rateKey) {
		http.Error(w, "Too many MFA attempts. Please try again later.", http.StatusTooManyRequests)
		return
	}

	// Retrieve the server-stored pending secret for this session
	val, ok := pendingTOTPSecrets.Load(cookie.Value)
	if !ok {
		http.Error(w, "TOTP setup session not found or expired", http.StatusBadRequest)
		return
	}
	entry, ok := val.(pendingTOTPEntry)
	if !ok || time.Now().After(entry.expiresAt) {
		pendingTOTPSecrets.Delete(cookie.Value)
		http.Error(w, "TOTP setup session not found or expired", http.StatusBadRequest)
		return
	}
	serverSecret := entry.secret

	// Verify the code against the SERVER secret
	valid := totp.Validate(req.Code, serverSecret)
	if !valid {
		recordMFAFailure(rateKey)
		http.Error(w, "Invalid TOTP code", http.StatusUnauthorized)
		return
	}
	clearMFAFailures(rateKey)

	// Code is valid! Add to config
	configLock.Lock()
	if req.Name == "" {
		req.Name = fmt.Sprintf("Authenticator %s", time.Now().Format("2006-01-02"))
	}
	config.TOTPConfigs = append(config.TOTPConfigs, TOTPConfig{
		ID:        uuid.New().String(),
		Name:      req.Name,
		Secret:    serverSecret, // Persist the server secret
		CreatedAt: time.Now(),
	})
	config.MFAEnabled = true
	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config in handleTOTPVerify", "error", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		configLock.Unlock()
		return
	}
	configLock.Unlock()

	pendingTOTPSecrets.Delete(cookie.Value)
	if !sess.MFAVerified {
		rotateMFASession(w, r, cookie.Value, sess)
	}

	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"status":"success"}`)
}

func handleMFADelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Type string `json:"type"` // "totp" or "webauthn"
		ID   string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	configLock.Lock()
	defer configLock.Unlock()

	if config.ClusterRole == "replica" {
		http.Error(w, "Forbidden: Multi-Factor Authentication is managed centrally on the Primary node", http.StatusForbidden)
		return
	}

	if req.Type == "totp" {
		var newTOTP []TOTPConfig
		for _, c := range config.TOTPConfigs {
			if c.ID != req.ID {
				newTOTP = append(newTOTP, c)
			}
		}
		config.TOTPConfigs = newTOTP
	} else if req.Type == "webauthn" {
		var newWA []WebAuthnCredential
		for _, c := range config.WebAuthnCredentials {
			// WebAuthn ID is []byte, so we compare base64
			if base64.StdEncoding.EncodeToString(c.ID) != req.ID {
				newWA = append(newWA, c)
			}
		}
		config.WebAuthnCredentials = newWA
	}

	// If no methods left, disable MFA
	if len(config.TOTPConfigs) == 0 && len(config.WebAuthnCredentials) == 0 {
		config.MFAEnabled = false
	}

	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config in handleMFADelete", "error", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"status":"deleted"}`)
}

func handleMFADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cookie, err := r.Cookie(CookieName)
	if err != nil || cookie.Value == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	configLock.Lock()
	defer configLock.Unlock()

	if config.ClusterRole == "replica" {
		http.Error(w, "Forbidden: Multi-Factor Authentication is managed centrally on the Primary node", http.StatusForbidden)
		return
	}
	config.MFAEnabled = false
	config.TOTPConfigs = nil
	config.WebAuthnCredentials = nil
	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config in handleMFADisable", "error", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"status":"disabled"}`)
}

func handleMFAChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	cookie, err := r.Cookie(CookieName)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	val, found := sessionStore.Load(cookie.Value)
	if !found {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	sess := val.(Session)
	if !isMFAValidSession(sess, r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	rateKey := getClientIP(r)
	if !checkMFARateLimit(rateKey) {
		http.Error(w, "Too many MFA attempts. Please try again later.", http.StatusTooManyRequests)
		return
	}

	configLock.RLock()
	totps := append([]TOTPConfig(nil), config.TOTPConfigs...)
	enabled := config.MFAEnabled
	configLock.RUnlock()

	if !enabled {
		rotateMFASession(w, r, cookie.Value, sess)
		w.WriteHeader(http.StatusOK)
		return
	}

	// Verify against any registered TOTP with replay protection
	verified := false
	for _, c := range totps {
		if totp.Validate(req.Code, c.Secret) {
			if !checkAndRecordTOTPReplay(c.Secret, req.Code) {
				recordMFAFailure(rateKey)
				http.Error(w, "MFA code already used", http.StatusUnauthorized)
				return
			}
			verified = true
			break
		}
	}

	if verified {
		clearMFAFailures(rateKey)
		rotateMFASession(w, r, cookie.Value, sess)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"status":"success"}`)
	} else {
		recordMFAFailure(rateKey)
		http.Error(w, "Invalid MFA code", http.StatusUnauthorized)
	}
}

