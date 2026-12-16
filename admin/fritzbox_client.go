package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

type fritzSessionInfo struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
	BlockTime int    `xml:"BlockTime"`
}

var (
	fritzMu         sync.RWMutex
	fritzSessionSID string
	fritzSessionExp time.Time
	fritzRuntimePwd string
)

func computeFritzResponse(challenge, password string) string {
	// Fritz!OS v2 PBKDF2 format: "2$<iter1>$<salt1>$<iter2>$<salt2>"
	if strings.HasPrefix(challenge, "2$") {
		parts := strings.Split(challenge, "$")
		if len(parts) == 5 {
			iter1, _ := strconv.Atoi(parts[1])
			salt1, err1 := hex.DecodeString(parts[2])
			iter2, _ := strconv.Atoi(parts[3])
			salt2, err2 := hex.DecodeString(parts[4])
			if err1 == nil && err2 == nil && iter1 > 0 && iter2 > 0 {
				hash1 := pbkdf2.Key([]byte(password), salt1, iter1, 32, sha256.New)
				hash2 := pbkdf2.Key(hash1, salt2, iter2, 32, sha256.New)
				return parts[4] + "$" + hex.EncodeToString(hash2)
			}
		}
	}
	// Legacy MD5 UTF-16LE fallback
	raw := challenge + "-" + password
	utf16 := make([]byte, 0, len(raw)*2)
	for _, r := range raw {
		utf16 = append(utf16, byte(r), byte(r>>8))
	}
	sum := md5.Sum(utf16) //nolint:gosec // Fritz!OS legacy challenge fallback
	return challenge + "-" + hex.EncodeToString(sum[:])
}

func getFritzCredentials() (baseURL, username, password string, verifyTLS bool, ok bool) {
	configLock.RLock()
	cfg := config.FritzBox
	enabled := cfg.Enabled || config.IntegrationFritzBox
	configLock.RUnlock()

	if !enabled || cfg.BaseURL == "" {
		return "", "", "", false, false
	}
	baseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.EncryptedSecret != "" {
		if dec, err := DecryptSecret(cfg.EncryptedSecret); err == nil && dec != "" {
			return baseURL, cfg.Username, dec, cfg.VerifyTLS, true
		}
	}
	fritzMu.RLock()
	pwd := fritzRuntimePwd
	fritzMu.RUnlock()
	if pwd != "" {
		return baseURL, cfg.Username, pwd, cfg.VerifyTLS, true
	}
	return baseURL, cfg.Username, "", cfg.VerifyTLS, false
}

func sanitizeFritzBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid fritzbox base URL")
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"), nil
}

func ensureFritzSID() (string, string, bool, error) {
	rawBaseURL, username, password, verifyTLS, ok := getFritzCredentials()
	if !ok {
		return "", "", false, fmt.Errorf("fritzbox credentials missing or integration disabled")
	}
	baseURL, err := sanitizeFritzBaseURL(rawBaseURL)
	if err != nil {
		return "", "", false, err
	}

	fritzMu.RLock()
	if fritzSessionSID != "" && fritzSessionSID != "0000000000000000" && time.Now().Before(fritzSessionExp) {
		sid := fritzSessionSID
		fritzMu.RUnlock()
		return baseURL, sid, verifyTLS, nil
	}
	fritzMu.RUnlock()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !verifyTLS}, //nolint:gosec // user-configurable router TLS
		},
	}

	resp, err := client.Get(baseURL + "/login_sid.lua?version=2")
	if err != nil {
		return "", "", false, fmt.Errorf("fritzbox login_sid fetch failed: %w", err)
	}
	defer resp.Body.Close()

	var info fritzSessionInfo
	if err := xml.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", "", false, fmt.Errorf("fritzbox login_sid xml decode failed: %w", err)
	}
	if info.SID != "" && info.SID != "0000000000000000" {
		fritzMu.Lock()
		fritzSessionSID = info.SID
		fritzSessionExp = time.Now().Add(15 * time.Minute)
		fritzMu.Unlock()
		return baseURL, info.SID, verifyTLS, nil
	}

	form := url.Values{}
	form.Set("username", username)
	form.Set("response", computeFritzResponse(info.Challenge, password))
	authResp, err := client.PostForm(baseURL+"/login_sid.lua?version=2", form)
	if err != nil {
		return "", "", false, fmt.Errorf("fritzbox auth post failed: %w", err)
	}
	defer authResp.Body.Close()

	var authInfo fritzSessionInfo
	if err := xml.NewDecoder(authResp.Body).Decode(&authInfo); err != nil {
		return "", "", false, fmt.Errorf("fritzbox auth xml decode failed: %w", err)
	}
	if authInfo.SID == "" || authInfo.SID == "0000000000000000" {
		return "", "", false, fmt.Errorf("fritzbox authentication rejected (blocktime=%ds)", authInfo.BlockTime)
	}

	fritzMu.Lock()
	fritzSessionSID = authInfo.SID
	fritzSessionExp = time.Now().Add(15 * time.Minute)
	fritzMu.Unlock()
	return baseURL, authInfo.SID, verifyTLS, nil
}

func callFritzDataLua(page string, extra url.Values) (map[string]any, int, error) {
	baseURL, sid, verifyTLS, err := ensureFritzSID()
	if err != nil {
		return nil, http.StatusUnauthorized, err
	}

	form := url.Values{}
	for k, vals := range extra {
		for _, v := range vals {
			form.Add(k, v)
		}
	}
	form.Set("sid", sid)
	form.Set("page", page)
	form.Set("xhr", "1")

	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !verifyTLS}, //nolint:gosec
		},
	}
	resp, err := client.PostForm(baseURL+"/data.lua", form)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("fritzbox data.lua failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return map[string]any{"raw": string(raw)}, resp.StatusCode, nil
	}
	return parsed, resp.StatusCode, nil
}

func handleFritzLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Save     bool   `json:"save"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	fritzMu.Lock()
	fritzRuntimePwd = req.Password
	fritzSessionSID = ""
	fritzMu.Unlock()

	if req.Username != "" {
		configLock.Lock()
		config.FritzBox.Username = req.Username
		configLock.Unlock()
	}

	if _, _, _, err := ensureFritzSID(); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": err.Error()})
		return
	}

	if req.Save && req.Password != "" {
		if enc, err := EncryptSecret(req.Password); err == nil {
			configLock.Lock()
			config.FritzBox.EncryptedSecret = enc
			config.FritzBox.SaveCredentials = true
			saveConfig()
			configLock.Unlock()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "authenticated"})
}

func handleFritzOverview(w http.ResponseWriter, r *http.Request) {
	overview, code, err := callFritzDataLua("overview", nil)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error(), "needs_login": code == http.StatusUnauthorized})
		return
	}
	netDev, _, _ := callFritzDataLua("netDev", nil)
	dsl, _, _ := callFritzDataLua("dslStat", nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"overview": overview,
		"hosts":    netDev,
		"internet": dsl,
	})
}

func handleFritzDataProxy(w http.ResponseWriter, r *http.Request) {
	page := r.URL.Query().Get("page")
	if page == "" {
		page = "overview"
	}
	extra := url.Values{}
	if r.Method == http.MethodPost {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			for k, v := range body {
				extra.Set(k, v)
			}
		}
	}
	data, code, err := callFritzDataLua(page, extra)
	if err != nil {
		writeJSON(w, code, map[string]any{"error": err.Error(), "needs_login": code == http.StatusUnauthorized})
		return
	}
	writeJSON(w, code, data)
}
