package main

import (
	"context"
	"encoding/json"

	"log/slog"

	"net/http"
	"strings"
	"time"
)

var detectedServerCountry string

var detectedServerIP string

func detectServerCountry() {
	// Periodic check to handle network readiness and dynamic IPs
	for {
		// Try multiple services for reliability
		endpoints := []string{
			"https://ip-api.com/json/",
			"http://ip-api.com/json/",
			"https://ipwho.is/",
			"https://freeipapi.com/api/json",
		}

		success := false
		for _, url := range endpoints {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			req.Header.Set("User-Agent", "ShieldDNS-Admin/v1.14")

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				cancel()
				continue
			}

			if strings.Contains(url, "ip-api.com") {
				var data struct {
					CountryCode string `json:"countryCode"`
					Status      string `json:"status"`
					Message     string `json:"message"`
					Query       string `json:"query"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
					if data.Status == "success" {
						detectedServerCountry = data.CountryCode
						detectedServerIP = data.Query
						success = true
					} else {
						slog.Debug("ip-api.com failed", "msg", data.Message)
					}
				}
			} else if strings.Contains(url, "ipwho.is") {
				var data struct {
					CountryCode string `json:"country_code"`
					Success     bool   `json:"success"`
					Message     string `json:"message"`
					IP          string `json:"ip"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
					if data.Success {
						detectedServerCountry = data.CountryCode
						detectedServerIP = data.IP
						success = true
					} else {
						slog.Debug("ipwho.is failed", "msg", data.Message)
					}
				}
			} else if strings.Contains(url, "freeipapi.com") {
				var data struct {
					CountryCode string `json:"countryCode"`
					IP          string `json:"ipAddress"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&data); err == nil && data.CountryCode != "" {
					detectedServerCountry = data.CountryCode
					detectedServerIP = data.IP
					success = true
				}
			}

			resp.Body.Close()
			cancel()

			if success {
				slog.Info("Server info detected", "country", detectedServerCountry, "ip", detectedServerIP, "source", url)
				ensureServerIPWhitelisted(detectedServerIP)
				configLock.RLock()
				needsCorefileUpdate := len(GetGeoRoutedZones(&config)) > 0 && strings.TrimSpace(config.GeoProxyIP) == ""
				configLock.RUnlock()
				if needsCorefileUpdate {
					updateCorefile()
				}
				break
			}
		}

		if success {
			// Refresh every 6 hours if successful
			time.Sleep(6 * time.Hour)
		} else {
			slog.Debug("Failed to detect server country. Retrying in 1 minute...")
			time.Sleep(1 * time.Minute)
		}
	}
}

func handleHighRiskCountries(w http.ResponseWriter, r *http.Request) {
	// Curated list based on 2026 threat intelligence (high volume of botnets, malware distribution, and state-sponsored activity)
	highRisk := []string{"CN", "RU", "IR", "KP", "VN", "BR", "BY"}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(highRisk)
}

func handleServerCountry(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	manual := config.ServerCountry
	configLock.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"detected": detectedServerCountry,
		"manual":   manual,
	})
}

func ensureServerIPWhitelisted(ip string) {
	if ip == "" {
		return
	}

	configLock.Lock()
	defer configLock.Unlock()

	found := false
	for _, w := range config.AutoblockWhitelist {
		if w == ip {
			found = true
			break
		}
	}

	if !found {
		slog.Info("Automatically adding server public IP to autoblock whitelist", "ip", ip)
		config.AutoblockWhitelist = append(config.AutoblockWhitelist, ip)
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save config in ensureServerIPWhitelisted", "error", err)
		}
	}
}
