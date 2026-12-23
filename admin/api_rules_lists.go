package main

import (
	"encoding/json"

	"log/slog"

	"net/http"
	"strings"
)

func handleGetCountries(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(GetCountryList())
}

func handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.ContentLength > 0 {
		var req struct {
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			if req.Action == "recommended" {
				configLock.Lock()

				// Apply Recommended Blocklists
				for _, rec := range DefaultPresets {
					if !rec.IsRecommended {
						continue
					}
					exists := false
					for i, l := range config.Lists {
						if l.URL == rec.URL {
							config.Lists[i].Enabled = true
							exists = true
							break
						}
					}
					if !exists {
						newList := rec
						newList.Enabled = true
						config.Lists = append(config.Lists, newList)
					}
				}

				// Deduplicate tiers for efficiency (e.g., HaGeZi Multi Tiers)
				// If Pro is enabled, disable Normal and Light
				proEnabled := false
				for _, l := range config.Lists {
					if strings.Contains(l.Name, "(Pro)") && l.Enabled {
						proEnabled = true
						break
					}
				}
				if proEnabled {
					for i, l := range config.Lists {
						if (strings.Contains(l.Name, "(Light)") || strings.Contains(l.Name, "(Normal)")) && strings.Contains(l.Name, "HaGeZi") {
							config.Lists[i].Enabled = false
						}
					}
				}

				// Apply Recommended Allowlists
				for _, rec := range DefaultAllowlists {
					if !rec.IsRecommended {
						continue
					}
					exists := false
					for i, l := range config.Allowlists {
						if l.URL == rec.URL {
							config.Allowlists[i].Enabled = true
							exists = true
							break
						}
					}
					if !exists {
						newList := rec
						newList.Enabled = true
						config.Allowlists = append(config.Allowlists, newList)
					}
				}

				if err := saveConfigNoLock(); err != nil {
					slog.Error("Failed to save config in handleRefresh", "error", err)
					http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
					configLock.Unlock()
					return
				}
				configLock.Unlock()
				go updateBlocklist(nil, true)
				updateCorefile()
				w.WriteHeader(http.StatusOK)
				return
			}
		}
	}

	go updateBlocklist(nil, true)
	go updateVersions(false)
	w.WriteHeader(http.StatusAccepted)
}

func handlePresets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Merge metadata from cache if available
	response := make([]List, len(DefaultPresets))
	copy(response, DefaultPresets)

	metadataMu.RLock()
	for i, p := range response {
		if m, ok := metadataCache[p.URL]; ok {
			response[i].Entries = m.Entries
			response[i].UpdatedAt = m.UpdatedAt
			response[i].RemoteUpdatedAt = m.RemoteUpdatedAt
		}
	}
	metadataMu.RUnlock()

	json.NewEncoder(w).Encode(response)
}

func handlePresetAllowlists(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Merge metadata from cache if available
	response := make([]List, len(DefaultAllowlists))
	copy(response, DefaultAllowlists)

	metadataMu.RLock()
	for i, p := range response {
		if m, ok := metadataCache[p.URL]; ok {
			response[i].Entries = m.Entries
			response[i].UpdatedAt = m.UpdatedAt
			response[i].RemoteUpdatedAt = m.RemoteUpdatedAt
		}
	}
	metadataMu.RUnlock()

	json.NewEncoder(w).Encode(response)
}

func handleResetLists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	configLock.Lock()
	if config.ClusterRole == "replica" {
		configLock.Unlock()
		http.Error(w, "Filter lists are centrally managed by Cluster Master and cannot be reset on a replica node.", http.StatusForbidden)
		return
	}
	config.Lists = DefaultPresets
	config.Allowlists = DefaultAllowlists
	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config in handleResetLists", "error", err)
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		configLock.Unlock()
		return
	}
	configLock.Unlock()

	// Trigger background update only if save succeeded
	go updateBlocklist(nil, true)

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("OK"))
}

func handleSearch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	clientIP := strings.TrimSpace(r.URL.Query().Get("client_ip"))
	if query == "" {
		http.Error(w, "Query required", http.StatusBadRequest)
		return
	}

	// Standardize query
	query = NormalizeDomain(query)
	if query == "" {
		http.Error(w, "Valid domain query required", http.StatusBadRequest)
		return
	}

	configLock.RLock()
	clientRules := append([]ClientRule{}, config.ClientRules...)
	hasLists := len(config.Lists) > 0 || len(config.CustomBlocked) > 0 || len(config.ClientRules) > 0
	configLock.RUnlock()

	// 1. Client specific rule override check
	if clientIP != "" {
		for _, cr := range clientRules {
			if cr.ClientIP == clientIP && (strings.EqualFold(cr.Domain, query) || strings.HasSuffix(query, "."+cr.Domain)) {
				w.Header().Set("Content-Type", "application/json")
				if cr.IsAllowlist {
					json.NewEncoder(w).Encode(map[string]interface{}{
						"blocked":     false,
						"client_rule": "allowed",
						"client_ip":   clientIP,
						"lists":       []string{"Client Rule (Allowlist)"},
					})
				} else {
					json.NewEncoder(w).Encode(map[string]interface{}{
						"blocked":     true,
						"client_rule": "blocked",
						"client_ip":   clientIP,
						"lists":       []string{"Client Rule (Blocklist)"},
					})
				}
				return
			}
		}
	}

	lists, found, _ := EngineGetBlockAttribution(query)

	if !found && hasLists && EngineBlockedDomainCount() == 0 {
		http.Error(w, "Blocklist still loading", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"blocked": found,
		"lists":   lists,
	})
}
