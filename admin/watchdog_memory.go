package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const emergencyShedCooldown = 15 * time.Minute

var (
	memoryWatchdogMu      sync.Mutex
	consecutiveStableRAM  int
	peerOffloadMu         sync.RWMutex
	activePeerOffloadAddr string
	primarySheddingActive bool
	primaryDNSTarget      string
	lastShedByURL         = make(map[string]time.Time)
)

// normalizeListPriorities ensures every list has an intelligent priority assigned
func normalizeListPriorities(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	modified := false

	// Build map from DefaultPresets for reference
	presetPrios := make(map[string]string)
	for _, p := range DefaultPresets {
		if p.Priority != "" {
			presetPrios[strings.ToLower(strings.TrimSpace(p.URL))] = p.Priority
			presetPrios[strings.ToLower(strings.TrimSpace(p.Name))] = p.Priority
		}
	}

	for i := range cfg.Lists {
		l := &cfg.Lists[i]
		if l.Priority == "" {
			urlKey := strings.ToLower(strings.TrimSpace(l.URL))
			nameKey := strings.ToLower(strings.TrimSpace(l.Name))
			if prio, ok := presetPrios[urlKey]; ok {
				l.Priority = prio
			} else if prio, ok := presetPrios[nameKey]; ok {
				l.Priority = prio
			} else if l.Category == "Security & Malware" || l.Category == "Official" {
				l.Priority = "high"
			} else if l.Entries > 200000 {
				l.Priority = "low"
			} else {
				l.Priority = "normal"
			}
			modified = true
		}
	}

	for i := range cfg.Allowlists {
		l := &cfg.Allowlists[i]
		if l.Priority == "" {
			l.Priority = "high"
			modified = true
		}
	}

	return modified
}

// startMemoryWatchdog periodically monitors host and container RAM to prevent OOM freeze
func startMemoryWatchdog(ctx context.Context) {
	if testMode {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	slog.Info("ShieldDNS Autonomous Memory & Load-Shedding Watchdog started")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evaluateMemoryHealth()
		}
	}
}

// isMemoryUnderCriticalPressure decides whether emergency load shedding should activate.
// When the Smart BlockEngine is active and its footprint is small (< 100 MB), mild host RAM
// dips (e.g. 6% of a 7.7 GB host) do not justify shedding because list removal barely frees RAM
// and triggers CoreDNS reload storms.
func isMemoryUnderCriticalPressure(availMB, totalMB, estimatedShieldMB, effectiveBudget float64, maxBudget int, smartEngineActive bool) bool {
	if maxBudget > 0 && estimatedShieldMB > effectiveBudget {
		return true
	}
	if smartEngineActive && estimatedShieldMB < 100.0 {
		return availMB < 150.0
	}
	return availMB < 250.0 || (totalMB > 0 && availMB < totalMB*0.06)
}

func estimateShedFreedMB(entries int, totalDomains int64, engineRAMBytes int64) float64 {
	if engineRAMBytes > 0 && totalDomains > 0 {
		bytesPerDomain := float64(engineRAMBytes) / float64(totalDomains)
		return (float64(entries) * bytesPerDomain) / (1024.0 * 1024.0)
	}
	return float64(entries) * 1.3 / 1024.0
}

func evaluateMemoryHealth() {
	memoryWatchdogMu.Lock()
	defer memoryWatchdogMu.Unlock()

	sysStats := make(map[string]interface{})
	fillRAMStats(sysStats)

	var totalKB, usedKB, availKB int64
	if ram, ok := sysStats["ram"]; ok {
		if ramMap, ok := ram.(map[string]interface{}); ok {
			if v, ok := ramMap["total"].(int64); ok {
				totalKB = v
			}
			if v, ok := ramMap["used"].(int64); ok {
				usedKB = v
			}
			if v, ok := ramMap["available"].(int64); ok {
				availKB = v
			}
		}
	}

	if totalKB <= 0 {
		return
	}

	totalMB := float64(totalKB) / 1024.0
	usedMB := float64(usedKB) / 1024.0
	availMB := float64(availKB) / 1024.0

	configLock.RLock()
	ramProtEnabled := config.RAMProtectionEnabled
	maxBudget := config.MaxRAMBudgetMB
	safetyBuffer := config.RAMSafetyBufferMB
	sheddingActive := config.EmergencySheddingActive
	configLock.RUnlock()

	if !ramProtEnabled {
		return
	}

	if safetyBuffer <= 0 {
		safetyBuffer = int(totalMB * 0.20)
		if safetyBuffer < 256 {
			safetyBuffer = 256
		}
	}

	effectiveBudget := float64(maxBudget)
	if effectiveBudget <= 0 {
		effectiveBudget = totalMB - float64(safetyBuffer)
		if effectiveBudget < 256.0 {
			effectiveBudget = 256.0
		}
	}

	// Calculate estimated ShieldDNS memory
	domainCount := EngineBlockedDomainCount()
	engBytes := EngineRAMBytes()
	smartEngineActive := engBytes > 0
	var estimatedShieldMB float64
	if smartEngineActive {
		estimatedShieldMB = float64(engBytes)/(1024*1024) + 40.0
	} else {
		estimatedShieldMB = float64(domainCount) * 1.3 / 1024.0
	}

	// Check Critical Memory Conditions (Smart BlockEngine aware)
	isUnderCriticalPressure := isMemoryUnderCriticalPressure(availMB, totalMB, estimatedShieldMB, effectiveBudget, maxBudget, smartEngineActive)

	if isUnderCriticalPressure {
		consecutiveStableRAM = 0
		triggerEmergencyLoadShedding(availMB, totalMB, estimatedShieldMB, effectiveBudget)
		return
	}

	// Check if any list is currently suspended
	hasSuspendedLists := false
	configLock.RLock()
	for _, l := range config.Lists {
		if l.EmergencySuspended {
			hasSuspendedLists = true
			break
		}
	}
	configLock.RUnlock()

	effectiveSheddingActive := sheddingActive || hasSuspendedLists

	// Check if stable recovery is ongoing & re-verify peer offload health
	if effectiveSheddingActive {
		go evaluatePeerOffload()
		// If available RAM is now comfortably above safety margin (> 12% available and > 400 MB)
		if availMB > 400.0 && (availMB/totalMB) > 0.12 && usedMB/totalMB < 0.88 {
			consecutiveStableRAM++
			if consecutiveStableRAM == 4 { // Log once after 60 seconds of stable RAM
				slog.Info("Memory pressure relieved stably; system ready for list recovery",
					"available_mb", fmt.Sprintf("%.1f", availMB),
					"used_mb", fmt.Sprintf("%.1f", usedMB),
					"total_mb", fmt.Sprintf("%.1f", totalMB))
			} else if consecutiveStableRAM >= 20 { // Automatically restore shed lists after 5 min (20 * 15s) of sustained healthy RAM
				consecutiveStableRAM = 0
				restoreShedListsInternal("automatic_watchdog")
			}
		} else {
			consecutiveStableRAM = 0
		}
	}
}

func triggerEmergencyLoadShedding(availMB, totalMB, estimatedShieldMB, budgetMB float64) {
	configLock.Lock()
	defer configLock.Unlock()

	// Find all enabled, non-suspended blocklists
	type candidate struct {
		Index    int
		Name     string
		URL      string
		Priority string
		PrioRank int // 1 = low, 2 = normal, 3 = high
		Entries  int
	}

	var candidates []candidate
	for i, l := range config.Lists {
		if !l.Enabled || l.EmergencySuspended {
			continue
		}
		if !testMode {
			if lastAt, ok := lastShedByURL[strings.ToLower(strings.TrimSpace(l.URL))]; ok && time.Since(lastAt) < emergencyShedCooldown {
				continue
			}
		}
		rank := 2
		switch strings.ToLower(strings.TrimSpace(l.Priority)) {
		case "low":
			rank = 1
		case "high":
			rank = 3
		default:
			rank = 2
		}
		candidates = append(candidates, candidate{
			Index:    i,
			Name:     l.Name,
			URL:      l.URL,
			Priority: l.Priority,
			PrioRank: rank,
			Entries:  l.Entries,
		})
	}

	if len(candidates) == 0 {
		slog.Warn("Emergency RAM shedding needed but no active blocklists available to shed",
			"avail_mb", availMB, "total_mb", totalMB)
		return
	}

	// Sort candidates:
	// 1. Priority rank ASC (low priority rank 1 shed first!)
	// 2. Entries DESC (highest number of entries shed first within priority)
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].PrioRank != candidates[j].PrioRank {
			return candidates[i].PrioRank < candidates[j].PrioRank
		}
		return candidates[i].Entries > candidates[j].Entries
	})

	// Shed the top offending candidate
	topCandidate := candidates[0]
	config.Lists[topCandidate.Index].EmergencySuspended = true
	config.EmergencySheddingActive = true
	lastShedByURL[strings.ToLower(strings.TrimSpace(topCandidate.URL))] = time.Now()

	// Track in EmergencyShedLists if not already present
	found := false
	for _, u := range config.EmergencyShedLists {
		if u == topCandidate.URL {
			found = true
			break
		}
	}
	if !found {
		config.EmergencyShedLists = append(config.EmergencyShedLists, topCandidate.URL)
	}

	freedMB := estimateShedFreedMB(topCandidate.Entries, EngineBlockedDomainCount(), EngineRAMBytes())
	slog.Info("EMERGENCY LOAD SHEDDING ACTIVATED: List temporarily suspended to prevent system freeze",
		"list", topCandidate.Name,
		"priority", topCandidate.Priority,
		"entries", topCandidate.Entries,
		"estimated_freed_mb", fmt.Sprintf("%.1f", freedMB),
		"avail_mb", fmt.Sprintf("%.1f", availMB),
		"total_mb", fmt.Sprintf("%.1f", totalMB))

	if err := saveConfigNoLock(); err != nil {
		slog.Error("Failed to save config during emergency load shedding", "error", err)
	}

	// Immediately reload rules fast to dump memory in CoreDNS
	if !testMode {
		cfgClone := config.Clone()
		go func() {
			reloadRulesFastNoLock(cfgClone)
			evaluatePeerOffload()
			if cfgClone.ClusterRole == "replica" && cfgClone.ClusterPrimaryURL != "" && cfgClone.ClusterPrimaryToken != "" {
				_ = performReplicaSync(cfgClone.ClusterPrimaryURL, cfgClone.ClusterPrimaryToken, cfgClone.ClusterInstanceType, cfgClone.ClusterFailoverMode)
			}
		}()
	}
}

// restoreShedListsInternal restores all suspended lists and persists the configuration.
// Trigger can be "manual_api" or "automatic_watchdog".
func restoreShedListsInternal(trigger string) int {
	configLock.Lock()
	countRestored := 0
	for i := range config.Lists {
		if config.Lists[i].EmergencySuspended {
			config.Lists[i].EmergencySuspended = false
			countRestored++
		}
	}
	config.EmergencySheddingActive = false
	config.EmergencyShedLists = nil

	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		slog.Error("Failed to save config during shed lists restoration", "trigger", trigger, "error", err)
		return 0
	}
	cfgClone := config.Clone()
	configLock.Unlock()

	slog.Info("Emergency shed lists restored", "trigger", trigger, "count", countRestored)
	if !testMode {
		go func() {
			evaluatePeerOffload()
			updateBlocklist(nil, true)
			if cfgClone.ClusterRole == "replica" && cfgClone.ClusterPrimaryURL != "" && cfgClone.ClusterPrimaryToken != "" {
				_ = performReplicaSync(cfgClone.ClusterPrimaryURL, cfgClone.ClusterPrimaryToken, cfgClone.ClusterInstanceType, cfgClone.ClusterFailoverMode)
			}
		}()
	}
	return countRestored
}

// handleRestoreShedLists manually or automatically restores all suspended lists
func handleRestoreShedLists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	countRestored := restoreShedListsInternal("manual_api")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":  true,
		"restored": countRestored,
		"message":  fmt.Sprintf("Restored %d lists from emergency suspension.", countRestored),
	})
}

// handleSetListPriority allows setting priority for a specific list
func handleSetListPriority(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		URL      string `json:"url"`
		Priority string `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	prio := strings.ToLower(strings.TrimSpace(req.Priority))
	if prio != "low" && prio != "normal" && prio != "high" {
		http.Error(w, "Priority must be 'low', 'normal', or 'high'", http.StatusBadRequest)
		return
	}

	targetURL := strings.ToLower(strings.TrimSpace(req.URL))
	configLock.Lock()
	found := false
	for i := range config.Lists {
		if strings.ToLower(strings.TrimSpace(config.Lists[i].URL)) == targetURL {
			config.Lists[i].Priority = prio
			found = true
			break
		}
	}
	if !found {
		for i := range config.Allowlists {
			if strings.ToLower(strings.TrimSpace(config.Allowlists[i].URL)) == targetURL {
				config.Allowlists[i].Priority = prio
				found = true
				break
			}
		}
	}

	if !found {
		configLock.Unlock()
		http.Error(w, "List not found", http.StatusNotFound)
		return
	}

	if err := saveConfigNoLock(); err != nil {
		configLock.Unlock()
		http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
		return
	}
	configLock.Unlock()

	slog.Info("List priority updated", "url", req.URL, "priority", prio)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":  true,
		"priority": prio,
	})
}

// handleMemoryCapacity provides real-time memory capacity metrics for UI meter
func handleMemoryCapacity(w http.ResponseWriter, r *http.Request) {
	sysStats := make(map[string]interface{})
	fillRAMStats(sysStats)

	var totalKB, usedKB, availKB int64
	if ram, ok := sysStats["ram"]; ok {
		if ramMap, ok := ram.(map[string]interface{}); ok {
			if v, ok := ramMap["total"].(int64); ok {
				totalKB = v
			}
			if v, ok := ramMap["used"].(int64); ok {
				usedKB = v
			}
			if v, ok := ramMap["available"].(int64); ok {
				availKB = v
			}
		}
	}

	totalMB := float64(totalKB) / 1024.0
	usedMB := float64(usedKB) / 1024.0
	availMB := float64(availKB) / 1024.0

	domainCount := EngineBlockedDomainCount()
	var coreDNSEstimatedMB float64
	if engBytes := EngineRAMBytes(); engBytes > 0 {
		coreDNSEstimatedMB = float64(engBytes)/(1024*1024) + 40.0
	} else {
		coreDNSEstimatedMB = float64(domainCount) * 1.3 / 1024.0
	}

	configLock.RLock()
	maxBudget := config.MaxRAMBudgetMB
	safetyBuffer := config.RAMSafetyBufferMB
	sheddingActive := config.EmergencySheddingActive
	shedLists := append([]string{}, config.EmergencyShedLists...)
	configLock.RUnlock()

	if safetyBuffer <= 0 {
		safetyBuffer = int(totalMB * 0.20)
		if safetyBuffer < 256 {
			safetyBuffer = 256
		}
	}

	budgetMB := float64(maxBudget)
	if budgetMB <= 0 {
		budgetMB = totalMB - float64(safetyBuffer)
		if budgetMB < 256.0 {
			budgetMB = 256.0
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"total_mb":                  totalMB,
		"used_mb":                   usedMB,
		"available_mb":              availMB,
		"budget_mb":                 budgetMB,
		"safety_buffer_mb":          float64(safetyBuffer),
		"coredns_estimated_mb":      coreDNSEstimatedMB,
		"domain_count":              domainCount,
		"emergency_shedding_active": sheddingActive,
		"emergency_shed_lists":      shedLists,
		"peer_offload_target":       getActivePeerOffloadAddr(),
	})
}

