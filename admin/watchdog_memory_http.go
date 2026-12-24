package main

import (
	"encoding/json"
	"net/http"
)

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

