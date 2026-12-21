package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	cachedNextDNSQueries  atomic.Int64
	cachedNextDNSMonth    time.Month
	cachedNextDNSYear     int
	lastNextDNSQueryCheck time.Time
	cachedNextDNSExceeded atomic.Bool
	nextDNSCacheMu        sync.Mutex
	nextDNSPatternsCache  atomic.Pointer[[]string]
)

// InvalidateNextDNSPatternCache clears the cached NextDNS domain patterns.
func InvalidateNextDNSPatternCache() {
	nextDNSPatternsCache.Store(nil)
}

// GetNextDNSMonthlyLimit returns the configured monthly limit, or 0 if unconstrained.
func GetNextDNSMonthlyLimit(cfg *Config) int64 {
	if cfg == nil || cfg.NextDNSMonthlyLimit <= 0 {
		return 0
	}
	return int64(cfg.NextDNSMonthlyLimit)
}

// getNextDNSDomainPatterns returns all domain patterns currently routed via NextDNS.
func getNextDNSDomainPatterns(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	if !testMode {
		if cached := nextDNSPatternsCache.Load(); cached != nil {
			return *cached
		}
	}
	seen := make(map[string]bool)
	var patterns []string
	addDom := func(d string) {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		d = strings.TrimPrefix(d, "*.")
		if d != "" && isValidDomain(d) && !seen[d] {
			seen[d] = true
			patterns = append(patterns, d)
		}
	}
	if cfg.NextDNSYouTube {
		for _, d := range defaultYouTubeGeoDomains {
			if strings.EqualFold(strings.TrimSpace(d), "googlevideo.com") {
				continue
			}
			addDom(d)
		}
	}
	if cfg.NextDNSReddit {
		for _, d := range defaultRedditGeoDomains {
			addDom(d)
		}
	}
	for _, r := range cfg.RoutingRules {
		if r.Enabled && r.Target == "nextdns" && r.MatchType != "client_ip" {
			addDom(r.Match)
		}
	}
	if !testMode {
		cp := make([]string, len(patterns))
		copy(cp, patterns)
		nextDNSPatternsCache.Store(&cp)
	}
	return patterns
}

// IsNextDNSActiveDomain checks if a given domain matches an active NextDNS routing target.
func IsNextDNSActiveDomain(cfg *Config, domain string) bool {
	if cfg == nil || strings.TrimSpace(cfg.NextDNSProfileID) == "" {
		return false
	}
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if domain == "" {
		return false
	}
	patterns := getNextDNSDomainPatterns(cfg)
	for _, p := range patterns {
		if domain == p || strings.HasSuffix(domain, "."+p) {
			return true
		}
	}
	return false
}

// queryNextDNSMonthlyCount queries the database for total queries matching NextDNS domains in the current calendar month.
func queryNextDNSMonthlyCount(cfg *Config) int64 {
	if cfg == nil {
		return 0
	}
	patterns := getNextDNSDomainPatterns(cfg)
	if len(patterns) == 0 {
		return 0
	}
	now := time.Now().UTC()
	startOfMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02 15:04:05")

	var conds []string
	var args []interface{}
	args = append(args, startOfMonth)

	for _, p := range patterns {
		conds = append(conds, "(domain = ? OR domain LIKE ?)")
		args = append(args, p, "%."+p)
	}

	q := fmt.Sprintf("SELECT COUNT(id) FROM queries WHERE timestamp >= ? AND (%s)", strings.Join(conds, " OR "))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var count int64
	row := dbQueryRowContext(ctx, q, args...)
	if row != nil {
		if err := row.Scan(&count); err == nil {
			return count
		}
	}
	return 0
}

// GetNextDNSMonthlyQueries returns the total count of NextDNS-routed queries for the current month.
func GetNextDNSMonthlyQueries(cfg *Config) int64 {
	nextDNSCacheMu.Lock()
	defer nextDNSCacheMu.Unlock()

	now := time.Now().UTC()
	curMonth := now.Month()
	curYear := now.Year()

	syncInterval := 60 * time.Minute
	if cfg != nil && cfg.NextDNSQuotaSyncIntervalMinutes > 0 {
		syncInterval = time.Duration(cfg.NextDNSQuotaSyncIntervalMinutes) * time.Minute
	}

	// If calendar month rolled over or cache is expired or uninitialized, refresh from DB
	if curMonth != cachedNextDNSMonth || curYear != cachedNextDNSYear || time.Since(lastNextDNSQueryCheck) > syncInterval {
		count := queryNextDNSMonthlyCount(cfg)
		cachedNextDNSQueries.Store(count)
		cachedNextDNSMonth = curMonth
		cachedNextDNSYear = curYear
		lastNextDNSQueryCheck = now
		limit := GetNextDNSMonthlyLimit(cfg)
		cachedNextDNSExceeded.Store(limit > 0 && count >= limit)
	}

	return cachedNextDNSQueries.Load()
}

// isNextDNSQuotaExceeded checks whether NextDNS has exceeded its configured monthly limit.
// If NextDNSMonthlyLimit <= 0, no artificial cutoff is applied.
func isNextDNSQuotaExceeded(cfg *Config) bool {
	if cfg == nil || strings.TrimSpace(cfg.NextDNSProfileID) == "" {
		return false
	}
	if cfg.NextDNSMonthlyLimit <= 0 {
		cachedNextDNSExceeded.Store(false)
		return false
	}
	if !cfg.NextDNSYouTube && !cfg.NextDNSReddit {
		hasRule := false
		for _, r := range cfg.RoutingRules {
			if r.Enabled && r.Target == "nextdns" {
				hasRule = true
				break
			}
		}
		if !hasRule {
			return false
		}
	}
	queries := GetNextDNSMonthlyQueries(cfg)
	limit := GetNextDNSMonthlyLimit(cfg)
	exceeded := limit > 0 && queries >= limit
	cachedNextDNSExceeded.Store(exceeded)
	return exceeded
}

// TrackNextDNSQuery atomically increments the NextDNS query counter and initiates fallback if quota is hit.
func TrackNextDNSQuery(domain string) {
	configLock.RLock()
	cfg := config
	configLock.RUnlock()

	if !IsNextDNSActiveDomain(&cfg, domain) {
		return
	}

	newCount := cachedNextDNSQueries.Add(1)
	limit := GetNextDNSMonthlyLimit(&cfg)
	if limit > 0 && newCount >= limit && !cachedNextDNSExceeded.Load() {
		cachedNextDNSExceeded.Store(true)
		slog.Warn("NextDNS monthly query limit reached. Automatically switching fallback to standard ShieldDNS / Geo-Proxy routing until month reset.", "queries", newCount, "limit", limit)
		updateCorefile()
	}
}

// CheckNextDNSQuotaTransition checks for quota state changes (e.g. monthly reset or limit update) and triggers CoreDNS reload if needed.
func CheckNextDNSQuotaTransition() {
	configLock.RLock()
	cfg := config
	configLock.RUnlock()

	if strings.TrimSpace(cfg.NextDNSProfileID) == "" {
		return
	}

	prevExceeded := cachedNextDNSExceeded.Load()
	nowExceeded := isNextDNSQuotaExceeded(&cfg)

	if prevExceeded != nowExceeded {
		if nowExceeded {
			slog.Warn("NextDNS monthly quota exceeded; fallback to standard routing activated", "limit", GetNextDNSMonthlyLimit(&cfg))
		} else {
			slog.Info("NextDNS monthly quota reset or limit increased; resuming NextDNS routing", "queries", GetNextDNSMonthlyQueries(&cfg), "limit", GetNextDNSMonthlyLimit(&cfg))
		}
		updateCorefile()
	}
}

// handleNextDNSStatus returns real-time quota, routing status, and month reset details.
func handleNextDNSStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	configLock.RLock()
	cfg := config
	configLock.RUnlock()

	profileID := strings.TrimSpace(cfg.NextDNSProfileID)
	enabled := profileID != "" && (cfg.NextDNSYouTube || cfg.NextDNSReddit)
	limit := GetNextDNSMonthlyLimit(&cfg)
	queries := GetNextDNSMonthlyQueries(&cfg)
	exceeded := isNextDNSQuotaExceeded(&cfg)

	now := time.Now().UTC()
	nextMonth := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)

	percentUsed := 0.0
	if limit > 0 {
		percentUsed = float64(queries) / float64(limit) * 100.0
	}

	currentRouting := "nextdns"
	if !enabled {
		currentRouting = "disabled"
	} else if exceeded {
		currentRouting = "fallback_standard"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"enabled":         enabled,
		"profile_id":      profileID,
		"monthly_limit":   limit,
		"monthly_queries": queries,
		"quota_exceeded":  exceeded,
		"percentage_used": percentUsed,
		"reset_date":      nextMonth.Format(time.RFC3339),
		"current_routing": currentRouting,
		"youtube_enabled": cfg.NextDNSYouTube,
		"reddit_enabled":  cfg.NextDNSReddit,
	})
}
