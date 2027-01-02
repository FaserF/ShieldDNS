package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"time"
)

func fetchTopBlocked() ([]map[string]interface{}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbCacheQueryTimeout)
	defer cancel()

	rows, err := dbQueryContext(ctx, `
		SELECT domain, COUNT(*) as count
		FROM queries
		WHERE status LIKE 'Blocked%' AND timestamp > datetime('now', '-24 hours')
		GROUP BY domain
		ORDER BY count DESC
		LIMIT 10
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]map[string]interface{}, 0)
	for rows.Next() {
		var domain string
		var count int
		if err := rows.Scan(&domain, &count); err == nil {
			result = append(result, map[string]interface{}{"domain": domain, "count": count})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func refreshTopBlockedCache() ([]map[string]interface{}, error) {
	topBlockedFlightMu.Lock()
	defer topBlockedFlightMu.Unlock()

	res, err := fetchTopBlocked()
	if err != nil {
		return nil, err
	}
	topBlockedMu.Lock()
	topBlockedCache = res
	topBlockedCacheTime = time.Now()
	topBlockedMu.Unlock()
	return res, nil
}

func getCachedTopBlocked() ([]map[string]interface{}, error) {
	if testMode {
		return fetchTopBlocked()
	}

	topBlockedMu.RLock()
	cached := topBlockedCache
	cachedAt := topBlockedCacheTime
	topBlockedMu.RUnlock()

	if !cachedAt.IsZero() {
		age := time.Since(cachedAt)
		if age < topStatsFreshTTL {
			return cached, nil
		}
		if age < topStatsStaleMaxAge {
			if topBlockedRefreshing.CompareAndSwap(false, true) {
				go func() {
					defer topBlockedRefreshing.Store(false)
					_, _ = refreshTopBlockedCache()
				}()
			}
			return cached, nil
		}
	}

	topBlockedFlightMu.Lock()
	defer topBlockedFlightMu.Unlock()

	topBlockedMu.RLock()
	cached = topBlockedCache
	cachedAt = topBlockedCacheTime
	topBlockedMu.RUnlock()
	if !cachedAt.IsZero() && time.Since(cachedAt) < topStatsFreshTTL {
		return cached, nil
	}

	res, err := fetchTopBlocked()
	if err != nil {
		return nil, err
	}
	topBlockedMu.Lock()
	topBlockedCache = res
	topBlockedCacheTime = time.Now()
	topBlockedMu.Unlock()
	return res, nil
}

func fetchTopClients() ([]map[string]interface{}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbCacheQueryTimeout)
	defer cancel()

	rows, err := dbQueryContext(ctx, `
		SELECT client_ip, COUNT(*) as count
		FROM queries
		WHERE timestamp > datetime('now', '-24 hours') AND client_ip != 'DoH Proxy'
		GROUP BY client_ip
		ORDER BY count DESC
		LIMIT 10
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	configLock.RLock()
	var aliases map[string]string
	if len(config.ClientAliases) > 0 {
		aliases = make(map[string]string, len(config.ClientAliases))
		for k, v := range config.ClientAliases {
			aliases[k] = v
		}
	}
	configLock.RUnlock()

	result := make([]map[string]interface{}, 0)
	for rows.Next() {
		var clientIP string
		var count int
		if err := rows.Scan(&clientIP, &count); err != nil {
			continue
		}
		if clientIP == "" {
			clientIP = "Unknown"
		}
		alias := ""
		if aliases != nil {
			alias = aliases[clientIP]
		}
		countryCode := ""
		if val, ok := ipInfoCache.Load(clientIP); ok {
			if info, ok := val.(IPInfo); ok {
				countryCode = info.CountryCode
			}
		}
		if countryCode == "" || countryCode == "-" || countryCode == "geo" {
			countryCode = GetCountryCodeCached(clientIP)
		}
		if countryCode == "geo" || countryCode == "-" {
			countryCode = ""
		}
		result = append(result, map[string]interface{}{
			"client_ip":    clientIP,
			"client_alias": alias,
			"count":        count,
			"country_code": strings.ToLower(countryCode),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func refreshTopClientsCache() ([]map[string]interface{}, error) {
	topClientsFlightMu.Lock()
	defer topClientsFlightMu.Unlock()

	res, err := fetchTopClients()
	if err != nil {
		return nil, err
	}
	topClientsMu.Lock()
	topClientsCache = res
	topClientsCacheTime = time.Now()
	topClientsMu.Unlock()
	return res, nil
}

func getCachedTopClients() ([]map[string]interface{}, error) {
	if testMode {
		return fetchTopClients()
	}

	topClientsMu.RLock()
	cached := topClientsCache
	cachedAt := topClientsCacheTime
	topClientsMu.RUnlock()

	if !cachedAt.IsZero() {
		age := time.Since(cachedAt)
		if age < topStatsFreshTTL {
			return cached, nil
		}
		if age < topStatsStaleMaxAge {
			if topClientsRefreshing.CompareAndSwap(false, true) {
				go func() {
					defer topClientsRefreshing.Store(false)
					_, _ = refreshTopClientsCache()
				}()
			}
			return cached, nil
		}
	}

	topClientsFlightMu.Lock()
	defer topClientsFlightMu.Unlock()

	topClientsMu.RLock()
	cached = topClientsCache
	cachedAt = topClientsCacheTime
	topClientsMu.RUnlock()
	if !cachedAt.IsZero() && time.Since(cachedAt) < topStatsFreshTTL {
		return cached, nil
	}

	res, err := fetchTopClients()
	if err != nil {
		return nil, err
	}
	topClientsMu.Lock()
	topClientsCache = res
	topClientsCacheTime = time.Now()
	topClientsMu.Unlock()
	return res, nil
}

func ensurePerformanceIndexes() {
	if testMode || db == nil || DBPath == ":memory:" {
		return
	}

	// Small delay so startup DB connections settle cleanly
	time.Sleep(2 * time.Second)
	if testMode || db == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	switch dbDriver {
	case "postgres":
		stmts := []string{
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_queries_ts_duration ON queries(timestamp, duration_ms)",
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_queries_blocked_ts_domain ON queries(timestamp, domain) WHERE status LIKE 'Blocked%'",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_timestamp",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_status",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_client",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_domain",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_timestamp_status",
			"DROP INDEX CONCURRENTLY IF EXISTS idx_clients_ip",
		}
		for _, stmt := range stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				slog.Warn("Performance index maintenance notice", "driver", "postgres", "error", err)
			}
		}
	case "mysql":
		indexes := []struct {
			name string
			cols string
		}{
			{"idx_queries_ts_duration", "(timestamp, duration_ms)"},
			{"idx_queries_ts_status_domain", "(timestamp, status, domain)"},
		}
		for _, idx := range indexes {
			var count int
			err := db.QueryRowContext(
				ctx,
				"SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'queries' AND index_name = ?",
				idx.name,
			).Scan(&count)
			if err != nil || count > 0 {
				continue
			}
			stmt := fmt.Sprintf("CREATE INDEX %s ON queries%s", idx.name, idx.cols)
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				slog.Warn("Performance index creation notice", "driver", "mysql", "index", idx.name, "error", err)
			}
		}
		redundant := []struct {
			table string
			name  string
		}{
			{"queries", "idx_timestamp"},
			{"queries", "idx_status"},
			{"queries", "idx_client"},
			{"queries", "idx_domain"},
			{"queries", "idx_timestamp_status"},
			{"clients", "idx_clients_ip"},
		}
		for _, idx := range redundant {
			var count int
			err := db.QueryRowContext(
				ctx,
				"SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?",
				idx.table, idx.name,
			).Scan(&count)
			if err != nil || count == 0 {
				continue
			}
			stmt := fmt.Sprintf("DROP INDEX %s ON %s", idx.name, idx.table)
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				slog.Warn("Redundant index cleanup notice", "driver", "mysql", "table", idx.table, "index", idx.name, "error", err)
			}
		}
	case "sqlite":
		stmts := []string{
			"CREATE INDEX IF NOT EXISTS idx_queries_ts_duration ON queries(timestamp, duration_ms)",
			"CREATE INDEX IF NOT EXISTS idx_queries_blocked_ts_domain ON queries(timestamp, domain) WHERE status LIKE 'Blocked%'",
			"DROP INDEX IF EXISTS idx_timestamp",
			"DROP INDEX IF EXISTS idx_status",
			"DROP INDEX IF EXISTS idx_client",
			"DROP INDEX IF EXISTS idx_domain",
			"DROP INDEX IF EXISTS idx_timestamp_status",
			"DROP INDEX IF EXISTS idx_clients_ip",
		}
		for _, stmt := range stmts {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				slog.Warn("Performance index maintenance notice", "driver", "sqlite", "error", err)
			}
		}
	}
}
