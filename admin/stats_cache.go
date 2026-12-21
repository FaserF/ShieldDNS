package main

import (
	"context"

	"sync"
	"sync/atomic"
	"time"
)

const (
	statsFreshTTL        = 15 * time.Second
	statsStaleMaxAge     = 5 * time.Minute
	avgLatencyFreshTTL   = 1 * time.Minute
	uniqueClientFreshTTL = 1 * time.Minute
	dbSizeFreshTTL       = 5 * time.Minute
	topStatsFreshTTL     = 30 * time.Second
	topStatsStaleMaxAge  = 5 * time.Minute
	dbCacheQueryTimeout  = 20 * time.Second
)

var (
	avgLatencyMu         sync.RWMutex
	cachedAvgLatency     float64
	lastAvgLatencyUpdate time.Time
	avgLatencyRefreshing atomic.Bool
	avgLatencyFlightMu   sync.Mutex

	uniqueClientsMu         sync.RWMutex
	cachedUniqueClients     int
	lastUniqueUpdate        time.Time
	uniqueClientsRefreshing atomic.Bool
	uniqueClientsFlightMu   sync.Mutex

	dbSizeMu         sync.RWMutex
	cachedDBSize     int64
	lastDBSizeUpdate time.Time
	dbSizeRefreshing atomic.Bool
	dbSizeFlightMu   sync.Mutex

	statsRefreshing atomic.Bool
	statsFlightMu   sync.Mutex

	topBlockedMu         sync.RWMutex
	topBlockedCache      []map[string]interface{}
	topBlockedCacheTime  time.Time
	topBlockedRefreshing atomic.Bool
	topBlockedFlightMu   sync.Mutex

	topClientsMu         sync.RWMutex
	topClientsCache      []map[string]interface{}
	topClientsCacheTime  time.Time
	topClientsRefreshing atomic.Bool
	topClientsFlightMu   sync.Mutex
)

func refreshAverageLatencyCache() float64 {
	if db == nil {
		return 0
	}
	avgLatencyFlightMu.Lock()
	defer avgLatencyFlightMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dbCacheQueryTimeout)
	defer cancel()

	var avg float64
	err := dbQueryRowContext(
		ctx,
		"SELECT COALESCE(AVG(duration_ms), 0) FROM queries WHERE timestamp > datetime('now', '-24 hours')",
	).Scan(&avg)
	if err != nil {
		avgLatencyMu.RLock()
		fallback := cachedAvgLatency
		avgLatencyMu.RUnlock()
		return fallback
	}

	avgLatencyMu.Lock()
	cachedAvgLatency = avg
	lastAvgLatencyUpdate = time.Now()
	avgLatencyMu.Unlock()
	return avg
}

func getCachedAverageLatency() float64 {
	if db == nil {
		return 0
	}
	if testMode {
		avg, err := GetAverageLatency()
		if err == nil {
			return avg
		}
		return 0
	}

	avgLatencyMu.RLock()
	val := cachedAvgLatency
	updated := lastAvgLatencyUpdate
	avgLatencyMu.RUnlock()

	if !updated.IsZero() {
		if time.Since(updated) < avgLatencyFreshTTL {
			return val
		}
		if avgLatencyRefreshing.CompareAndSwap(false, true) {
			go func() {
				defer avgLatencyRefreshing.Store(false)
				refreshAverageLatencyCache()
			}()
		}
		return val
	}

	return refreshAverageLatencyCache()
}

func refreshUniqueClientsCache() int {
	if db == nil {
		return 0
	}
	uniqueClientsFlightMu.Lock()
	defer uniqueClientsFlightMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dbCacheQueryTimeout)
	defer cancel()

	var uc int
	err := dbQueryRowContext(
		ctx,
		"SELECT COUNT(DISTINCT client_ip) FROM queries WHERE timestamp > datetime('now', '-24 hours') AND client_ip != 'DoH Proxy'",
	).Scan(&uc)
	if err != nil {
		uniqueClientsMu.RLock()
		fallback := cachedUniqueClients
		uniqueClientsMu.RUnlock()
		return fallback
	}

	uniqueClientsMu.Lock()
	cachedUniqueClients = uc
	lastUniqueUpdate = time.Now()
	uniqueClientsMu.Unlock()
	return uc
}

func getCachedUniqueClients() int {
	if db == nil {
		return 0
	}

	uniqueClientsMu.RLock()
	val := cachedUniqueClients
	updated := lastUniqueUpdate
	uniqueClientsMu.RUnlock()

	if !updated.IsZero() {
		if time.Since(updated) < uniqueClientFreshTTL {
			return val
		}
		if !testMode {
			if uniqueClientsRefreshing.CompareAndSwap(false, true) {
				go func() {
					defer uniqueClientsRefreshing.Store(false)
					refreshUniqueClientsCache()
				}()
			}
			return val
		}
	}

	return refreshUniqueClientsCache()
}

func refreshDBSizeCache() int64 {
	dbSizeFlightMu.Lock()
	defer dbSizeFlightMu.Unlock()

	size := getDBSizeBytes()
	dbSizeMu.Lock()
	cachedDBSize = size
	lastDBSizeUpdate = time.Now()
	dbSizeMu.Unlock()
	return size
}

func getCachedDBSizeBytes() int64 {
	if db == nil || testMode {
		return getDBSizeBytes()
	}

	dbSizeMu.RLock()
	val := cachedDBSize
	updated := lastDBSizeUpdate
	dbSizeMu.RUnlock()

	if !updated.IsZero() {
		if time.Since(updated) < dbSizeFreshTTL {
			return val
		}
		if dbSizeRefreshing.CompareAndSwap(false, true) {
			go func() {
				defer dbSizeRefreshing.Store(false)
				refreshDBSizeCache()
			}()
		}
		return val
	}

	return refreshDBSizeCache()
}

func getStatsRefreshTTL() time.Duration {
	configLock.RLock()
	sec := config.StatsRefreshIntervalSeconds
	configLock.RUnlock()
	if sec <= 0 {
		return statsFreshTTL
	}
	if sec < 15 {
		sec = 15
	}
	if sec > 300 {
		sec = 300
	}
	return time.Duration(sec) * time.Second
}

func getStatsStaleMaxAge() time.Duration {
	age := getStatsRefreshTTL() * 2
	if age < statsStaleMaxAge {
		return statsStaleMaxAge
	}
	return age
}

func refreshStatsCache() Stats {
	statsFlightMu.Lock()
	defer statsFlightMu.Unlock()

	s := getStatsData()
	statsCacheMu.Lock()
	statsCache = s
	statsCacheTime = time.Now()
	statsCacheMu.Unlock()
	return s
}

func getCachedStatsResponse() Stats {
	statsCacheMu.Lock()
	cached := statsCache
	cachedAt := statsCacheTime
	statsCacheMu.Unlock()

	if !cachedAt.IsZero() {
		age := time.Since(cachedAt)
		if age < getStatsRefreshTTL() {
			return cached
		}
		if age < getStatsStaleMaxAge() && !testMode {
			if statsRefreshing.CompareAndSwap(false, true) {
				go func() {
					defer statsRefreshing.Store(false)
					refreshStatsCache()
				}()
			}
			return cached
		}
	}

	statsFlightMu.Lock()
	defer statsFlightMu.Unlock()

	statsCacheMu.Lock()
	cached = statsCache
	cachedAt = statsCacheTime
	statsCacheMu.Unlock()
	if !cachedAt.IsZero() && time.Since(cachedAt) < getStatsRefreshTTL() {
		return cached
	}

	s := getStatsData()
	statsCacheMu.Lock()
	statsCache = s
	statsCacheTime = time.Now()
	statsCacheMu.Unlock()
	return s
}
