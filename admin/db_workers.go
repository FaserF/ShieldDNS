package main

import (
	"context"

	"log/slog"

	"strings"

	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

func startDBWorker(ctx context.Context) {
	if testMode {
		return
	}

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	cleanup := func() {
		configLock.RLock()
		days := config.RetentionDays
		if config.ClusterRole == "replica" && config.ReplicaRetentionDays > 0 {
			days = config.ReplicaRetentionDays
		}
		if days <= 0 {
			days = 7
		}
		maxRows := config.MaxQueryRows
		if maxRows <= 0 {
			if config.ClusterRole == "replica" {
				maxRows = 500000
			} else {
				maxRows = 2000000
			}
		}
		configLock.RUnlock()

		if db != nil {
			// 1. Regular TTL purge in non-blocking 5,000-row batches
			var cutoffArg interface{}
			if dbDriver == "postgres" {
				cutoffArg = time.Now().UTC().AddDate(0, 0, -days)
			} else {
				cutoffArg = time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02 15:04:05")
			}
			var ttlDeleted int64
			ttlBatchQuery := "DELETE FROM queries WHERE id IN (SELECT id FROM queries WHERE timestamp < ? LIMIT 5000)"
			if dbDriver == "mysql" {
				ttlBatchQuery = "DELETE FROM queries WHERE timestamp < ? LIMIT 5000"
			}
			for batchIdx := 0; batchIdx < 100; batchIdx++ {
				delCtx, delCancel := context.WithTimeout(ctx, 20*time.Second)
				res, err := dbExecContext(delCtx, ttlBatchQuery, cutoffArg)
				delCancel()
				if err != nil {
					slog.Error("Error purging old queries", "error", err)
					break
				}
				rows, _ := res.RowsAffected()
				ttlDeleted += rows
				if rows < 5000 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if ttlDeleted > 0 {
				slog.Info("Database maintenance: TTL purge complete", "days_retained", days, "rows_deleted", ttlDeleted)
			}

			// 2. Resource Safety: Hard cap on total queries using fast catalog estimate
			var totalRows int
			var estErr error
			switch dbDriver {
			case "postgres":
				estErr = dbQueryRowContext(ctx, "SELECT COALESCE(reltuples::bigint, 0) FROM pg_class WHERE relname = 'queries'").Scan(&totalRows)
			case "mysql":
				estErr = dbQueryRowContext(ctx, "SELECT COALESCE(TABLE_ROWS, 0) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'queries'").Scan(&totalRows)
			default:
				estErr = dbQueryRowContext(ctx, "SELECT COUNT(*) FROM queries").Scan(&totalRows)
			}
			if estErr == nil && totalRows > maxRows {
				overage := totalRows - maxRows + 50000
				deletedTotal := 0
				pruneQuery := "DELETE FROM queries WHERE id IN (SELECT id FROM queries ORDER BY timestamp ASC LIMIT ?)"
				if dbDriver == "mysql" {
					pruneQuery = "DELETE FROM queries ORDER BY timestamp ASC LIMIT ?"
				}
				for remaining := overage; remaining > 0; remaining -= 5000 {
					batchLimit := remaining
					if batchLimit > 5000 {
						batchLimit = 5000
					}
					delCtx, delCancel := context.WithTimeout(ctx, 30*time.Second)
					res, delErr := dbExecContext(delCtx, pruneQuery, batchLimit)
					delCancel()
					if delErr != nil {
						slog.Error("Database maintenance: Error during row prune batch", "error", delErr)
						break
					}
					rows, _ := res.RowsAffected()
					deletedTotal += int(rows)
					if rows == 0 {
						break
					}
					time.Sleep(100 * time.Millisecond) // Yield lock to allow flushes and queries
				}
				slog.Info("Database maintenance: Row cap prune complete", "total_before", totalRows, "max_rows", maxRows, "deleted", deletedTotal)
			}

			// 3. Reclaim space incrementally
			if dbDriver == "sqlite" {
				if _, vacErr := db.ExecContext(ctx, "PRAGMA incremental_vacuum(5000)"); vacErr != nil {
					slog.Error("Error running incremental vacuum", "error", vacErr)
				}
			} else if dbDriver == "postgres" && ttlDeleted > 1000 {
				vacCtx, vacCancel := context.WithTimeout(ctx, 2*time.Minute)
				if _, vErr := db.ExecContext(vacCtx, "VACUUM ANALYZE queries"); vErr != nil {
					slog.Warn("Database maintenance: PostgreSQL VACUUM ANALYZE failed", "error", vErr)
				}
				vacCancel()
			} else if dbDriver == "mysql" && ttlDeleted > 1000 {
				anaCtx, anaCancel := context.WithTimeout(ctx, 1*time.Minute)
				if _, aErr := db.ExecContext(anaCtx, "ANALYZE TABLE queries"); aErr != nil {
					slog.Warn("Database maintenance: MariaDB ANALYZE TABLE failed", "error", aErr)
				}
				anaCancel()
			}
		}
	}

	go func() {
		// Delay initial cleanup by 3 minutes to avoid boot lock contention with stats hydration and log batches
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Minute):
			cleanup()
		}

		for {
			select {
			case <-ctx.Done():
				bufferLock.Lock()
				toFlush := logBuffer
				logBuffer = nil
				bufferLock.Unlock()
				if len(toFlush) > 0 {
					flushLogs(toFlush)
				}
				return
			case <-ticker.C:
				cleanup()
			}
		}
	}()
}

func startLogWorker(ctx context.Context) {
	// 1. Log Flusher (Every 5 seconds)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				bufferLock.Lock()
				toFlush := logBuffer
				logBuffer = nil
				bufferLock.Unlock()
				if len(toFlush) > 0 {
					flushLogs(toFlush)
				}
				return
			case <-ticker.C:
				bufferLock.Lock()
				if len(logBuffer) == 0 {
					bufferLock.Unlock()
					continue
				}
				toFlush := logBuffer
				logBuffer = nil
				bufferLock.Unlock()
				flushLogs(toFlush)
			}
		}
	}()

	// 2. Stats Aggregator (Every hour) - Lightweight update
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				bufferLock.Lock()
				toFlush := logBuffer
				logBuffer = nil
				bufferLock.Unlock()
				if len(toFlush) > 0 {
					flushLogs(toFlush)
				}
				return
			case <-ticker.C:
				targetHour := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Hour).Format("2006-01-02 15:04:05")
				aggregateHourlyStats(ctx, targetHour)
			}
		}
	}()

	// 3. Stats Refresher (Dynamic interval, skips DB scan when idle)
	go func() {
		var lastSeenSeq int64 = -1
		getInterval := func() time.Duration {
			configLock.RLock()
			sec := config.StatsRefreshIntervalSeconds
			configLock.RUnlock()
			if sec < 15 {
				sec = 300
			}
			return time.Duration(sec) * time.Second
		}
		timer := time.NewTimer(getInterval())
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				curSeq := lastLogFlushSeq.Load()
				if curSeq != lastSeenSeq {
					lastSeenSeq = curSeq
					refreshStats()
				}
				timer.Reset(getInterval())
			}
		}
	}()
}

func isTransientDBConnError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "57p03") ||
		strings.Contains(errStr, "1040") ||
		strings.Contains(errStr, "too many connections") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "bad connection") ||
		strings.Contains(errStr, "invalid connection") ||
		strings.Contains(errStr, "unexpected eof")
}

func flushLogs(queries []Query) {
	if db == nil || len(queries) == 0 {
		return
	}

	tx, err := db.Begin()
	if err != nil {
		if isTransientDBConnError(err) {
			slog.Warn("Database temporarily unavailable for log flush", "error", err)
		} else {
			slog.Error("Error starting log transaction", "error", err)
		}
		return
	}
	defer tx.Rollback()

	configLock.RLock()
	localNodeName := config.ClusterNodeName
	configLock.RUnlock()

	batchSize := 100
	for k := 0; k < len(queries); k += batchSize {
		end := k + batchSize
		if end > len(queries) {
			end = len(queries)
		}
		batch := queries[k:end]

		valueStrings := make([]string, 0, len(batch))
		valueArgs := make([]interface{}, 0, len(batch)*9)

		for _, q := range batch {
			nodeName := q.NodeName
			if nodeName == "" {
				nodeName = localNodeName
			}
			valueStrings = append(valueStrings, "(?, ?, ?, ?, ?, ?, ?, ?, ?)")
			valueArgs = append(valueArgs, q.Time.UTC().Format("2006-01-02 15:04:05"), q.Domain, q.Type, q.Status, q.ClientIP, q.IsCacheHit, q.DurationMs, q.CountryCode, nodeName)
		}

		query := "INSERT INTO queries (timestamp, domain, type, status, client_ip, is_cache_hit, duration_ms, country_code, node_name) VALUES " +
			strings.Join(valueStrings, ",")

		_, err = tx.Exec(formatQuery(query), valueArgs...)
		if err != nil {
			if isTransientDBConnError(err) {
				slog.Warn("Database connection lost during log batch flush; aborting batch", "error", err)
				return
			}
			slog.Error("Error executing log batch statement", "error", err)
		}
	}

	if err := tx.Commit(); err != nil {
		if isTransientDBConnError(err) {
			slog.Warn("Database connection lost committing log transaction", "error", err)
		} else {
			slog.Error("Error committing log transaction", "error", err)
		}
	} else {
		lastLogFlushSeq.Add(1)
	}
}
