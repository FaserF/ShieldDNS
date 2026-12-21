package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

var (
	db              *sql.DB
	dbDriver        = "sqlite" // "sqlite", "postgres", or "mysql"
	lastLogFlushSeq atomic.Int64
)

func closeDB() {
	if db != nil {
		db.Close()
		db = nil
	}
}

func getDBSizeBytes() int64 {
	if db != nil {
		switch dbDriver {
		case "mysql":
			var size int64
			if err := db.QueryRow("SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = DATABASE()").Scan(&size); err == nil {
				return size
			}
		case "postgres":
			var size int64
			if err := db.QueryRow("SELECT COALESCE(pg_database_size(current_database()), 0)").Scan(&size); err == nil {
				return size
			}
		}
	}
	if fi, err := os.Stat(DBPath); err == nil {
		return fi.Size()
	}
	return 0
}

// formatQuery transforms SQL queries into the target database dialect (SQLite, PostgreSQL, or MariaDB/MySQL).
func formatQuery(query string) string {
	switch dbDriver {
	case "postgres":
		query = strings.ReplaceAll(query, "datetime('now', '-24 hours')", "(NOW() - INTERVAL '24 hours')")
		query = strings.ReplaceAll(query, "datetime('now', '-7 days')", "(NOW() - INTERVAL '7 days')")
		query = strings.ReplaceAll(query, "datetime('now')", "NOW()")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d %H:00:00', timestamp) as hr", "date_trunc('hour', timestamp) as hr")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d %H:00:00', timestamp)", "to_char(timestamp, 'YYYY-MM-DD HH24:00:00')")
		query = strings.ReplaceAll(query, "datetime(?, '-1 hour')", "(?::TIMESTAMP - INTERVAL '1 hour')")
		query = strings.ReplaceAll(query, "datetime(?, '+1 hour')", "(?::TIMESTAMP + INTERVAL '1 hour')")
		query = strings.ReplaceAll(query, "datetime('now', ?)", "(NOW() + (?)::INTERVAL)")
		return rebind(query)
	case "mysql":
		query = strings.ReplaceAll(query, "datetime('now', '-24 hours')", "(UTC_TIMESTAMP() - INTERVAL 24 HOUR)")
		query = strings.ReplaceAll(query, "datetime('now', '-7 days')", "(UTC_TIMESTAMP() - INTERVAL 7 DAY)")
		query = strings.ReplaceAll(query, "datetime('now')", "UTC_TIMESTAMP()")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d %H:00:00', timestamp) as hr", "DATE_FORMAT(timestamp, '%Y-%m-%d %H:00:00') as hr")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d %H:00:00', timestamp)", "DATE_FORMAT(timestamp, '%Y-%m-%d %H:00:00')")
		query = strings.ReplaceAll(query, "datetime(?, '-1 hour')", "DATE_SUB(?, INTERVAL 1 HOUR)")
		query = strings.ReplaceAll(query, "datetime(?, '+1 hour')", "DATE_ADD(?, INTERVAL 1 HOUR)")
		return query
	default:
		return query
	}
}

// parseMySQLDSN converts a mariadb:// or mysql:// URL into a go-sql-driver/mysql DSN.
func rebind(query string) string {
	if dbDriver != "postgres" {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 20)
	paramIdx := 1
	inQuote := false
	var quoteChar rune

	for i, r := range query {
		if inQuote {
			b.WriteRune(r)
			if r == quoteChar {
				if quoteChar == '\'' && i+1 < len(query) && rune(query[i+1]) == '\'' {
					// escaped quote
				} else {
					inQuote = false
				}
			}
			continue
		}

		if r == '\'' || r == '"' {
			inQuote = true
			quoteChar = r
			b.WriteRune(r)
		} else if r == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(paramIdx))
			paramIdx++
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func dbQuery(query string, args ...interface{}) (*sql.Rows, error) {
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	return db.Query(formatQuery(query), args...)
}

func dbQueryRow(query string, args ...interface{}) *sql.Row {
	if db == nil {
		return nil
	}
	return db.QueryRow(formatQuery(query), args...)
}

func dbExec(query string, args ...interface{}) (sql.Result, error) {
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	return db.Exec(formatQuery(query), args...)
}

func dbQueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error) {
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	return db.QueryContext(ctx, formatQuery(query), args...)
}

func dbQueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row {
	if db == nil {
		return nil
	}
	return db.QueryRowContext(ctx, formatQuery(query), args...)
}

func dbExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}
	return db.ExecContext(ctx, formatQuery(query), args...)
}

func initDB() {
	var err error

	// 1. Determine database driver and connection target
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		dbURL = strings.TrimSpace(os.Getenv("SHIELDDNS_DATABASE_URL"))
	}
	if dbURL == "" {
		dbURL = strings.TrimSpace(config.DatabaseURL)
	}

	if strings.HasPrefix(dbURL, "postgres://") || strings.HasPrefix(dbURL, "postgresql://") {
		dbDriver = "postgres"
		slog.Info("Initializing PostgreSQL database backend", "driver", "postgres")
		if strings.HasPrefix(dbURL, "postgres://") || strings.HasPrefix(dbURL, "postgresql://") {
			if !strings.Contains(dbURL, "sslmode=") {
				if strings.Contains(dbURL, "?") {
					dbURL += "&sslmode=disable"
				} else {
					dbURL += "?sslmode=disable"
				}
			}
		}
		db, err = sql.Open("postgres", dbURL)
		if err != nil {
			slog.Error("Could not open PostgreSQL database", "error", err)
			os.Exit(1)
		}

		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(10)
		db.SetConnMaxLifetime(10 * time.Minute)

		for attempt := 1; attempt <= 25; attempt++ {
			if err = db.Ping(); err == nil {
				break
			}
			if attempt < 25 {
				if attempt <= 5 {
					slog.Info("Waiting for PostgreSQL database to become ready", "attempt", attempt)
				} else {
					slog.Warn("Waiting for PostgreSQL database to become ready", "attempt", attempt, "error", err)
				}
				delay := 1 * time.Second
				if attempt > 15 {
					delay = 3 * time.Second
				} else if attempt > 5 {
					delay = 2 * time.Second
				}
				time.Sleep(delay)
			}
		}
		if err != nil {
			slog.Error("Failed to connect to PostgreSQL database", "error", err)
			os.Exit(1)
		}

		if err = initPostgresSchema(db); err != nil {
			slog.Error("Could not initialize PostgreSQL schema", "error", err)
			os.Exit(1)
		}

		slog.Info("PostgreSQL database initialized successfully")
		if testMode {
			migrateExistingSQLite("PostgreSQL")
		} else {
			go migrateExistingSQLite("PostgreSQL")
		}

	} else if strings.HasPrefix(dbURL, "mariadb://") || strings.HasPrefix(dbURL, "mysql://") {
		dbDriver = "mysql"
		slog.Info("Initializing MariaDB/MySQL database backend", "driver", "mysql")
		dsn, dsnErr := parseMySQLDSN(dbURL)
		if dsnErr != nil {
			slog.Error("Could not parse MariaDB/MySQL database URL", "error", dsnErr)
			os.Exit(1)
		}
		db, err = sql.Open("mysql", dsn)
		if err != nil {
			slog.Error("Could not open MariaDB/MySQL database", "error", err)
			os.Exit(1)
		}

		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(90 * time.Second)
		db.SetConnMaxIdleTime(45 * time.Second)

		for attempt := 1; attempt <= 15; attempt++ {
			if err = db.Ping(); err == nil {
				break
			}
			if attempt < 15 {
				slog.Warn("Waiting for MariaDB/MySQL database to become ready", "attempt", attempt, "error", err)
				time.Sleep(2 * time.Second)
			}
		}
		if err != nil {
			slog.Error("Failed to connect to MariaDB/MySQL database", "error", err)
			os.Exit(1)
		}

		if err = initMySQLSchema(db); err != nil {
			slog.Error("Could not initialize MariaDB/MySQL schema", "error", err)
			os.Exit(1)
		}

		slog.Info("MariaDB/MySQL database initialized successfully")
		if testMode {
			migrateExistingSQLite("MariaDB/MySQL")
		} else {
			go migrateExistingSQLite("MariaDB/MySQL")
		}

	} else {
		dbDriver = "sqlite"
		os.MkdirAll(filepath.Dir(DBPath), 0755)
		db, err = sql.Open("sqlite", DBPath+"?_pragma=busy_timeout(60000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)")
		if err != nil {
			slog.Error("Could not open database", "path", DBPath, "error", err)
			os.Exit(1)
		}

		// Performance Tuning: SQLite handles concurrent readers efficiently in WAL mode.
		// A pool of up to 10 connections allows UI and stats reads without blocking write batches.
		db.SetMaxOpenConns(10)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(1 * time.Hour)

		if err = initSQLiteSchema(db); err != nil {
			slog.Error("Could not initialize database schema", "error", err)
			os.Exit(1)
		}

		// Migrations for existing databases
		addColumnIfNotExists("queries", "is_cache_hit", "BOOLEAN DEFAULT 0")
		addColumnIfNotExists("queries", "duration_ms", "REAL DEFAULT 0")
		addColumnIfNotExists("queries", "country_code", "TEXT")
		addColumnIfNotExists("queries", "node_name", "TEXT DEFAULT ''")
	}

	if !testMode && DBPath != ":memory:" {
		go ensurePerformanceIndexes()
	}
}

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

func flushLogs(queries []Query) {
	if db == nil || len(queries) == 0 {
		return
	}

	if len(queries) > 1000 {
		queries = queries[:1000]
	}

	tx, err := db.Begin()
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "57P03") || strings.Contains(errStr, "connection refused") || strings.Contains(errStr, "bad connection") {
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
			slog.Error("Error executing log batch statement", "error", err)
		}
	}

	if err := tx.Commit(); err != nil {
		slog.Error("Error committing log transaction", "error", err)
	} else {
		lastLogFlushSeq.Add(1)
	}
}

