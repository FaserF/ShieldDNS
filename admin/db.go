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

	runes := []rune(query)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if inQuote {
			b.WriteRune(r)
			if r == quoteChar {
				if quoteChar == '\'' && i+1 < len(runes) && runes[i+1] == '\'' {
					// escaped single quote: consume second quote without closing string
					b.WriteRune(runes[i+1])
					i++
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
		db.SetConnMaxIdleTime(2 * time.Minute)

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
		db.SetConnMaxIdleTime(10 * time.Minute)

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
