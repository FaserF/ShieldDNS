package main

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"
)

func initPostgresSchema(target *sql.DB) error {
	_, err := target.Exec(`
		CREATE TABLE IF NOT EXISTS queries (
			id BIGSERIAL PRIMARY KEY,
			timestamp TIMESTAMP WITH TIME ZONE,
			domain TEXT,
			type TEXT,
			status TEXT,
			client_ip TEXT,
			is_cache_hit BOOLEAN DEFAULT FALSE,
			duration_ms REAL DEFAULT 0,
			country_code TEXT,
			node_name TEXT DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_queries_client_ts ON queries(client_ip, timestamp);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_client ON queries(timestamp, client_ip);
		CREATE INDEX IF NOT EXISTS idx_queries_domain_ts ON queries(domain, timestamp);
		CREATE INDEX IF NOT EXISTS idx_queries_hourly_agg ON queries(timestamp, status, is_cache_hit);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_type ON queries(timestamp, type);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_country ON queries(timestamp, country_code);

		CREATE TABLE IF NOT EXISTS clients (
			ip TEXT PRIMARY KEY,
			user_agent TEXT,
			last_seen TIMESTAMP WITH TIME ZONE
		);

		CREATE TABLE IF NOT EXISTS hourly_stats (
			timestamp TIMESTAMP WITH TIME ZONE PRIMARY KEY,
			total BIGINT DEFAULT 0,
			blocked BIGINT DEFAULT 0,
			cache_hits BIGINT DEFAULT 0
		);
	`)
	return err
}

func initSQLiteSchema(target *sql.DB) error {
	_, err := target.Exec(`
		PRAGMA busy_timeout=60000;
		PRAGMA journal_mode=WAL;
		PRAGMA synchronous=NORMAL;
		PRAGMA auto_vacuum=INCREMENTAL;
		PRAGMA cache_size=-16384;
		PRAGMA mmap_size=67108864;
		PRAGMA temp_store=MEMORY;
		CREATE TABLE IF NOT EXISTS queries (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp DATETIME,
			domain TEXT,
			type TEXT,
			status TEXT,
			client_ip TEXT,
			is_cache_hit BOOLEAN DEFAULT 0,
			duration_ms REAL DEFAULT 0,
			country_code TEXT,
			node_name TEXT DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_queries_client_ts ON queries(client_ip, timestamp);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_client ON queries(timestamp, client_ip);
		CREATE INDEX IF NOT EXISTS idx_queries_domain_ts ON queries(domain, timestamp);
		CREATE INDEX IF NOT EXISTS idx_queries_hourly_agg ON queries(timestamp, status, is_cache_hit);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_type ON queries(timestamp, type);
		CREATE INDEX IF NOT EXISTS idx_queries_ts_country ON queries(timestamp, country_code);
		CREATE TABLE IF NOT EXISTS clients (
			ip TEXT PRIMARY KEY,
			user_agent TEXT,
			last_seen DATETIME
		);
		CREATE TABLE IF NOT EXISTS hourly_stats (
			timestamp DATETIME PRIMARY KEY,
			total INTEGER DEFAULT 0,
			blocked INTEGER DEFAULT 0,
			cache_hits INTEGER DEFAULT 0
		);
		PRAGMA incremental_vacuum;
	`)
	return err
}

// isValidSQLName checks if a string is a valid SQL table or column name.
func isValidSQLName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

func addColumnIfNotExists(table, column, definition string) {
	if !isValidSQLName(table) || !isValidSQLName(column) {
		slog.Error("Database Migration: Invalid SQL name for migration", "table", table, "column", column)
		return
	}

	var exists bool
	if dbDriver == "postgres" {
		query := "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name = $1 AND column_name = $2)"
		if err := db.QueryRow(query, table, column).Scan(&exists); err != nil {
			slog.Error("Error checking table column in postgres", "table", table, "column", column, "error", err)
			return
		}
	} else if dbDriver == "mysql" {
		var count int
		query := "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?"
		if err := db.QueryRow(query, table, column).Scan(&count); err != nil {
			slog.Error("Error checking table column in mysql", "table", table, "column", column, "error", err)
			return
		}
		exists = count > 0
	} else {
		query := fmt.Sprintf("PRAGMA table_info(%s)", table)
		rows, err := db.Query(query)
		if err != nil {
			slog.Error("Error checking table info", "table", table, "error", err)
			return
		}
		defer rows.Close()

		for rows.Next() {
			var cid int
			var name, dtype string
			var notnull, pk int
			var dfltValue interface{}
			rows.Scan(&cid, &name, &dtype, &notnull, &dfltValue, &pk)
			if name == column {
				exists = true
				break
			}
		}
	}

	if !exists {
		alterQuery := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)
		_, err := db.Exec(alterQuery)
		if err != nil {
			slog.Error("Error adding column", "table", table, "column", column, "error", err)
		} else {
			slog.Info("Database Migration: Added column", "table", table, "column", column)
		}
	}
}

func parseMySQLDSN(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	var user, pass string
	var hasPass bool
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	auth := user
	if hasPass {
		auth += ":" + pass
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "3306"
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	q := u.Query()
	if !q.Has("parseTime") {
		q.Set("parseTime", "true")
	}
	if !q.Has("loc") {
		q.Set("loc", "UTC")
	}
	if !q.Has("charset") {
		q.Set("charset", "utf8mb4")
	}
	if !q.Has("time_zone") {
		q.Set("time_zone", "'+00:00'")
	}
	if !q.Has("timeout") {
		q.Set("timeout", "10s")
	}
	if !q.Has("readTimeout") {
		q.Set("readTimeout", "30s")
	}
	if !q.Has("writeTimeout") {
		q.Set("writeTimeout", "30s")
	}
	return fmt.Sprintf("%s@tcp(%s:%s)/%s?%s", auth, host, port, dbName, q.Encode()), nil
}

// rebind replaces '?' parameter placeholders with PostgreSQL '$1', '$2', ... placeholders.

func initMySQLSchema(targetDB *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS queries (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			timestamp DATETIME,
			domain VARCHAR(255),
			type VARCHAR(16),
			status VARCHAR(64),
			client_ip VARCHAR(64),
			is_cache_hit BOOLEAN DEFAULT FALSE,
			duration_ms DOUBLE DEFAULT 0,
			country_code VARCHAR(16),
			node_name VARCHAR(128) DEFAULT ''
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS clients (
			ip VARCHAR(64) PRIMARY KEY,
			user_agent TEXT,
			last_seen DATETIME
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS hourly_stats (
			timestamp DATETIME PRIMARY KEY,
			total BIGINT DEFAULT 0,
			blocked BIGINT DEFAULT 0,
			cache_hits BIGINT DEFAULT 0
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	}
	for _, stmt := range stmts {
		if _, err := targetDB.Exec(stmt); err != nil {
			return fmt.Errorf("failed executing schema statement (%s): %w", stmt[:min(48, len(stmt))], err)
		}
	}
	// Create secondary indexes portably for both MySQL and MariaDB (MySQL lacks CREATE INDEX IF NOT EXISTS).
	indexes := []struct {
		name string
		cols string
	}{
		{"idx_queries_client_ts", "(client_ip, timestamp)"},
		{"idx_queries_ts_client", "(timestamp, client_ip)"},
		{"idx_queries_domain_ts", "(domain, timestamp)"},
		{"idx_queries_hourly_agg", "(timestamp, status, is_cache_hit)"},
		{"idx_queries_ts_type", "(timestamp, type)"},
		{"idx_queries_ts_country", "(timestamp, country_code)"},
	}
	for _, idx := range indexes {
		var exists int
		err := targetDB.QueryRow(
			`SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'queries' AND index_name = ?`,
			idx.name,
		).Scan(&exists)
		if err == nil && exists == 0 {
			if _, execErr := targetDB.Exec(fmt.Sprintf("CREATE INDEX %s ON queries %s", idx.name, idx.cols)); execErr != nil {
				slog.Warn("Failed to create MySQL index", "index", idx.name, "error", execErr)
			}
		}
	}
	return nil
}

func migrateExistingSQLite(targetName string) {
	if _, statErr := os.Stat(DBPath); statErr != nil {
		return
	}
	var rawMax sql.NullString
	_ = db.QueryRow("SELECT MAX(timestamp) FROM queries").Scan(&rawMax)
	var maxTime time.Time
	hasExisting := false
	if rawMax.Valid && strings.TrimSpace(rawMax.String) != "" {
		if parsed, err := ParseFlexibleTime(strings.TrimSpace(rawMax.String)); err == nil && !parsed.IsZero() {
			maxTime = parsed
			hasExisting = true
		}
	}
	if !hasExisting {
		slog.Info("Target DB is empty; SQLite database detected. Starting seamless migration...", "target", targetName, "sqlite_path", DBPath)
		if err := autoMigrateFromSQLite(DBPath, db, time.Time{}); err != nil {
			slog.Error("Migration from SQLite failed", "target", targetName, "error", err)
			return
		}
		slog.Info("Automatic migration from SQLite completed successfully! All records preserved.", "target", targetName)
	} else {
		slog.Info("Syncing missing newer records from SQLite...", "target", targetName, "since", maxTime)
		if err := autoMigrateFromSQLite(DBPath, db, maxTime); err != nil {
			slog.Error("Incremental migration from SQLite failed", "target", targetName, "error", err)
			return
		}
		slog.Info("Incremental migration from SQLite completed successfully.", "target", targetName)
	}
	if !testMode {
		if err := os.Rename(DBPath, DBPath+".migrated"); err == nil {
			_ = os.Remove(DBPath + "-wal")
			_ = os.Remove(DBPath + "-shm")
			slog.Info("Archived migrated SQLite database", "path", DBPath+".migrated")
		}
	}
}
