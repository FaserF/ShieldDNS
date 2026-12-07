// Category: Database Tests
// Tests for SQLite database migration and initialization handling.
package main

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestAddColumnIfNotExists(t *testing.T) {
	testDBPath := "test_migration.db"
	defer os.Remove(testDBPath)

	oldDB := db
	defer func() {
		db = oldDB
	}()

	var err error
	db, err = sql.Open("sqlite", testDBPath)
	if err != nil {
		t.Fatalf("Failed to open test DB: %v", err)
	}
	defer db.Close()

	// 1. Create initial table
	_, err = db.Exec("CREATE TABLE test_table (id INTEGER PRIMARY KEY, name TEXT)")
	if err != nil {
		t.Fatalf("Failed to create test table: %v", err)
	}

	// 2. Add new column
	addColumnIfNotExists("test_table", "new_col", "TEXT DEFAULT 'default'")

	// 3. Verify column exists
	rows, err := db.Query("PRAGMA table_info(test_table)")
	if err != nil {
		t.Fatalf("Failed to query table info: %v", err)
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var cid int
		var name, dtype string
		var notnull, pk int
		var dfltValue interface{}
		rows.Scan(&cid, &name, &dtype, &notnull, &dfltValue, &pk)
		if name == "new_col" {
			found = true
			if dtype != "TEXT" {
				t.Errorf("Expected type TEXT, got %s", dtype)
			}
			break
		}
	}
	if !found {
		t.Error("Column 'new_col' was not added")
	}

	// 4. Add same column again (idempotency check)
	// This should not panic or error
	addColumnIfNotExists("test_table", "new_col", "TEXT DEFAULT 'other'")

	// Verify it still has the old definition (SQLite ALTER TABLE doesn't update existing columns usually)
	// But most importantly, it shouldn't have failed.
}

func TestRebindAndFormatQuery(t *testing.T) {
	oldDriver := dbDriver
	defer func() { dbDriver = oldDriver }()

	// Test SQLite dialect (no-op)
	dbDriver = "sqlite"
	q1 := "SELECT * FROM queries WHERE client_ip = ? AND timestamp > datetime('now', '-24 hours')"
	if got := formatQuery(q1); got != q1 {
		t.Errorf("expected formatQuery in SQLite mode to return original query, got: %s", got)
	}

	// Test PostgreSQL dialect translations
	dbDriver = "postgres"
	qPG := formatQuery(q1)
	expectedPG := "SELECT * FROM queries WHERE client_ip = $1 AND timestamp > (NOW() - INTERVAL '24 hours')"
	if qPG != expectedPG {
		t.Errorf("formatQuery postgres mismatch:\n got:  %s\n want: %s", qPG, expectedPG)
	}

	// Test multiple parameter placeholders and literals
	qMulti := "SELECT id FROM queries WHERE domain = ? AND status = ? AND note = 'is it ?' AND duration > ?"
	qMultiPG := formatQuery(qMulti)
	expectedMulti := "SELECT id FROM queries WHERE domain = $1 AND status = $2 AND note = 'is it ?' AND duration > $3"
	if qMultiPG != expectedMulti {
		t.Errorf("rebind postgres literal handling mismatch:\n got:  %s\n want: %s", qMultiPG, expectedMulti)
	}

	// Test MariaDB/MySQL dialect translations
	dbDriver = "mysql"
	qMySQL := formatQuery(q1)
	expectedMySQL := "SELECT * FROM queries WHERE client_ip = ? AND timestamp > (UTC_TIMESTAMP() - INTERVAL 24 HOUR)"
	if qMySQL != expectedMySQL {
		t.Errorf("formatQuery mysql mismatch:\n got:  %s\n want: %s", qMySQL, expectedMySQL)
	}

	qHr := "SELECT strftime('%Y-%m-%d %H:00:00', timestamp) as hr FROM queries WHERE timestamp >= datetime(?, '-1 hour') AND timestamp < datetime(?, '+1 hour')"
	expectedHrMySQL := "SELECT DATE_FORMAT(timestamp, '%Y-%m-%d %H:00:00') as hr FROM queries WHERE timestamp >= DATE_SUB(?, INTERVAL 1 HOUR) AND timestamp < DATE_ADD(?, INTERVAL 1 HOUR)"
	if got := formatQuery(qHr); got != expectedHrMySQL {
		t.Errorf("formatQuery mysql hr mismatch:\n got:  %s\n want: %s", got, expectedHrMySQL)
	}

	// Test 7-day window translation across dialects
	q7d := "SELECT timestamp, status FROM queries WHERE timestamp >= datetime('now', '-7 days')"
	dbDriver = "postgres"
	if got, want := formatQuery(q7d), "SELECT timestamp, status FROM queries WHERE timestamp >= (NOW() - INTERVAL '7 days')"; got != want {
		t.Errorf("formatQuery postgres 7d mismatch:\n got:  %s\n want: %s", got, want)
	}
	dbDriver = "mysql"
	if got, want := formatQuery(q7d), "SELECT timestamp, status FROM queries WHERE timestamp >= (UTC_TIMESTAMP() - INTERVAL 7 DAY)"; got != want {
		t.Errorf("formatQuery mysql 7d mismatch:\n got:  %s\n want: %s", got, want)
	}
}

func TestParseMySQLDSN(t *testing.T) {
	dsn, err := parseMySQLDSN("mariadb://shielduser:s3cr3t@core-mariadb:3306/shielddns")
	if err != nil {
		t.Fatalf("parseMySQLDSN failed: %v", err)
	}
	if !strings.HasPrefix(dsn, "shielduser:s3cr3t@tcp(core-mariadb:3306)/shielddns?") {
		t.Errorf("unexpected DSN prefix: %s", dsn)
	}
	if !strings.Contains(dsn, "parseTime=true") || !strings.Contains(dsn, "loc=UTC") || !strings.Contains(dsn, "charset=utf8mb4") {
		t.Errorf("missing expected DSN parameters: %s", dsn)
	}
}
