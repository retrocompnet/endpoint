// Copyright 2026, Retrocomp Networks Foundation, Inc.
//
// This file is part of RCN endpoint, a user-facing program to make
// management of an RCN endpoint easy.
//
// librcn-api is free software: you can redistribute it and/or
// modify it under the terms of the GNU General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

// Package db manages the persistent SQLite settings database and schema migrations
// for the RCN endpoint.
package db

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

// Database wraps a SQLite connection and tracks its applied schema version.
type Database struct {
	SchemaVersion int
	db            *sql.DB
}

var (
	//go:embed migrations
	migrations embed.FS
)

func applyMigration(entry os.DirEntry, sqlDB *sql.DB) error {
	log.Print("Applying migration ", entry.Name())
	migration, err := fs.ReadFile(migrations, path.Join("migrations", entry.Name()))
	if err != nil {
		return fmt.Errorf("read migration %s: %w", entry.Name(), err)
	}

	tx, err := sqlDB.Begin()
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", entry.Name(), err)
	}

	if _, err := tx.Exec(string(migration)); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return fmt.Errorf("exec migration %s: %w (rollback failed: %v)", entry.Name(), err, rbErr)
		}
		return fmt.Errorf("exec migration %s: %w", entry.Name(), err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %s: %w", entry.Name(), err)
	}

	return nil
}

func getSchemaVersion(sqlDB *sql.DB) int {
	version := -1
	result := sqlDB.QueryRow("SELECT db_version FROM Migration LIMIT 1")
	if err := result.Scan(&version); err != nil {
		// An uninitialized database has no Migration table yet, so treat
		// lookup failure as version -1 to trigger initial migrations.
		return -1
	}
	return version
}

func configureSQLite(sqlDB *sql.DB) error {
	// Single connection eliminates SQLITE_BUSY write-lock contention on the
	// single-file SD-card database.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	pragmas := []string{
		// Flush every commit directly into endpoint.db and delete the rollback
		// journal immediately so no dirty -wal/-shm sidecar state lingers on SD.
		"PRAGMA journal_mode = DELETE;",
		// Full fsync barrier on every commit for power-loss durability.
		"PRAGMA synchronous = FULL;",
		// Keep temporary tables and sort buffers in RAM to avoid SD wear.
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, stmt := range pragmas {
		if _, err := sqlDB.Exec(stmt); err != nil {
			return fmt.Errorf("exec %q: %w", stmt, err)
		}
	}
	return nil
}

func checkIntegrity(sqlDB *sql.DB) error {
	rows, err := sqlDB.Query("PRAGMA integrity_check;")
	if err != nil {
		return fmt.Errorf("sqlite integrity_check: %w", err)
	}
	defer func() {
		// Read-only pragma result set; close error cannot affect scanned status.
		_ = rows.Close()
	}()

	var issues []string
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return fmt.Errorf("scan sqlite integrity_check: %w", err)
		}
		if !strings.EqualFold(result, "ok") {
			issues = append(issues, result)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate sqlite integrity_check: %w", err)
	}
	if len(issues) > 0 {
		return fmt.Errorf("sqlite integrity_check failed: %s", strings.Join(issues, "; "))
	}
	return nil
}

func ensureDBFilePermissions(dbfile string) error {
	if dbfile == "" || dbfile == ":memory:" || strings.HasPrefix(dbfile, "file:") {
		return nil
	}
	dir := filepath.Dir(dbfile)
	if dir != "" && dir != "." {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
				return fmt.Errorf("create database directory %q: %w", dir, mkErr)
			}
			if chErr := os.Chmod(dir, 0o700); chErr != nil {
				return fmt.Errorf("chmod database directory %q: %w", dir, chErr)
			}
		}
	}
	f, err := os.OpenFile(dbfile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open database file %q: %w", dbfile, err)
	}
	if closeErr := f.Close(); closeErr != nil {
		return fmt.Errorf("close database file %q: %w", dbfile, closeErr)
	}
	if err := os.Chmod(dbfile, 0o600); err != nil {
		return fmt.Errorf("chmod database file %q: %w", dbfile, err)
	}
	return nil
}

// New opens the SQLite database at dbfile, configures crash-safe pragmas,
// verifies database integrity, applies any pending migrations in order, and
// returns the ready Database handle.
func New(dbfile string) (*Database, error) {
	log.Print("Opening sqlite db ", dbfile)
	if err := ensureDBFilePermissions(dbfile); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("sqlite", dbfile)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbfile, err)
	}

	if err := configureSQLite(sqlDB); err != nil {
		_ = sqlDB.Close() // Best-effort cleanup on initialization error.
		return nil, fmt.Errorf("configure sqlite %q: %w", dbfile, err)
	}
	if err := checkIntegrity(sqlDB); err != nil {
		_ = sqlDB.Close() // Best-effort cleanup on initialization error.
		return nil, fmt.Errorf("verify sqlite %q: %w", dbfile, err)
	}

	initialVersion := getSchemaVersion(sqlDB)
	database := &Database{
		SchemaVersion: initialVersion,
		db:            sqlDB,
	}

	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		_ = sqlDB.Close() // Best-effort cleanup on initialization error.
		return nil, fmt.Errorf("read migrations directory: %w", err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		migrationVersion, err := strconv.Atoi(strings.Split(entry.Name(), "_")[0])
		if err != nil {
			_ = sqlDB.Close() // Best-effort cleanup on initialization error.
			return nil, fmt.Errorf("parse migration version %q: %w", entry.Name(), err)
		}

		if migrationVersion > database.SchemaVersion {
			if err := applyMigration(entry, sqlDB); err != nil {
				_ = sqlDB.Close() // Best-effort cleanup on initialization error.
				return nil, err
			}
			newVersion := getSchemaVersion(sqlDB)
			database.SchemaVersion = newVersion
		}
	}

	if initialVersion != database.SchemaVersion {
		log.Printf("Database migration complete. Schema upgraded from %d to %d", initialVersion, database.SchemaVersion)
	} else {
		log.Print("Database ready.")
	}

	return database, nil
}

// Close closes the underlying SQLite database connection.
func (d *Database) Close() error {
	return d.db.Close()
}

// IntegrityCheck runs SQLite's PRAGMA integrity_check and returns an error if
// any corruption is detected.
func (d *Database) IntegrityCheck() error {
	return checkIntegrity(d.db)
}

// GetKeyString returns the string value stored for key, or "" if absent.
func (d *Database) GetKeyString(key string) string {
	val, _, err := d.GetKeyStringStrict(key)
	if err != nil {
		log.Printf("Failed to read string setting %q: %v", key, err)
	}
	return val
}

// GetKeyStringStrict returns the string value stored for key and found=true if
// present, ("", false, nil) if absent, or ("", false, err) on any SQLite read error.
func (d *Database) GetKeyStringStrict(key string) (string, bool, error) {
	var value string
	result := d.db.QueryRow(
		"SELECT val FROM Settings WHERE key=? LIMIT 1",
		key)
	if err := result.Scan(&value); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read string setting %q: %w", key, err)
	}
	return value, true, nil
}

// GetKeyInt returns the integer value stored for key, or 0 if absent.
func (d *Database) GetKeyInt(key string) int {
	var value int
	result := d.db.QueryRow(
		"SELECT val FROM Settings WHERE key=? LIMIT 1",
		key)
	if err := result.Scan(&value); err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("Failed to read int setting %q: %v", key, err)
	}
	return value
}

// GetKeyBool returns the boolean value stored for key, or false if absent.
func (d *Database) GetKeyBool(key string) bool {
	var value bool
	result := d.db.QueryRow(
		"SELECT val FROM Settings WHERE key=? LIMIT 1",
		key)
	if err := result.Scan(&value); err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("Failed to read bool setting %q: %v", key, err)
	}
	return value
}

// PutKey inserts or updates the setting stored under key.
func (d *Database) PutKey(key string, val any) error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}

	if _, err := tx.Exec(
		"INSERT INTO Settings (key, val) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET val = excluded.val",
		key, val,
	); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return fmt.Errorf("upsert setting %q: %w (rollback failed: %v)", key, err, rbErr)
		}
		return fmt.Errorf("upsert setting %q: %w", key, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit setting %q: %w", key, err)
	}
	return nil
}
