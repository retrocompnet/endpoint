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

package db

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func openTestDB(t *testing.T) (*Database, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	d, err := New(dbPath)
	if err != nil {
		t.Fatalf("New(%q) unexpected error: %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("Close() unexpected error: %v", err)
		}
	})
	return d, dbPath
}

func TestNew_MigrationsAndSchemaVersion(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	d, err := New(dbPath)
	if err != nil {
		t.Fatalf("New(%q) unexpected error: %v", dbPath, err)
	}
	if got, want := d.SchemaVersion, 1; got != want {
		t.Errorf("New(%q).SchemaVersion = %d, want %d", dbPath, got, want)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}

	// Reopening an already-migrated database must be idempotent and preserve SchemaVersion.
	reopened, err := New(dbPath)
	if err != nil {
		t.Fatalf("New(%q) reopen unexpected error: %v", dbPath, err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened.Close() unexpected error: %v", err)
		}
	}()

	if got, want := reopened.SchemaVersion, 1; got != want {
		t.Errorf("reopened New(%q).SchemaVersion = %d, want %d", dbPath, got, want)
	}
}

func TestDatabase_PutKeyAndGetKey(t *testing.T) {
	t.Parallel()

	t.Run("missing_keys_return_zero_values", func(t *testing.T) {
		t.Parallel()
		d, _ := openTestDB(t)

		if got := d.GetKeyString("missing.str"); got != "" {
			t.Errorf("GetKeyString(%q) = %q, want %q", "missing.str", got, "")
		}
		if got := d.GetKeyInt("missing.int"); got != 0 {
			t.Errorf("GetKeyInt(%q) = %d, want %d", "missing.int", got, 0)
		}
		if got := d.GetKeyBool("missing.bool"); got != false {
			t.Errorf("GetKeyBool(%q) = %v, want %v", "missing.bool", got, false)
		}
	})

	t.Run("string_insert_and_overwrite", func(t *testing.T) {
		t.Parallel()
		d, _ := openTestDB(t)

		const key = "wg0.public_key"
		for _, want := range []string{"initial-key-abc", "rotated-key-xyz"} {
			if err := d.PutKey(key, want); err != nil {
				t.Fatalf("PutKey(%q, %q) unexpected error: %v", key, want, err)
			}
			if got := d.GetKeyString(key); got != want {
				t.Errorf("GetKeyString(%q) = %q, want %q", key, got, want)
			}
		}

		var count int
		if err := d.db.QueryRow("SELECT COUNT(*) FROM Settings WHERE key=?", key).Scan(&count); err != nil {
			t.Fatalf("count Settings rows for %q: %v", key, err)
		}
		if count != 1 {
			t.Errorf("Settings row count for %q = %d, want 1", key, count)
		}
	})

	t.Run("int_insert_and_overwrite", func(t *testing.T) {
		t.Parallel()
		d, _ := openTestDB(t)

		const key = "coord.last_epoch"
		for _, want := range []int{42, 99} {
			if err := d.PutKey(key, want); err != nil {
				t.Fatalf("PutKey(%q, %d) unexpected error: %v", key, want, err)
			}
			if got := d.GetKeyInt(key); got != want {
				t.Errorf("GetKeyInt(%q) = %d, want %d", key, got, want)
			}
		}
	})

	t.Run("bool_insert_and_overwrite", func(t *testing.T) {
		t.Parallel()
		d, _ := openTestDB(t)

		const key = "first_run"
		for _, want := range []bool{true, false, true} {
			if err := d.PutKey(key, want); err != nil {
				t.Fatalf("PutKey(%q, %v) unexpected error: %v", key, want, err)
			}
			if got := d.GetKeyBool(key); got != want {
				t.Errorf("GetKeyBool(%q) = %v, want %v", key, got, want)
			}
		}
	})

	t.Run("put_key_returns_error_when_closed", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "closed.db")
		d, err := New(dbPath)
		if err != nil {
			t.Fatalf("New(%q) unexpected error: %v", dbPath, err)
		}
		if err := d.Close(); err != nil {
			t.Fatalf("Close() unexpected error: %v", err)
		}
		if err := d.PutKey("k", "v"); err == nil {
			t.Errorf("PutKey on closed DB = nil, want non-nil error")
		}
	})

	t.Run("get_key_string_strict", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "strict.db")
		d, err := New(dbPath)
		if err != nil {
			t.Fatalf("New(%q) unexpected error: %v", dbPath, err)
		}

		// Absent key returns ("", false, nil).
		val, found, err := d.GetKeyStringStrict("missing.key")
		if err != nil || found || val != "" {
			t.Fatalf("GetKeyStringStrict(missing) = (%q, %v, %v), want (\"\", false, nil)", val, found, err)
		}

		// Present key returns (val, true, nil).
		if err := d.PutKey("present.key", "stored-value"); err != nil {
			t.Fatalf("PutKey(present.key) error: %v", err)
		}
		val, found, err = d.GetKeyStringStrict("present.key")
		if err != nil || !found || val != "stored-value" {
			t.Fatalf("GetKeyStringStrict(present) = (%q, %v, %v), want (\"stored-value\", true, nil)", val, found, err)
		}

		// Empty stored string distinguishes found=true from sql.ErrNoRows.
		if err := d.PutKey("empty.key", ""); err != nil {
			t.Fatalf("PutKey(empty.key) error: %v", err)
		}
		val, found, err = d.GetKeyStringStrict("empty.key")
		if err != nil || !found || val != "" {
			t.Fatalf("GetKeyStringStrict(empty) = (%q, %v, %v), want (\"\", true, nil)", val, found, err)
		}

		// Closed DB surfaces a real SQLite read error instead of swallowing it.
		if err := d.Close(); err != nil {
			t.Fatalf("Close() unexpected error: %v", err)
		}
		val, found, err = d.GetKeyStringStrict("present.key")
		if err == nil || found || val != "" {
			t.Fatalf("GetKeyStringStrict(closed DB) = (%q, %v, %v), want (\"\", false, non-nil error)", val, found, err)
		}
	})
}

func TestDatabaseCrashSafetyPragmasAndIntegrity(t *testing.T) {
	t.Parallel()

	d, dbPath := openTestDB(t)

	var journalMode string
	if err := d.db.QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode error: %v", err)
	}
	if !strings.EqualFold(journalMode, "delete") {
		t.Errorf("PRAGMA journal_mode = %q, want %q", journalMode, "delete")
	}

	var synchronous int
	if err := d.db.QueryRow("PRAGMA synchronous;").Scan(&synchronous); err != nil {
		t.Fatalf("PRAGMA synchronous error: %v", err)
	}
	if synchronous != 2 {
		t.Errorf("PRAGMA synchronous = %d, want 2 (FULL)", synchronous)
	}

	var tempStore int
	if err := d.db.QueryRow("PRAGMA temp_store;").Scan(&tempStore); err != nil {
		t.Fatalf("PRAGMA temp_store error: %v", err)
	}
	if tempStore != 2 {
		t.Errorf("PRAGMA temp_store = %d, want 2 (MEMORY)", tempStore)
	}

	var busyTimeout int
	if err := d.db.QueryRow("PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout error: %v", err)
	}
	if busyTimeout != 5000 {
		t.Errorf("PRAGMA busy_timeout = %d, want 5000", busyTimeout)
	}

	var foreignKeys int
	if err := d.db.QueryRow("PRAGMA foreign_keys;").Scan(&foreignKeys); err != nil {
		t.Fatalf("PRAGMA foreign_keys error: %v", err)
	}
	if foreignKeys != 1 {
		t.Errorf("PRAGMA foreign_keys = %d, want 1", foreignKeys)
	}

	if err := d.IntegrityCheck(); err != nil {
		t.Fatalf("IntegrityCheck() on healthy DB = %v, want nil", err)
	}

	// Opening a corrupted database file must fail startup integrity verification.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error: %v", dbPath, err)
	}
	if len(raw) < 100 {
		t.Fatalf("unexpectedly small SQLite file: %d bytes", len(raw))
	}
	for i := range 64 {
		raw[i] ^= 0xAA
	}
	if err := os.WriteFile(corruptPath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error: %v", corruptPath, err)
	}
	if corruptDB, openErr := New(corruptPath); openErr == nil {
		_ = corruptDB.Close()
		t.Fatalf("New(corrupt DB) = nil error, want integrity failure")
	}
}

func TestDatabaseConcurrentWritersNoSQLiteBusy(t *testing.T) {
	t.Parallel()

	d, _ := openTestDB(t)

	const (
		goroutines = 8
		writesEach = 50
	)
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*writesEach)

	for g := range goroutines {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range writesEach {
				key := fmt.Sprintf("worker-%d-key-%d", worker, i)
				val := fmt.Sprintf("val-%d-%d", worker, i)
				if err := d.PutKey(key, val); err != nil {
					errCh <- fmt.Errorf("worker %d iter %d PutKey(%q): %w", worker, i, key, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent PutKey failed: %v", err)
	}

	for g := range goroutines {
		for i := range writesEach {
			key := fmt.Sprintf("worker-%d-key-%d", g, i)
			want := fmt.Sprintf("val-%d-%d", g, i)
			if got := d.GetKeyString(key); got != want {
				t.Fatalf("GetKeyString(%q) = %q, want %q", key, got, want)
			}
		}
	}

	if err := d.IntegrityCheck(); err != nil {
		t.Fatalf("IntegrityCheck() after concurrent writes = %v, want nil", err)
	}
}

func TestDatabaseInterruptedJournalRecovery(t *testing.T) {
	t.Parallel()

	d, dbPath := openTestDB(t)

	if err := d.PutKey("committed.k1", "stable-value-1"); err != nil {
		t.Fatalf("PutKey(committed.k1) error: %v", err)
	}
	if err := d.PutKey("committed.k2", "stable-value-2"); err != nil {
		t.Fatalf("PutKey(committed.k2) error: %v", err)
	}

	// Shrink the in-memory page cache so an uncommitted write transaction spills
	// dirty pages to endpoint.db while holding original pages in endpoint.db-journal.
	if _, err := d.db.Exec("PRAGMA cache_size = 1;"); err != nil {
		t.Fatalf("PRAGMA cache_size = 1 error: %v", err)
	}

	tx, err := d.db.Begin()
	if err != nil {
		t.Fatalf("Begin() error: %v", err)
	}
	if _, err := tx.Exec("UPDATE Settings SET val = ? WHERE key = ?", "dirty-uncommitted", "committed.k1"); err != nil {
		_ = tx.Rollback()
		t.Fatalf("UPDATE in uncommitted tx error: %v", err)
	}
	filler := strings.Repeat("X", 2048)
	for i := range 40 {
		if _, err := tx.Exec("INSERT INTO Settings (key, val) VALUES (?, ?)", fmt.Sprintf("uncommitted.%d", i), filler); err != nil {
			_ = tx.Rollback()
			t.Fatalf("INSERT %d in uncommitted tx error: %v", i, err)
		}
	}

	// Snapshot both endpoint.db and its active hot rollback journal before commit
	// to simulate an instantaneous power loss mid-transaction.
	journalPath := dbPath + "-journal"
	journalBytes, err := os.ReadFile(journalPath)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("ReadFile(%q) expected hot rollback journal before commit: %v", journalPath, err)
	}
	if len(journalBytes) == 0 {
		_ = tx.Rollback()
		t.Fatalf("hot rollback journal %q is unexpectedly empty", journalPath)
	}
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("ReadFile(%q) error: %v", dbPath, err)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback() error: %v", err)
	}

	crashDir := t.TempDir()
	crashDBPath := filepath.Join(crashDir, "endpoint.db")
	crashJournalPath := crashDBPath + "-journal"
	if err := os.WriteFile(crashDBPath, dbBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(crashDB) error: %v", err)
	}
	if err := os.WriteFile(crashJournalPath, journalBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(crashJournal) error: %v", err)
	}

	recovered, err := New(crashDBPath)
	if err != nil {
		t.Fatalf("New(crashDB) hot-journal recovery error: %v", err)
	}
	defer func() {
		if closeErr := recovered.Close(); closeErr != nil {
			t.Errorf("recovered.Close() error: %v", closeErr)
		}
	}()

	if err := recovered.IntegrityCheck(); err != nil {
		t.Fatalf("recovered.IntegrityCheck() = %v, want nil", err)
	}
	if got := recovered.GetKeyString("committed.k1"); got != "stable-value-1" {
		t.Errorf("recovered GetKeyString(committed.k1) = %q, want %q", got, "stable-value-1")
	}
	if got := recovered.GetKeyString("committed.k2"); got != "stable-value-2" {
		t.Errorf("recovered GetKeyString(committed.k2) = %q, want %q", got, "stable-value-2")
	}
	if got := recovered.GetKeyString("uncommitted.0"); got != "" {
		t.Errorf("recovered GetKeyString(uncommitted.0) = %q, want empty (rolled back)", got)
	}
	if _, statErr := os.Stat(crashJournalPath); !os.IsNotExist(statErr) {
		t.Errorf("expected hot rollback journal %q to be deleted after recovery, stat err = %v", crashJournalPath, statErr)
	}
}

func TestDatabaseFilePermissions(t *testing.T) {
	t.Parallel()

	parentDir := filepath.Join(t.TempDir(), "nested-data")
	dbPath := filepath.Join(parentDir, "endpoint.db")

	d, err := New(dbPath)
	if err != nil {
		t.Fatalf("New(%q) unexpected error: %v", dbPath, err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}

	dirInfo, err := os.Stat(parentDir)
	if err != nil {
		t.Fatalf("Stat(%q) error: %v", parentDir, err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Errorf("created parent dir mode = %04o, want 0700", got)
	}

	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("Stat(%q) error: %v", dbPath, err)
	}
	if got := fileInfo.Mode().Perm(); got != 0o600 {
		t.Errorf("endpoint.db mode = %04o, want 0600", got)
	}

	// Loosening permissions on an existing DB file must be tightened back to 0600 on New().
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatalf("Chmod(%q, 0644) error: %v", dbPath, err)
	}
	reopened, err := New(dbPath)
	if err != nil {
		t.Fatalf("New(%q) reopen error: %v", dbPath, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened.Close() error: %v", err)
	}
	fileInfo, err = os.Stat(dbPath)
	if err != nil {
		t.Fatalf("Stat(%q) after reopen error: %v", dbPath, err)
	}
	if got := fileInfo.Mode().Perm(); got != 0o600 {
		t.Errorf("endpoint.db mode after reopen = %04o, want 0600", got)
	}
}
