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
	"path/filepath"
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
}
