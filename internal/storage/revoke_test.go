package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestRevokeMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "existing.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	const oldID = "v3_0123456789abcdef0123456789abcdef"
	_, err = db.Exec(`
		CREATE TABLE secrets (
			id TEXT PRIMARY KEY, ciphertext BLOB NOT NULL, burn_after_read BOOLEAN NOT NULL,
			expires_at DATETIME NOT NULL, created_at DATETIME NOT NULL, views INTEGER NOT NULL DEFAULT 0, type TEXT
		);
		INSERT INTO secrets VALUES (?, ?, 0, ?, ?, 2, 'text')`,
		oldID, []byte("old"), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	digest := sha256.Sum256([]byte("fixture"))
	params := CreateParams{Ciphertext: []byte("new"), ExpiresAt: time.Now().Add(time.Hour), RevokeDigest: &digest}
	legacy, err := store.Create(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{oldID, legacy} {
		var missing bool
		if err := store.db.QueryRow("SELECT revoke_digest IS NULL FROM secrets WHERE id = ?", id).Scan(&missing); err != nil || !missing {
			t.Fatal("legacy or pre-migration row has a grant", err)
		}
		if ok, err := store.Revoke(ctx, id, digest); err != nil || ok {
			t.Fatal("revoked a row without a grant", err)
		}
	}
	sec, err := store.Get(ctx, oldID)
	if err != nil || sec == nil || string(sec.Ciphertext) != "old" || sec.Views != 3 {
		t.Fatal("migration damaged the previous record", err)
	}
	params.Format = V3
	id, err := store.Create(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err := store.db.QueryRow("SELECT revoke_digest FROM secrets WHERE id = ?", id).Scan(&stored); err != nil || !bytes.Equal(stored, digest[:]) {
		t.Fatal("missing digest", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if ok, err := reopened.Revoke(ctx, id, digest); err != nil || !ok {
		t.Fatal("reopening lost the grant", err)
	}
}
