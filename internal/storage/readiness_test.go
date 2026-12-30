package storage

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestReadyDetectsWriteFailures(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Ready(ctx, DefaultReserveBytes); err != nil {
		t.Fatal(err)
	}
	if err := s.Ready(ctx, ^uint64(0)); err == nil {
		t.Error("impossible reserve accepted")
	}
	s.db.SetMaxOpenConns(1)
	if _, err := s.db.Exec("PRAGMA query_only = ON"); err != nil {
		t.Fatal(err)
	}
	if err := s.Ready(ctx, 0); err == nil {
		t.Error("read-only database reported ready")
	}
}

func TestCounterFailureStillReturnsCommittedResult(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	s := newTestStore(t)
	if _, err := s.db.Exec("DROP TABLE counters"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := s.Create(ctx, CreateParams{Ciphertext: []byte("fixture-data"), BurnAfterRead: true, ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if value, err := s.Get(ctx, id); err != nil || value == nil {
		t.Fatal("counter failure disrupted retrieval", err)
	}
	if !strings.Contains(logs.String(), "counter update failed") || strings.Contains(logs.String(), id) || strings.Contains(logs.String(), "fixture-data") {
		t.Fatal("expected a counter failure without share data")
	}
}
