package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/davidfeldi/passwd-page/internal/storage"
)

type capacityStore struct {
	storage.Store
	full bool
}

func (s *capacityStore) Ready(ctx context.Context, reserve uint64) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("missing probe timeout")
	}
	if s.full && reserve > 0 {
		return errors.New("capacity exhausted")
	}
	return s.Store.Ready(ctx, 0)
}

func TestStoragePressure(t *testing.T) {
	t.Setenv("PASSWD_MIN_FREE_BYTES", "1024")
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	store := &capacityStore{Store: newTestStore(t)}
	router := NewServer(store).httpServer.Handler
	checkResponse(t, request(router, "GET", "/ready", ""), 200, "")
	id := createV3Fixture(t, router, true)
	store.full = true
	checkResponse(t, request(router, "GET", "/ready", ""), 503, "storage_unavailable")
	for _, path := range []string{"/api/v3/secrets", "/api/secrets"} {
		checkResponse(t, request(router, "POST", path, legacyBody), 503, "storage_unavailable")
	}
	if w := request(router, "GET", "/health", ""); w.Code != 200 {
		t.Fatal("liveness affected by pressure")
	}
	stats, err := store.Stats(context.Background())
	if err != nil || stats.TotalCreated != 1 {
		t.Fatal("write admitted under pressure", err)
	}
	checkResponse(t, request(router, "POST", "/api/v3/secrets/"+id+"/consume", ""), 200, "")
	store.full = false
	checkResponse(t, request(router, "GET", "/ready", ""), 200, "")
	createV3Fixture(t, router, true)
}

func TestSharedUploadBudget(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	t.Setenv("PASSWD_UPLOAD_BYTES_PER_MINUTE", strconv.Itoa(len(legacyBody)))
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	id := createV3Fixture(t, router, true)
	checkResponse(t, request(router, "POST", "/api/secrets", legacyBody), 429, "rate_limited")
	req := httptest.NewRequest("POST", "/api/secrets", strings.NewReader(legacyBody))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	checkResponse(t, w, 429, "rate_limited")
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("missing retry delay")
	}
	checkResponse(t, request(router, "POST", "/api/v3/secrets/"+id+"/consume", ""), 200, "")
	b := uploadBudget{limit: 10, used: 10, reset: time.Now().Add(-time.Second)}
	if !b.charge(10) || b.charge(1) {
		t.Fatal("upload budget did not reset correctly")
	}
	t.Setenv("PASSWD_UPLOAD_BYTES_PER_MINUTE", "0")
	router = NewServer(store).httpServer.Handler
	for i := 0; i < 2; i++ {
		checkResponse(t, request(router, "POST", "/api/secrets", legacyBody), 201, "")
	}
}
