package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

const legacyBody = `{"ciphertext":"Zml4dHVyZQ","expiresIn":"5m","burnAfterRead":true}`

func request(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func checkResponse(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" ||
		len(w.Header().Get("X-Request-ID")) != 32 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected private JSON status %d, got %d headers %v", status, w.Code, w.Header())
	}
	if code != "" {
		var resp errorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Error.Code != code || resp.Error.Message == "" {
			t.Fatalf("expected error %s, got %s", code, w.Body.String())
		}
	}
}

func TestRouterPrivateShare(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	router := NewServer(newTestStore(t)).httpServer.Handler
	w := request(router, "POST", "/api/secrets", legacyBody)
	checkResponse(t, w, 201, "")
	var created protocol.CreateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	path := "/api/secrets/" + created.ID
	checkResponse(t, request(router, "HEAD", path, ""), 405, "method_not_allowed")
	checkResponse(t, request(router, "GET", "/api/secrets/"+strings.ToUpper(created.ID), ""), 200, "")
	checkResponse(t, request(router, "GET", path, ""), 404, "not_found")
	checkResponse(t, request(router, "GET", "/api/unknown?token=privatequery", ""), 404, "not_found")
	request(router, "GET", "/s/"+created.ID, "")
	for _, forbidden := range []string{created.ID, strings.ToUpper(created.ID), "privatequery", "192.0.2.1", "Zml4dHVyZQ"} {
		if strings.Contains(logs.String(), forbidden) {
			t.Error("sensitive request data logged")
		}
	}
	if !strings.Contains(logs.String(), "/api/secrets/{id}") || !strings.Contains(logs.String(), w.Header().Get("X-Request-ID")) {
		t.Error("missing route template or request ID")
	}
}

func TestRouterCreateValidation(t *testing.T) {
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	const path = "/api/secrets"
	req := httptest.NewRequest("POST", path, strings.NewReader(legacyBody))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	checkResponse(t, w, 415, "unsupported_media_type")
	for _, invalid := range []string{"", legacyBody + "{}", legacyBody + " garbage"} {
		checkResponse(t, request(router, "POST", path, invalid), 400, "invalid_request")
	}
	checkResponse(t, request(router, "POST", path, legacyBody+strings.Repeat(" ", 2<<20)), 413, "body_too_large")
	stats, err := store.Stats(context.Background())
	if err != nil || stats.ActiveSecrets != 0 {
		t.Fatal("invalid share persisted", err)
	}
}

type unavailableStore struct{ storage.Store }

func (unavailableStore) Create(context.Context, storage.CreateParams) (string, error) {
	return "", errors.New("unavailable")
}

func TestPrivateStoreError(t *testing.T) {
	router := NewServer(unavailableStore{newTestStore(t)}).httpServer.Handler
	checkResponse(t, request(router, "POST", "/api/secrets", legacyBody), 500, "internal_error")
}

func TestRateBudgetsByOperation(t *testing.T) {
	t.Setenv("PASSWD_TRUSTED_PROXIES", "")
	router := NewServer(newTestStore(t)).httpServer.Handler
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest("POST", "/api/secrets", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113."+string(rune('1'+i%9)))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if i == 10 {
			checkResponse(t, w, 429, "rate_limited")
		} else {
			checkResponse(t, w, 415, "unsupported_media_type")
		}
	}
	w := request(router, "GET", "/api/secrets/"+strings.Repeat("f", 32), "")
	checkResponse(t, w, 404, "not_found")
	if w.Header().Get("X-RateLimit-Remaining") != "59" {
		t.Fatal("read budget was affected by creates")
	}
}

func TestPrivateMetrics(t *testing.T) {
	store := newTestStore(t)
	t.Setenv("METRICS_TOKEN", "")
	checkResponse(t, request(NewServer(store).httpServer.Handler, "GET", "/metrics", ""), 404, "not_found")
	t.Setenv("METRICS_TOKEN", "fixture")
	router := NewServer(store).httpServer.Handler
	checkResponse(t, request(router, "GET", "/metrics?token=fixture", ""), 401, "unauthorized")
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.Header.Set("Authorization", "Bearer fixture")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	checkResponse(t, w, 200, "")
}
