package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

func createGrant(t *testing.T, router http.Handler, endpoint string, burn bool) protocol.CreateResponse {
	t.Helper()
	body := legacyBody
	if !burn {
		body = strings.Replace(body, "true", "false", 1)
	}
	w := request(router, "POST", endpoint, body)
	checkResponse(t, w, 201, "")
	var share protocol.CreateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &share); err != nil || !protocol.ValidRevokeToken(share.RevokeToken) {
		t.Fatal("missing or malformed grant")
	}
	return share
}

func revokeRequest(router http.Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func checkRevoked(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 204 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Get("X-Request-ID")) != 32 {
		t.Fatalf("expected a private, empty 204, got %d", w.Code)
	}
}

func TestRevokePrivacyAndWritePause(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	t.Setenv("PASSWD_PROTECTED_CREATION", "true")
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	t.Setenv("PASSWD_MIN_FREE_BYTES", "1")
	store := &capacityStore{Store: newTestStore(t)}
	router := NewServer(store).httpServer.Handler
	legacy := request(router, "POST", "/api/secrets", legacyBody)
	checkResponse(t, legacy, 201, "")
	if strings.Contains(legacy.Body.String(), "revokeToken") {
		t.Fatal("legacy creation disclosed a grant")
	}
	ordinary := createGrant(t, router, "/api/v3/secrets", false)
	protected := createGrant(t, router, "/api/v3p/secrets", false)
	if ordinary.RevokeToken == protected.RevokeToken {
		t.Fatal("shared grant across records")
	}
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "true")
	t.Setenv("PASSWD_PROTECTED_CREATION", "")
	router = NewServer(store).httpServer.Handler
	store.full = true
	checkResponse(t, request(router, "GET", "/ready", ""), 503, "storage_unavailable")
	for path, share := range map[string]protocol.CreateResponse{
		"/api/v3/secrets/":  ordinary,
		"/api/v3p/secrets/": protected,
	} {
		base := path + share.ID
		read := request(router, "POST", base+"/consume", "")
		checkResponse(t, read, 200, "")
		var fields map[string]any
		if err := json.Unmarshal(read.Body.Bytes(), &fields); err != nil || len(fields) != 2 ||
			fields["ciphertext"] != "Zml4dHVyZQ" || fields["burnAfterRead"] != false {
			t.Fatal("unexpected read data")
		}
		checkRevoked(t, revokeRequest(router, base+"/revoke", share.RevokeToken))
		checkResponse(t, revokeRequest(router, base+"/revoke", share.RevokeToken), 404, "not_found")
		checkResponse(t, request(router, "POST", base+"/consume", ""), 404, "not_found")
		if strings.Contains(logs.String(), share.ID) || strings.Contains(logs.String(), share.RevokeToken) {
			t.Fatal("logged a share ID or grant")
		}
	}
	if !strings.Contains(logs.String(), "{id}/revoke") {
		t.Fatal("missing revoke route template")
	}
}

func TestRevokeRejectsInvalidRequests(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	router := NewServer(newTestStore(t)).httpServer.Handler
	const endpoint = "/api/v3/secrets"
	checkResponse(t, request(router, "POST", endpoint, strings.Replace(legacyBody, "}", `,"revokeToken":"client"}`, 1)), 400, "invalid_request")
	share := createGrant(t, router, endpoint, true)
	other := createGrant(t, router, endpoint, true)
	path := endpoint + "/" + share.ID + "/revoke"
	auth := "Bearer " + share.RevokeToken
	wrong := revokeRequest(router, path, other.RevokeToken)
	checkResponse(t, wrong, 404, "not_found")
	for _, tc := range []struct {
		path, body string
		headers    []string
		chunked    bool
	}{
		{path, "", nil, false},
		{path, "", []string{auth, auth}, false},
		{path, "", []string{auth + "="}, false},
		{path, "", []string{share.RevokeToken}, false},
		{path, "{}", []string{auth}, false},
		{path, "", []string{auth}, true},
		{path + "?extra=value", "", []string{auth}, false},
		{strings.Replace(path, "v3/", "v3p/", 1), "", []string{auth}, false},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header["Authorization"] = tc.headers
		if tc.chunked {
			r.TransferEncoding = []string{"chunked"}
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		checkResponse(t, w, 404, "not_found")
		if w.Body.String() != wrong.Body.String() {
			t.Fatal("invalid grant errors differ")
		}
	}
	checkResponse(t, request(router, "GET", path, ""), 404, "not_found")
	checkRevoked(t, revokeRequest(router, path, share.RevokeToken))
	checkResponse(t, request(router, "POST", endpoint+"/"+other.ID+"/consume", ""), 200, "")
}

func TestRevokeExpiredOrSpent(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	const endpoint = "/api/v3/secrets"
	spent := createGrant(t, router, endpoint, true)
	checkResponse(t, request(router, "POST", endpoint+"/"+spent.ID+"/consume", ""), 200, "")
	w := revokeRequest(router, endpoint+"/"+spent.ID+"/revoke", spent.RevokeToken)
	checkResponse(t, w, 404, "not_found")
	ctx := context.Background()
	digest := sha256.Sum256([]byte(spent.RevokeToken))
	id, err := store.Create(ctx, storage.CreateParams{Format: storage.V3, RevokeDigest: &digest,
		Ciphertext: []byte("fixture"), ExpiresAt: time.Now().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	expired := revokeRequest(router, endpoint+"/"+id+"/revoke", spent.RevokeToken)
	checkResponse(t, expired, 404, "not_found")
	if expired.Body.String() != w.Body.String() {
		t.Fatal("expired and spent grants differ")
	}
	if n, err := store.Cleanup(ctx); err != nil || n != 1 {
		t.Fatal("expired grant deleted the record", err)
	}
}

func TestRevokeAndConsumeOneWinner(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	router := NewServer(newTestStore(t)).httpServer.Handler
	const endpoint = "/api/v3/secrets"
	share := createGrant(t, router, endpoint, true)
	base := endpoint + "/" + share.ID
	start := make(chan struct{})
	consume := make(chan *httptest.ResponseRecorder, 1)
	revoke := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-start
		consume <- request(router, "POST", base+"/consume", "")
	}()
	go func() {
		<-start
		revoke <- revokeRequest(router, base+"/revoke", share.RevokeToken)
	}()
	close(start)
	read, deleted := <-consume, <-revoke
	if read.Code == 200 {
		checkResponse(t, deleted, 404, "not_found")
	} else {
		checkRevoked(t, deleted)
		checkResponse(t, read, 404, "not_found")
	}
	checkResponse(t, request(router, "POST", base+"/consume", ""), 404, "not_found")
}

type revokeFailure struct{ storage.Store }

func (revokeFailure) Revoke(context.Context, string, [sha256.Size]byte) (bool, error) {
	return false, errors.New("private storage detail")
}

func TestRevokeBudgetAndStorageFailure(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	router := NewServer(revokeFailure{newTestStore(t)}).httpServer.Handler
	const endpoint = "/api/v3/secrets"
	share := createGrant(t, router, endpoint, true)
	base := endpoint + "/" + share.ID
	w := revokeRequest(router, base+"/revoke", share.RevokeToken)
	checkResponse(t, w, 500, "internal_error")
	if strings.Contains(w.Body.String(), "private storage detail") || strings.Contains(w.Body.String(), share.RevokeToken) {
		t.Fatal("disclosed internal details")
	}
	for i := 1; i < 10; i++ {
		checkResponse(t, request(router, "POST", base+"/revoke", ""), 404, "not_found")
	}
	checkResponse(t, request(router, "POST", "/api/v3p/secrets/"+share.ID+"/revoke", ""), 429, "rate_limited")
	checkResponse(t, request(router, "POST", base+"/consume", ""), 200, "")
	createGrant(t, router, endpoint, true)
}
