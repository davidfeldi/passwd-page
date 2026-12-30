package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

func createV3Fixture(t *testing.T, router http.Handler, burn bool) string {
	t.Helper()
	body := legacyBody
	if !burn {
		body = strings.Replace(body, "true", "false", 1)
	}
	w := request(router, "POST", "/api/v3/secrets", body)
	checkResponse(t, w, 201, "")
	var created protocol.CreateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || !regexp.MustCompile("^v3_[a-f0-9]{32}$").MatchString(created.ID) {
		t.Fatal("invalid v3 response")
	}
	return created.ID
}

func TestV3ExplicitConsume(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	id := createV3Fixture(t, router, true)
	path := "/api/v3/secrets/" + id + "/consume"
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/secrets/" + id},
		{"GET", "/api/secrets/" + strings.TrimPrefix(id, "v3_")},
		{"GET", path}, {"HEAD", path},
		{"POST", strings.Replace(path, "v3_", "v3p_", 1)},
		{"POST", strings.Replace(path, "v3_", "", 1)},
	} {
		checkResponse(t, request(router, tc.method, tc.path, ""), 404, "not_found")
	}
	checkResponse(t, request(router, "POST", path, "{}"), 400, "invalid_request")
	request(router, "GET", "/s/"+id, "")
	w := request(router, "POST", path, "")
	checkResponse(t, w, 200, "")
	if strings.Contains(w.Body.String(), `"type"`) || !strings.Contains(w.Body.String(), `"ciphertext":"Zml4dHVyZQ"`) {
		t.Fatal("expected opaque v3 response")
	}
	if w.Header().Get("X-RateLimit-Limit") != "60" {
		t.Fatal("consume did not use read budget")
	}
	checkResponse(t, request(router, "POST", path, ""), 404, "not_found")
}

func TestV3ValidationAndRollback(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	for _, body := range []string{
		strings.Replace(legacyBody, "}", `,"type":"api_key"}`, 1),
		strings.Replace(legacyBody, "Zml4dHVyZQ", "Zml4dHVyZQ==", 1),
	} {
		checkResponse(t, request(router, "POST", "/api/v3/secrets", body), 400, "invalid_request")
	}
	id := createV3Fixture(t, router, false)
	expired, err := store.Create(context.Background(), storage.CreateParams{Format: storage.V3, Ciphertext: []byte("empty"), ExpiresAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "true")
	router = NewServer(store).httpServer.Handler
	checkResponse(t, request(router, "POST", "/api/v3/secrets", legacyBody), 503, "writes_disabled")
	checkResponse(t, request(router, "POST", "/api/secrets", legacyBody), 201, "")
	checkResponse(t, request(router, "POST", "/api/v3/secrets/"+expired+"/consume", ""), 404, "not_found")
	for i := 0; i < 2; i++ {
		checkResponse(t, request(router, "POST", "/api/v3/secrets/"+id+"/consume", ""), 200, "")
	}
}

func TestV3ConcurrentConsume(t *testing.T) {
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	router := NewServer(newTestStore(t)).httpServer.Handler
	id := createV3Fixture(t, router, true)
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			results <- request(router, "POST", "/api/v3/secrets/"+id+"/consume", "")
		}()
	}
	close(start)
	one, two := <-results, <-results
	if two.Code == 200 {
		one, two = two, one
	}
	checkResponse(t, one, 200, "")
	checkResponse(t, two, 404, "not_found")
}
