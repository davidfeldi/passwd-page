package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSecurityHeaders(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), contentSecurityPolicy(nil))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	expected := map[string]string{
		"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
			"img-src 'self' data:; connect-src 'self'; font-src 'self'; " +
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "camera=(), microphone=(), geolocation=()",
		"X-Dns-Prefetch-Control":    "off",
	}

	for header, want := range expected {
		got := rec.Header().Get(header)
		if got != want {
			t.Errorf("header %s = %q, want %q", header, got, want)
		}
	}
}

func TestRateLimit_UnderLimit(t *testing.T) {
	handler := newRateLimiter(30, time.Minute, nil).wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Send 5 GET requests — all should succeed.
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.168.1.1:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: got status %d, want %d", i, rec.Code, http.StatusOK)
		}
	}

	// Verify rate limit headers are present.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Header().Get("X-RateLimit-Limit") == "" {
		t.Error("missing X-RateLimit-Limit header")
	}
	if rec.Header().Get("X-RateLimit-Remaining") == "" {
		t.Error("missing X-RateLimit-Remaining header")
	}
	if rec.Header().Get("X-RateLimit-Reset") == "" {
		t.Error("missing X-RateLimit-Reset header")
	}
}

func TestRateLimit_ExceedsLimit(t *testing.T) {
	createLimit := 3
	handler := newRateLimiter(createLimit, time.Minute, nil).wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust the create limit with POST requests.
	for i := 0; i < createLimit; i++ {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.RemoteAddr = "10.0.0.1:9999"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: got status %d, want %d", i, rec.Code, http.StatusOK)
		}
	}

	// Next POST should be rate limited.
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.0.0.1:9999"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got status %d, want %d", rec.Code, http.StatusTooManyRequests)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "rate limit exceeded") {
		t.Errorf("response body = %q, want it to contain 'rate limit exceeded'", body)
	}

	if rec.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After header on 429 response")
	}

}

func TestClientIP(t *testing.T) {
	const peer = "127.0.0.1"
	const trusted = "127.0.0.1, 192.0.2.0/24"
	for _, tc := range []struct{ config, forwarded, want string }{
		{"", "203.0.113.1", peer},
		{"192.0.2.0/24", "203.0.113.1", peer},
		{trusted, "203.0.113.1, 192.0.2.1", "203.0.113.1"},
		{trusted, "198.51.100.8, 203.0.113.1, 192.0.2.1", "203.0.113.1"},
		{trusted, "203.0.113.1, malformed", peer},
		{trusted + ",bad", "203.0.113.1", peer},
		{trusted, "::ffff:203.0.113.1", "203.0.113.1"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = peer + ":1234"
		req.Header.Set("X-Forwarded-For", tc.forwarded)
		if got := parseTrustedProxies(tc.config).clientIP(req); got != tc.want {
			t.Errorf("clientIP(%+v) = %q", tc, got)
		}
	}
}

func TestMaxBodySize(t *testing.T) {
	maxBytes := int64(16)
	handler := MaxBodySize(maxBytes)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Request within limit.
	small := strings.NewReader("hello")
	req := httptest.NewRequest(http.MethodPost, "/", small)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("small body: got status %d, want %d", rec.Code, http.StatusOK)
	}

	// Request exceeding limit.
	large := strings.NewReader(strings.Repeat("x", int(maxBytes+100)))
	req = httptest.NewRequest(http.MethodPost, "/", large)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: got status %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestEmbeddedScriptPolicies(t *testing.T) {
	frontend := fstest.MapFS{
		"index.html": {Data: []byte("<script type=\"application/ld+json\">{}</script><script>\n home()\n</script>")},
		"share.html": {Data: []byte("<script>\r\n share()\r\n</script>")},
		"200.html":   {Data: []byte("<script>open()</script>")},
	}
	router := NewServer(newTestStore(t), WithFrontend(frontend)).httpServer.Handler
	for route, scripts := range map[string][]string{
		"/":                                   {"{}", "\n home()\n"},
		"/index.html":                         {"{}", "\n home()\n"},
		"/share":                              {"\n share()\n"},
		"/share.html":                         {"\n share()\n"},
		"/s/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"open()"},
		"/api/secrets/missing":                nil,
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		csp := rec.Header().Get("Content-Security-Policy")
		want := "script-src 'self'"
		for _, script := range scripts {
			digest := sha256.Sum256([]byte(script))
			want += " 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'"
		}
		if !strings.Contains(csp, want+";") {
			t.Errorf("wrong script policy for %s: %s", route, csp)
		}
	}
}
