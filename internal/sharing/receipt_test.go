package sharing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/client"
)

func TestRevokeReceipt(t *testing.T) {
	const suffix = "0123456789abcdef0123456789abcdef"
	token := strings.Repeat("A", 43)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != 0 || r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("bad revoke request")
		}
		switch r.URL.Path {
		case "/api/v3/secrets/v3_" + suffix + "/revoke", "/api/v3p/secrets/v3p_" + suffix + "/revoke":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("wrong revoke path")
		}
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL+"/")
	base := fmt.Sprintf(`{"version":1,"origin":%q,"id":"v3_%s","token":%q}`, srv.URL, suffix, token)
	for i, invalid := range []string{
		"", base + base, base + "X", base + strings.Repeat(" ", 4097-len(base)), base[:len(base)-1],
		strings.Replace(base, srv.URL, "https://other.invalid", 1),
		strings.Replace(base, srv.URL, srv.URL+"/", 1),
		strings.Replace(base, "v3_", "", 1),
		strings.Replace(base, "v3_", "v4_", 1),
		strings.Replace(base, suffix, strings.ToUpper(suffix), 1),
		strings.Replace(base, token, token[:42]+"B", 1),
		strings.Replace(base, token, token+"=", 1),
		strings.Replace(base, token, "", 1),
		strings.Replace(base, `"version":1`, `"version":2`, 1),
		strings.Replace(base, `"version":1`, `"version":null`, 1),
		strings.Replace(base, `"version":1`, `"Version":1`, 1),
		strings.Replace(base, `"version":1,`, "", 1),
		strings.Replace(base, `{`, `{"version":1,`, 1),
		strings.Replace(base, `{`, `{"key":"extra",`, 1),
		strings.Replace(base, `{`, `{"\u0074oken":"other",`, 1),
	} {
		if err := Revoke(context.Background(), strings.NewReader(invalid), ""); !errors.Is(err, ErrInvalidReceipt) {
			t.Errorf("invalid receipt case %d", i)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid receipt reached server")
	}
	for _, valid := range []string{base + strings.Repeat(" ", 4096-len(base)), strings.Replace(base, "v3_", "v3p_", 1)} {
		if err := Revoke(context.Background(), strings.NewReader(valid), ""); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected request count")
	}
}

func TestRevokeResponse(t *testing.T) {
	const id = "v3_0123456789abcdef0123456789abcdef"
	token := strings.Repeat("A", 43)
	for _, tc := range []struct {
		status int
		want   error
	}{
		{200, client.ErrInvalidResponse},
		{307, client.ErrServerError},
		{400, client.ErrInvalidRequest},
		{404, client.ErrNotFound},
		{429, client.ErrRateLimited},
		{503, client.ErrServerError},
	} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(tc.status)
			fmt.Fprintf(w, `{"error":{"code":"invalid_request","message":%q}}`, token)
		}))
		body := fmt.Sprintf(`{"version":1,"origin":%q,"id":%q,"token":%q}`, srv.URL, id, token)
		err := Revoke(context.Background(), strings.NewReader(body), srv.URL)
		srv.Close()
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), token) || calls.Load() != 1 {
			t.Errorf("revoke handling failed for HTTP %d", tc.status)
		}
	}
}
