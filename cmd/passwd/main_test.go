package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/server"
	"github.com/davidfeldi/passwd-page/internal/sharing"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

// Exercise command parsing, transport and the real SQLite handlers together.
func TestLegacyCommands(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewSQLiteStore(filepath.Join(dir, "shares.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/secrets", server.CreateSecret(store))
	mux.HandleFunc("GET /api/secrets/", server.GetSecret(store))
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL+"/")
	raw, err := os.ReadFile("../../testdata/sharing/legacy-go.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Type, Base64 string
		Reusable     bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		input, err := base64.StdEncoding.DecodeString(tc.Base64)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"create", "--legacy", "--type", tc.Type}
		if tc.Type == "file" {
			path := filepath.Join(dir, "sample")
			if err = os.WriteFile(path, input, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--file", path)
		}
		if tc.Reusable {
			args = append(args, "--no-burn")
		}
		out, err := invoke(t, input, args...)
		if err != nil || !strings.HasPrefix(string(out), srv.URL+"/s/") {
			t.Fatalf("create failed: %v", err)
		}
		got, err := invoke(t, out, "get", "-")
		if err != nil || !bytes.Equal(input, got) {
			t.Fatalf("round trip failed: %v", err)
		}
		_, err = invoke(t, out, "get")
		if tc.Reusable && err != nil || !tc.Reusable && !errors.Is(err, client.ErrNotFound) {
			t.Fatalf("wrong repeat read: %v", err)
		}
	}

	t.Setenv("PASSWD_SERVER", "https://unused.invalid")
	out, err := invoke(t, bytes.Repeat([]byte{0x61}, protocol.MaxFileBytes), "create", "--legacy", "--server", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	count := calls.Load()
	dest := filepath.Join(dir, "shares.db")
	if _, err := invoke(t, out, "get", "-o", dest); err == nil {
		t.Fatal("overwrote destination")
	}
	if _, err := invoke(t, append(out[:len(out):len(out)], 'x'), "get"); !errors.Is(err, sharing.ErrInvalidLink) {
		t.Fatal("bad link accepted")
	}
	if _, err := invoke(t, make([]byte, protocol.MaxFileBytes+1), "create", "--legacy", "--server", srv.URL); !errors.Is(err, sharing.ErrTooLarge) {
		t.Fatal(err)
	}
	if calls.Load() != count {
		t.Fatal("preflight made requests")
	}
	dest = filepath.Join(dir, "saved.bin")
	if _, err = invoke(t, out, "get", "--output", dest); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dest); err != nil || info.Size() != protocol.MaxFileBytes || info.Mode().Perm()&0077 != 0 {
		t.Fatal("bad destination")
	}
}

func invoke(t *testing.T, input []byte, args ...string) ([]byte, error) {
	t.Helper()
	in, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err = in.Write(input); err != nil {
		t.Fatal(err)
	}
	if _, err = in.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, out
	defer func() { os.Stdin, os.Stdout = oldIn, oldOut }()
	runErr := run(args)
	if _, err = out.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	return data, runErr
}

func TestStdinKindAndHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/secrets" {
			t.Error("unexpected endpoint")
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(protocol.CreateResponse{ID: "v3_0123456789abcdef0123456789abcdef", ExpiresAt: "2030-01-01T00:00:00Z"})
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL)
	for _, tc := range []struct {
		args []string
		data string
		kind string
	}{
		{[]string{"--type", "file"}, "hello", "text"},
		{[]string{"--type", "file", "hello"}, "", "text"},
		{[]string{"--binary", "--type", "text"}, "hello", "file"},
		{[]string{"--binary"}, "", "file"},
		{[]string{"--type", "text"}, "\xff", "file"},
	} {
		link, err := invoke(t, []byte(tc.data), append([]string{"create"}, tc.args...)...)
		if err != nil || !strings.Contains(string(link), "#v3."+tc.kind+".") {
			t.Errorf("expected %s, got %v", tc.kind, err)
		}
	}
	if _, err := invoke(t, nil, "create", "--binary", "hello"); err == nil {
		t.Error("accepted --binary with positional input")
	}
}

func TestLegacyRequiresByteSink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("spent a read") }))
	defer srv.Close()
	link := srv.URL + "/s/0123456789abcdef0123456789abcdef#" + strings.Repeat("A", 43)
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	old := os.Stdout
	os.Stdout = device
	defer func() { os.Stdout = old }()
	for _, args := range [][]string{{link}, {link, "--output", "-"}} {
		if err := runGet(args); err == nil || !strings.Contains(err.Error(), "legacy") {
			t.Fatal("accepted ambiguous output")
		}
	}
}

func TestReceiptCommands(t *testing.T) {
	const id = "v3_0123456789abcdef0123456789abcdef"
	token := strings.Repeat("A", 43)
	path := filepath.Join(t.TempDir(), "receipt.json")
	var calls atomic.Int32
	var old atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/api/v3/secrets":
			if info, err := os.Stat(path); err != nil || info.Size() != 0 || info.Mode().Perm() != 0600 {
				t.Error("receipt not reserved before create")
			}
			response := protocol.CreateResponse{ID: id, ExpiresAt: "2030-01-01T00:00:00Z"}
			if !old.Load() {
				response.RevokeToken = token
			}
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(response)
		case "/api/v3/secrets/" + id + "/revoke":
			if r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("missing authorization")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL)
	for _, args := range [][]string{{"create", "--legacy", "--receipt", path}, {"create", "--receipt", "-"}, {"revoke"}, {"revoke", "--receipt", path}} {
		if _, err := invoke(t, []byte("sample"), args...); err == nil {
			t.Error("bad command accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid commands sent requests")
	}
	link, err := invoke(t, []byte("sample"), "create", "--receipt", path)
	if err != nil || !strings.HasPrefix(string(link), srv.URL+"/s/"+id+"#v3.text.") || bytes.Contains(link, []byte(token)) || bytes.Count(link, []byte("\n")) != 1 {
		t.Fatal("expected only the link on stdout")
	}
	data, err := os.ReadFile(path)
	var receipt map[string]any
	if err != nil || json.Unmarshal(data, &receipt) != nil || len(receipt) != 4 || receipt["version"] != float64(1) || receipt["origin"] != srv.URL || receipt["id"] != id || receipt["token"] != token {
		t.Fatal("wrong receipt shape")
	}
	if _, err := invoke(t, []byte("sample"), "create", "--receipt", path); err == nil {
		t.Fatal("overwrote receipt")
	}
	t.Setenv("PASSWD_SERVER", "https://other.invalid")
	if _, err := invoke(t, nil, "revoke", "--receipt", path); !errors.Is(err, sharing.ErrInvalidReceipt) {
		t.Fatal("accepted wrong origin")
	}
	out, err := invoke(t, nil, "revoke", "--receipt", path, "--server", srv.URL)
	if err != nil || len(out) != 0 || calls.Load() != 2 {
		t.Fatal("revoke failed", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	old.Store(true)
	warnings, err := os.CreateTemp(t.TempDir(), "warnings")
	if err != nil {
		t.Fatal(err)
	}
	defer warnings.Close()
	prior := os.Stderr
	os.Stderr = warnings
	defer func() { os.Stderr = prior }()
	out, err = invoke(t, []byte("sample"), "create", "--server", srv.URL, "--receipt", path)
	if err != nil || !bytes.Contains(out, []byte("#v3.text.")) || calls.Load() != 3 {
		t.Fatal("old server link lost")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("left empty receipt")
	}
	msg, err := os.ReadFile(warnings.Name())
	if err != nil || !bytes.Contains(msg, []byte("warning")) || bytes.Contains(msg, []byte(token)) {
		t.Fatal("expected sanitized receipt warning")
	}
}
