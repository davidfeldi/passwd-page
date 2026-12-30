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
