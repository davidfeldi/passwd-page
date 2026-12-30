package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davidfeldi/passwd-page/internal/server"
	"github.com/davidfeldi/passwd-page/internal/sharing"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

// Run the real MCP loop in a child with its own environment and streams.
// Do not forward the test runner's flags or write its PASS marker to stdout.
func TestMCPProcess(t *testing.T) {
	if os.Getenv("PASSWD_TEST_STDIO") != "1" {
		return
	}
	os.Args = os.Args[:1]
	main()
	os.Exit(0)
}

func TestRestrictedDeliveryStdio(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX approval helper and permissions")
	}
	store, err := storage.NewSQLiteStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/secrets", server.CreateSecret(store))
	mux.HandleFunc("GET /api/secrets/{id}", server.GetSecret(store))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	const marker = "private-content-marker"
	data := append([]byte(marker), 0, 255)
	created, err := sharing.Create(context.Background(), sharing.Payload{
		File: true, Name: "example.bin", Data: data,
	}, sharing.Options{Server: srv.URL, Version: "legacy"})
	if err != nil {
		t.Fatal(err)
	}
	calls.Store(0)

	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := privateDir(t)
	link := strings.TrimPrefix(created.URL, srv.URL+"/s/")
	id, key, _ := strings.Cut(link, "#")
	deliver := func(approver, url, name string, wantErr bool) string {
		t.Helper()
		input, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "deliver_secret", "arguments": map[string]string{"url": url, "path": name}},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "-test.run=^TestMCPProcess$")
		cmd.Env = []string{
			"PASSWD_TEST_STDIO=1", "PASSWD_SERVER=" + srv.URL,
			"PASSWD_MCP_WRITE_DIR=" + dir, "PASSWD_MCP_APPROVER=" + approver,
		}
		cmd.Stdin = bytes.NewReader(append(input, '\n'))
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{marker, dir, name, id, key, srv.URL} {
			if strings.Contains(stdout.String(), private) || strings.Contains(stderr.String(), private) {
				t.Fatal("private transfer data appeared in stdio")
			}
		}
		var out struct {
			JSONRPC string     `json:"jsonrpc"`
			ID      int        `json:"id"`
			Result  toolResult `json:"result"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil || out.ID != 1 || out.JSONRPC != "2.0" ||
			out.Result.IsError != wantErr || len(out.Result.Content) != 1 || out.Result.Content[0].Type != "text" {
			t.Fatal("expected one well-formed MCP result with the correct isError status")
		}
		return out.Result.Content[0].Text
	}

	const allow = "/usr/bin/true"
	for _, tc := range []struct{ approval, url, name string }{
		{"", created.URL, "missing-helper.bin"},
		{"/usr/bin/false", created.URL, "denied.bin"},
		{allow, "https://other.invalid/s/" + link, "wrong-origin.bin"},
		{allow, created.URL, "../outside.bin"},
	} {
		deliver(tc.approval, tc.url, tc.name, true)
	}
	if contents, err := os.ReadDir(dir); err != nil || len(contents) != 0 {
		t.Fatal("denied delivery left a file")
	}
	prior := filepath.Join(dir, "existing.bin")
	if err := os.WriteFile(prior, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	deliver(allow, created.URL, filepath.Base(prior), true)
	if b, err := os.ReadFile(prior); err != nil || string(b) != "keep" {
		t.Fatal("preexisting file changed")
	}
	if calls.Load() != 0 {
		t.Fatal("preflight spent a network request")
	}

	text := deliver(allow, created.URL, "saved.bin", false)
	var receipt map[string]any
	if json.Unmarshal([]byte(text), &receipt) != nil || len(receipt) != 2 || receipt["saved"] != true || receipt["bytes"] != float64(len(data)) {
		t.Fatal("expected a receipt with only saved and bytes")
	}
	saved := filepath.Join(dir, "saved.bin")
	if b, err := os.ReadFile(saved); err != nil || !bytes.Equal(b, data) || calls.Load() != 1 {
		t.Fatal("failed one-time binary delivery")
	}
	if info, err := os.Stat(saved); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("delivery file must be private")
	}

	text = deliver(allow, created.URL, "missing.bin", true)
	if !strings.Contains(text, "not found") || calls.Load() != 2 {
		t.Fatal("second delivery must report the consumed share")
	}
	if _, err := os.Lstat(filepath.Join(dir, "missing.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed delivery left a reserved file")
	}
}
