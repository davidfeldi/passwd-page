package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

func TestRestrictedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX test approval helper")
	}
	dir := t.TempDir()
	t.Setenv("PASSWD_MCP_READ_DIR", dir)
	t.Setenv("PASSWD_MCP_WRITE_DIR", dir)
	t.Setenv("PASSWD_MCP_APPROVER", "/usr/bin/true")
	ctx := context.Background()
	path := filepath.Join(dir, "input")
	if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := approvedInput(ctx, "link"); err == nil {
		t.Fatal("symlink accepted")
	}
	for _, size := range []int{0, protocol.MaxFileBytes, protocol.MaxFileBytes + 1} {
		if err := os.WriteFile(path, make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
		b, err := approvedInput(ctx, "input")
		if size > protocol.MaxFileBytes {
			if !errors.Is(err, sharing.ErrTooLarge) {
				t.Fatal("oversize accepted")
			}
		} else if err != nil || len(b) != size {
			t.Fatal("size mismatch", err)
		}
	}
	for _, name := range []string{"input", "link", "../bad", "/outside", "foo/bar", "."} {
		if _, err := approvedOutput(ctx, name); err == nil {
			t.Fatal("unsafe destination accepted")
		}
	}
	t.Setenv("PASSWD_MCP_APPROVER", "/usr/bin/false")
	if _, err := approvedOutput(ctx, "file"); err == nil {
		t.Fatal("unapproved transfer")
	}
}

func TestCapabilities(t *testing.T) {
	t.Setenv("PASSWD_MCP_READ_DIR", "")
	t.Setenv("PASSWD_MCP_PLAINTEXT", "")
	if len(tools()) != 1 || tools()[0].Name != "deliver_secret" {
		t.Fatal("unexpected default tools")
	}
	for _, name := range []string{"share_secret", "retrieve_secret", "share_file"} {
		if handleToolCall(json.RawMessage(`{"name":"`+name+`"}`)).Error == nil {
			t.Fatal("disabled operation reachable")
		}
	}
	t.Setenv("PASSWD_MCP_PLAINTEXT", "true")
	if len(tools()) != 3 {
		t.Fatal("opt in failed")
	}
}

func TestLegacyTextToolRefusesBeforeRetrieval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/secrets" {
			t.Error("spent a read or switched format")
		}
		w.WriteHeader(503)
		io.WriteString(w, `{"error":{"code":"writes_disabled","message":"private marker"}}`)
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL)
	t.Setenv("PASSWD_MCP_PLAINTEXT", "true")
	link := srv.URL + "/s/0123456789abcdef0123456789abcdef#" + strings.Repeat("A", 43)
	denied := retrieve(arguments{URL: link}, false).Result.(toolResult)
	if !denied.IsError || !strings.Contains(denied.Content[0].Text, "deliver_secret") {
		t.Error("legacy link should require delivery")
	}
	paused := share(arguments{Secret: "test"}, false).Result.(toolResult)
	if !paused.IsError || !strings.Contains(paused.Content[0].Text, "paused") || strings.Contains(paused.Content[0].Text, "private marker") {
		t.Error("expected sanitized pause error")
	}
}
