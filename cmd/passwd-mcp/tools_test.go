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
	dir := privateDir(t)
	t.Setenv(receiptDir, "")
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
		if _, err := approvedOutput(ctx, "deliver_secret", name); err == nil {
			t.Fatal("unsafe destination accepted")
		}
	}
	t.Setenv("PASSWD_MCP_APPROVER", "/usr/bin/false")
	if _, err := approvedOutput(ctx, "deliver_secret", "file"); err == nil {
		t.Fatal("unapproved transfer")
	}
}

func TestCapabilities(t *testing.T) {
	t.Setenv(receiptDir, "")
	t.Setenv("PASSWD_MCP_READ_DIR", "")
	t.Setenv("PASSWD_MCP_PLAINTEXT", "")
	if len(tools()) != 1 || tools()[0].Name != "deliver_secret" {
		t.Fatal("unexpected default tools")
	}
	for _, name := range []string{"share_secret", "retrieve_secret", "share_file", "revoke_secret"} {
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

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReceiptDirectoryIsolation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	ctx := context.Background()
	dir := privateDir(t)
	files := privateDir(t)
	t.Setenv(receiptDir, dir)
	t.Setenv(readDir, files)
	t.Setenv(writeDir, "")
	t.Setenv("PASSWD_MCP_APPROVER", "/usr/bin/true")
	for _, name := range []string{"", " ", ".", "..", "trailing.", " ../foo", "/tmp/x", "..\\x", "foo:bar", "a\tb", "a\x00b"} {
		if _, err := approvedPath(ctx, "save_receipt", name); err == nil {
			t.Error("accepted unsafe filename")
		}
	}
	path := filepath.Join(dir, "receipt")
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(files, "other")); err != nil {
		t.Fatal(err)
	}
	if _, err := approvedInput(ctx, "other"); err == nil {
		t.Error("exported a hard link to receipt")
	}
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{dir, nested, alias} {
		t.Setenv(readDir, bad)
		if _, err := approvedPath(ctx, "revoke_secret", "receipt"); err == nil {
			t.Error("accepted overlapping roots")
		}
		if _, err := approvedInput(ctx, "receipt"); err == nil {
			t.Error("exported grant")
		}
	}
	t.Setenv(readDir, files)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := approvedPath(ctx, "save_receipt", "private.json"); err == nil {
		t.Error("accepted public receipt directory")
	}
}

func TestApproverOutsideAllDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX approval helper")
	}
	t.Setenv(receiptDir, privateDir(t))
	t.Setenv(readDir, privateDir(t))
	t.Setenv(writeDir, privateDir(t))
	for _, tc := range []struct{ dir, op string }{
		{readDir, "save_receipt"},
		{writeDir, "revoke_secret"},
		{receiptDir, "share_file"},
	} {
		helper := filepath.Join(os.Getenv(tc.dir), "approve")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PASSWD_MCP_APPROVER", helper)
		if _, err := approvedPath(context.Background(), tc.op, "sample"); !errors.Is(err, errDenied) {
			t.Errorf("%s accepted approval from %s", tc.op, tc.dir)
		}
	}
}
