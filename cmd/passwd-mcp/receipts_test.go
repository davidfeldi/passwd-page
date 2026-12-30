package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

func TestMCPReceipts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX approval helper")
	}
	const id = "v3_0123456789abcdef0123456789abcdef"
	token := strings.Repeat("A", 43)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch r.URL.Path {
		case "/api/v3/secrets":
			created := protocol.CreateResponse{ID: id, ExpiresAt: "2030-01-01T00:00:00Z"}
			w.WriteHeader(http.StatusCreated)
			switch n {
			case 1:
				created.RevokeToken = token
			case 4:
				json.NewEncoder(w).Encode(map[string]any{"id": id, "expiresAt": created.ExpiresAt, "revokeToken": []string{token}})
				return
			}
			json.NewEncoder(w).Encode(created)
		case "/api/v3/secrets/" + id + "/revoke":
			if r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("bad authorization")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("wrong request")
		}
	}))
	defer srv.Close()
	t.Setenv("PASSWD_SERVER", srv.URL)
	t.Setenv("PASSWD_MCP_PLAINTEXT", "true")
	dir, files := privateDir(t), privateDir(t)
	t.Setenv(readDir, files)
	t.Setenv(writeDir, files)
	t.Setenv(receiptDir, "")
	helper := filepath.Join(t.TempDir(), "approve")
	if err := os.WriteFile(helper, []byte(`#!/bin/sh
test "$1" = "$APPROVED_OPERATION" && test "$2" = "$APPROVED_PATH"
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWD_MCP_APPROVER", helper)
	path := filepath.Join(dir, "private.json")
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPROVED_PATH", filepath.Join(canonical, "private.json"))
	t.Setenv("APPROVED_OPERATION", "save_receipt")
	call := func(name string, args map[string]any, failed bool) map[string]any {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"name": name, "arguments": args})
		if err != nil {
			t.Fatal(err)
		}
		ans, ok := handleToolCall(raw).Result.(toolResult)
		if !ok || ans.IsError != failed || len(ans.Content) != 1 {
			t.Fatal("wrong tool result", name)
		}
		text := ans.Content[0].Text
		if strings.Contains(text, token) || strings.Contains(text, dir) || strings.Contains(text, "consumed") {
			t.Fatal("leaked grant, path or unrelated retrieval warning")
		}
		var result map[string]any
		if json.Unmarshal([]byte(text), &result) != nil {
			t.Fatal("bad response JSON")
		}
		return result
	}
	args := map[string]any{"secret": "sample", "receipt": "private.json"}
	call("share_secret", args, true)
	t.Setenv(receiptDir, dir)
	for _, tool := range tools() {
		_, has := tool.InputSchema.Properties["receipt"]
		if has != (tool.Name == "share_secret" || tool.Name == "share_file" || tool.Name == "revoke_secret") {
			t.Error("wrong receipt schema")
		}
	}
	t.Setenv("APPROVED_OPERATION", "revoke_secret")
	call("share_secret", args, true)
	if calls.Load() != 0 {
		t.Fatal("approval bypassed")
	}
	t.Setenv("APPROVED_OPERATION", "save_receipt")
	reply := call("share_secret", args, false)
	if len(reply) != 2 || reply["receipt_saved"] != true || reply["url"] == nil {
		t.Fatal("missing receipt confirmation")
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), token) {
		t.Fatal("missing local grant")
	}
	call("share_secret", args, true)
	cancel := map[string]any{"receipt": "private.json"}
	call("revoke_secret", cancel, true)
	t.Setenv("APPROVED_OPERATION", "revoke_secret")
	t.Setenv("PASSWD_SERVER", "https://other.invalid")
	call("revoke_secret", cancel, true)
	if calls.Load() != 1 {
		t.Fatal("preflight spent a request")
	}
	t.Setenv("PASSWD_SERVER", srv.URL)
	reply = call("revoke_secret", cancel, false)
	if len(reply) != 1 || reply["revoked"] != true || calls.Load() != 2 {
		t.Fatal("wrong confirmation")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPROVED_OPERATION", "save_receipt")
	for _, n := range []int32{3, 4} {
		reply = call("share_secret", args, false)
		if reply["receipt_saved"] != false || reply["warning"] == nil || reply["url"] == nil || calls.Load() != n {
			t.Fatal("missing or unusable grant should leave a recipient link and a warning")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("left a receipt placeholder")
		}
	}
}
