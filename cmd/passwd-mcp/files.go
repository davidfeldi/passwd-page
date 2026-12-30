package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/davidfeldi/passwd-page/internal/localfile"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

var (
	errDenied = errors.New("file operation denied, check the configured directory and host approval")
	errFile   = errors.New("file unavailable or unsafe")
)

const (
	readDir    = "PASSWD_MCP_READ_DIR"
	writeDir   = "PASSWD_MCP_WRITE_DIR"
	receiptDir = "PASSWD_MCP_RECEIPT_DIR"
)

func directory(key string) (string, os.FileInfo, error) {
	root := os.Getenv(key)
	if !filepath.IsAbs(root) {
		return "", nil, errDenied
	}
	// Allow platform aliases in ancestors (e.g. /tmp), but require an actual
	// private directory at the configured leaf.
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0700) {
		return "", nil, errDenied
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", nil, errDenied
	}
	return root, info, nil
}

func contains(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(rel)
}

// Check isolation in both directions, so share_file cannot export a grant
// even when an operator has configured overlapping directories.
func separateReceipts() bool {
	if os.Getenv(receiptDir) == "" {
		return true
	}
	root, info, err := directory(receiptDir)
	if err != nil {
		return false
	}
	for _, key := range []string{readDir, writeDir} {
		if os.Getenv(key) == "" {
			continue
		}
		other, otherInfo, err := directory(key)
		if err != nil || os.SameFile(info, otherInfo) || contains(root, other) || contains(other, root) {
			return false
		}
	}
	return true
}

// The operator chooses the directory and helper outside the agent's tool
// arguments. The helper receives only the operation and canonical local path.
func approvedPath(ctx context.Context, op, name string) (string, error) {
	var key string
	switch op {
	case "share_file":
		key = readDir
	case "deliver_secret":
		key = writeDir
	case "save_receipt", "revoke_secret":
		key = receiptDir
	default:
		return "", errDenied
	}
	helper := os.Getenv("PASSWD_MCP_APPROVER")
	if !filepath.IsAbs(helper) || !filepath.IsLocal(name) || strings.TrimSpace(name) != name ||
		strings.HasSuffix(name, ".") || strings.ContainsAny(name, "/\\:") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", errDenied
	}
	root, info, err := directory(key)
	if err != nil || !separateReceipts() {
		return "", errDenied
	}
	helper, err = filepath.EvalSymlinks(helper)
	if err != nil || contains(root, helper) {
		return "", errDenied
	}
	path := filepath.Join(root, name)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if exec.CommandContext(ctx, helper, op, path).Run() != nil {
		return "", errDenied
	}
	current, opened, err := directory(key)
	if err != nil || current != root || !os.SameFile(info, opened) || !separateReceipts() {
		return "", errDenied
	}
	return path, nil
}

func approvedInput(ctx context.Context, name string) ([]byte, error) {
	path, err := approvedPath(ctx, "share_file", name)
	if err != nil {
		return nil, err
	}
	f, err := localfile.OpenRegular(path)
	if err != nil {
		return nil, errFile
	}
	defer f.Close()
	return sharing.ReadBounded(f)
}

func approvedOutput(ctx context.Context, op, name string) (*localfile.Destination, error) {
	path, err := approvedPath(ctx, op, name)
	if err != nil {
		return nil, err
	}
	out, err := localfile.Reserve(path)
	if err != nil {
		return nil, errFile
	}
	return out, nil
}
