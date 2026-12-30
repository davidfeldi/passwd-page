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

// Compare directory identities so aliases on case-insensitive filesystems
// cannot hide an overlapping tree. Paths have already been resolved.
func outside(root os.FileInfo, path string) bool {
	for {
		info, err := os.Stat(path)
		if err != nil || os.SameFile(root, info) {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return true
		}
		path = parent
	}
}

// The helper must be outside every configured tree, including those used
// by other operations. Receipts must also be separate from input and output.
func approvalRoot(key, helper string) (string, os.FileInfo, error) {
	var active, receipts string
	var activeInfo, receiptInfo os.FileInfo
	for _, name := range []string{receiptDir, readDir, writeDir} {
		if os.Getenv(name) == "" {
			continue
		}
		root, info, err := directory(name)
		if err != nil || !outside(info, filepath.Dir(helper)) {
			return "", nil, errDenied
		}
		if name == receiptDir {
			receipts, receiptInfo = root, info
		} else if receiptInfo != nil && (!outside(receiptInfo, root) || !outside(info, receipts)) {
			return "", nil, errDenied
		}
		if name == key {
			active, activeInfo = root, info
		}
	}
	if activeInfo == nil {
		return "", nil, errDenied
	}
	return active, activeInfo, nil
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
	helper, err := filepath.EvalSymlinks(helper)
	if err != nil {
		return "", errDenied
	}
	root, info, err := approvalRoot(key, helper)
	if err != nil {
		return "", errDenied
	}
	path := filepath.Join(root, name)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if exec.CommandContext(ctx, helper, op, path).Run() != nil {
		return "", errDenied
	}
	current, opened, err := approvalRoot(key, helper)
	if err != nil || current != root || !os.SameFile(info, opened) {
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
