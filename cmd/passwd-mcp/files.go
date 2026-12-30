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

	"github.com/davidfeldi/passwd-page/internal/localfile"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

var (
	errDenied = errors.New("file operation denied, check the configured directory and host approval")
	errFile   = errors.New("file unavailable or unsafe")
)

// The operator chooses the directory and helper outside the agent's tool
// arguments. The helper receives only the operation and canonical local path.
func approvedPath(ctx context.Context, op, name string) (string, error) {
	root := os.Getenv("PASSWD_MCP_READ_DIR")
	if op == "deliver_secret" {
		root = os.Getenv("PASSWD_MCP_WRITE_DIR")
	}
	helper := os.Getenv("PASSWD_MCP_APPROVER")
	if !filepath.IsAbs(root) || !filepath.IsAbs(helper) || !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, "/\\:\x00\r\n") {
		return "", errDenied
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", errDenied
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) {
		return "", errDenied
	}
	path := filepath.Join(root, name)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if exec.CommandContext(ctx, helper, op, path).Run() != nil {
		return "", errDenied
	}
	return path, nil
}

func approvedInput(ctx context.Context, name string) ([]byte, error) {
	path, err := approvedPath(ctx, "share_file", name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errFile
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errFile
	}
	return sharing.ReadBounded(f)
}

func approvedOutput(ctx context.Context, name string) (*localfile.Destination, error) {
	path, err := approvedPath(ctx, "deliver_secret", name)
	if err != nil {
		return nil, err
	}
	out, err := localfile.Reserve(path)
	if err != nil {
		return nil, errFile
	}
	return out, nil
}
