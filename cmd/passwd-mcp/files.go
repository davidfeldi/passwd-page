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

// Reserve a new private file before consuming a share. On error remove only
// the file we created, never a replacement at the same path.
type destination struct {
	file  *os.File
	info  os.FileInfo
	saved bool
}

func approvedOutput(ctx context.Context, name string) (*destination, error) {
	path, err := approvedPath(ctx, "deliver_secret", name)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errFile
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errFile
	}
	return &destination{file: f, info: info}, nil
}

func (d *destination) cleanup() {
	if d.saved {
		return
	}
	d.file.Close()
	path := d.file.Name()
	if current, err := os.Lstat(path); err == nil && os.SameFile(d.info, current) {
		os.Remove(path)
	}
}

func (d *destination) save(data []byte) error {
	if _, err := d.file.Write(data); err != nil {
		return err
	}
	if err := d.file.Close(); err != nil {
		return err
	}
	current, err := os.Lstat(d.file.Name())
	if err != nil || !os.SameFile(d.info, current) {
		return errFile
	}
	d.saved = true
	return nil
}
