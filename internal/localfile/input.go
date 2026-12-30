package localfile

import (
	"errors"
	"os"
)

var errInput = errors.New("file unavailable or unsafe")

// OpenRegular rejects symlinks, hard links and special files and checks that the opened
// file is the one inspected before open.
func OpenRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errInput
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errInput
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !singleLink(f, opened) {
		f.Close()
		return nil, errInput
	}
	return f, nil
}
