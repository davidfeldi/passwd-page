// Package localfile manages private, exclusive exports for both Go clients.
package localfile

import (
	"errors"
	"os"
)

var errFile = errors.New("cannot save private file")

// Destination is a reserved private file. Always defer Cleanup after Reserve.
type Destination struct {
	file  *os.File
	info  os.FileInfo
	saved bool
}

func Reserve(path string) (*Destination, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errFile
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errFile
	}
	return &Destination{file: f, info: info}, nil
}

func (d *Destination) Cleanup() {
	if d.saved {
		return
	}
	d.file.Close()
	path := d.file.Name()
	if current, err := os.Lstat(path); err == nil && os.SameFile(d.info, current) {
		os.Remove(path)
	}
}

func (d *Destination) Save(data []byte) error {
	// A reserved path can be replaced or linked while a network call is pending.
	current, err := os.Lstat(d.file.Name())
	if err != nil || !os.SameFile(d.info, current) || !singleLink(d.file, current) {
		return errFile
	}
	if _, err := d.file.Write(data); err != nil {
		return err
	}
	if err := d.file.Close(); err != nil {
		return err
	}
	current, err = os.Lstat(d.file.Name())
	if err != nil || !os.SameFile(d.info, current) {
		return errFile
	}
	d.saved = true
	return nil
}
