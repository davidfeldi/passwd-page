//go:build linux || darwin

package storage

import "syscall"

const DefaultReserveBytes = 16 << 20

func availableBytes(path string) (uint64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, err
	}
	return uint64(fs.Bavail) * uint64(fs.Bsize), nil
}
