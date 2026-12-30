//go:build !linux && !darwin

package storage

import "errors"

// These targets keep the database probe but cannot enforce a disk reserve.
const DefaultReserveBytes = 0

func availableBytes(string) (uint64, error) {
	return 0, errors.New("free-space reserve unsupported on this platform")
}
