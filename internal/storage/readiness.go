package storage

import (
	"context"
	"errors"
)

func (s *SQLiteStore) Ready(ctx context.Context, minFreeBytes uint64) error {
	if minFreeBytes > 0 {
		free, err := availableBytes(s.path)
		if err != nil {
			return err
		}
		if free < minFreeBytes {
			return errors.New("storage below free-space reserve")
		}
	}
	// This starts a write transaction without changing any rows. A SELECT
	// or Ping alone can succeed on a read-only connection.
	_, err := s.db.ExecContext(ctx, `UPDATE secrets SET views = views WHERE 0`)
	return err
}
