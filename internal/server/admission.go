package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

func configuredBytes(name string, fallback uint64) uint64 {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		slog.Warn("invalid byte limit, using default", "setting", name, "default", fallback)
		return fallback
	}
	return n
}

func canWrite(w http.ResponseWriter, r *http.Request, store storage.Store, reserve uint64) bool {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if err := store.Ready(ctx, reserve); err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable")
		return false
	}
	return true
}

func readyCheck(store storage.Store) http.Handler {
	reserve := configuredBytes("PASSWD_MIN_FREE_BYTES", storage.DefaultReserveBytes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if canWrite(w, r, store, reserve) {
			writeJSON(w, http.StatusOK, healthResponse{OK: true})
		}
	})
}

// Share a fixed one-minute budget across both creation routes. This adds
// constant memory regardless of the number of source addresses.
type uploadBudget struct {
	mu          sync.Mutex
	limit, used uint64
	reset       time.Time
}

func (b *uploadBudget) charge(size uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if !now.Before(b.reset) {
		b.reset = now.Add(time.Minute)
		b.used = 0
	}
	if size > b.limit-b.used {
		return false
	}
	b.used += size
	return true
}

var errUploadLimit = errors.New("upload budget exhausted")

type meteredBody struct {
	io.ReadCloser
	budget *uploadBudget
}

func (m *meteredBody) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	if n > 0 && !m.budget.charge(uint64(n)) {
		return 0, errUploadLimit
	}
	return n, err
}

func uploadThrottled(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusTooManyRequests, "rate_limited", "Upload budget exhausted")
}

func newCreateAdmission(store storage.Store) func(http.Handler) http.Handler {
	reserve := configuredBytes("PASSWD_MIN_FREE_BYTES", storage.DefaultReserveBytes)
	budget := &uploadBudget{limit: configuredBytes("PASSWD_UPLOAD_BYTES_PER_MINUTE", 64<<20)}
	return func(next http.Handler) http.Handler {
		bounded := MaxBodySize(protocol.MaxRequestBytes)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > protocol.MaxRequestBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body too large")
				return
			}
			if budget.limit > 0 {
				if r.ContentLength < 0 {
					r.Body = &meteredBody{r.Body, budget}
				} else if !budget.charge(uint64(r.ContentLength)) {
					uploadThrottled(w)
					return
				}
			}
			if canWrite(w, r, store, reserve) {
				bounded.ServeHTTP(w, r)
			}
		})
	}
}
