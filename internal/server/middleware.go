// Package server provides HTTP middleware for passwd.page.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Protect the full router, including errors returned before a handler runs.
func securityHeaders(next http.Handler, policy func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy(r))
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-DNS-Prefetch-Control", "off")
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.URL.Path, "/s/") || r.URL.Path == "/metrics" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// Each operation has its own sliding window, shared across API versions.
type rateLimiter struct {
	mu        sync.Mutex
	windows   map[string][]time.Time
	limit     int
	window    time.Duration
	nextSweep time.Time
	proxies   trustedProxies
}

func newRateLimiter(limit int, window time.Duration, proxies trustedProxies) *rateLimiter {
	return &rateLimiter{
		windows: make(map[string][]time.Time), limit: limit, window: window,
		nextSweep: time.Now().Add(window), proxies: proxies,
	}
}

func (rl *rateLimiter) allow(ip string) (allowed bool, remaining int, resetAt time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rl.window)
	// Sweep on demand to avoid a background worker outliving its server.
	if !now.Before(rl.nextSweep) {
		for key, times := range rl.windows {
			if !times[len(times)-1].After(cutoff) {
				delete(rl.windows, key)
			}
		}
		rl.nextSweep = now.Add(rl.window)
	}
	times := rl.windows[ip]
	for len(times) > 0 && !times[0].After(cutoff) {
		times = times[1:]
	}
	if len(times) >= rl.limit {
		return false, 0, times[0].Add(rl.window)
	}
	times = append(times, now)
	rl.windows[ip] = times
	return true, rl.limit - len(times), times[0].Add(rl.window)
}

func (rl *rateLimiter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed, remaining, resetAt := rl.allow(rl.proxies.clientIP(r))
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rl.limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetAt.Unix(), 10))
		if !allowed {
			retryAfter := max(1, int(math.Ceil(time.Until(resetAt).Seconds())))
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeError(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBodySize bounds even chunked bodies. decodeJSON handles MaxBytesError.
func MaxBodySize(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

type responseRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (rr *responseRecorder) WriteHeader(code int) {
	rr.statusCode = code
	rr.ResponseWriter.WriteHeader(code)
}

// Only log the registered template, never a user-supplied path, IP, or header.
func handle(mux *http.ServeMux, pattern string, next http.Handler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "Request unavailable")
			return
		}
		requestID := hex.EncodeToString(id[:])
		w.Header().Set("X-Request-ID", requestID)
		rec := &responseRecorder{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("request", "route", pattern, "request_id", requestID,
			"status", rec.statusCode, "duration", time.Since(start).String())
	})
}
