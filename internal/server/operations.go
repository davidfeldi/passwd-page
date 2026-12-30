package server

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

func registerOperations(mux *http.ServeMux, store storage.Store) {
	handle(mux, "GET /health", HealthCheck())
	handle(mux, "GET /metrics", Metrics(store))
}

func newCreateAdmission(store storage.Store) func(http.Handler) http.Handler {
	return MaxBodySize(protocol.MaxRequestBytes)
}

// Metrics is disabled unless the operator has configured a bearer token.
func Metrics(store storage.Store) http.Handler {
	token := strings.TrimSpace(os.Getenv("METRICS_TOKEN"))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" {
			writeError(w, http.StatusNotFound, "not_found", "Not found")
			return
		}
		auth := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing token")
			return
		}
		stats, err := store.Stats(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "Failed to get metrics")
			return
		}
		writeJSON(w, http.StatusOK, stats)
	})
}
