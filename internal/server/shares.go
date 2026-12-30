package server

import (
	"net/http"
	"os"
	"time"

	"github.com/davidfeldi/passwd-page/internal/storage"
)

func registerShares(mux *http.ServeMux, store storage.Store) {
	proxies := parseTrustedProxies(os.Getenv("PASSWD_TRUSTED_PROXIES"))
	creates := newRateLimiter(10, time.Minute, proxies)
	reads := newRateLimiter(60, time.Minute, proxies)
	admit := newCreateAdmission(store)

	handle(mux, "POST /api/secrets", creates.wrap(admit(CreateSecret(store))))
	handle(mux, "GET /api/secrets/{id}", reads.wrap(GetSecret(store)))
	handle(mux, "POST /api/v3/secrets", creates.wrap(admit(createV3(store))))
	handle(mux, "POST /api/v3/secrets/{id}/consume", reads.wrap(consumeV3(store)))

	missing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Not found")
	})
	handle(mux, "/api", missing)
	handle(mux, "/api/", missing)
}
