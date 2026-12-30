package server

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/davidfeldi/passwd-page/internal/storage"
)

func registerShares(mux *http.ServeMux, store storage.Store) {
	proxies := parseTrustedProxies(os.Getenv("PASSWD_TRUSTED_PROXIES"))
	creates := newRateLimiter(10, time.Minute, proxies)
	reads := newRateLimiter(60, time.Minute, proxies)
	revokes := newRateLimiter(10, time.Minute, proxies)
	admit := newCreateAdmission(store)

	handle(mux, "POST /api/secrets", creates.wrap(admit(CreateSecret(store))))
	handle(mux, "GET /api/secrets/{id}", reads.wrap(GetSecret(store)))
	writes := !strings.EqualFold(os.Getenv("PASSWD_DISABLE_V3_WRITES"), "true")
	protected := writes && strings.EqualFold(os.Getenv("PASSWD_PROTECTED_CREATION"), "true")
	handle(mux, "GET /api/capabilities", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"protectedCreation": protected})
	}))
	handle(mux, "POST /api/v3p/secrets", creates.wrap(admit(createV3(store, storage.Protected, protected))))
	handle(mux, "POST /api/v3p/secrets/{id}/consume", reads.wrap(consumeV3(store, storage.Protected)))
	handle(mux, "POST /api/v3p/secrets/{id}/revoke", revokes.wrap(revokeV3(store, storage.Protected)))
	handle(mux, "POST /api/v3/secrets", creates.wrap(admit(createV3(store, storage.V3, writes))))
	handle(mux, "POST /api/v3/secrets/{id}/consume", reads.wrap(consumeV3(store, storage.V3)))
	handle(mux, "POST /api/v3/secrets/{id}/revoke", revokes.wrap(revokeV3(store, storage.V3)))

	missing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Not found")
	})
	handle(mux, "/api", missing)
	handle(mux, "/api/", missing)
}
