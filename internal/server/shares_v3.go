package server

import (
	"net/http"

	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/internal/storage"
)

// V3 stores only the encrypted payload, expiry and read policy. Type hints
// are inside the encrypted payload and cannot be supplied as cleartext.
func createV3(store storage.Store, format storage.ShareFormat, enabled bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !enabled {
			writeError(w, http.StatusServiceUnavailable, "writes_disabled", "New shares unavailable")
			return
		}
		var req struct {
			Ciphertext    string `json:"ciphertext"`
			ExpiresIn     string `json:"expiresIn"`
			BurnAfterRead *bool  `json:"burnAfterRead"`
		}
		if !decodeJSON(w, r, &req, true) {
			return
		}
		saveShare(w, r, store, protocol.CreateRequest{
			Ciphertext: req.Ciphertext, ExpiresIn: req.ExpiresIn, BurnAfterRead: req.BurnAfterRead,
		}, format)
	})
}

func consumeV3(store storage.Store, format storage.ShareFormat) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !protocol.ValidID(id, format) {
			writeError(w, http.StatusNotFound, "not_found", "Secret not found")
			return
		}
		// A consume request needs no input beyond its ID. Validate before
		// entering the destructive store operation.
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "Expected an empty request body")
			return
		}
		retrieveShare(w, r, store, id, format)
	})
}
