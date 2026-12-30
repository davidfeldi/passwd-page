package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

func TestProtectedIsolationAndRollback(t *testing.T) {
	t.Setenv("PASSWD_PROTECTED_CREATION", "")
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "")
	store := newTestStore(t)
	router := NewServer(store).httpServer.Handler
	const endpoint = "/api/v3p/secrets"
	checkResponse(t, request(router, "POST", endpoint, legacyBody), 503, "writes_disabled")
	t.Setenv("PASSWD_PROTECTED_CREATION", "true")
	router = NewServer(store).httpServer.Handler
	created := request(router, "POST", endpoint, legacyBody)
	checkResponse(t, created, 201, "")
	var share protocol.CreateResponse
	if err := json.Unmarshal(created.Body.Bytes(), &share); err != nil || !strings.HasPrefix(share.ID, "v3p_") {
		t.Fatal("wrong protected profile")
	}
	checkResponse(t, request(router, "POST", "/api/v3/secrets/"+share.ID+"/consume", ""), 404, "not_found")
	checkResponse(t, request(router, "GET", "/api/secrets/"+share.ID, ""), 404, "not_found")
	t.Setenv("PASSWD_DISABLE_V3_WRITES", "true")
	router = NewServer(store).httpServer.Handler
	checkResponse(t, request(router, "POST", endpoint, legacyBody), 503, "writes_disabled")
	checkResponse(t, request(router, "POST", endpoint+"/"+share.ID+"/consume", ""), 200, "")
	checkResponse(t, request(router, "POST", endpoint+"/"+share.ID+"/consume", ""), 404, "not_found")
}
