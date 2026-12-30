package sharing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/protocol"
)

func TestV3SharedFixtures(t *testing.T) {
	for _, name := range []string{"v3", "v3-invalid"} {
		data, err := os.ReadFile("../../testdata/sharing/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var fixtures []json.RawMessage
		if err = json.Unmarshal(data, &fixtures); err != nil {
			t.Fatal(err)
		}
		for i, raw := range fixtures {
			var input map[string]any
			if err = json.Unmarshal(raw, &input); err != nil {
				t.Fatal(err)
			}
			file := input["kind"] == "file"
			if _, err = decodeV3(raw, !file); !errors.Is(err, ErrInvalidPayload) {
				t.Fatal("accepted mismatched link kind")
			}
			payload, err := decodeV3(raw, file)
			if name == "v3-invalid" {
				if !errors.Is(err, ErrInvalidPayload) {
					t.Errorf("accepted invalid fixture %d", i)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := encodeV3(payload)
			var output map[string]any
			if err != nil || json.Unmarshal(encoded, &output) != nil || !reflect.DeepEqual(input, output) {
				t.Errorf("fixture %d changed", i)
			}
		}
	}
}

func TestV3Transport(t *testing.T) {
	for _, p := range []Payload{
		{Data: []byte("Δ secret"), Type: "api_key"},
		{Data: []byte{}, File: true, Type: "file"},
		{Data: bytes.Repeat([]byte{0, 255}, protocol.MaxFileBytes/2), File: true, Type: "env_file", Name: "private.env"},
	} {
		const id = "v3_0123456789abcdef0123456789abcdef"
		var stored protocol.CreateRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				t.Error("wrong method")
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			switch r.URL.Path {
			case "/api/v3/secrets":
				if len(raw) > protocol.MaxRequestBytes || json.Unmarshal(raw, &stored) != nil || stored.BurnAfterRead == nil || !*stored.BurnAfterRead || stored.ExpiresIn != "24h" || stored.Ciphertext == "" || bytes.Contains(raw, []byte(`"type"`)) || bytes.Contains(raw, []byte("private.env")) {
					t.Error("unexpected create payload")
				}
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(protocol.CreateResponse{ID: id, ExpiresAt: "2030-01-01T00:00:00Z"})
			case "/api/v3/secrets/" + id + "/consume":
				if len(raw) > 0 || r.URL.RawQuery != "" {
					t.Error("unexpected consume request body or query")
				}
				json.NewEncoder(w).Encode(protocol.GetResponse{Ciphertext: stored.Ciphertext, BurnAfterRead: true})
			default:
				t.Error("unexpected route")
				w.WriteHeader(404)
			}
		}))
		defer srv.Close()
		ctx := context.Background()
		result, err := Create(ctx, p, Options{Server: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		desc, err := Inspect(result.URL, OriginPolicy{Pinned: true, Server: srv.URL})
		if err != nil || desc.KnownText() != !p.File {
			t.Fatal("descriptor failed", err)
		}
		got, err := Consume(ctx, desc)
		if err != nil || !bytes.Equal(got.Data, p.Data) || got.Type != p.Type || got.File != p.File {
			t.Fatal("payload mismatch", err)
		}
	}
}

func TestV3FailureDoesNotFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/secrets" {
			t.Error("unexpected request")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ctx := context.Background()
	if _, err := Create(ctx, Payload{Data: []byte("sample")}, Options{Server: srv.URL}); !errors.Is(err, client.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := Create(ctx, Payload{File: true, Name: strings.Repeat("Δ", 128)}, Options{Server: srv.URL}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatal(err)
	}
	for _, suffix := range []string{"v3p_0123456789abcdef0123456789abcdef#v3p.text.", "v3_0123456789abcdef0123456789abcdef#v3.unknown."} {
		if _, err := Inspect(srv.URL+"/s/"+suffix+strings.Repeat("A", 43), OriginPolicy{}); !errors.Is(err, ErrUnsupported) {
			t.Error("expected local unsupported profile refusal")
		}
	}
}
