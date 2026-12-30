package sharing

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/protocol"
)

func TestInspect(t *testing.T) {
	const path = "/s/0123456789ABCDEF0123456789ABCDEF"
	key := strings.Repeat("A", 43)
	good := "https://HOST.example:443" + path + "#" + key
	t.Setenv("PASSWD_SERVER", "https://host.example/")
	d, err := Inspect(good, OriginPolicy{Pinned: true})
	if err != nil || d.origin != "https://host.example" || d.id != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("canonical pinned link failed: %v", err)
	}
	override := "http://[::1]:9876"
	if _, err = Inspect(good, OriginPolicy{Pinned: true, Server: override}); !errors.Is(err, ErrOriginMismatch) {
		t.Fatal(err)
	}
	d, err = Inspect(good, OriginPolicy{Server: override})
	if err != nil || d.origin != override {
		t.Fatal("explicit CLI override ignored")
	}

	for i, raw := range []string{
		"http://example.com" + path + "#" + key, "/s/foo", "https://example.org" + path,
		"https://user@host.example" + path + "#" + key, "https://host.example" + path + "?q=#" + key,
		"https://host.example" + path + "/extra#" + key, good + "x", good[:len(good)-1] + "B",
		"https://host.example/s/v3p_0123456789abcdef0123456789abcdef#" + key,
		"https://host.example/s/%30" + path[4:] + "#" + key,
	} {
		if _, err := Inspect(raw, OriginPolicy{}); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("case %d: expected sanitized refusal", i)
		}
	}
}

func TestBoundedInput(t *testing.T) {
	r := bytes.NewReader(make([]byte, protocol.MaxFileBytes+3))
	if _, err := ReadBounded(r); !errors.Is(err, ErrTooLarge) || r.Len() != 2 {
		t.Fatal("read past size sentinel")
	}
}

func TestNoFollowOrLeak(t *testing.T) {
	const marker = "private-response-marker"
	dst := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed redirect") }))
	defer dst.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dst.URL+"/"+marker, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := Create(context.Background(), Payload{Data: []byte("hello")}, Options{Server: srv.URL})
	if !errors.Is(err, client.ErrServerError) || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), srv.URL) {
		t.Error("expected sanitized redirect refusal")
	}
}

func TestLegacyFileRecognition(t *testing.T) {
	const valid = `{"kind":"file","name":"sample.bin","mime":"application/octet-stream","size":2,"data":"AP8="}`
	p := decodeLegacy([]byte(valid), "file")
	if !bytes.Equal(p.Data, []byte{0, 255}) || string(p.Original) != valid {
		t.Fatal("browser bytes not preserved")
	}
	if string(decodeLegacy([]byte(valid), "text").Data) != valid {
		t.Fatal("text reinterpreted")
	}
	for _, invalid := range []string{strings.Replace(valid, "size\":2", "size\":1", 1), strings.Replace(valid, "AP8=", "_", 1)} {
		if string(decodeLegacy([]byte(invalid), "file").Data) != invalid {
			t.Fatal("raw bytes changed")
		}
	}
}
