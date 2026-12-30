package protocol

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestSharedPolicy(t *testing.T) {
	data, err := os.ReadFile("../../testdata/sharing/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		TTLs  []string `json:"ttls"`
		Types []string `json:"types"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fixture.TTLs, TTLs) || !slices.Equal(fixture.Types, Types) {
		t.Fatal("Go sharing policy differs from shared fixture")
	}
	for _, ttl := range fixture.TTLs {
		if d, ok := ParseTTL(ttl); !ok || d <= 0 {
			t.Errorf("unusable TTL %q", ttl)
		}
	}
	if ValidTTL("2h") || ValidType("unknown") {
		t.Error("accepted unsupported sharing policy")
	}
}

func TestValidID(t *testing.T) {
	const hexID = "0123456789abcdef0123456789abcdef"
	for format, prefix := range map[ShareFormat]string{Legacy: "", V3: "v3_", Protected: "v3p_"} {
		id := prefix + hexID
		if !ValidID(id, format) || ValidID(prefix+strings.ToUpper(hexID), format) != (format == Legacy) {
			t.Errorf("incorrect case rules for %q", prefix)
		}
		for _, other := range []ShareFormat{Legacy, V3, Protected, 255} {
			if other != format && ValidID(id, other) {
				t.Errorf("accepted %q ID for format %d", prefix, other)
			}
		}
		for _, invalid := range []string{id + "0", id[1:], prefix + "g" + hexID[1:], id + "\n"} {
			if ValidID(invalid, format) {
				t.Errorf("accepted invalid ID %q", invalid)
			}
		}
	}
}

func TestValidRevokeToken(t *testing.T) {
	token := strings.Repeat("A", 43)
	if !ValidRevokeToken(token) {
		t.Fatal("rejected canonical token")
	}
	for _, invalid := range []string{"", token[1:], token + "=", token[:42] + "B", token[:42] + "\n", "+" + token[1:]} {
		if ValidRevokeToken(invalid) {
			t.Error("accepted invalid token")
		}
	}
}
