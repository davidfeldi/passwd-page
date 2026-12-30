// Package protocol defines the share formats and policy common to the server
// and Go clients. It performs no I/O and never handles encryption keys.
package protocol

import (
	"slices"
	"time"
)

const (
	DefaultTTL         = "24h"
	MaxFileBytes       = 1 << 20
	MaxCiphertextBytes = 1536 << 10
	MaxRequestBytes    = 2 << 20
)

// Keep the order stable for tool schemas and help text.
var (
	TTLs  = []string{"5m", "15m", "1h", "24h", "7d", "30d"}
	Types = []string{"text", "file", "postgres_url", "api_key", "ssh_key", "env_file", "jwt", "oauth_token"}
)

func ValidType(s string) bool { return slices.Contains(Types, s) }
func ValidTTL(s string) bool  { return slices.Contains(TTLs, s) }

func ParseTTL(s string) (time.Duration, bool) {
	if !ValidTTL(s) {
		return 0, false
	}
	switch s {
	case "7d":
		return 7 * 24 * time.Hour, true
	case "30d":
		return 30 * 24 * time.Hour, true
	default:
		d, err := time.ParseDuration(s)
		return d, err == nil
	}
}
