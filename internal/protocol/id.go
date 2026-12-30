package protocol

import (
	"encoding/hex"
	"strings"
)

// ShareFormat identifies the namespace encoded in a share ID.
type ShareFormat uint8

const (
	Legacy ShareFormat = iota
	V3
	Protected
)

const (
	V3Prefix        = "v3_"
	ProtectedPrefix = "v3p_"
)

func (format ShareFormat) IDPrefix() (string, bool) {
	switch format {
	case Legacy:
		return "", true
	case V3:
		return V3Prefix, true
	case Protected:
		return ProtectedPrefix, true
	default:
		return "", false
	}
}

// ValidID preserves case-insensitive legacy hex. Versioned IDs must be canonical.
func ValidID(id string, format ShareFormat) bool {
	prefix, ok := format.IDPrefix()
	if !ok || !strings.HasPrefix(id, prefix) {
		return false
	}
	suffix := id[len(prefix):]
	if len(suffix) != 32 || (format != Legacy && suffix != strings.ToLower(suffix)) {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}
