package sharing

import (
	"encoding/base64"
	"encoding/json"
	"unicode/utf8"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

// The legacy Go clients wrote raw bytes. Only recognize a complete browser
// envelope explicitly marked file, and always retain the original bytes.
func decodeLegacy(plain []byte, hint string) Payload {
	payload := Payload{Data: plain, Type: hint, File: hint == "file" || !utf8.Valid(plain)}
	if hint != "file" {
		return payload
	}
	var f struct {
		Kind string
		Name string
		MIME string
		Size *int
		Data *string
	}
	if json.Unmarshal(plain, &f) != nil || f.Kind != "file" || f.Name == "" || f.MIME == "" ||
		f.Size == nil || *f.Size < 0 || *f.Size > protocol.MaxFileBytes || f.Data == nil {
		return payload
	}
	data, err := base64.StdEncoding.Strict().DecodeString(*f.Data)
	if err != nil || len(data) != *f.Size {
		return payload
	}
	return Payload{Data: data, Original: plain, Type: hint, File: true, Name: f.Name, MIME: f.MIME}
}
