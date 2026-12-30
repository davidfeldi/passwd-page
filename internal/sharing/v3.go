package sharing

import (
	"encoding/base64"
	"encoding/json"
	"unicode/utf8"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

// Pointers distinguish empty fields (an empty file has size zero and an
// empty data string) from absent or null fields.
type envelope struct {
	Kind string  `json:"kind"`
	Type string  `json:"type"`
	Text *string `json:"text,omitempty"`
	Name string  `json:"name,omitempty"`
	MIME string  `json:"mime,omitempty"`
	Size *int    `json:"size,omitempty"`
	Data *string `json:"data,omitempty"`
}

func kind(file bool) string {
	if file {
		return "file"
	}
	return "text"
}

func validMetadata(s string) bool {
	return s != "" && len(s) <= 255 && utf8.ValidString(s)
}

func encodeV3(p Payload) ([]byte, error) {
	e := envelope{Kind: kind(p.File), Type: p.Type}
	if p.File {
		e.Name, e.MIME = p.Name, p.MIME
		if e.Name == "" {
			e.Name = "secret.bin"
		}
		if e.MIME == "" {
			e.MIME = "application/octet-stream"
		}
		if !validMetadata(e.Name) || !validMetadata(e.MIME) {
			return nil, ErrInvalidPayload
		}
		size := len(p.Data)
		data := base64.StdEncoding.EncodeToString(p.Data)
		e.Size, e.Data = &size, &data
	} else {
		if !utf8.Valid(p.Data) {
			return nil, ErrInvalidPayload
		}
		text := string(p.Data)
		e.Text = &text
	}
	return json.Marshal(e)
}

func decodeV3(plain []byte, file bool) (Payload, error) {
	var e envelope
	if !utf8.Valid(plain) || json.Unmarshal(plain, &e) != nil || e.Kind != kind(file) || !protocol.ValidType(e.Type) {
		return Payload{}, ErrInvalidPayload
	}
	if !file {
		if e.Text == nil || e.Data != nil || e.Size != nil {
			return Payload{}, ErrInvalidPayload
		}
		return Payload{Data: []byte(*e.Text), Type: e.Type}, nil
	}
	if e.Text != nil || !validMetadata(e.Name) || !validMetadata(e.MIME) || e.Size == nil || *e.Size < 0 || *e.Size > protocol.MaxFileBytes || e.Data == nil || len(*e.Data) != base64.StdEncoding.EncodedLen(*e.Size) {
		return Payload{}, ErrInvalidPayload
	}
	data, err := base64.StdEncoding.Strict().DecodeString(*e.Data)
	if err != nil || len(data) != *e.Size {
		return Payload{}, ErrInvalidPayload
	}
	return Payload{Data: data, Type: e.Type, File: true, Name: e.Name, MIME: e.MIME}, nil
}
