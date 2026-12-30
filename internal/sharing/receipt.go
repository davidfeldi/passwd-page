package sharing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/localfile"
)

const maxReceiptBytes = 4096

var ErrInvalidReceipt = errors.New("invalid cancellation receipt for the configured server")

type receipt struct {
	Version int    `json:"version"`
	Origin  string `json:"origin"`
	ID      string `json:"id"`
	Token   string `json:"token"`
}

// SaveReceipt never exposes the grant to command or tool result formatting.
// A missing grant from an older server still leaves a valid recipient link.
func (c Created) SaveReceipt(dst *localfile.Destination) error {
	if c.receipt.Token == "" {
		return errors.New("link created, but the server did not provide a usable cancellation receipt")
	}
	raw, err := json.Marshal(c.receipt)
	if err != nil || len(raw) > maxReceiptBytes || dst.Save(raw) != nil {
		return errors.New("link created, but the cancellation receipt could not be saved")
	}
	return nil
}

// Revoke only uses the configured origin. Never take a destination from the file.
func Revoke(ctx context.Context, f io.Reader, server string) error {
	base, err := client.ResolveServer(server)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReceiptBytes+1))
	if err != nil || len(data) > maxReceiptBytes {
		return ErrInvalidReceipt
	}
	r, ok := parseReceipt(data)
	if !ok || r.Version != 1 || r.Origin != base {
		return ErrInvalidReceipt
	}
	// The transport validates the ID namespace and token before constructing a request.
	err = client.NewClient(base).Revoke(ctx, r.ID, r.Token)
	if errors.Is(err, client.ErrInvalidRequest) {
		return ErrInvalidReceipt
	}
	return err
}

// Struct decoding alone accepts duplicate and case-insensitive field names.
func parseReceipt(data []byte) (receipt, bool) {
	var r receipt
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') || !utf8.Valid(data) {
		return r, false
	}
	fields := map[string]any{"version": &r.Version, "origin": &r.Origin, "id": &r.ID, "token": &r.Token}
	for dec.More() {
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok || fields[name] == nil || dec.Decode(fields[name]) != nil {
			return r, false
		}
		delete(fields, name)
	}
	end, err := dec.Token()
	return r, err == nil && end == json.Delim('}') && len(fields) == 0 && dec.Decode(new(any)) == io.EOF
}
