// Package sharing implements the client-side workflow used by the CLI and MCP.
// Inspect runs locally. Call Consume only after preflighting the destination.
package sharing

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/protocol"
	"github.com/davidfeldi/passwd-page/pkg/crypto"
)

var (
	ErrInvalidLink    = errors.New("invalid share link")
	ErrOriginMismatch = errors.New("link origin does not match the configured server")
	ErrUnsupported    = errors.New("unsupported share format")
	ErrTooLarge       = errors.New("input exceeds 1 MiB")
	ErrInvalidPayload = errors.New("invalid share payload")
)

type Payload struct {
	Data []byte
	Type string // semantic hint, independent of File
	File bool
	Name string
	MIME string
	// Original preserves ambiguous legacy JSON when decoded as a browser file.
	Original []byte
}

type Options struct {
	Server   string
	TTL      string
	Reusable bool
	Version  string
}

type Created struct {
	URL       string
	ExpiresAt string
}

type OriginPolicy struct {
	// Pinned requires the configured origin, including when Server is omitted.
	// Otherwise Server is an explicit override, defaulting to the link origin.
	Pinned bool
	Server string
}

// Descriptor contains private material and must not be logged or serialized.
type Descriptor struct {
	origin string
	id     string
	key    []byte
	File   bool
}

func ReadBounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, protocol.MaxFileBytes+1))
	if err != nil {
		return nil, errors.New("could not read input")
	}
	if len(data) > protocol.MaxFileBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

func validLegacyID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func Create(ctx context.Context, p Payload, opts Options) (Created, error) {
	if opts.TTL == "" {
		opts.TTL = protocol.DefaultTTL
	}
	if p.Type == "" {
		p.Type = "text"
		if p.File {
			p.Type = "file"
		}
	}
	if !protocol.ValidTTL(opts.TTL) {
		return Created{}, errors.New("invalid TTL")
	}
	if !protocol.ValidType(p.Type) {
		return Created{}, errors.New("invalid secret type")
	}
	if len(p.Data) > protocol.MaxFileBytes {
		return Created{}, ErrTooLarge
	}
	if !p.File && len(p.Data) == 0 {
		return Created{}, errors.New("secret is empty")
	}
	if opts.Version != "" && opts.Version != "legacy" {
		return Created{}, ErrUnsupported
	}
	base, err := client.ResolveServer(opts.Server)
	if err != nil {
		return Created{}, err
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		return Created{}, err
	}
	ciphertext, err := crypto.Encrypt(p.Data, key)
	if err != nil {
		return Created{}, err
	}
	id, expires, err := client.NewClient(base).CreateSecretWithType(ctx, ciphertext, opts.TTL, !opts.Reusable, p.Type)
	if err != nil {
		return Created{}, err
	}
	if _, err := time.Parse(time.RFC3339, expires); err != nil || !validLegacyID(id) {
		return Created{}, client.ErrInvalidResponse
	}
	return Created{URL: base + "/s/" + strings.ToLower(id) + "#" + crypto.KeyToBase64url(key), ExpiresAt: expires}, nil
}

func Inspect(raw string, policy OriginPolicy) (Descriptor, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.ForceQuery ||
		u.RawPath != "" || strings.Contains(raw, "%") || !strings.HasPrefix(u.Path, "/s/") {
		return Descriptor{}, ErrInvalidLink
	}
	origin, err := client.ResolveServer(u.Scheme + "://" + u.Host)
	if err != nil {
		return Descriptor{}, ErrInvalidLink
	}
	if policy.Pinned || policy.Server != "" {
		base, err := client.ResolveServer(policy.Server)
		if err != nil {
			return Descriptor{}, err
		}
		if policy.Pinned && origin != base {
			return Descriptor{}, ErrOriginMismatch
		}
		origin = base
	}
	id := strings.TrimPrefix(u.Path, "/s/")
	if strings.Contains(id, "_") {
		return Descriptor{}, ErrUnsupported
	}
	if !validLegacyID(id) || len(u.Fragment) != 43 {
		return Descriptor{}, ErrInvalidLink
	}
	key, err := crypto.Base64urlToKey(u.Fragment)
	if err != nil || crypto.KeyToBase64url(key) != u.Fragment {
		return Descriptor{}, ErrInvalidLink
	}
	return Descriptor{origin: origin, id: strings.ToLower(id), key: key}, nil
}

func Consume(ctx context.Context, d Descriptor) (Payload, error) {
	if d.origin == "" || d.id == "" || len(d.key) != 32 {
		return Payload{}, ErrInvalidLink
	}
	ciphertext, _, hint, err := client.NewClient(d.origin).GetSecretWithType(ctx, d.id)
	if err != nil {
		if errors.Is(err, client.ErrNotFound) || errors.Is(err, client.ErrRateLimited) {
			return Payload{}, err
		}
		return Payload{}, fmt.Errorf("%w (a one-time link may already have been used)", err)
	}
	plain, err := crypto.Decrypt(ciphertext, d.key)
	if err != nil {
		return Payload{}, errors.New("decryption failed (a one-time link may already have been used)")
	}
	return decodeLegacy(plain, hint), nil
}
