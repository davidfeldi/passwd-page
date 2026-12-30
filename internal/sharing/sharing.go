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
	v3     bool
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

func validID(id string, v3 bool) bool {
	if v3 {
		if !strings.HasPrefix(id, "v3_") || strings.ToLower(id) != id {
			return false
		}
		id = strings.TrimPrefix(id, "v3_")
	}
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
	if opts.Version != "" && opts.Version != "v3" && opts.Version != "legacy" {
		return Created{}, ErrUnsupported
	}
	base, err := client.ResolveServer(opts.Server)
	if err != nil {
		return Created{}, err
	}
	v3 := opts.Version != "legacy"
	plain := p.Data
	if v3 {
		plain, err = encodeV3(p)
		if err != nil {
			return Created{}, err
		}
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		return Created{}, err
	}
	ciphertext, err := crypto.Encrypt(plain, key)
	if err != nil {
		return Created{}, err
	}
	c := client.NewClient(base)
	var id, expires string
	fragment := crypto.KeyToBase64url(key)
	if v3 {
		id, expires, err = c.CreateV3(ctx, ciphertext, opts.TTL, !opts.Reusable)
		fragment = "v3." + kind(p.File) + "." + fragment
	} else {
		id, expires, err = c.CreateSecretWithType(ctx, ciphertext, opts.TTL, !opts.Reusable, p.Type)
	}
	if err != nil {
		return Created{}, err
	}
	if _, err := time.Parse(time.RFC3339, expires); err != nil || !validID(id, v3) {
		return Created{}, client.ErrInvalidResponse
	}
	return Created{URL: base + "/s/" + strings.ToLower(id) + "#" + fragment, ExpiresAt: expires}, nil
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
	d := Descriptor{origin: origin, id: strings.ToLower(id), v3: strings.HasPrefix(id, "v3_")}
	fragment := u.Fragment
	if d.v3 {
		switch {
		case strings.HasPrefix(fragment, "v3.file."):
			d.File = true
		case strings.HasPrefix(fragment, "v3.text."):
		default:
			return Descriptor{}, ErrUnsupported
		}
		fragment = strings.TrimPrefix(fragment, "v3."+kind(d.File)+".")
	} else if strings.Contains(id, "_") {
		return Descriptor{}, ErrUnsupported
	}
	if !validID(id, d.v3) || len(fragment) != 43 {
		return Descriptor{}, ErrInvalidLink
	}
	d.key, err = crypto.Base64urlToKey(fragment)
	if err != nil || crypto.KeyToBase64url(d.key) != fragment {
		return Descriptor{}, ErrInvalidLink
	}
	return d, nil
}

func Consume(ctx context.Context, d Descriptor) (Payload, error) {
	if d.origin == "" || d.id == "" || len(d.key) != 32 {
		return Payload{}, ErrInvalidLink
	}
	c := client.NewClient(d.origin)
	var ciphertext, hint string
	var err error
	if d.v3 {
		ciphertext, err = c.ConsumeV3(ctx, d.id)
	} else {
		ciphertext, _, hint, err = c.GetSecretWithType(ctx, d.id)
	}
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
	if d.v3 {
		return decodeV3(plain, d.File)
	}
	return decodeLegacy(plain, hint), nil
}
