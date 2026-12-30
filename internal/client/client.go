// Package client transports opaque ciphertext. Callers keep links, keys and
// decrypted payloads outside this package.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

const (
	defaultServerURL = "https://passwd.page"
	userAgent        = "passwd-cli/1.0"
	defaultTimeout   = 10 * time.Second
)

var (
	ErrWritesDisabled     = errors.New("new links are paused on this server")
	ErrStorageUnavailable = errors.New("server storage unavailable")
	ErrInvalidRequest     = errors.New("invalid request")
	ErrInvalidGrant       = errors.New("invalid cancellation grant")
	ErrInvalidTTL         = errors.New("invalid TTL")
	ErrInvalidType        = errors.New("invalid secret type")
	ErrMediaType          = errors.New("unsupported media type")
	ErrNotFound           = errors.New("secret not found")
	ErrRateLimited        = errors.New("rate limited")
	ErrServerError        = errors.New("server error")
	ErrInvalidResponse    = errors.New("invalid server response")
	ErrRequestTooLarge    = errors.New("encoded request exceeds the server size limit")
)

type Client struct {
	baseURL    string
	httpClient *http.Client
}

func NewClient(serverURL string) *Client {
	// Leave an invalid server unconfigured. Request methods fail before I/O.
	base, _ := ResolveServer(serverURL)
	return &Client{
		baseURL: base,
		httpClient: &http.Client{
			Timeout: defaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Client) CreateSecret(ctx context.Context, ciphertext string, expiresIn string, burnAfterRead bool) (string, string, error) {
	return c.CreateSecretWithType(ctx, ciphertext, expiresIn, burnAfterRead, "")
}

func (c *Client) CreateSecretWithType(ctx context.Context, ciphertext string, expiresIn string, burnAfterRead bool, secretType string) (string, string, error) {
	result, err := c.create(ctx, "/api/secrets", protocol.CreateRequest{Ciphertext: ciphertext, ExpiresIn: expiresIn, BurnAfterRead: &burnAfterRead, Type: secretType})
	return result.ID, result.ExpiresAt, err
}

// CreateV3 sends no type hint. The receiver obtains it from the encrypted payload.
func (c *Client) CreateV3(ctx context.Context, ciphertext, expiresIn string, burnAfterRead bool) (protocol.CreateResponse, error) {
	return c.create(ctx, "/api/v3/secrets", protocol.CreateRequest{Ciphertext: ciphertext, ExpiresIn: expiresIn, BurnAfterRead: &burnAfterRead})
}

func (c *Client) create(ctx context.Context, path string, input protocol.CreateRequest) (protocol.CreateResponse, error) {
	body, err := json.Marshal(input)
	if err != nil {
		return protocol.CreateResponse{}, err
	}
	// Decode the optional grant separately. An unusable grant must not
	// discard a valid recipient link after a successful upload.
	var result struct {
		protocol.CreateResponse
		Token json.RawMessage `json:"revokeToken"`
	}
	if err := c.request(ctx, http.MethodPost, path, body, "", &result); err != nil {
		return protocol.CreateResponse{}, err
	}
	if len(result.Token) != 0 {
		_ = json.Unmarshal(result.Token, &result.RevokeToken)
	}
	return result.CreateResponse, nil
}

func (c *Client) GetSecret(ctx context.Context, id string) (string, bool, error) {
	ct, burn, _, err := c.GetSecretWithType(ctx, id)
	return ct, burn, err
}

func (c *Client) GetSecretWithType(ctx context.Context, id string) (string, bool, string, error) {
	if !protocol.ValidID(id, protocol.Legacy) {
		return "", false, "", ErrInvalidRequest
	}
	var result protocol.GetResponse
	if err := c.request(ctx, http.MethodGet, "/api/secrets/"+id, nil, "", &result); err != nil {
		return "", false, "", err
	}
	if !protocol.ValidType(result.Type) {
		result.Type = "text"
	}
	return result.Ciphertext, result.BurnAfterRead, result.Type, nil
}

func (c *Client) ConsumeV3(ctx context.Context, id string) (string, error) {
	if !protocol.ValidID(id, protocol.V3) {
		return "", ErrInvalidRequest
	}
	var result protocol.GetResponse
	err := c.request(ctx, http.MethodPost, "/api/v3/secrets/"+id+"/consume", nil, "", &result)
	return result.Ciphertext, err
}

func (c *Client) Revoke(ctx context.Context, id, token string) error {
	var version string
	switch {
	case protocol.ValidID(id, protocol.V3):
		version = "v3"
	case protocol.ValidID(id, protocol.Protected):
		version = "v3p"
	default:
		return ErrInvalidGrant
	}
	if !protocol.ValidRevokeToken(token) {
		return ErrInvalidGrant
	}
	return c.request(ctx, http.MethodPost, "/api/"+version+"/secrets/"+id+"/revoke", nil, token, nil)
}

func (c *Client) request(ctx context.Context, method, path string, body []byte, token string, result any) error {
	if c.baseURL == "" {
		return ErrInvalidOrigin
	}
	if len(body) > protocol.MaxRequestBytes {
		return ErrRequestTooLarge
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return ErrInvalidRequest
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", userAgent)

	// Never return a URL error or copy an untrusted response body into tool
	// diagnostics. A one-time read can already be spent when transport fails.
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("could not reach server")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		if token != "" {
			return nil
		}
		return ErrInvalidResponse
	case http.StatusOK, http.StatusCreated:
		if token != "" {
			return ErrInvalidResponse
		}
	default:
		return responseError(resp)
	}
	// Allow enough space for base64 and response metadata.
	const limit = protocol.MaxRequestBytes + 1024
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, result) != nil {
		return ErrInvalidResponse
	}
	return nil
}

// Only recognize a code with the expected HTTP status. Never forward server text.
func responseError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusTooManyRequests:
		return ErrRateLimited
	case http.StatusRequestEntityTooLarge:
		return ErrRequestTooLarge
	case http.StatusUnsupportedMediaType:
		return ErrMediaType
	case http.StatusServiceUnavailable, http.StatusBadRequest:
		var detail struct{ Error struct{ Code string } }
		const limit = 4096
		raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err == nil && len(raw) <= limit && json.Unmarshal(raw, &detail) == nil {
			if resp.StatusCode == http.StatusServiceUnavailable {
				switch detail.Error.Code {
				case "writes_disabled":
					return ErrWritesDisabled
				case "storage_unavailable":
					return ErrStorageUnavailable
				}
			} else {
				switch detail.Error.Code {
				case "invalid_expiry":
					return ErrInvalidTTL
				case "invalid_type":
					return ErrInvalidType
				case "invalid_request":
					return ErrInvalidRequest
				}
			}
		}
	}
	return fmt.Errorf("%w: HTTP %d", ErrServerError, resp.StatusCode)
}
