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
	ErrNotFound        = errors.New("secret not found")
	ErrRateLimited     = errors.New("rate limited")
	ErrServerError     = errors.New("server error")
	ErrInvalidResponse = errors.New("invalid server response")
	ErrRequestTooLarge = errors.New("encoded request exceeds the server size limit")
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

type createRequest struct {
	Ciphertext    string `json:"ciphertext"`
	ExpiresIn     string `json:"expiresIn"`
	BurnAfterRead bool   `json:"burnAfterRead"`
	Type          string `json:"type,omitempty"`
}

type createResponse struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expiresAt"`
}

type getResponse struct {
	Ciphertext    string `json:"ciphertext"`
	BurnAfterRead bool   `json:"burnAfterRead"`
	Type          string `json:"type"`
}

func (c *Client) CreateSecret(ctx context.Context, ciphertext string, expiresIn string, burnAfterRead bool) (string, string, error) {
	return c.CreateSecretWithType(ctx, ciphertext, expiresIn, burnAfterRead, "")
}

func (c *Client) CreateSecretWithType(ctx context.Context, ciphertext string, expiresIn string, burnAfterRead bool, secretType string) (string, string, error) {
	body, err := json.Marshal(createRequest{ciphertext, expiresIn, burnAfterRead, secretType})
	if err != nil {
		return "", "", err
	}
	var result createResponse
	err = c.request(ctx, http.MethodPost, "/api/secrets", body, &result)
	return result.ID, result.ExpiresAt, err
}

func (c *Client) GetSecret(ctx context.Context, id string) (string, bool, error) {
	ct, burn, _, err := c.GetSecretWithType(ctx, id)
	return ct, burn, err
}

func (c *Client) GetSecretWithType(ctx context.Context, id string) (string, bool, string, error) {
	var result getResponse
	if err := c.request(ctx, http.MethodGet, "/api/secrets/"+id, nil, &result); err != nil {
		return "", false, "", err
	}
	if !protocol.ValidType(result.Type) {
		result.Type = "text"
	}
	return result.Ciphertext, result.BurnAfterRead, result.Type, nil
}

func (c *Client) request(ctx context.Context, method, path string, body []byte, result any) error {
	if c.baseURL == "" {
		return ErrInvalidOrigin
	}
	if len(body) > protocol.MaxRequestBytes {
		return ErrRequestTooLarge
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid request")
	}
	if method == http.MethodPost {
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
	case http.StatusOK, http.StatusCreated:
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusTooManyRequests:
		return ErrRateLimited
	case http.StatusRequestEntityTooLarge:
		return ErrRequestTooLarge
	default:
		return fmt.Errorf("%w: HTTP %d", ErrServerError, resp.StatusCode)
	}
	// Allow enough space for base64 and response metadata.
	const limit = protocol.MaxRequestBytes + 1024
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, result) != nil {
		return ErrInvalidResponse
	}
	return nil
}
