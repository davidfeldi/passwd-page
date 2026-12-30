package protocol

import "encoding/base64"

// Type is a legacy-only routing hint. V3 carries the hint inside the
// encrypted payload. A missing burnAfterRead must not default to reusable.
type CreateRequest struct {
	Ciphertext    string `json:"ciphertext"`
	ExpiresIn     string `json:"expiresIn"`
	BurnAfterRead *bool  `json:"burnAfterRead"`
	Type          string `json:"type,omitempty"`
}

type CreateResponse struct {
	ID          string `json:"id"`
	ExpiresAt   string `json:"expiresAt"`
	RevokeToken string `json:"revokeToken,omitempty"`
}

type GetResponse struct {
	Ciphertext    string `json:"ciphertext"`
	BurnAfterRead bool   `json:"burnAfterRead"`
	Type          string `json:"type,omitempty"`
}

const RevokeTokenBytes = 32

func ValidRevokeToken(token string) bool {
	if len(token) != base64.RawURLEncoding.EncodedLen(RevokeTokenBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(raw) == RevokeTokenBytes
}
