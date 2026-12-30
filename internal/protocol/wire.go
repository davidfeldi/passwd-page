package protocol

// Type is a legacy-only routing hint. V3 carries the hint inside the
// encrypted payload. A missing burnAfterRead must not default to reusable.
type CreateRequest struct {
	Ciphertext    string `json:"ciphertext"`
	ExpiresIn     string `json:"expiresIn"`
	BurnAfterRead *bool  `json:"burnAfterRead"`
	Type          string `json:"type,omitempty"`
}

type CreateResponse struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expiresAt"`
}

type GetResponse struct {
	Ciphertext    string `json:"ciphertext"`
	BurnAfterRead bool   `json:"burnAfterRead"`
	Type          string `json:"type,omitempty"`
}
