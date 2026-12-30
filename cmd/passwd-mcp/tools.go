package main

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

type arguments struct {
	URL    string `json:"url"`
	Path   string `json:"path"`
	Secret string `json:"secret"`
	TTL    string `json:"ttl"`
	Type   string `json:"type"`
	Burn   *bool  `json:"burn_after_read"`
	Legacy bool   `json:"legacy"`
	Raw    bool   `json:"raw"`
}

func handleToolCall(params json.RawMessage) response {
	var call struct {
		Name      string    `json:"name"`
		Arguments arguments `json:"arguments"`
	}
	if json.Unmarshal(params, &call) != nil {
		return toolError("invalid arguments")
	}
	for _, t := range tools() {
		if call.Name != t.Name {
			continue
		}
		switch call.Name {
		case "share_file", "share_secret":
			return share(call.Arguments, call.Name == "share_file")
		case "deliver_secret", "retrieve_secret":
			return retrieve(call.Arguments, call.Name == "deliver_secret")
		}
	}
	return response{Error: &rpcError{Code: -32602, Message: "unknown or disabled tool"}}
}

func share(a arguments, file bool) response {
	ctx := context.Background()
	p := sharing.Payload{File: file, Type: a.Type}
	if file {
		data, err := approvedInput(ctx, a.Path)
		if err != nil {
			return toolError(err.Error())
		}
		p.Data = data
		p.Name = a.Path
		p.MIME = "application/octet-stream"
	} else {
		p.Data = []byte(a.Secret)
	}
	opts := sharing.Options{TTL: a.TTL, Reusable: a.Burn != nil && !*a.Burn}
	if a.Legacy {
		opts.Version = "legacy"
	}
	created, err := sharing.Create(ctx, p, opts)
	if err != nil {
		return shareError(err)
	}
	return result(map[string]string{"url": created.URL}, false)
}

func retrieve(a arguments, local bool) response {
	d, err := sharing.Inspect(a.URL, sharing.OriginPolicy{Pinned: true})
	if err != nil {
		return shareError(err)
	}
	ctx := context.Background()
	if !local && !d.KnownText() {
		return toolError("use deliver_secret for files and legacy links")
	}
	if local {
		out, err := approvedOutput(ctx, a.Path)
		if err != nil {
			return toolError(err.Error())
		}
		defer out.Cleanup()
		p, err := sharing.Consume(ctx, d)
		if err != nil {
			return shareError(err)
		}
		if a.Raw && p.Original != nil {
			p.Data = p.Original
		}
		if err := out.Save(p.Data); err != nil {
			return toolError("could not save file after retrieval, the link may have been consumed")
		}
		return result(map[string]any{"saved": true, "bytes": len(p.Data)}, false)
	}
	p, err := sharing.Consume(ctx, d)
	if err != nil {
		return shareError(err)
	}
	return result(map[string]string{"secret": string(p.Data), "type": p.Type}, false)
}

// Never forward raw transport, path or server errors to the MCP host.
func shareError(err error) response {
	for _, safe := range []error{
		client.ErrNotFound, client.ErrRateLimited, client.ErrRequestTooLarge,
		client.ErrWritesDisabled, client.ErrStorageUnavailable, client.ErrInvalidRequest,
		client.ErrInvalidTTL, client.ErrInvalidType, client.ErrMediaType,
		sharing.ErrInvalidLink, sharing.ErrUnsupported, sharing.ErrOriginMismatch, sharing.ErrTooLarge,
	} {
		if errors.Is(err, safe) {
			return toolError(safe.Error())
		}
	}
	return toolError("operation failed, check input and connection. A one-time retrieval may have been consumed")
}

func toolError(msg string) response { return result(map[string]string{"error": msg}, true) }
func result(data any, failed bool) response {
	raw, _ := json.Marshal(data)
	return response{Result: toolResult{IsError: failed, Content: []contentBlock{{Type: "text", Text: string(raw)}}}}
}
