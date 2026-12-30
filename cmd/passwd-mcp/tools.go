package main

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/davidfeldi/passwd-page/internal/client"
	"github.com/davidfeldi/passwd-page/internal/localfile"
	"github.com/davidfeldi/passwd-page/internal/sharing"
)

type arguments struct {
	Receipt *string `json:"receipt"`
	URL     string  `json:"url"`
	Path    string  `json:"path"`
	Secret  string  `json:"secret"`
	TTL     string  `json:"ttl"`
	Type    string  `json:"type"`
	Burn    *bool   `json:"burn_after_read"`
	Legacy  bool    `json:"legacy"`
	Raw     bool    `json:"raw"`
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
		case "revoke_secret":
			return revoke(call.Arguments)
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
	if a.Receipt != nil && a.Legacy {
		return toolError("legacy links do not support cancellation receipts")
	}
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
	var dst *localfile.Destination
	if a.Receipt != nil {
		var err error
		dst, err = approvedOutput(ctx, "save_receipt", *a.Receipt)
		if err != nil {
			return toolError(err.Error())
		}
		defer dst.Cleanup()
	}
	created, err := sharing.Create(ctx, p, opts)
	if err != nil {
		return shareError(err, "operation failed, check input and connection")
	}
	reply := map[string]any{"url": created.URL}
	if dst != nil {
		err := created.SaveReceipt(dst)
		reply["receipt_saved"] = err == nil
		if err != nil {
			reply["warning"] = err.Error()
		}
	}
	return result(reply, false)
}

func revoke(a arguments) response {
	if a.Receipt == nil {
		return toolError("provide a cancellation receipt filename")
	}
	ctx := context.Background()
	path, err := approvedPath(ctx, "revoke_secret", *a.Receipt)
	if err != nil {
		return toolError(err.Error())
	}
	f, err := localfile.OpenRegular(path)
	if err != nil {
		return toolError(errFile.Error())
	}
	defer f.Close()
	if err := sharing.Revoke(ctx, f, ""); err != nil {
		return shareError(err, "revocation could not be confirmed, check the connection and server")
	}
	return result(map[string]bool{"revoked": true}, false)
}

func retrieve(a arguments, local bool) response {
	d, err := sharing.Inspect(a.URL, sharing.OriginPolicy{Pinned: true})
	if err != nil {
		return shareError(err, "operation failed, check input and connection")
	}
	ctx := context.Background()
	if !local && !d.KnownText() {
		return toolError("use deliver_secret for files and legacy links")
	}
	if local {
		out, err := approvedOutput(ctx, "deliver_secret", a.Path)
		if err != nil {
			return toolError(err.Error())
		}
		defer out.Cleanup()
		p, err := sharing.Consume(ctx, d)
		if err != nil {
			return shareError(err, "retrieval failed, a one-time link may have been consumed")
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
		return shareError(err, "retrieval failed, a one-time link may have been consumed")
	}
	return result(map[string]string{"secret": string(p.Data), "type": p.Type}, false)
}

// Never forward raw transport, path or server errors to the MCP host.
func shareError(err error, fallback string) response {
	for _, safe := range []error{
		client.ErrNotFound, client.ErrRateLimited, client.ErrRequestTooLarge,
		client.ErrWritesDisabled, client.ErrStorageUnavailable, client.ErrInvalidRequest,
		client.ErrInvalidTTL, client.ErrInvalidType, client.ErrMediaType,
		sharing.ErrInvalidLink, sharing.ErrInvalidReceipt, sharing.ErrUnsupported, sharing.ErrOriginMismatch, sharing.ErrTooLarge,
	} {
		if errors.Is(err, safe) {
			return toolError(safe.Error())
		}
	}
	return toolError(fallback)
}

func toolError(msg string) response { return result(map[string]string{"error": msg}, true) }
func result(data any, failed bool) response {
	raw, _ := json.Marshal(data)
	return response{Result: toolResult{IsError: failed, Content: []contentBlock{{Type: "text", Text: string(raw)}}}}
}
