package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"github.com/davidfeldi/passwd-page/internal/protocol"
)

// JSON-RPC types

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCP types

type serverInfo struct {
	ProtocolVersion string  `json:"protocolVersion"`
	Capabilities    caps    `json:"capabilities"`
	ServerInfo      nameVer `json:"serverInfo"`
}

type caps struct {
	Tools *struct{} `json:"tools"`
}

type nameVer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type tool struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	InputSchema toolSchema `json:"inputSchema"`
}

type toolSchema struct {
	Type       string              `json:"type"`
	Properties map[string]property `json:"properties"`
	Required   []string            `json:"required"`
}

type property struct {
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Default     any      `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
}

type toolResult struct {
	IsError bool           `json:"isError,omitempty"`
	Content []contentBlock `json:"content"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Tool definitions

// Generate discovery and dispatch permissions from one operator policy.
func tools() []tool {
	prop := func(description string) property { return property{Type: "string", Description: description} }
	url := prop("Complete share link including fragment. The host can retain this input.")
	path := prop("Single filename in the directory authorized by the operator.")
	receipts := os.Getenv(receiptDir) != ""
	receipt := prop("Single cancellation receipt filename in the dedicated private directory. Requires separate local approval. Older servers may return a link without a receipt.")
	schema := func(field string, input property, hint string) toolSchema {
		s := toolSchema{Type: "object", Required: []string{field}, Properties: map[string]property{
			field:             input,
			"ttl":             {Type: "string", Description: "Expiration", Default: protocol.DefaultTTL, Enum: protocol.TTLs},
			"type":            {Type: "string", Description: "Semantic hint", Default: hint, Enum: protocol.Types},
			"burn_after_read": {Type: "boolean", Description: "Remove on first retrieval", Default: true},
			"legacy":          {Type: "boolean", Description: "Create for an older server. The type hint is visible to the server. Older clients can lose file data. Use an updated reader.", Default: false},
		}}
		if receipts {
			s.Properties["receipt"] = receipt
		}
		return s
	}
	list := []tool{
		{Name: "deliver_secret", Description: "Save to an approved private local file. Returns saved status and byte count. Requires PASSWD_MCP_WRITE_DIR and PASSWD_MCP_APPROVER.",
			InputSchema: toolSchema{Type: "object", Required: []string{"url", "path"}, Properties: map[string]property{"url": url, "path": path, "raw": {Type: "boolean", Description: "Keep the original legacy payload bytes"}}}},
	}
	if receipts {
		list = append(list, tool{Name: "revoke_secret", Description: "Cancel future reads using a locally approved receipt. Existing copies cannot be recalled.", InputSchema: toolSchema{Type: "object", Required: []string{"receipt"}, Properties: map[string]property{"receipt": receipt}}})
	}
	if os.Getenv(readDir) != "" {
		list = append(list, tool{Name: "share_file", Description: "Share an approved file up to 1 MiB. Returns the complete link to the host.", InputSchema: schema("path", path, "file")})
	}
	if os.Getenv("PASSWD_MCP_PLAINTEXT") == "true" {
		list = append(list,
			tool{Name: "share_secret", Description: "Send plaintext through the host and return a complete share link.", InputSchema: schema("secret", prop("Plaintext visible to the host"), "text")},
			tool{Name: "retrieve_secret", Description: "Return decrypted text to the host. Use deliver_secret for files and legacy links.", InputSchema: toolSchema{Type: "object", Required: []string{"url"}, Properties: map[string]property{"url": url}}},
		)
	}
	return list
}

var version = "dev"

const mcpUsageText = `passwd-mcp — MCP tool server for passwd.page (JSON-RPC over stdio)

It is normally launched by an MCP client (Claude Code, Claude Desktop), not
run by hand. With no arguments it speaks MCP on stdin/stdout.

Default tool: deliver_secret (requires file approval configuration)

Usage:
  passwd-mcp [flags]

Flags:
  --show-config   Print a ready-to-paste mcpServers config block
  --list-tools    Print the tool names this server exposes
  --version       Print the version
  -h, --help      Show this help

Environment:
  PASSWD_MCP_WRITE_DIR   Absolute private output directory
  PASSWD_MCP_READ_DIR    Optional approved input directory for share_file
  PASSWD_MCP_RECEIPT_DIR Optional private directory for cancellation receipts
  PASSWD_MCP_APPROVER    Absolute path to a host approval executable
  PASSWD_MCP_PLAINTEXT   Set true to expose share_secret and retrieve_secret
  PASSWD_SERVER   Server URL (default: https://passwd.page)
`

func showConfig() {
	server := os.Getenv("PASSWD_SERVER")
	if server == "" {
		server = "https://passwd.page"
	}
	bin, err := os.Executable()
	if err != nil || bin == "" {
		bin = "passwd-mcp"
	}
	env := map[string]string{"PASSWD_SERVER": server}
	for key, fallback := range map[string]string{
		"PASSWD_MCP_WRITE_DIR": "/home/me/private/inbox",
		"PASSWD_MCP_APPROVER":  "/home/me/bin/confirm-transfer",
	} {
		if env[key] = os.Getenv(key); env[key] == "" {
			env[key] = fallback
		}
	}
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"passwd": map[string]any{
				"command": bin,
				"env":     env,
			},
		},
	}
	out, _ := json.MarshalIndent(cfg, "", "  ")
	fmt.Fprintln(os.Stderr, "Set the private directory and approval executable paths before using this configuration.")
	fmt.Println(string(out))
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-h", "--help", "help":
			fmt.Print(mcpUsageText)
			return
		case "--version", "-v", "version":
			fmt.Println(version)
			return
		case "--show-config":
			showConfig()
			return
		case "--list-tools":
			for _, t := range tools() {
				fmt.Println(t.Name)
			}
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\nrun \"passwd-mcp --help\" for usage\n", os.Args[1])
			os.Exit(1)
		}
	}

	log := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	scanner := bufio.NewScanner(os.Stdin)
	// Increase buffer for large secrets.
	scanner.Buffer(make([]byte, 64*1024), 8<<20)

	log("passwd-mcp server started")

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			log("invalid JSON")
			continue
		}

		// Notifications have no id — no response needed.
		if req.ID == nil {

			continue
		}

		resp := handle(req)
		resp.JSONRPC = "2.0"
		resp.ID = req.ID

		out, err := json.Marshal(resp)
		if err != nil {
			log("marshal error: %v", err)
			continue
		}
		fmt.Fprintf(os.Stdout, "%s\n", out)
	}

	if err := scanner.Err(); err != nil {
		log("stdin error: %v", err)
		os.Exit(1)
	}
}

func handle(req request) response {
	switch req.Method {
	case "initialize":
		return response{Result: serverInfo{
			ProtocolVersion: "2024-11-05",
			Capabilities:    caps{Tools: &struct{}{}},
			ServerInfo:      nameVer{Name: "passwd-mcp", Version: version},
		}}

	case "tools/list":
		return response{Result: struct {
			Tools []tool `json:"tools"`
		}{Tools: tools()}}

	case "tools/call":
		return handleToolCall(req.Params)

	default:
		return response{Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}
