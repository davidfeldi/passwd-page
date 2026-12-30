```                                                                                                            
                                                         ▄▄                                                   
                                                         ██                                                   
 ██▄███▄    ▄█████▄  ▄▄█████▄  ▄▄█████▄ ██      ██  ▄███▄██            ██▄███▄    ▄█████▄   ▄███▄██   ▄████▄  
 ██▀  ▀██   ▀ ▄▄▄██  ██▄▄▄▄ ▀  ██▄▄▄▄ ▀ ▀█  ██  █▀ ██▀  ▀██            ██▀  ▀██   ▀ ▄▄▄██  ██▀  ▀██  ██▄▄▄▄██ 
 ██    ██  ▄██▀▀▀██   ▀▀▀▀██▄   ▀▀▀▀██▄  ██▄██▄██  ██    ██            ██    ██  ▄██▀▀▀██  ██    ██  ██▀▀▀▀▀▀ 
 ███▄▄██▀  ██▄▄▄███  █▄▄▄▄▄██  █▄▄▄▄▄██  ▀██  ██▀  ▀██▄▄███     ██     ███▄▄██▀  ██▄▄▄███  ▀██▄▄███  ▀██▄▄▄▄█ 
 ██ ▀▀▀     ▀▀▀▀ ▀▀   ▀▀▀▀▀▀    ▀▀▀▀▀▀    ▀▀  ▀▀     ▀▀▀ ▀▀     ▀▀     ██ ▀▀▀     ▀▀▀▀ ▀▀   ▄▀▀▀ ██    ▀▀▀▀▀  
 ██                                                                    ██                   ▀████▀▀           

    ┌──────┐   zero-knowledge secret sharing          ╭──────────────────╮
    │ ┌──┐ │   for humans & agents                    │  ████░░░░░░░░░   │
    │ │  │ │                                          │  encrypted       │
    │ └──┘ │   encrypted on your device               │  self-destruct   │
    │ ████ │   self-destructing after one read        │  one-time read   │
    │ ████ │   works from browser, cli, or any agent  │  ▓▓▓▓▓▓▓▓▓▓▓▓    │
    └──────┘                                          ╰──────────────────╯

```

# passwd.page
![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/davidfeldi/passwd-page/ci.yml?branch=main)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](https://choosealicense.com/licenses/mit/)


**Client-side encrypted sharing for humans and agents.**

[Go 1.22+](https://go.dev)
[Open Source](https://github.com/davidfeldi/passwd-page)

---

Encrypt text or a file locally and send a link with an expiry. Anyone holding the complete link can retrieve the secret while it is available. Choose a trusted recipient and delivery channel.

## Features

- **End-to-end encrypted** -- AES-256-GCM, client-side
- **Burn-after-read** -- secret is atomically deleted on first retrieval
- **TTL expiry** -- unread secrets auto-expire (5m, 15m, 1h, 24h, 7d, or 30d)
- **Browser UI, CLI tool, MCP tool server** -- choose the client that fits your workflow
- **Single binary, self-hostable** -- Go binary with embedded frontend
- **No accounts or session cookies** -- stateless by design
- **Open source** -- MIT licensed

## How It Works

1. **Encrypt** -- your device generates a random AES-256-GCM key and encrypts the secret.
2. **Store** -- the server receives encrypted data and metadata such as expiry and retrieval policy.
3. **Share** -- you get a URL where the key lives in the fragment, which is never sent over HTTP.

```
https://passwd.page/s/abc123#kG7xR2m...
                      ^^^^^^ ^^^^^^^^^
                 server sees  server NEVER sees
                   (per RFC 3986, fragments are client-only)
```

A database copy contains ciphertext and metadata. The browser relies on the site to deliver trusted JavaScript, which has access to the plaintext and key. Treat complete links as credentials. Browser history, clipboard managers and chat logs may retain them.

## Architecture

```
User's machine                            Your server / passwd.page
─────────────────                         ─────────────────────────
Claude Code / Cursor / GPT
  ↕ stdio (JSON-RPC)
passwd-mcp (local binary)
  ↕ HTTPS (ciphertext + metadata)
  └──────────────────────────────────────→ passwd-server
                                           (stores encrypted blobs)
Browser
  ↕ Web Crypto API (local encryption)
  └──────────────────────────────────────→ passwd-server

CLI
  ↕ pkg/crypto (local encryption)
  └──────────────────────────────────────→ passwd-server
```

The browser, CLI and MCP perform encryption locally.

| Binary | Runs where | Purpose |
|--------|-----------|---------|
| `passwd-server` | Your server or Render/Docker | Hosted service — stores encrypted blobs, serves the web UI |
| `passwd-mcp` | User's machine | MCP tool server — Claude Code spawns it as a local subprocess |
| `passwd` | User's machine | CLI client — encrypt and share from the terminal |

The MCP host can retain tool arguments and results. A plaintext tool exposes secret values to the host. A tool that returns a complete link grants access to that share. Local delivery returns a receipt, but other tools with access to the destination can still read the saved file.

## Quick Start

### Browser

Go to [passwd.page](https://passwd.page), paste a secret, get a one-time link.

### CLI

Install with one line — no Go toolchain required:

```bash
curl -fsSL https://passwd.page/install | sh
```

This drops `passwd-page` and `passwd-mcp` into `/usr/local/bin` (or `$INSTALL_DIR` if set). Checksums are verified against the GitHub Release.

Alternative (needs Go) -- note this installs a binary named `passwd`, which
shadows the system `passwd` command; the curl installer above uses the safer
`passwd-page` name:

```bash
go install github.com/davidfeldi/passwd-page/cmd/passwd@latest
```

Usage (`passwd-page` is the name installed by the curl script; use `passwd` if you built via `go install`):

```bash
# Share a secret
passwd-page create "my-api-key" --ttl 1h --type api_key
# https://passwd.page/s/abc123#kG7x...

# Retrieve (decrypts locally, prints to stdout)
passwd-page get "https://passwd.page/s/abc123#kG7x..."
# my-api-key

# From a file
passwd-page create --file .env --type env_file --ttl 24h

# From stdin
echo "secret" | passwd-page create

# Disable burn-after-read (secret persists until TTL)
passwd-page create --no-burn "reusable secret" --ttl 7d
```

### AI Agent (MCP)

Install the MCP tool server:

```bash
go install github.com/davidfeldi/passwd-page/cmd/passwd-mcp@latest
```

Add to your Claude Code config (`settings.json` or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "passwd": {
      "command": "passwd-mcp",
      "env": {
        "PASSWD_SERVER": "https://passwd.page"
      }
    }
  }
}
```

Not sure what to paste? Run `passwd-mcp --show-config` to print a ready-to-paste
config block (with the absolute binary path filled in). `passwd-mcp --list-tools`
lists the exposed tools.

Before using MCP, configure approved file roots with `PASSWD_MCP_READ_DIR` and `PASSWD_MCP_WRITE_DIR`. Require host approval for each file transfer. Leave `PASSWD_MCP_PLAINTEXT` unset unless you explicitly want the host to see plaintext tool inputs and results. See [MCP setup](docs/mcp.md) for the available tools and permissions.

## Compatibility

Older clients may interpret file contents differently. Use the browser at both ends for legacy browser files. When a legacy file is ambiguous, the browser offers the original decrypted bytes for export. Passphrase creation is unavailable. Send the complete URL only to a trusted recipient.

## API

### `POST /api/secrets`

Create a new encrypted secret.

```json
// Request
{
  "ciphertext": "<base64-encoded ciphertext>",
  "expiresIn": "5m" | "15m" | "1h" | "24h" | "7d" | "30d",
  "burnAfterRead": true,
  "type": "text"
}

// Response (201)
{
  "id": "<secret-id>",
  "expiresAt": "<ISO 8601 timestamp>"
}
```

File size limit: 1 MiB plaintext (client-side enforced). API body limit: 2 MiB.

### `GET /api/secrets/{id}`

Retrieve a secret. If burn-after-read is enabled, the secret is atomically deleted on read.

```json
// Response (200)
{
  "ciphertext": "<base64-encoded ciphertext>",
  "burnAfterRead": true,
  "type": "text"
}

// Response (404) -- expired, burned, or not found
{
  "error": { "code": "not_found", "message": "..." }
}
```

### `GET /health`

```json
{ "ok": true }
```

**Rate limits:** 10 creates/min, 60 reads/min per IP. Static assets are not rate-limited.

## Self-Hosting

### From Source

```bash
git clone https://github.com/davidfeldi/passwd-page
cd passwd.page

# Build the frontend
cd frontend && npm install && npm run build && cd ..

# Build and run the server
go build -o passwd-server ./cmd/passwd-server
./passwd-server -port 8080 -db /var/lib/passwd-page/data.db
```

### Docker

```bash
docker build -t passwd-page .
docker run -v passwd-data:/var/lib/passwd-page -p 127.0.0.1:8080:8080 passwd-page
```

### Render.com (free tier)

For demonstrations only. Local SQLite data on the free plan can disappear before link expiry during restarts or redeployments. For durable hosting, follow [SELF_HOSTING.md](SELF_HOSTING.md).

Fork the repo, connect it to [Render](https://render.com), and it auto-deploys from the Dockerfile. The server reads the `PORT` environment variable that Render provides.

## Configuration


| Variable / Flag        | Default               | Used by  | Description                     |
| ---------------------- | --------------------- | -------- | ------------------------------- |
| `PASSWD_SERVER`        | `https://passwd.page` | CLI, MCP | Server URL                      |
| `PORT` or `-port`      | `8080`                | Server   | HTTP listen port                |
| `-db`                  | `passwd.db`           | Server   | SQLite database path            |
| `--ttl` / `-t`         | `24h`                 | CLI      | Secret TTL (`5m`, `15m`, `1h`, `24h`, `7d`, `30d`) |
| `--burn` / `--no-burn` | burn on               | CLI      | Burn after read toggle          |
| `--server` / `-s`      | (from env)            | CLI      | Override server URL per-command |
| `--file` / `-f`        |                       | CLI      | Read secret from a file         |


## Project Structure

```
passwd.page/
  cmd/passwd-server/     Web server with embedded frontend + SQLite
  cmd/passwd/            CLI client (create, get, version)
  cmd/passwd-mcp/        MCP tool server (JSON-RPC over stdio)
  pkg/crypto/            Shared AES-256-GCM encryption (Go)
  internal/server/       HTTP handlers, middleware (CSP, HSTS, rate limiting)
  internal/storage/      SQLite storage layer, TTL cleanup goroutine
  internal/client/       API client (used by CLI + MCP)
  frontend/              Svelte 5 SPA (SvelteKit, adapter-static)
  e2e/                   Playwright end-to-end tests
  docs/                  Architecture documentation
```

## Security Model

### Encryption

- **Algorithm:** AES-256-GCM with a 256-bit random key and 96-bit IV per encryption
- **Browser:** Web Crypto API (native, hardware-accelerated, no external crypto libs)
- **CLI / MCP:** Go `crypto/aes` + `crypto/cipher` via `pkg/crypto`
- **Encoding:** base64url for keys and ciphertext

### Key Distribution

The decryption key is placed in the URL fragment (`#`). Per [RFC 3986 Section 3.5](https://datatracker.ietf.org/doc/html/rfc3986#section-3.5), the fragment identifier is never sent to the server in HTTP requests. The ID and expiry are visible to the server. Legacy shares also expose their type hint.

### Burn-After-Read

Implemented via atomic `DELETE...RETURNING` in SQLite. The one-time record is deleted from the active store before the response arrives. If delivery fails the sender may need to create a new link. Expiry and deletion do not remove client copies or backups.

### Server Hardening

- **Content Security Policy (CSP)** on all responses
- **HSTS** (HTTP Strict Transport Security)
- **Rate limiting** on API routes (10 creates/min, 60 reads/min per IP)
- **Request body size limits**
- **SQLite file permissions** hardened to `0600`
- **No cookies, no sessions, no auth state** -- access is by knowledge of ID + key

### Explicit Reveal

The recipient page requires clicking a "Reveal Secret" button before decryption occurs. Loading the browser page alone does not retrieve the encrypted content.

### Residual Risks

These are inherent to any browser-based secret sharing and are not unique to passwd.page:

- Browser extensions with page access can read URL fragments
- Clipboard managers may log copied secrets
- Browser history stores full URLs including fragments
- Screenshots and screen recording

### Dependencies

The server uses `go-sqlite3`. The web client bundles `qrcode` for local QR generation.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, the test commands, and
the PR workflow. In short: fork, branch, make sure `go test ./...` and
`npx vitest run` pass, then open a focused pull request.

Code style: `gofmt` for Go, standard Prettier for TypeScript/Svelte. Keep
external dependencies to a minimum, and never weaken the zero-knowledge model.

## Tech Stack


| Layer            | Technology                           |
| ---------------- | ------------------------------------ |
| Backend          | Go (stdlib `net/http`)               |
| Frontend         | Svelte 5 (SvelteKit, adapter-static) |
| Database         | SQLite (WAL mode, `go-sqlite3`)      |
| Crypto (browser) | Web Crypto API (AES-256-GCM)         |
| Crypto (Go)      | `pkg/crypto` (AES-256-GCM)           |
| Deployment       | Single binary via `go:embed`         |


## License

```
MIT License -- Copyright (c) 2026 passwd.page contributors
```

See [LICENSE](LICENSE) for the full text.

---

Built for the age of agents. [passwd.page](https://passwd.page)