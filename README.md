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

Encrypt text or a file locally and send a link with an expiry. For ordinary shares, anyone holding the complete link can retrieve the secret while it is available. Choose a trusted recipient and delivery channel.

## Features

- **End-to-end encrypted** -- AES-256-GCM, client-side
- **Burn-after-read** -- secret is atomically deleted on first retrieval
- **Sender revocation** -- cancel future reads using a private receipt for new versioned shares
- **TTL expiry** -- unread secrets auto-expire (5m, 15m, 1h, 24h, 7d, or 30d)
- **Browser UI, CLI tool, MCP tool server** -- choose the client that fits your workflow
- **Single binary, self-hostable** -- Go binary with embedded frontend
- **No accounts or session cookies** -- stateless by design
- **Open source** -- MIT licensed

## How It Works

1. **Encrypt** -- for an ordinary share, your device generates a random AES-256-GCM key and encrypts the secret.
2. **Store** -- the server receives encrypted data and metadata such as expiry and retrieval policy.
3. **Share** -- you get a URL where the key lives in the fragment, which is never sent over HTTP.

```
https://passwd.page/s/v3_<id>#v3.text.<key>
                      public | private fragment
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

The browser, CLI and MCP perform encryption locally. The [protocol guide](docs/architecture/crypto-protocol.md) describes the payloads and trust boundary.

| Binary | Runs where | Purpose |
|--------|-----------|---------|
| `passwd-server` | Your server or Render/Docker | Hosted service — stores encrypted blobs, serves the web UI |
| `passwd-mcp` | User's machine | MCP tool server — Claude Code spawns it as a local subprocess |
| `passwd` | User's machine | CLI client — encrypt and share from the terminal |

The MCP host can retain tool arguments and results. A plaintext tool exposes secret values to the host. A tool that returns a complete link grants access to that share. Local delivery returns a status and byte count, but other tools with access to the destination can still read the saved file.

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

The examples below use the installer name `passwd-page`. A local `make build`
produces `./passwd`. Check that your server and clients support the new link
format before switching from a previous release.

```bash
# Pass text through stdin to keep it out of process arguments.
printf '%s' "$API_KEY" | passwd-page create --ttl 1h --type api_key

# Read a complete link from stdin. Text goes to stdout.
printf '%s' "$LINK" | passwd-page get -

# Share a file and save the result to a new private path on the recipient.
passwd-page create --file .env --type env_file --ttl 24h
printf '%s' "$FILE_LINK" | passwd-page get - --output ./received.env
```

Use `--binary` to send stdin as a file, including valid UTF-8. The `--type`
option is a semantic hint. Use `--no-burn` to allow repeat reads until expiry. A file may contain up to
1 MiB, including zero bytes. A link, QR code or terminal transcript can grant
access to the share. Keep all three private.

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
        "PASSWD_SERVER": "https://passwd.page",
        "PASSWD_MCP_WRITE_DIR": "/home/me/private/inbox",
        "PASSWD_MCP_APPROVER": "/home/me/bin/confirm-transfer"
      }
    }
  }
}
```

Replace these paths with a private destination and a trusted confirmation
program. `passwd-mcp --show-config` prints a starter configuration with the
binary path. Add the approval settings before use. `passwd-mcp --list-tools`
lists the tools enabled in the current environment.

**Upgrading MCP** — The default `deliver_secret` writes to a new local file and
returns a delivery confirmation. Set `PASSWD_MCP_READ_DIR` to offer approved file sharing.
Existing workflows using `share_secret` or `retrieve_secret` require explicit
`PASSWD_MCP_PLAINTEXT=true`. Those tools expose plaintext to the host.
See [MCP setup and migration](docs/mcp.md).

## Cancel a share

On an updated server, the sender can revoke a new ordinary or protected link
without an account. In the browser, choose **Revoke link** and confirm. To
cancel later, choose **Save receipt** before leaving the result page. Return
to the same site and choose **Open receipt** to load it. Opening the file
prompts for confirmation.

```sh
# Run in a private directory. Send only the link printed to stdout.
printf '%s' "$API_KEY" | passwd-page create --receipt ./sender.json

# Later, using the same server
passwd-page revoke --receipt ./sender.json
```

A receipt gives its holder permission to cancel the share. It contains no
decryption key. Keep it out of chat, source control and shared download
folders. The service does not issue replacements. If creation succeeds but
the receipt cannot be saved, the CLI prints a warning and still returns the
recipient link. Check the warning before sending that link. For MCP, use a
[separate approved receipt directory](docs/mcp.md#optional-cancellation-receipts).

Cancellation stops future retrievals. Recipients can keep copies they already
received, including transfers in progress. Legacy links and shares created
before this update do not have receipts.

## Compatibility

Upgrading from v3.0.3 or earlier? Read the [v4.0.0 migration notes](docs/releases/v4.0.0.md) before switching clients.

| Link | Create and receive | How to use it |
|---|---|---|
| Ordinary v3 | Browser, CLI and MCP | Default for new shares. Upgrade readers first. |
| Legacy | Browser, CLI and MCP | For older hosts, choose legacy mode, CLI `--legacy` or MCP `legacy: true`. Use updated readers for files. |
| Protected v3p | Browser only | Requires server opt-in and a separate passphrase. CLI and MCP decline before retrieval. |

Version numbers here describe the **link format**. Earlier app releases including
v3.0.3 use legacy links. A client never silently switches formats. Older
browsers and plaintext tools can lose file data. Use `--output PATH` or
redirect CLI stdout for legacy reads. In MCP use `deliver_secret` for every
legacy link, including text. For ambiguous
legacy browser files, use the original-byte export, CLI `--raw --output PATH`
or MCP `raw: true` to preserve the original decrypted data.

Protected creation is off by default. When enabled, share the complete link and
passphrase separately. Enter the passphrase before clicking **Reveal Secret**.
After a typo, retry in the same tab. Reloading can lose the only remaining copy.
See [protected sharing and rollout](docs/architecture/protected-sharing.md).

## API

Create with `POST /api/v3/secrets` and retrieve explicitly with
`POST /api/v3/secrets/{id}/consume`. Loading the page leaves the record intact.
The legacy `GET /api/secrets/{id}` can consume a legacy one-time share.
See the [API reference](docs/architecture/api-spec.md) for payloads, limits
and error codes, and [URL formats](docs/architecture/url-scheme.md) for link handling.

## Self-Hosting

### From Source

```bash
git clone https://github.com/davidfeldi/passwd-page
cd passwd-page

# Build the frontend
make frontend

# Build and run the server
go build -o passwd-server ./cmd/passwd-server
./passwd-server -bind 127.0.0.1 -port 8080 -db ./passwd.db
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

For readiness, storage, proxy trust, metrics and feature switches, see the
[self-hosting configuration reference](SELF_HOSTING.md#configuration-reference).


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
  cmd/passwd/            CLI client (create, get, revoke, version)
  cmd/passwd-mcp/        MCP tool server (JSON-RPC over stdio)
  pkg/crypto/            Shared AES-256-GCM encryption (Go)
  internal/server/       HTTP handlers, middleware (CSP, HSTS, rate limiting)
  internal/storage/      SQLite storage layer, TTL cleanup goroutine
  internal/client/       HTTP transport for CLI and MCP
  internal/protocol/     Wire types, size limits, TTLs and hints
  internal/sharing/      Go link validation, encoding, create and consume
  internal/localfile/    Private, exclusive file exports
  frontend/src/lib/sharing/  Browser create, reveal and file handling
  frontend/              Svelte 5 SPA (SvelteKit, adapter-static)
  e2e/                   Playwright end-to-end tests
  docs/                  Architecture documentation
```

## Security Model

[Report a vulnerability privately](https://github.com/davidfeldi/passwd-page/security/advisories/new).
See [SECURITY.md](SECURITY.md) for release support and disclosure guidance.

### Encryption

- **Algorithm:** AES-256-GCM with a fresh 96-bit IV. Ordinary links use a random key. Protected links use a [derived key](docs/architecture/crypto-protocol.md).
- **Browser:** Web Crypto API (native, hardware-accelerated, no external crypto libs)
- **CLI / MCP:** Go `crypto/aes` + `crypto/cipher` via `pkg/crypto`
- **Encoding:** base64url for keys and ciphertext

### Key Distribution

For ordinary links, the decryption key is placed in the URL fragment (`#`). Per [RFC 3986 Section 3.5](https://datatracker.ietf.org/doc/html/rfc3986#section-3.5), the fragment identifier is never sent to the server in HTTP requests. The ID and expiry are visible to the server. Legacy shares also expose their type hint.

### Burn-After-Read

Implemented via atomic `DELETE...RETURNING` in SQLite. The one-time record is deleted from the active store before the response arrives. If delivery fails the sender may need to create a new link. Expiry and deletion do not remove client copies or backups.

### Server Hardening

- **Content Security Policy (CSP)** on all responses
- **HSTS** (HTTP Strict Transport Security)
- **Rate limiting** on API routes (10 creates/min, 60 reads/min per IP)
- **Request body size limits**
- **SQLite file permissions** hardened to `0600`
- **No user accounts or session cookies** for sharing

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
