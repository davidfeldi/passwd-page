# Contributing to passwd.page

Thanks for your interest! passwd.page is a small, dependency-light project and
contributions are welcome — bug fixes, features, docs, and security reports.

## Ground rules

- **Keep dependencies minimal.** 1 Go dependency (`go-sqlite3`), 1 frontend
  runtime dependency (`qrcode`). New deps need a strong justification.
- **Never weaken the zero-knowledge model.** The server must never see plaintext
  or keys. If a change could let the server decrypt secrets, it won't be merged.
- **Match the surrounding style.** `gofmt` for Go, Prettier defaults for
  TypeScript/Svelte.

## Local setup

Release builds use **Go 1.26** with a C compiler and **Node 22**. The module retains the Go 1.22 language level. The end-to-end suite uses Python 3 with sqlite3 for disposable expiry fixtures and Unix test helpers.

```bash
git clone https://github.com/davidfeldi/passwd-page
cd passwd-page

# Build the frontend (required before building/running the server)
make install-deps
make frontend

# Run the server with the embedded frontend
go run ./cmd/passwd-server -port 8080 -db /tmp/passwd-dev.db
```

The CLI and MCP server build independently:

```bash
go build ./cmd/passwd
go build ./cmd/passwd-mcp
```

## Running the tests

```bash
# Go unit tests
go test ./...

# Frontend crypto tests (vitest)
cd frontend && npx vitest run && cd ..

# End-to-end tests (each starts its own loopback server and disposable database)
(cd e2e && npx playwright install chromium)
make e2e
```

Run `make test e2e` for a complete feature. CI also runs the race detector, vet,
a container replacement check and a previous-reader check. To include the
v3.0.3 CLI and old-server rollback tests locally, use a checkout containing
that tag and run the following from the repository root.

```sh
previous=$(./e2e/build-previous.sh)
PASSWD_PREVIOUS_CLI="$previous/passwd" PASSWD_PREVIOUS_SERVER="$previous/passwd-server" make test e2e
```

The script builds the historical CLI and HTTP API in a new temporary directory.
It substitutes a loopback listener and placeholder static index for the old
server. Tests use disposable data. CI rehearses packaging on Linux amd64 with publication disabled.
On release tags, GoReleaser prepares a draft. The workflow checks archive
contents, versions, readiness and embedded HTML. Publication uses the draft
ID only after every uploaded file, including the checksum list, matches the
local build. Update the Homebrew formula
path in the workflow if a GoReleaser upgrade changes its output layout.

## Pull request workflow

1. Fork the repo and create a feature branch off `main`
   (`git checkout -b fix/some-thing`).
2. Make your change with tests where it makes sense.
3. Run `gofmt -w` and the test suites above.
4. Open a PR describing **what** changed and **why**. Link any related issue.

Keep PRs focused — one logical change per PR is much easier to review.

## Reporting security issues

Use the [private reporting form](https://github.com/davidfeldi/passwd-page/security/advisories/new).
Read the [security policy](SECURITY.md) for supported releases and disclosure
guidance. Keep sensitive reports out of public issues and pull requests.

## Reporting bugs / requesting features

Use the issue templates. Include your OS, the binary and version
(`passwd-page version`), and exact steps to reproduce.
