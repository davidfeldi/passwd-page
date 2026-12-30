# Reliable sharing across the browser, CLI and MCP

**Implementation plan · baseline `8dfc4ba` · release candidate `e2e24a4`**

See the [independent review and follow-up phases](review-follow-up.md) for the later fixes, cancellation receipts and disclosure policy.

## Implementation results

The local candidate includes the ordinary sharing changes and the browser-only
protected profile. **Protected creation remains off by default.** The agent
[review record](../architecture/protected-sharing.md#review-and-rollout) covers
functional behavior. General enablement and publication remain open.

| Checkpoint | Evidence from the local build |
|---|---|
| A–F | Built in a clean archive with locked npm installs. Original Chromium journeys, CLI and MCP checks, request privacy tests and Docker volume replacement passed. A separate second build picked up a changed Go source and embedded asset. |
| G–J | Explicit consumption, legacy compatibility, concurrent reads, readiness under disk pressure, interrupted delivery, local assets and CSP passed. Scheduled cleanup removed a synthetic expired SQLite row and the process shut down cleanly. |
| K–L and N | All nine sender and reader combinations passed Unicode text, binary, empty file and 1 MiB comparisons. Oversize rejection, expiry, reusable reads, throttling and the previous v3.0.3 CLI check passed. |
| R, M and P | Protected text and 1 MiB file round trips, wrong-passphrase local retry, unsupported clients, form cleanup, expiry, interrupted transfers and read-after-disable passed. The default-on release is held. |

The complete run passed Go tests, the Go race detector, vet, TypeScript,
30 Vitest tests and 31 Playwright scenarios including the previous CLI.
This run used Go 1.25.9 on macOS, local Chromium and Docker. The release
workflow dependency was checked locally. GitHub-hosted CI, packaging and
publication have not run. A local Darwin linker warning during race testing
did not fail the run.

### Rollout

1. Deploy readers on a persistent volume, retaining the original data path.
   Use `PASSWD_DISABLE_V3_WRITES=true` to stage the upgrade or pause new v3
   writes. Keep legacy retrieval active. Verify [readiness](../../SELF_HOSTING.md)
   and restart persistence before allowing new links.
2. Upgrade senders with their readers. For older installations explicitly
   choose legacy mode. Migrate MCP file approvals and caller expectations
   using the [MCP guide](../mcp.md). Keep plaintext tools disabled by default.
3. Leave `PASSWD_PROTECTED_CREATION` unset for general use pending independent
   security review. For an opt-in evaluation, disable this flag again to
   withdraw creation. Serve already-issued links until they expire. Roll back
   browser changes with their matching embedded assets and CSP policy.

## Original work breakdown

[Open the interactive flow mock](./sharing-flows.html) · [Parallel work map](#parallel-work-map) · [Release checks](#release-checks) · [Coverage](#coverage)

**Goal** — A recipient using any supported client gets the exact text or file the sender shared. A client that cannot handle a link stops before spending a read. An operator can predict how long a share lasts, what the server records and what an agent sees.

Keep the embedded frontend, Go HTTP server, client-side encryption and single-instance SQLite. The two clients written in Go will share the full create and consume workflow. The browser will implement the same contract with native browser facilities. Revocation, accounts, new databases and a public SDK are outside this repair.

## Parallel work map

Each letter is one independently reviewable change with a runnable user story. **Start A–F immediately. Start review R in parallel.** Phases describe outcomes, not synchronization barriers. Start a successor as soon as its own predecessors land. For example, G can ship a working browser journey while H is still being built.

| Phase | Owner and branch | User can… | Needs before integration | Exclusive edit area |
|---|---|---|---|---|
| 1 | A · `fix/real-e2e` | Verify a release from a clean checkout | None | Build, workflows, E2E runner and original suite |
| 1 | B · `fix/browser-safety` | Create a normal link with accurate privacy choices | None | Web shell, home, sender, recipient, README |
| 1 | C · `refactor/cli-sharing` | Send and receive legacy data with strict size and link checks | None | CLI, Go client, new Go sharing and policy modules |
| 1 | D · `fix/private-requests` | Share through a direct or trusted proxy without sensitive request logs | None | Server middleware, route wiring, metrics, security docs |
| 1 | E · `fix/mcp-handoff` | Save a share locally without returning the contents to the agent | None | MCP executable, local file policy, MCP guide |
| 1 | F · `fix/durable-hosting` | Restart or upgrade without losing unread links | None | Deployment, self-host guide, restart scenario |
| 1 | R · `design/protected-sharing` | Know exactly what protected sharing must guarantee | None | Protected format decision and independent review |
| 2 | G · `feat/explicit-reveal` | Create and explicitly reveal a versioned text link in the browser | B, D | Browser text workflow, versioned routes, SQLite IDs |
| 2 | H · `refactor/mcp-sharing` | Use identical validation and legacy file handling in both Go clients | C, E | Go sharing and MCP adapter |
| 2 | I · `fix/storage-readiness` | Detect an unavailable or full store before accepting writes | D, F | Operational checks, server startup, deployment checks |
| 2 | J · `fix/local-browser-assets` | Use the embedded application without external scripts or fonts | B, D | HTML build, CSP, static assets |
| 3 | K · `feat/go-versioned-sharing` | Exchange new text and files through CLI and MCP | G, H | Go workflow, wire adapter, Go commands |
| 3 | L · `feat/browser-files` | Send and download the same bytes in the browser | G | Web file workflow and file fixtures |
| 3 | M · `feat/protected-sharing` | Create and unlock a protected browser share | G, approved R | Dedicated protected workflow, profile registration |
| 4 | N · `release/client-matrix` | Use all nine sender/reader combinations | A, K, L | Interop suite, compatibility docs, ordinary write defaults |
| 4 | P · `release/protected-sharing` | Turn on reviewed passphrase support safely | M, N, J, independent implementation sign-off | Protected release switch, product copy, protected checks |

**When only three workers are available**, start B, D and C. Give the next slots to E, G as soon as eligible, and A. Schedule F before I, then pull eligible work from the table. The coordinator can prepare R and request independent review without tying up a worker. A fourth worker can start E immediately. Give H priority if K would otherwise be blocked. An outstanding review only holds the protected feature.

```text
B + D  →  G  →  L ──────────────┐
          └──→  K  ←  H  ← C + E│
                └───────────────┴→ N ← A

D + F  →  I ─┐
B + D  →  J ─┴→ ordinary release with N

G + R  →  M  →  implementation review  →  P after the ordinary release
```

### How agents stay independent

- Use one worktree and branch per letter. Base independent tasks on the same revision. Branch dependent tasks from a revision containing their listed requirements. No editing another owner's worktree.
- Each owner delivers the interaction, necessary client, server and store changes, example, failure behavior and acceptance scenario together. Reuse existing layers when they already meet the story. A storage migration solely to satisfy a checklist is unnecessary.
- Every owner can add a distinct `e2e/tests/<letter>-*.spec.ts` or package-local test. A alone changes shared runner files. Until A lands, use a temporary untracked Playwright config in each worktree pointing at an isolated prestarted server. Allocate distinct ports and temporary DBs. Never reuse an unrelated listener, the developer DB or a public host. The final runner must accept a per-worktree origin.
- D establishes separate route registration, policy and CSP files. G owns `internal/server/shares_v3.go`, storage ID creation, and the two Svelte route entry points after B. I owns new readiness files, startup and operational wiring. J owns the extracted CSP policy. G, I and J must not concurrently edit `server.go` or `middleware.go`. D leaves small registration calls in place for existing routes. G extends the share registration file, I extends the operations registration file, J extends the CSP file.
- G leaves separate text, file and protected workflow entry points with an unsupported result for unimplemented profiles. L and M then edit only their own modules, child views and tests. Ordinary file and protected tests own distinct fixtures. M uses the same payload contract without waiting for L's UI. P verifies the combined protected-file path.
- B owns shared README and landing copy in phase 1. Others write domain guides or PR notes. N consolidates ordinary claims and P consolidates protected claims. A owns Makefile and CI through phase 3. N changes the release matrix after A. Each PR states its dependency IDs, test evidence, compatibility impact and rollback. No PR may require another unmerged implementation to make its own demonstration work.
- Write tests alongside the work. Per project guidance, execute the acceptance checks once the whole feature slice is ready and run the full suites at release checkpoints. No test loop after every edit.

### Work that can start before an integration dependency lands

| Owner | Start independently | Wait only for |
|---|---|---|
| G | Prepare the v3 text and file fixtures and the SQLite compatibility scenario in new files. | B's working routes and D's registration files for the real browser journey. |
| H | Define a single expected result table for CLI exits, MCP receipts and domain errors. | C and E to replace the temporary adapter. |
| I, J | Prepare restart and capacity fixtures, and a local-only browser request assertion, respectively. | Their deployment and HTTP integration points. |
| K, L | Start with G's published fixtures, in separate Go and web modules. | Real v3 endpoints for end-to-end acceptance. K also needs H for command integration. |
| M | Prepare mock states and retry scenarios using synthetic results. | Approved R for implementation and G for a live round trip. |
| N | Prepare the matrix and byte comparisons while K and L build readers. | A, K and L to verify all combinations. |

The coordinator merges completed slices as they pass. If two active slices need the same additional file, the current owner makes that integration change once and publishes the resulting commit. Other branches continue against the agreed interface.

## Decisions agents can depend on

These are proposed defaults for this plan. Record changes here before parallel implementations diverge.

| Decision | Contract |
|---|---|
| Legacy compatibility | Existing 32-hex IDs and ordinary links retain their current wire representation. Normalize valid hex consistently. Keep existing readers throughout the longest issued TTL. Reserve v2 for the old browser experiment. Never silently reinterpret protected data as ordinary text. |
| New link | Preserve the `/s/[id]` browser route. Use a disjoint identifier such as `v3_<32 lowercase hex>` for ordinary shares and `v3p_<32 lowercase hex>` for reviewed protected shares. The fragment carries the versioned client information, including the payload kind and required private material. Treat hints as untrusted. Keep filename, semantic type and content inside the encrypted payload. The prefix exposes protection mode, a documented trade-off. |
| Server and SQLite | New creates use `POST /api/v3/secrets`. Explicit reads use `POST /api/v3/secrets/{id}/consume`. Store the full prefixed ID in the existing TEXT primary key. No table rewrite or version column needed. Legacy GET only admits 32 hex characters. New routes reject legacy, unknown or unsupported profiles before touching a row. SQL uses the full ID with the existing expiry predicate and atomic deletion. Verify old-server rollback against the same DB. |
| Data and budgets | A payload is text or bytes, plus an optional semantic hint. For ordinary v3, encode one bounded UTF-8 JSON payload with a kind, hint and either text or a file containing name, media type and base64 data. Preserve bytes exactly. Encode the outer encrypted bytes once as unpadded base64url. Limit files to 1,048,576 bytes, decoded outer data to 1,572,864 bytes and the JSON request to 2,097,152 bytes. Bound metadata and verify actual encoded lengths before POST. Server limits apply to the opaque transport. |
| Public behavior | Default 24h and one retrieval. Keep all six TTLs, eight hints and reusable shares. Uniform 404 for missing, expired or consumed shares. Stable structured errors for invalid input, unsupported media type, excessive size, throttling and unavailable storage. Rate-limit creates and consumes by operation. A consume POST spends the read budget. Never automatically retry or downgrade a consume. |
| Rollout | G provides opt-in v3 writing and default v3 reading on upgraded servers. K and L do the same in clients. N switches ordinary creation after cross-client verification. Retain explicit legacy creation for old installations during migration. Keep protected creation disabled until P. Neither an unsupported server nor a network error may trigger silent fallback. |
| Test data | Commit synthetic legacy text, raw binary, browser file and reusable fixtures with expected bytes. G publishes ordinary v3 fixtures and negative cases. C owns legacy Go fixtures. B owns legacy browser fixtures. R defines protected acceptance properties. The shared fixtures are a compatibility contract, not another implementation. |

### Shared client ownership

| Module | Owns | Stays with caller |
|---|---|---|
| Go `internal/protocol` | TTL and type policy, limits, version identifiers, wire shapes and error codes. No I/O or encryption. | The server keeps its own validation at the HTTP entry point using this policy. |
| Go `internal/sharing` | Parse and validate links, select an allowed origin, encode payloads, orchestrate existing crypto, create and consume. Return a typed link or byte-preserving result. | CLI flag parsing and streams, MCP schemas, permissions, confirmation, file destinations and receipts. |
| Go `internal/client` and `pkg/crypto` | HTTP transport and typed status mapping in the first. Existing native encryption operations in the second. | No filesystem or UI policy. The HTTP module never handles full share links or decrypted data. |
| Web `frontend/src/lib/sharing/` | Typed create and reveal workflows, link parsing, format handling and errors. Keep Web Crypto and fetch behind the existing library modules. | Svelte handles form state, consent, presenting results, clipboard and downloads. |

**Interface to agree on** — create accepts a payload and options, then returns a share link and absolute expiry. Inspect accepts a link and an origin policy, performs no I/O and returns a supported descriptor or a typed failure. Consume takes an inspected descriptor after local preflight and returns bytes plus metadata or a typed failure. Never serialize a private descriptor to a log or send its fragment to the HTTP module. Derive TypeScript options and labels from one list and compare them with Go policy using fixtures. Introduce no new runtime dependency just to share enums.

## Phase 1 — Stop unsafe or misleading behavior

### A · A contributor can verify a real build

**Change** — Fix `Makefile`, `.gitignore`, the E2E lockfile, `e2e/playwright.config.ts`, `e2e/tests/secrets.spec.ts`, CI and release workflows. Build current frontend assets before embedding. Rebuild the three commands when sources change. Make `make e2e` start the correct `passwd-server`, run Chromium and tear down. Repair the original tests to use `/share`, a valid missing ID and accessible alert/heading locators. Use isolated data and deterministic ports. Make tag publication depend on checks for that exact commit.

**Acceptance** — A clean checkout with documented prerequisites runs the four original journeys. Verify a second build includes a modified fixture asset and Go change. A failed check blocks publication in a dry run. No persistent browser traces, real links or database files become artifacts. Revert the runner independently if required and keep publishing gated.

### B · The browser offers only working choices

**Change** — In `frontend/src/routes/`, remove the broken protected-create option, stale hero claims and misleading agent promises. State who sees plaintext and what deletion covers. Keep ordinary text and browser file sharing. Show the actual expiry timestamp, complete-link warning and a conditional one-time warning before retrieval. Clear sender input and passphrase state on success. Offer clear on the revealed view. Preserve original bytes for ambiguous legacy files and offer a download when text decoding would lose data. Use a separate legacy reader in `frontend/src/lib/sharing/legacy.ts`. Update README, including audit evidence and QR dependency. See mock 01–03 and 06.

**Acceptance** — Create, copy and reveal Unicode. Opening a page or a malformed link makes zero retrieval calls. A legacy browser file downloads intact. A raw non-UTF-8 sample can be saved intact. Ordinary text resembling file JSON remains recoverable. Unavailable protection cannot be selected or submitted. Clear removes displayed data and the page explains the limits of that action. Keep the disabled state on rollback.

### C · CLI sharing has one safe path

**Change** — Extract the Go modules above through `cmd/passwd` and drive them against the existing server. Keep legacy wire behavior and output stable. Factor version-neutral creation, inspection and consumption out of command parsing. Use one normalized base URL for requests and links. Require remote HTTPS, support loopback development, validate the exact link path and fragment before any read, and reject unexpected redirects. Accept links on stdin. Read at most the allowed size plus one byte from an input stream, reject oversize before upload and keep binary output byte-exact. Give users an explicit file destination and an original-bytes mode for ambiguous legacy data.

**Acceptance** — CLI → CLI and CLI → browser text, reusable read, byte-exact redirected output, empty file, 1 MiB success, 1 MiB + 1 rejection with zero POSTs, malformed link with zero reads, explicit origin and environment precedence. Decode a known legacy browser file on explicit export. Verify diagnostics never contain a link or key. No MCP edits.

### D · A user gets private, predictable responses

**Change** — In `internal/server`, apply no-store before any API early return. Give unmatched API traffic JSON errors instead of the SPA shell. Enforce the documented request content type, one complete JSON body and consistent 400/413/415/429 errors. Classify rates by operation. Use the direct peer unless it is an explicitly trusted proxy. Validate the forwarded chain from the trusted end. Replace full request paths and IPs in logs with a route template, status, timing and request ID. Default metrics off, require header authorization when enabled. Retire query credentials. Keep `/health` cheap. Tie limiter cleanup to shutdown. Document the trust settings in `docs/architecture/security-headers.md`.

**Acceptance** — Exercise real create/reveal, not-found, invalid request, oversize, throttling and injected store errors through the full router. Check no-store on every response, including errors. Compare direct and trusted-proxy client attribution and malformed chain fallback. Verify metrics off, unauthorized and authorized cases. Search captured logs for synthetic identifiers, paths, IPs, tokens and secret material. Preserve safe defaults on rollback.

### E · An agent can deliver a secret without returning its contents

**Change** — In `cmd/passwd-mcp` and a dedicated local file module, implement a restricted receipt-only delivery tool against the existing client. Default to restricted capability exposure. Require operator-configured roots, an approved destination and host authorization before transfer. Fail closed when required approval cannot be established. Keep plaintext tools explicitly opt-in and document that tool inputs and complete links may enter host history. Apply bounded regular-file reads, no path escape, private exclusive output creation, cleanup after failure and no silent overwrite. Preflight the destination before spending a read. Return a minimal receipt and MCP `isError` on tool failures. Remove IDs, paths and secret values from logs. Keep the current transport behind one small adapter that H replaces.

**Acceptance** — Through JSON-RPC stdio, deliver a CLI-created synthetic binary to a private file and compare bytes. Receipt and logs contain no contents or full URL. Denied approval, unapproved roots, unsafe paths, existing output and missing directory permissions leave the share available. Validate exact size and oversize. Verify an unavailable secret produces `isError: true`. Verify plaintext tools are absent by default and clearly labeled when enabled. Document the intentional change to tool availability. See mock 07.

### F · Self-hosted links survive a restart

**Change** — Make the Compose and standalone Docker instructions use durable data paths. Verify ownership and permissions for SQLite and sidecar files. Keep the existing systemd path consistent. Label free Render storage as ephemeral and provide a persistent alternative. Document one replica, TLS termination, private backend access and the effect of restoring older backups on consumed links. Own `Dockerfile`, `docker-compose.yml`, `deploy/`, `render.yaml`, `SELF_HOSTING.md` and an isolated restart scenario. Keep a separate deployment fixture so A can run independently.

**Acceptance** — In a disposable volume create one unread, one consumed and one reusable share. Recreate the container with the same volume. Only the unread and reusable records should still be available. Verify an expired fixture stays unavailable before cleanup. Check file permissions and that replacement with an empty volume is explicitly documented. Keep the original data path available during rollback.

### R · Independent protected-format decision

**Deliverable** — Record a short decision in `docs/architecture/protected-sharing.md` with required inputs, supported clients, format reservation, trust assumptions, recovery after local mistakes, compatibility and a named reviewer disposition. Use an established, independently reviewed construction and maintained platform libraries. Require the complete private link material and a separately communicated passphrase. A transport-only encoding change cannot close this finding.

**Review gate** — Agree on expected results for both inputs, either missing, either incorrect, damaged or unsupported data, an interrupted response and a maximum-size protected file. Verify no plaintext or private inputs enter server requests. No protected writer ships on an unresolved decision. An independent implementation review follows M.

## Phase 2 — Prove the new behavior in real journeys

### G · A browser sender creates a link that only an explicit action consumes

**Depends on B, D.** Own this journey from the two Svelte routes through fetch, the Go router and SQLite. Publish the ordinary fixtures first. Add the two versioned POSTs, validate the profile and assign the prefixed ID inside storage. Retain random ID generation there and delete the unused HTTP copy. Use the existing atomic SQL against the exact ID. Keep legacy reads separate. Build the typed web workflow, move error decisions out of string matching, and show an interrupted-delivery message with no automatic retry. Do not make a content request on preview. Reserve separate optional file and protected modules for L and M. Update `api-spec.md`, `url-scheme.md` and `storage-schema.md`. See mock 02–04.

**Acceptance** — With new writing enabled, create a text share in Chromium, confirm only opaque bytes and allowed metadata reach SQLite, open the link twice with no reads, then reveal. Exactly one of two concurrent consumes succeeds. A second reveal, an expired row and a missing row have the same response. Legacy GET, HEAD, a missing fragment and an unsupported version leave a fresh record untouched. Reusable links survive repeat reads. Simulate a response lost after commit and verify zero automatic retries and accurate warning copy. Prove an old DB opens without rewriting existing records. Disable new writes on rollback while keeping new readers.

### H · CLI and MCP behave identically on legacy shares

**Depends on C, E.** Replace the temporary MCP adapter with `internal/sharing`. Drive both share tools through the same create operation. Move defaults, bounded reads, typed hints, URL building, legacy decoding, origin policy and error classification into the existing shared modules. MCP stays pinned to its configured origin and refuses a mismatch before transmission. The CLI may use a validated link origin or an explicit override. Preserve E's local authorization, destination preflight and receipt semantics. Delete replaced command-level implementations. Leave JSON-RPC and CLI formatting local.

**Acceptance** — CLI → restricted MCP delivery and MCP → CLI file export reproduce fixtures exactly. Match TTL and type acceptance across both tools and the running server. Confirm a normalized base with a trailing slash works. An origin mismatch sends zero requests. A failed tool and failed command map the same domain failure to the correct host signals. Verify legacy plain text, raw bytes and explicit legacy browser-file export. If the refactor must be reverted, retain restricted defaults.

### I · An operator can see when new shares cannot be stored

**Depends on D, F.** Implement storage readiness in new files under `internal/storage` and the operations router. Wire `cmd/passwd-server/main.go` to `storage.StartCleanup` with a cancellable lifecycle. Keep readiness separate from liveness. Define configurable space reserve and aggregate upload budget. Apply admission before expensive create work using the create middleware registration owned by this task after D. Preserve retrieval and cleanup during write pressure where the DB permits. Include a generic unavailable response and an operational signal. Update the deployment probe and proxy examples using D's settings. Check final stats iteration errors, surface failed counter updates without identifying shares and document approximate counters.

**Acceptance** — A disposable low-capacity fixture produces unhealthy readiness and rejects creation without inserting a row. Reads of existing data still work when writable. Restore capacity and create again. Verify bounded readiness work, health during degradation, supported proxy settings, graceful shutdown and expiry cleanup through the actual binary. Exercise the persistent restart scenario from F. Revert probe selection before removing readiness.

### J · The production browser app loads with local assets only

**Depends on B, D.** Remove analytics, external font URLs and preconnects from the global shell. Use bundled fonts or platform fallbacks. Configure a build-compatible script policy for prerendered pages and the SPA fallback. Prefer generated hashes for required bootstrap scripts. Keep the policy in D's dedicated CSP file. Include the landing page's structured metadata in the check. Preserve framing, referrer and transport protections.

**Acceptance** — In Chromium, record requests and console violations on the embedded home, share and recipient pages. Require zero third-party requests and no unexpected CSP blocks. Verify hydration, keyboard navigation, QR creation, reveal and file download. Check narrow and desktop layouts against the mock. Roll back a failed CSP change independently while keeping external code removed.

## Phase 3 — Extend the working protocol by user journey

### K · CLI and MCP exchange versioned text and binary files

**Depends on G, H.** Use the Go workflow to implement the v3 transport, typed payload, local unsupported-profile refusal and byte-preserving output. Reuse G's deployed endpoints and fixtures. Provide an explicit CLI output path and safe binary redirection. Keep restricted MCP delivery the default. Place transport DTOs and policy in `internal/protocol`. This task now owns the server-side policy imports and removes duplicate TTL/type definitions from legacy and v3 handlers. Match web policy with fixture tests. Keep client cryptography outside server imports.

**Acceptance** — Demonstrate both Go senders to both Go recipients, plus browser text in both directions. Compare file bytes including empty, non-UTF-8, 1 MiB and oversize cases. Type hints remain independent of payload kind. Preserve stdout, MCP errors and receipts. Unknown profiles fail before spending a read. Test a legacy server with explicit compatibility mode and verify no implicit downgrade. Roll back new Go writes independently.

### L · A browser recipient can save the original file

**Depends on G.** Use the ordinary browser file module and child views reserved by G. Encode and decode files through the shared payload representation. Validate size, metadata and decoded byte count. Use safe download names and a conservative fallback. Store no cleartext filename in the DB. Keep bytes available in memory for another download attempt until the user clears or leaves. Release object URLs. Retain legacy content handling from B. See mock 03, 05 and 06.

**Acceptance** — Browser → browser against the real Go server with empty, binary, 1 MiB and +1-byte inputs. Compare downloaded bytes, filename and type. An oversize file creates no record. A file-like JSON string remains text in v3. A failed local download can be retried without another network read. Confirm no filename in service logs or plaintext DB metadata. K and L use the same committed G fixtures, allowing independent completion.

### M · Protected browser sharing behind a disabled switch

**Depends on G and approved R.** Implement R's accepted design in an isolated web module and child views, plus a dedicated protected-profile file on the server. Keep the server's payload opaque. Register only via G's profile extension point. Use an explicit checkbox independent of expanded details, a separate confirmation, and a clear indication of protection after creation. Ask for the passphrase before spending a read. Preserve the fetched encrypted response in memory for same-tab retries only. Clear sensitive state on completion or exit. Keep new creation off by default. See mock 01–03 and 05.

**Acceptance** — Run the complete browser → HTTP → SQLite → browser workflow using the reviewed implementation. Verify the documented two-input requirement, empty and mismatched entries, wrong-then-correct passphrase with one retrieval, closing details without changing protection, interrupted transfer, unsupported recipients, expiry and reusable shares. Inspect requests and logs for private inputs. Verify an ordinary share remains unchanged. Send the implementation, fixtures and results for independent review. Any unresolved issue keeps P closed.

## Phase 4 — Integrate and release

### N · Every supported client pair agrees

**Depends on A, K, L.** Own the combined E2E suite, release checks and docs. Before the release, require I and J as well. Use independent fixtures for each sender/reader pair. The normal v3 creation default changes here after interoperability is demonstrated. Document how old installations remain usable. Preserve legacy reads and explicitly warn before creating for an old client.

| Sender ↓ / Recipient → | Browser | CLI | MCP |
|---|---|---|---|
| Browser | Reveal or download | Text stdout or file export | Receipt and local bytes |
| CLI | Reveal or download | Text stdout or file export | Receipt and local bytes |
| MCP | Reveal or download | Text stdout or file export | Receipt and local bytes |

**Acceptance** — Run all nine cells for Unicode text, invalid UTF-8 binary, empty file and exact 1 MiB. Use approved file-based MCP input or a dedicated opt-in synthetic text fixture. Compare final bytes, never secret values in logs. Verify a consumed share is gone. Repeat a representative reusable and expiring case for every reader. Reject oversize from all three senders. Test 429 separately, avoiding accidental interference by using an isolated server per group. Confirm legacy fixtures remain readable. Include a previous-release reader against a new link and verify the new reader can still consume it afterward.

### P · Enable protected creation only when verified

**Depends on M, N, J and independent implementation sign-off.** Combine M with L's file handling. Validate the full protected text and maximum-size file journeys. Ship browser protection only for the client combinations demonstrated. Keep other clients on an explicit unsupported result before network access. Update the UI and documentation together. If this rolls back, disable new protected writes while keeping reviewed readers for existing links.

**Acceptance** — The implementation review is recorded, the reviewed build passes R's cases end to end and the protection switch works both ways. CLI and MCP decline a protected share without consuming it. A subsequent supported browser read succeeds. No ordinary or protected share silently changes mode. A protected release cannot be marked complete while the feature is still disabled.

## Release checks

| Checkpoint | Required result | Stop or rollback |
|---|---|---|
| Containment release · A–F | Current binary built from a clean checkout. Original four Playwright journeys pass. CLI and MCP enforce sizes. Restricted MCP output, private HTTP responses and persistence checks pass. Broken protected creation stays unavailable. | Withhold unsupported claims. Retain safe defaults even if a refactor rolls back. |
| Ordinary v3 release · A–L and N | Nine-cell matrix, legacy readers, two-reader race, TTL, readiness, CSP, no-store and privacy checks pass on the same revision being packaged. | Disable new writes first. Keep readers available. Never restore a pre-consumption DB as a routine rollback. |
| Protected release · R, M, P | All ordinary gates remain green, both reviews are recorded, protected acceptance checks pass. | Withdraw only new protected creation. Keep ordinary sharing available. |

**Run once per complete release candidate** — Install locked frontend and E2E dependencies with `npm ci` in each directory, build the current embedded assets and all three binaries, run `go test ./...`, frontend `npm test`, the repaired `make e2e` and the disposable deployment scenario. Include Go race checks for concurrent access on supported CI runners. A owns the reproducible entry point. Tests must run against that build and ephemeral local data. Verify release artifact version and embedded UI together. Attach only sanitized counts, failures and environment information.

**Migration** — Ship readers before enabling writers. Keep v1 retrieval active for at least 30 days after the last possible v1 creation, plus operational clock margin. If legacy writes remain enabled, keep legacy reads. Do not infer compatibility from time since deployment. A read consumes the single server copy before successful delivery is guaranteed. If the response is lost, explain that the sender may need to issue a new link.

## Coverage

| Reviewed item | Immediate protection | Full fix and evidence |
|---|---|---|
| P0 · Passphrase creation returns 400 | B | R → M → P, protected round trip |
| P0 · Both inputs must be required | B | R → M → P, reviewed negative and positive cases |
| P0 · Binary corruption | B, C, E | G, H → K and L → N, byte comparisons |
| P0 · MCP plaintext exposure | B, E | H, K, N, receipt and redaction assertions |
| P1 · Missing no-store and unsafe consumption semantics | D | G, K, N, no preview reads and one concurrent winner |
| P1 · Proxy trust, sensitive logs and metrics | D, E | I, N, direct/proxied checks and sanitized logs |
| P1 · Ephemeral deployments | F | I, restart and readiness evidence |
| P1 · Inconsistent size limits | C, E | K, L, N, exact limit and one byte over |
| P1 · Broken release checks | A | N, P, release revision gated |
| Related · Third-party shell, documentation and audit claims | B | J, N, P, embedded-browser verification |
| Shared logic · duplicated flow, policy and payloads | B, C | G, H, K, L, one workflow per runtime |

**Completion rule** — Every owner supplies one working example, one failure case, proof of database state or absence of a network call where relevant, a list of changed files, and rollback instructions. The coordinator records actual results at each release checkpoint. The implementation results above identify the checks executed for this candidate.
