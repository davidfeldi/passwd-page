# Review follow-up and sender controls

Baseline `8dfc4ba` · reviewed build `f7797a1` · [original plan](sharing-reliability.md)

## Standards

The standards reviewer found three contract gaps and one design concern.

- **HTTP errors.** The browser discarded the API code at `frontend/src/lib/api.ts:50`. The Go transport at `internal/client/client.go:122` also lost the difference between paused writes and unavailable storage. Keep known codes and a generic fallback.
- **Payload kind.** `cmd/passwd/main.go:177` made a semantic hint change the kind only on stdin. Keep UTF-8 text as text across input methods and provide an explicit binary input path.
- **Shared policy.** The fixtures lacked all six TTLs and four hints. Different Go packages handled ID syntax separately. Put shared validation in protocol and test the full policy in both runtimes.
- **Design concern.** Legacy links have no kind before retrieval. A false file flag at `cmd/passwd-mcp/tools.go:77` was interpreted as a known text link.

## Spec

The client and operations reviewers identified these gaps against the original plan.

| Priority | Failure at the reviewed build | Required outcome |
|---|---|---|
| P1 | C/H/K · Legacy binary can be consumed by a text-only tool or printed to a terminal. N · older receivers are recommended without file warnings. | Require a byte-safe sink for ambiguous links. Warn before legacy creation. Test old and current readers. |
| P1 | F · The upgrade instructions replace the executable but leave the prior systemd binding and umask. | Reconcile the service, data path and permissions during upgrade. |
| P2 | D/G/I · Deliberate writer pauses appear as a disk failure. | Explain paused creation across clients without retries or silent fallback. |
| P2 | B/G · The browser accepts extra query data the Go inspector rejects. E · the home page omits mandatory MCP setup. | Refuse malformed links before access and show a usable configuration. |
| P2 | A/F/N · The packaged binaries and the previous server using the same DB are untested. | Test archives before publication and exercise rollback with a historical binary and isolated SQLite file. |
| P3 | I · The shutdown fixture treats forced termination as success. | Wait for normal exit and report signals or timeouts. |

## Phase 5 — Restore the reviewed contracts

Work in separate Go client, browser and server worktrees. Integrate each fix with its negative and positive cases. The coordinator owns deployment and release checks. Add a private reporting policy, supported release line, threat model and issue-template route. Verify GitHub's setting without submitting anything. Keep protected creation off by default.

## Phase 6 — Cancel a mistaken share

Depends on the versioned consume contract. Each worker can implement against this agreement after their own phase 5 changes.

- **Storage and API.** For new v3 and v3p shares return a random 32-byte unpadded base64url `revokeToken` once in the 201 JSON. Store just the SHA-256 digest in a nullable SQLite column. Existing rows and legacy creates lack it. No new create request field. Accept only an empty `POST /api/{v3|v3p}/secrets/{id}/revoke` with `Authorization: Bearer <token>`. Match format, ID, digest and unexpired row in one conditional delete. Return 204 for deletion, uniform 404 for invalid or unavailable grants. Rate limit separately. No logs of identifiers or grants. Existing revocation must work during a writer pause. Race a one-time consume against revocation. Prove old DB upgrade and no receipt disclosure on read.
- **Receipt.** A private JSON file with exactly `{"version":1,"origin":"https://host","id":"v3_<32 lowercase hex>","token":"<43 base64url characters>"}`. No decryption key, recipient URL, filename, content or passphrase. Validate origin against the current site or configured CLI server, canonical ID and token, version, size (4 KiB) and schema before a request. Never put tokens in URLs or QR codes. A receipt can revoke but cannot retrieve. Old servers can omit the token. Never report a successful receipt save in that case.
- **Browser.** Allow direct cancellation from the result and saving a receipt locally. Support importing a saved receipt from the sender page. Require confirmation, handle loss of connection, and clear the link and QR after cancellation. Keep private state in memory and clear on reset/exit. No automatic revoke on opening a receipt.
- **Go clients.** Add `create --receipt PATH` and `revoke --receipt PATH`. Reserve private output before creation. Keep stdout link-only. Return a useful warning on unavailable receipt. For MCP keep sender permissions local to a dedicated approved receipt directory. Never return the receipt token to the model. Verify approval before saving and revoking, pinned origin, path rules, failure handling, and existing default tools.
- **Integration.** Test browser to CLI and CLI to browser receipt exchange, MCP local approval, one-time and reusable links, protected links, expiry, wrong receipt, repeated revocation and recipient refusal after cancellation. Run complete local checks on the combined feature. Do not publish a release or enable protected creation.

### UI mock

```text
Share a secret                           Link ready
[ Text ] [ File ]                        [ Recipient link              ] [Copy]
[ Paste…                         ]       [ QR for recipient ]
[ Create Secret Link ]                   Expires at … UTC
                                         Keep your receipt private. It can
Have a cancellation receipt?             cancel access until expiry.
[ Open receipt… ]                        [ Save receipt ] [ Revoke link ]

Revoke this link?                        Link revoked
Future retrievals will stop.             Copies already saved may still exist.
Anyone who already saved it keeps it.    [ Create another ]
[ Keep link ] [ Confirm revocation ]

Paused writes → “New links are paused on this server.”  [No fallback]
Invalid receipt → “Choose a valid receipt for this site.” [Choose file]
Legacy → “Older clients can lose file data. Use an updated reader.”
MCP setup → [Private directory] [Approval helper] [Setup guide]
```

### Recovery

Keep the additive nullable column on downgrade. A previous build cannot process cancellation receipts. Restore the current reader and revoke endpoint before offering creation again. Never restore a database snapshot to roll back application code. It can resurrect consumed or revoked links. A saved copy or a response already in flight cannot be recalled.

## Verification and remaining release work

Three fresh reviewers inspected the implementation against the original plan.
Three different agents worked on the fixes and sender controls. The four
standards findings and six grouped spec findings above overlap where a client
behavior also departed from the shared contract. The most consequential issue
on both axes was spending the only legacy read without a byte-safe destination.

The follow-up changes are integrated in `9dbc221`. See the [sender guide](../../README.md#cancel-a-share),
[API](../architecture/api-spec.md#sender-cancellation), [MCP setup](../mcp.md#optional-cancellation-receipts),
[service upgrade](../../SELF_HOSTING.md#upgrade-1) and [security policy](../../SECURITY.md).
Private vulnerability reporting was enabled and verified through GitHub's
repository setting. No report was submitted.

The final clean build passed Go tests, the race detector, vet, TypeScript,
43 frontend tests, 41 Chromium scenarios and the disposable Docker replacement
test. A separate race check ran simultaneous one-time retrieval and revocation
100 times. Mobile and desktop confirmation dialogs and connection-loss retry
were checked. The macOS linker emitted a nonfatal warning during race tests.

The compatibility run uses the v3.0.3 client and server code from the pinned
tag. The historical server's test listener is restricted to loopback, with
a placeholder index because only its HTTP API and database are exercised.
The same SQLite file survives upgrade, rollback and re-upgrade. The service
unit instructions still require confirmation on an actual systemd host.

The local GoReleaser snapshot used a native macOS arm64 server in place of the
Linux release target. Archive contents, checksums, executable versions, readiness,
embedded pages and the generated formula path were checked. A deliberately
incorrect checksum failed as expected. The Linux release job, remote draft,
publication and tap upload have not run. GoReleaser warns that the existing
Homebrew formula configuration is being phased out. Revisit it before
upgrading the pinned packaging tool.

Protected creation stays disabled pending independent security review. A
functional review by agents does not provide that assurance.

## Review of phases 5 and 6

Baseline `75cea2c`. The second review covers the changes since `f7797a1`.
Keep the protected writer disabled by default and preserve the existing
legacy wire formats.

- Browser work covers receipt filenames, uncertain cancellation outcomes
  and reusable link guidance. Simulate a lost response after deletion.
  Reopen a CLI receipt with a non-JSON filename.
- Go client work checks approval program placement across configured roots,
  isolates malformed optional grant fields from the created link, and
  distinguishes invalid local input from server failures.
- Server work validates versioned requests before touching SQLite, checks
  expiry at execution time and strengthens durability of confirmed deletes.
  Verify both retrieval modes, delayed access and concurrent cancellation.
- Release work reconciles the identical squash on main, checks the Linux
  archives in CI before tagging, then compares the exact draft's assets and
  checksums with the verified local files before publishing by release ID.
  Test missing, incomplete and mismatched assets using synthetic metadata.
  Rehearse on Linux amd64 without publishing or accessing a live draft.
  Align the release and container build tools on Go 1.26 and Node 22.
  Retain the Go 1.22 module language level. Verify action inputs before
  updating the hosted runners to Node 24 actions.

### Revised mock

```text
Have a cancellation receipt?   [ Open receipt… ]  (any filename)
Revocation unconfirmed
The link may still work.       [ Save receipt ]   [ Revoke link ]
Reusable link
This link can be used again until it expires or is revoked.
```

### Review results

Three fresh reviewers worked independently from `75cea2c`. All nine findings
have fixes and regression coverage on `glass-redesign`.

| Area | Findings and changes | Commits |
|---|---|---|
| Browser | Accept extensionless receipt files. Hide the QR code and retain the receipt for retry after an uncertain revocation. Correct reusable and legacy download guidance. | `1c4d0a4` |
| Go clients | Keep a valid recipient link when the optional grant is malformed. Distinguish remote errors from invalid local receipts. Check the approval helper against every configured MCP directory, including aliases. A bad directory now blocks all file operations. | `582c81f` |
| API and storage | Reject noncanonical versioned requests before spending a read. Evaluate expiry after queueing. Sync each SQLite commit before acknowledging deletion. Measure the extra write latency on the target disk. | `6f1e5c0`, `d7cb4bd` |

The combined application passed Go tests, race detection, vet, TypeScript,
43 frontend tests and 44 Chromium scenarios, including the v3.0.3 compatibility
and database rollback checks. The Go 1.26 Docker image passed replacement
with the same database. Revoked links stayed unavailable and a saved receipt
could still cancel a reusable link. Debian accepted the service account setup
and `systemd-analyze verify` with a placeholder executable.

An isolated Linux amd64 rehearsal of `3e513ef` used Go 1.26, Node 22 and
the pinned GoReleaser. It checked all 16 archives and checksums, generated
the Homebrew formula and ran the Linux amd64 binaries to check versions,
readiness and embedded HTML. Cross-compiled packages were inspected only.
The draft validator passed synthetic metadata tests. The previous public
release provided upload status and SHA-256 digests for all 17 assets.
The hosted jobs, draft publication and tap update have yet to run on this branch.

### Ordinary release checklist

1. Push the reviewed branch, run hosted CI on the pull request and merge
   after it passes. Include the [compatibility changes](../../README.md#compatibility)
   and [MCP migration](../mcp.md) in the release notes. A major version bump
   is recommended because the default MCP tools and legacy CLI output changed.
2. Stage the server and embedded reader on persistent storage before
   distributing new clients. Follow the [upgrade instructions](../../SELF_HOSTING.md).
   Check the effective bind address, proxy, permissions and `/ready` on the
   target host. Verify a synthetic legacy read, ordinary creation, one-time
   retrieval and cancellation through the proxy. Keep the same database
   and compatible readers on rollback. To pause new v3 shares, set
   `PASSWD_DISABLE_V3_WRITES=true` and restart.
3. Confirm the configured `TAP_GITHUB_TOKEN` can write to the tap.
   Tag the tested main revision once the upgraded server is serving ordinary
   shares. The tag workflow publishes the draft automatically after the
   archive and upload checks. Verify the public assets and Homebrew install.
   The tap update runs after publication and can fail separately.

Keep `PASSWD_PROTECTED_CREATION=false` through the ordinary release.
Independent security review and the [protected rollout checks](sharing-reliability.md#release-checks)
remain mandatory before enabling protected creation.
