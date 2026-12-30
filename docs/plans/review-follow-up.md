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
