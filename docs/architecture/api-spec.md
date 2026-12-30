# Sharing API

The embedded app uses same-origin requests. API responses carry `Cache-Control: no-store`. Response bodies use JSON. Never include a full share URL, fragment, plaintext, passphrase or filename in an API request. See [link formats](./url-scheme.md) and [HTTP policy](./security-headers.md).

## Creating an ordinary share

`POST /api/v3/secrets` accepts one JSON object with `Content-Type: application/json`. All three fields are required. Encrypt the typed payload locally and use unpadded base64url for the opaque ciphertext. V3 rejects unknown fields, including a separate type hint.

```json
{
  "ciphertext": "<unpadded base64url>",
  "expiresIn": "24h",
  "burnAfterRead": true
}
```

Accepted lifetimes are `5m`, `15m`, `1h`, `24h`, `7d` and `30d`. Clients enforce a 1 MiB plaintext file limit. The server enforces 1,572,864 decoded bytes and a 2,097,152 byte ceiling for the entire JSON document. Both limits apply, including encoded metadata and overhead.

A successful request returns 201 with a random identifier, an absolute UTC expiry and a private sender token. Older servers may omit `revokeToken`. In that case clients can share the link but cannot save a cancellation receipt.

```json
{"id":"v3_0123456789abcdef0123456789abcdef","expiresAt":"2026-12-31T18:30:00Z","revokeToken":"<43 base64url characters>"}
```

## Creation capabilities and protected sharing

`GET /api/capabilities` reports `{"protectedCreation":false}` by default. It reads no secret and reports the startup configuration independently of storage readiness and rate limits. When discovery is unavailable, clients must leave the protected option disabled. An explicit protected choice must never fall back to an ordinary or legacy share.

| Profile | Create | Consume | ID |
| --- | --- | --- | --- |
| Ordinary | `POST /api/v3/secrets` | `POST /api/v3/secrets/{id}/consume` | `v3_[0-9a-f]{32}` |
| Protected browser | `POST /api/v3p/secrets` | `POST /api/v3p/secrets/{id}/consume` | `v3p_[0-9a-f]{32}` |

Protected sharing uses the same JSON fields, TTLs and byte limits. The [protected browser profile](./protected-sharing.md) defines the encrypted content. Neither the private link material nor the separate passphrase is submitted to the API. The prefix is visible to the server.

The protected writer requires `PASSWD_PROTECTED_CREATION=true` and v3 writing enabled. Keep it disabled pending independent review. Setting `PASSWD_DISABLE_V3_WRITES=true` overrides this opt-in and pauses both v3 writers. Restart after configuration changes. Disabled writers return 503 with `writes_disabled` when the request otherwise passes admission. Retrieval and cancellation remain available for both profiles and the legacy API is unaffected by either switch.

## Explicit retrieval

After validating the link, client capabilities and local destination, ask for an explicit action. Send the corresponding consume request above with an empty body and no transfer encoding. Both consume and revoke require the literal path shown, with no percent encoding or query string. The server rejects noncanonical targets, legacy IDs and IDs with the wrong profile before storage access. A successful retrieval has status 200.

```json
{"ciphertext":"<unpadded base64url>","burnAfterRead":true}
```

One-time retrieval removes the record in the same SQLite statement that returns it, before any response is delivered. An interrupted request can cost the only read. Clients must not automatically retry or prefetch. Reusable shares can be retrieved again until expiry or cancellation. Opening a link page alone never consumes a record.

## Sender cancellation

The server generates 32 random bytes per v3 or v3p creation and returns their unpadded base64url encoding once in the 201 response. Keep this bearer token separate from recipient links and QR codes. A sender can save it in a private JSON receipt with exactly four fields and a maximum size of 4 KiB.

```json
{"version":1,"origin":"https://passwd.page","id":"v3_0123456789abcdef0123456789abcdef","token":"<43 base64url characters>"}
```

Check the schema, version, canonical ID, token and exact configured server origin locally before sending a request. A receipt contains no decryption key or passphrase. On explicit confirmation, send an empty POST without query or transfer encoding to the matching endpoint. Use a single `Authorization: Bearer <token>` header.

- `POST /api/v3/secrets/{id}/revoke` accepts ordinary IDs.
- `POST /api/v3p/secrets/{id}/revoke` accepts protected IDs.

A successful deletion returns 204 with no body. Invalid grants, profile mismatches, expired records, missing grants, already consumed one-time links and previously revoked shares return the same 404 `not_found`. A lost response leaves the outcome uncertain. Cancellation prevents future retrievals. It cannot recall copies already saved or a response in flight.

## Legacy compatibility

`POST /api/secrets` accepts the legacy ciphertext and the same expiry and burn fields. An optional visible `type` hint defaults to `text`. Allowed hints are `text`, `file`, `postgres_url`, `api_key`, `ssh_key`, `env_file`, `jwt` and `oauth_token`. Legacy ciphertext may also be padded URL or standard base64. IDs have 32 hex characters and no prefix. Legacy creates have no revocation token.

`GET /api/secrets/{id}` is retained only for those old links. It can consume a one-time legacy record. Only this route echoes the visible type hint. A prefixed ID cannot be consumed here. Legacy hex IDs are normalized to lowercase.

## Errors and operations

Errors follow `{"error":{"code":"not_found","message":"Secret not found"}}`. Clients should branch on status and code. Missing, expired and previously consumed records have the same 404.

| HTTP | Codes |
|---|---|
| 400 | invalid_request, invalid_expiry, invalid_type |
| 404 | not_found |
| 405 | method_not_allowed |
| 413 | body_too_large, ciphertext_too_large |
| 415 | unsupported_media_type |
| 429 | rate_limited |
| 500 | internal_error |
| 503 | writes_disabled, storage_unavailable |

`GET /health` returns `{"ok":true}` for liveness. `GET /ready` checks storage readiness, including the configured free-space reserve. See [write admission](./storage-schema.md#readiness-and-write-admission). `GET /metrics` is disabled by default. Rate limits and bearer authentication are documented in the [HTTP policy](./security-headers.md).
