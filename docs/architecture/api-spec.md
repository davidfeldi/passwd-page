# Sharing API

The embedded app uses same-origin requests. API responses are JSON and carry `Cache-Control: no-store`. Never include a full share URL, fragment, plaintext, passphrase or filename in an API request. See [link formats](./url-scheme.md) and [HTTP policy](./security-headers.md).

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

A successful request returns 201 with a random identifier and an absolute UTC expiry.

```json
{"id":"v3_0123456789abcdef0123456789abcdef","expiresAt":"2026-12-31T18:30:00Z"}
```

## Creation capabilities and protected sharing

`GET /api/capabilities` reports `{"protectedCreation":false}` by default. It reads no secret and reports the startup configuration independently of storage readiness and rate limits. When discovery is unavailable, clients must leave the protected option disabled. An explicit protected choice must never fall back to an ordinary or legacy share.

| Profile | Create | Consume | ID |
| --- | --- | --- | --- |
| Ordinary | `POST /api/v3/secrets` | `POST /api/v3/secrets/{id}/consume` | `v3_[0-9a-f]{32}` |
| Protected browser | `POST /api/v3p/secrets` | `POST /api/v3p/secrets/{id}/consume` | `v3p_[0-9a-f]{32}` |

Protected sharing uses the same JSON fields, TTLs and byte limits. The [protected browser profile](./protected-sharing.md) defines the encrypted content. Neither the private link material nor the separate passphrase is submitted to the API. The prefix is visible to the server.

The protected writer requires `PASSWD_PROTECTED_CREATION=true` and v3 writing enabled. Keep it disabled pending independent review. Setting `PASSWD_DISABLE_V3_WRITES=true` overrides this opt-in and pauses both v3 writers. Restart after configuration changes. Disabled writers return 503 with `writes_disabled` when the request otherwise passes admission. Readers remain available for both profiles and the legacy API is unaffected by either switch.

## Explicit retrieval

After validating the link, client capabilities and local destination, ask for an explicit action. Send the corresponding consume request above with an empty body and no transfer encoding. A legacy ID or an ID with the wrong profile is rejected before storage access. A successful response has status 200.

```json
{"ciphertext":"<unpadded base64url>","burnAfterRead":true}
```

One-time retrieval removes the record in the same SQLite statement that returns it, before any response is delivered. An interrupted request can cost the only read. Clients must not automatically retry or prefetch. Reusable shares can be retrieved again until expiry. Opening a link page alone never consumes a record.

## Legacy compatibility

`POST /api/secrets` accepts the legacy ciphertext and the same expiry and burn fields. An optional visible `type` hint defaults to `text`. Allowed hints are `text`, `file`, `postgres_url`, `api_key`, `ssh_key`, `env_file`, `jwt` and `oauth_token`. Legacy ciphertext may also be padded URL or standard base64. IDs have 32 hex characters and no prefix.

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
