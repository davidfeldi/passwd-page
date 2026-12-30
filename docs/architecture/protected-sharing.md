# Browser passphrase profile

**Decision record · browser only, opt-in.** No v2 writer or
automatic fallback. A complete link and a separately shared passphrase are
required. The single-use guarantee ends at server retrieval. A recipient with
a copy of encrypted data can keep it, so use a strong, unique passphrase.

The URL is `/s/v3p_<32 lowercase hex>#v3p.<text|file>.<private material>`.
The private component is 32 random bytes encoded as unpadded base64url. Only
the identifier goes to the server. The two routes are POST /api/v3p/secrets
and POST /api/v3p/secrets/{id}/consume with the ordinary v3 request shape.
Use a disjoint SQLite ID namespace and the same atomic consumption operation.
Reject unsupported clients locally. Keep readers when disabling creation.

Use [Web Crypto](https://www.w3.org/TR/webcrypto/) PBKDF2-HMAC-SHA256 with
600,000 iterations, fresh 16-byte salt and password input consisting of the
fixed-length private component followed by the exact UTF-8 passphrase.
Derive a non-extractable 256-bit AES-GCM key for the ordinary typed JSON.
Use a fresh 12-byte IV and the standard 128-bit authentication tag. Transport
one unpadded base64url string containing salt, IV and authenticated ciphertext.
No wrapped copy of the key is needed. Both clients must trust the browser
code they load. The service sees the protected profile and normal lifecycle
metadata. This profile does not authenticate the sender or recipient.

## Verification requirements

Creation requires an explicit choice and matching nonempty inputs. Request
the passphrase before a single explicit consume. A bad input retains only
the encrypted response for same-tab retry. Clear state on success or exit.
Verify a missing fragment or unsupported client makes no request, invalid
private material and an incorrect passphrase cannot unlock the result, a
correct pair recovers the original text or 1 MiB file, and expiry, network
interruption and clearing cannot trigger automatic consumption. Inspect
synthetic requests and logs for sensitive inputs. Keep new creation off until
the implementation receives a separate review.

## Review and rollout

The client reviewer (Codex agent `client`, separate from the browser and server
implementers) allowed design work behind a disabled switch. The same reviewer
checked the implementation at `7c47fbb` and flagged a missing browser
capability check before retrieval. The follow-up review at `e34668f` accepted
the fix in `1871c83` for merging with creation disabled by default. The checks
cover functional conformance. No external cryptographic audit or approval for
general rollout has been obtained.

Operators evaluating the feature can set `PASSWD_PROTECTED_CREATION=true` and
restart. Use HTTPS or a local loopback origin. The sender shows the control
only when the server explicitly advertises it. A missing Web Crypto profile
stops the recipient before retrieval. Use a separate channel for the passphrase.
To roll back, unset the flag and restart. Continue serving the current readers
until outstanding links expire. Do not replace the live database with a backup
as part of this rollback, since that could restore consumed shares.
