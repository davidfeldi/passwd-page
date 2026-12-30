# Client-side encryption and payloads

Ordinary sharing uses Web Crypto in the browser and Go's standard library
through [pkg/crypto](../../pkg/crypto). The CLI and MCP use the same
[sharing workflow](../../internal/sharing). The [browser workflow](../../frontend/src/lib/sharing)
implements the same wire contract. The server stores opaque bytes, expiry,
retrieval policy and operational metadata. It can distinguish the profile by
ID. Legacy shares also carry a visible type hint.

## Ordinary v3

1. Encode the [typed payload](../../testdata/sharing/v3.json) as UTF-8 JSON.
   Text has a kind, semantic type and text. Files have kind, type, name, MIME
   type, byte size and standard padded base64 data. The sender bounds each
   metadata string to 1–255 UTF-8 bytes. The decoded file limit is 1 MiB.
2. Generate a fresh random 32-byte AES key and 12-byte IV for each share.
   Encrypt with AES-256-GCM. Encode the IV followed by ciphertext and the
   16-byte tag as unpadded base64url. Send this value and the lifecycle fields
   to the [create endpoint](api-spec.md).
3. Add the kind and unpadded base64url key to the [URL fragment](url-scheme.md)
   locally. The kind helps clients choose an output destination before retrieval.
   Treat it as untrusted until the decrypted kind matches.
4. On an explicit action, check the link and destination, then consume once.
   Authenticate and decrypt locally. Check the kind, type, lengths and byte
   encoding. Never use sender-controlled metadata as a local filesystem path.
   A one-time record is deleted before the response arrives. A failed transfer
   or an invalid key may require another share.

## Other formats

[Protected browser links](protected-sharing.md) use their own profile, private
link material and a separate passphrase. They use the same typed payload.
Legacy links encode a raw key in the fragment. Their plaintext can be text,
raw file bytes or a historical browser JSON file wrapper. Preserve the original
bytes when the representation is ambiguous. No reader retries another format.

## Trust boundary

URL fragments stay local during HTTP navigation, but any party that receives
a complete ordinary link can read the share while it remains available.
The browser relies on the server to deliver trusted application code. The
[HTTP policy](security-headers.md) limits third-party access and logging.
A compromised client, extension, clipboard manager, MCP host or copied link
can still expose data. Deleting an active SQLite record cannot invalidate
copies already retained by recipients or backups.
