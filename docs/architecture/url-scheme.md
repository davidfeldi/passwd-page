# Share links

| Client format | Link shape | Request after confirmation |
|---|---|---|
| Ordinary text | `https://host/s/v3_<hex>#v3.text.<key>` | `POST /api/v3/secrets/v3_<hex>/consume` |
| Ordinary file | `https://host/s/v3_<hex>#v3.file.<key>` | `POST /api/v3/secrets/v3_<hex>/consume` |
| Protected browser link | `https://host/s/v3p_<hex>#v3p.<text or file>.<private material>` | `POST /api/v3p/secrets/v3p_<hex>/consume` |
| Legacy | `https://host/s/<hex>#<key>` | `GET /api/secrets/<hex>` |

The server generates 16 random bytes and renders them as 32 lowercase hex digits. Versioned IDs include the literal prefix in storage. Legacy readers only accept bare hex IDs, so they cannot spend a versioned record's read. The key is 32 random bytes in canonical, unpadded base64url (43 characters). The v2 experiment is reserved. Protected creation is off by default. Readers handle protected links independently of the creation setting. The private material in this profile is combined with the separate passphrase on the client. See [protected sharing](protected-sharing.md).

## Browser lifecycle

1. The server returns the SvelteKit shell for the share path. The browser omits the fragment from that HTTP request. Opening a page does not request ciphertext.
2. After the user chooses Reveal Secret, the browser checks the ID, version, kind and key locally. Unknown formats stop before retrieval. Clients must never infer an alternative protocol by retrying.
3. The browser retrieves the ciphertext once. For one-time shares, the server removes the active record before delivery. A lost response may require the sender to create a new link.
4. For a protected link, the user enters the passphrase before retrieval. If unlock fails, retry in the same tab using the encrypted response. Closing or reloading may discard the only copy.
5. The browser decrypts locally and checks the payload kind against the link. The link's kind is only a hint. For v3, type and file metadata travel inside the encrypted payload. The [shared fixtures](../../testdata/sharing/v3.json) show the plaintext shape. Legacy browser files can resemble text or raw bytes, so an original-byte export is available when interpretation is ambiguous.

## Handling links

Treat a complete link and its QR code as sensitive credentials. Copy the entire fragment including the key. Avoid shorteners or forwarding services that discard fragments. The HTTP fragment rule only governs HTTP navigation. Page scripts, browser extensions, clipboard managers, chat services and agent hosts can see links they handle. Clearing a result removes the displayed contents but cannot erase external copies. Trust the client code and use HTTPS outside local development.
