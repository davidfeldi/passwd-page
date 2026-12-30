# SQLite storage

The authoritative schema, migrations and statements are in [sqlite.go](../../internal/storage/sqlite.go). The store generates IDs and returns opaque records. A caller selects a supported format at creation time. All namespaces use 16 random bytes encoded as lowercase hex. Legacy IDs are 32 characters long. Ordinary v3 adds the literal prefix `v3_`. Protected browser shares use `v3p_`. The server can see which profile was selected.

The entire ID is the existing `TEXT PRIMARY KEY`. SQLite requires no table rewrite. Route validation separates the namespaces, and all retrieval statements match the exact key. An older application that accepts only 32 hex characters cannot consume a v3 record. To roll back new writes while retaining v3 access, pause creation on a version that supports both ordinary and protected readers. Disabling protected creation alone does not remove existing protected links.

## Record lifetime

| Column | Meaning |
|---|---|
| id | Full public identifier including any prefix |
| ciphertext | Decoded opaque bytes |
| burn_after_read | One-time or reusable |
| expires_at, created_at | UTC RFC3339 timestamps |
| views | Reusable retrieval count |
| type | Visible legacy hint. Both v3 profiles store the neutral default text regardless of encrypted content. |
| revoke_digest | Nullable BLOB containing the SHA-256 digest of the canonical 43-character bearer token for new v3 and v3p shares. |

SQLite checks expiry at statement execution for both retrieval and cancellation. Waiting for a connection or writer lock does not extend a share's lifetime. The periodic cleanup worker removes expired rows for space reclamation. One-time reads use `DELETE ... RETURNING` and reusable reads use `UPDATE ... RETURNING` to update the view count. Deletion precedes HTTP delivery. A second reader cannot retrieve that deleted record. Removal from the active table does not guarantee physical erasure from storage or backups.

Startup adds the nullable digest column to older databases. Existing rows and new legacy records have a NULL digest. Read statements never return this column. Cancellation uses one conditional `DELETE` matching the full profile-prefixed ID, digest and unexpired timestamp. Exactly one operation can delete a one-time record when retrieval races cancellation. Cancellation leaves the burn counter unchanged.

The counters table tracks total creations, burns and expired cleanup separately from the record operations. Counters are approximate. Legacy databases acquire the nullable type column at startup. Older rows default to text on reads.

## Deployment

Run a single instance against durable local storage. SQLite uses WAL mode and a five-second busy timeout. With `synchronous=FULL`, SQLite requests a disk sync at each commit, including one-time reads and cancellations. This adds write latency and relies on the storage device honoring sync requests.

Protect the containing directory and keep the DB, WAL and shared-memory files together. Never restore an older snapshot as an ordinary application rollback. It can revive consumed or revoked records. Keep the additive column on downgrade. Older binaries cannot handle cancellation receipts. Restore the current reader and cancellation endpoints before resuming creation. See [self-hosting](../../SELF_HOSTING.md).

## Readiness and write admission

The server's `GET /ready` probe and all creation endpoints check free disk space and perform an empty SQLite update to verify write access. A failed probe or insufficient reserve returns a generic 503. Retrieval, cancellation and expiry cleanup remain available when SQLite permits writes. The reserve is a threshold checked before admission. Concurrent writes or WAL growth can still reduce free space below it.

`PASSWD_MIN_FREE_BYTES` defaults to 16 MiB on Linux and macOS. Other platforms default to the SQLite check alone and reject writes if a nonzero reserve is explicitly requested. Zero disables the disk check only. `PASSWD_UPLOAD_BYTES_PER_MINUTE` defaults to 64 MiB per process across all creation routes. A value of zero disables this byte budget. Known request lengths are charged at admission, including failed attempts. Unknown lengths are charged as read. Excess requests get 429 until the next fixed one-minute window. Set both values in integer bytes and restart the server.
