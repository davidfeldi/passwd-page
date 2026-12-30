# SQLite storage

The authoritative schema, migrations and statements are in [sqlite.go](../../internal/storage/sqlite.go). The store generates IDs and returns opaque records. A caller selects a supported format at creation time. Both namespaces use 16 random bytes encoded as lowercase hex. Legacy IDs are 32 characters long. Ordinary v3 adds the literal prefix `v3_`.

The entire ID is the existing `TEXT PRIMARY KEY`. SQLite requires no table rewrite. Route validation separates the namespaces, and all retrieval statements match the exact key. An older application that accepts only 32 hex characters cannot consume a v3 record. To roll back new writes while retaining v3 access, pause creation on a version that still supports the v3 reader.

## Record lifetime

| Column | Meaning |
|---|---|
| id | Full public identifier including any prefix |
| ciphertext | Decoded opaque bytes |
| burn_after_read | One-time or reusable |
| expires_at, created_at | UTC RFC3339 timestamps |
| views | Reusable retrieval count |
| type | Visible legacy hint. V3 stores the neutral default text regardless of encrypted content. |

The indexed expiry timestamp is checked in every retrieval statement. The periodic cleanup worker removes expired rows for space reclamation. One-time reads use `DELETE ... RETURNING` and reusable reads use `UPDATE ... RETURNING` to update the view count. Deletion precedes HTTP delivery. A second reader cannot retrieve that deleted record. Removal from the active table does not guarantee physical erasure from storage or backups.

The counters table tracks total creations, burns and expired cleanup separately from the record operations. Counters are approximate. Legacy databases acquire the nullable type column at startup. Older rows default to text on reads.

## Deployment

Run a single instance against durable local storage. SQLite uses WAL mode and a five-second busy timeout. Protect the containing directory and keep the DB, WAL and shared-memory files together. Never restore an older snapshot as an ordinary application rollback. It can revive consumed records. See [self-hosting](../../SELF_HOSTING.md).
