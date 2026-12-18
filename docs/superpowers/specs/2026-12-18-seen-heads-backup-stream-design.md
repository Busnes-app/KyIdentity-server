# Seen-heads backup stream and budgets

Status: design, revision 2, 18 Dec 2026, for the owner's review. Nothing is built. It follows
the owner's decision of 18 Dec, **"Own backup stream"**:

- Seen-heads entries are backed up in their own chunked stream, outside the 256 MiB
  instance capsule. Restore and restore drills understand the stream.
- There is an instance-wide seen-heads budget.
- Rollback protection survives a restore. A restore never quietly hands devices a
  seen-heads log older than one they have pinned.

## Changes in revision 2

1. **Devices after a restore or a discard (§7).** The KyDrive client's state machine is now
   specified against `pkg/vaultclient/seen.go` and the launch read rule on kydrive-server
   master: when a device accepts a generation jump, refuses an older or unknown log, keeps its
   pin and floors, or enters reduced assurance (§7.5). The generation is stated to be a
   server-side control on replayed writes and nothing more (§7.2). Each restore case now has a
   named outcome and test (§7.6). The KyDrive work is listed as follow-up items K1 to K8
   (§11).
2. **Chunks are bound to their capsule (§4.1 to §4.3, §6.1).** Digests use a length-prefixed
   binary encoding, not delimited text (§4.2). Each chunk header names the stream and the
   SHA-256 of its capsule's database, and restore accepts a chunk only through the reference
   inside the capsule it is restoring.
3. **A failed stream no longer leaves a silent gap (§5.3, §5.4).** Status and the Backup page
   distinguish a capsule from a complete restore point. The latest complete restore point is
   never pruned until a newer one exists. A restore-point policy fails the run when no
   complete point lies inside the window; it is on by default, hosted and self-hosted.
4. **Discard (§6.3, §7.3).** Discard needs a confirmation that names the accounts and devices
   affected, or a confirmation token. The audit names the operator, capsule, stream and
   reason. The user-facing text separates pinned devices, which refuse, from devices without
   a pin, which may see reduced assurance.
5. **Budgets (§8.1 to §8.4).** One byte measure everywhere. Every check runs after the append
   and its compaction. A reserve above the soft limit keeps small accounts and recovery
   writing. Per-account controls and an audited operator override are added.
6. **Byte rate (§8.7).** It starts at 64 MiB a day per account, from measured entry sizes,
   with telemetry and a tuning plan. Only committed appends are charged.
7. **Encodings (§4.2).** The exact inputs of `record`, the link hash, `stored_bytes`, the
   entry digest and `set_digest` are given, and so is what KyIdentity checks and what stays
   with devices.
8. **Sources.** ky-primitives limits are cited by file and line at v0.14.0. The ky-kubernetes
   D12 and #114 claims are listed as deployment assumptions, with links (§4.6).

## Related documents

- The contract, [`docs/SEEN-HEADS.md`](../../SEEN-HEADS.md), with the code in
  `internal/store/seen_heads.go` and `internal/api/seen_heads.go`.
- KyDrive's design, kydrive-server
  `docs/superpowers/specs/2026-12-17-vault-rollback-protection-design.md` (open in
  [kydrive-server #307](https://github.com/Busnes-app/kydrive-server/pull/307), read at
  `dc745db`): §1 (R8 and the launch residual), §4.1, §4.2 ("Launch read rule", "An announced
  KyIdentity restore"), §4.5, and §11 decisions 3 and 7.
- KyDrive's client on master, `0d3778e` (#316):
  [`pkg/vaultclient/seen.go`](https://github.com/Busnes-app/kydrive-server/blob/0d3778eda4d4456823655074ae170d199b235878/pkg/vaultclient/seen.go)
  and the conformance device `pkg/vaultclient/vaulttest/device.go`.
- KyIdentity's backup adapter, `internal/backup/AGENTS.md`, and the operator runbook
  [`docs/RESTORE.md`](../../RESTORE.md).
- ky-primitives v0.14.0: `capsule` (`docs/CAPSULE.md`), `recoveryclient` and `s3`
  (`docs/S3.md`). The lines this design depends on:
  - [`capsule/extract.go:35`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/extract.go#L35):
    `MaxExpandedBytes = 256 << 20`, enforced while sealing at
    [`capsule/seal.go:164`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/seal.go#L164)
    and while opening at
    [`capsule/extract.go:67`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/extract.go#L67);
  - [`capsule/extract.go:34`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/extract.go#L34):
    `MaxFileBytes = 64 << 20` per member, and
    [`capsule/container.go:52`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/container.go#L52):
    `MaxContainerBytes = 384 << 20`;
  - [`capsule/seal.go:73`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/capsule/seal.go#L73):
    the capsule ID is minted inside `Seal`;
  - the snapshot collector's library side:
    [`recoveryclient/run.go:62`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/recoveryclient/run.go#L62)
    (`Run` calls the adapter's `collect`),
    [`recoveryclient/split.go:35`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/recoveryclient/split.go#L35)
    (`SplitFile`, the 64 MiB parts) and
    [`recoveryclient/local.go:86`](https://github.com/Busnes-app/ky-primitives/blob/v0.14.0/recoveryclient/local.go#L86)
    (`WriteLocalCopy`, which prunes to `keep`). The collector itself is KyIdentity's
    `CollectSealable` (`internal/backup/payload.go:163`), which snapshots with
    `Store.SnapshotTo` (`internal/store/store.go:3490`) and warns at 80%
    (`internal/backup/payload.go:316`). KyIdentity does not use the library's
    `recoveryclient.SQLiteSnapshot` (`recoveryclient/snapshot.go:17`), because one path must
    serve SQLite and PostgreSQL.
- ky-kubernetes `docs/HOSTED-BACKUPS.md` (owner decision D12) and ky-kubernetes #114. Both
  are deployment assumptions; §4.6 lists exactly what this design assumes from them.

## 1. Problem

**The record has outgrown the capsule.** KyIdentity stores each account's seen-heads record
as rows: `seen_head_accounts`, `seen_head_logs`, `seen_head_entries` and `seen_head_devices`.
The sealed entries and their receipts live in `seen_head_entries`.

- Entry sizes depend only on two padded buckets (`seen.go`, `SeenEntrySize`). Stored as
  base64 text, with the receipt KyIdentity adds, they are:

  | Slot bucket / evidence bucket | Entry stored (sealed + receipt) | Two full logs (1,028 entries) |
  |---|---|---|
  | 16 / 64 | about 27.5 KB | about 28 MB |
  | 64 / 64 | about 40 KB | about 41 MB |
  | 256 / 64 | about 92 KB | about 94 MB |
  | 1024 / 256 | about 309 KB | about 318 MB |
  | 4096 / 4096 | about 1.38 MB | about 1.42 GB |

  These are computed from the fixed-width layout and two age hybrid stanzas; KyDrive's
  `TestSeenSizesAgainstKyIdentityLimits` prints the exact figures and row 2b re-checks them.
- KyDrive rolls a log over at 512 entries. Compaction keeps every log from the earliest live
  device pin onward, and always the newest log. A device pinned in the previous log therefore
  keeps two logs alive.
- The per-account limit is 512 MiB today (`SeenHeadsMaxStoredBytes`). It must become
  **1.5 GiB** (1,610,612,736 bytes), measured as in §8.1. That holds two full logs at the
  largest buckets with about 190 MB to spare.

**The capsule cannot hold it.** `CollectSealable` snapshots the whole database into the
instance capsule (`data/kyidentity.db`, split into 64 MiB parts by `SplitFile` when larger).
The capsule's expanded size is capped at 256 MiB (`MaxExpandedBytes`, cited above). Collection
warns at 80%, but crossing the cap fails the **whole instance backup**: no capsule, so no
deposit, no local copy, no export and no restore drill. One large account can do that. So can
a few hundred ordinary ones.

**Nothing bounds the total.** There is no org or instance cap on seen-heads bytes, and the
bytes are not in the org storage pool.

## 2. Decisions this design makes

| # | Decision | Section |
|---|---|---|
| D1 | The capsule's database snapshot carries `seen_head_entries` **empty**. Every other seen-heads table stays in the capsule | §3 |
| D2 | The entries travel in a **stream**: chunk objects, each an ordinary `kycap/3` capsule sealed to the suite recovery key, plus a reference inside the instance capsule that names every chunk by digest. Each chunk names its stream and its capsule's database digest, and is accepted only through that reference | §4 |
| D3 | The stream is cut from the **same scratch snapshot** as the capsule's database, never from the live database. Capsule and stream are one point in time | §5 |
| D4 | A stream failure never stops the instance capsule. The capsule is delivered and marked "not a complete restore point"; the run is reported failed, with an alert | §5.3 |
| D5 | The latest complete restore point (capsule and stream) is never pruned until a newer one exists. A restore-point policy fails the run when none lies inside the window; it is on by default | §5.3, §5.4 |
| D6 | `restore` refuses a capsule whose stream is missing or does not match it, unless the operator discards the record with a confirmation that names its effect. Discard is audited with operator, capsule, stream and reason | §6 |
| D7 | Every restore path stamps a seen-heads **restore marker** and raises every account's record-key generation. The generation stops replayed writes; it proves nothing to a device | §7 |
| D8 | KyDrive devices follow the state machine of §7.5. The client changes are follow-up items K1 to K8 | §7.5, §11 |
| D9 | One byte measure for every limit. Per-account limit 1.5 GiB. Instance budget with alerts at 70% and 85%, a soft limit at 100% for accounts above a 128 MiB floor, a reserve to 110% for small accounts, and recovery writes allowed past it. Per-org caps are configurable, in absolute bytes | §8 |
| D10 | A per-account byte rate, starting at 64 MiB a day with a 32 MiB burst, charged only for committed appends, tuned from telemetry | §8.7 |
| D11 | On hosted cells, pgBackRest already backs up the rows. The stream runs there only as a bridge, until KyIdentity's keys-only hosted capsule ships (Q1) | §4.4 |

## 3. What moves where

| Data | Today | With the stream |
|---|---|---|
| `seen_head_accounts` (pinned record key, generation, `new_log_required`) | Capsule | Capsule |
| `seen_head_logs` (one row per log: ID, head, stored bytes, compacted) | Capsule | Capsule |
| `seen_head_devices` (pins and counters) | Capsule | Capsule |
| `seen_head_entries` (link, sealed entry, receipt) | Capsule | **Stream** (the table is present and empty in the capsule's snapshot) |
| Stream reference (`data/seen-heads-stream.json`) | — | Capsule |
| Budget counters and overrides (`seen_heads_usage`, §8.5) | — | Capsule |
| Restore points (`seen_heads_streams`, §5.4) | — | Live database only; rebuilt from the backup directory after a restore |

The three tables that stay are small. `seen_head_devices` is bounded at 256 rows per account.
`seen_head_logs` grows by one row per 512 appends, and a compacted row is a few hundred
bytes. The capsule keeps the protocol state a restored server needs (which key is pinned,
which logs exist, which positions devices pinned, and which counters stop replay), so the
stream is purely the bulk. Section 6.2 checks the stream against that state.

## 4. Stream format

### 4.1 Chunks

**A chunk is a `kycap/3` capsule.** It is sealed by `capsule.Seal` (or `SealSigned` where the
instance signs its capsules) to the same pinned suite recovery public key, with the same
HPKE X-Wing, HKDF-SHA256 and AES-256-GCM, and opened by the same hardened `capsule.Open`.
No new cryptography, no new key and no new custody: whoever can open the instance capsule
can open its chunks, and nobody else can. The deployment holds nothing that opens either.

- **Service name:** `<APP_NAME>-seen-heads` (for example `KyIdentity-seen-heads`). A chunk
  is never mistaken for an instance capsule, because `restore` checks the service name.
- **One member,** `seen-heads/chunk.jsonl`. The first line is the header:

  ```json
  {"format":"kyidentity-seen-heads-chunk/1","stream":"<stream ID>","index":3,"database_sha256":"<hex>"}
  ```

  - `stream` is the stream's 128-bit random ID, 32 lowercase hex digits.
  - `index` counts from 0.
  - `database_sha256` is the SHA-256 of the capsule's `data/kyidentity.db`, whole, before
    `SplitFile` parts it (§5.1). It is the chunk's binding to one capsule.

  **Why not the capsule ID.** The ID is minted inside `Seal` (`capsule/seal.go:73`), after the
  chunks are sealed. A digest of the whole capsule payload would be circular, because the
  payload holds the reference, which holds the chunk digests. The database digest is known
  before the first chunk and names exactly one snapshot.
- **Entries.** Each later line is one row: `{"user","log","seq","previous","record","sealed",
  "receipt"}`. `sealed` and `receipt` are the stored base64 text, byte for byte, so
  `stored_bytes` can be recomputed exactly. Lines are parsed strictly: an unknown or repeated
  field, a non-canonical number or base64 that is not strict, padded standard base64 refuses
  the chunk.
- **Order.** Entries are packed in `(user_id, log_index, seq)` order, with `user_id` compared
  bytewise (the cut reads the SQLite snapshot, whose default `BINARY` collation is bytewise
  on UTF-8). An entry is never split. A chunk closes once its member would pass **32 MiB**:
  half the 64 MiB member limit, which keeps `Open`'s memory (raw container, payload and member
  at once) near 100 MiB. An entry is at most 2 MiB of sealed text, so every chunk holds at
  least 15 entries.
- **Size.** Chunks pack many accounts, so a chunk's size says nothing about one account.
  Only the stream's total size is visible, and it is the instance's seen-heads usage.

### 4.2 Canonical encodings and digests

These are the only definitions. Text forms (hex, base64, JSON) are decoded before hashing;
nothing is hashed as delimited text.

**Notation.**

| Name | Bytes |
|---|---|
| `u32(n)` | 4 bytes, big-endian, unsigned |
| `u64(n)` | 8 bytes, big-endian, unsigned |
| `bytes(b)` | `u32(len(b))` then `b` |
| `str(s)` | `bytes` of the UTF-8 of `s`, exactly as stored |
| `hex32(h)` | the 32 bytes a 64-character lowercase hex string decodes to. Any other text is invalid |
| `b64(t)` | the bytes strict, padded standard base64 `t` decodes to. Anything else is invalid |

**Protocol values (unchanged, defined by `docs/SEEN-HEADS.md` and KyDrive).**

- `record` is the hex SHA-256 of `b64(sealed)`: the **decoded ciphertext bytes**, never the
  base64 text. KyIdentity already checks this at PUT (`internal/api/seen_heads.go`,
  `hexSHA256(sealed) != in.Link.Record`).
- The **link hash** is KyDrive's `vault.Link.Hash`: the hex SHA-256 of the JSON
  `{"sequence":<n>,"previous":"<hex or empty>","record":"<hex>"}`, exactly as Go's
  `encoding/json` writes `store.SeenLink` (field order as shown, no spaces;
  `internal/store/seen_heads.go`, `SeenLink.Hash`). It is the chain's own hash, so this design
  recomputes it from the row and never redefines it. `previous` is `""` on sequence 1.
- A log's `log_id` is the link hash of its sequence 1, and `head_hash` that of its last link.

**Backup values (new).**

- **`stored_bytes`** of a log is the sum, over its entries, of `len(sealed) + len(receipt)`,
  where each length is the length in bytes of the **base64 text as stored** (ASCII, so one
  byte per character). It is not the decoded length. Today the column counts `sealed` only;
  revision 2 adds the receipt so that every limit uses one measure (§8.1, migration in §10).
- **Entry digest:**

  ```
  entry_digest = SHA-256(
      str("kyidentity-seen-heads-entry/1") ||
      str(user_id) || u64(log_index) || u64(seq) ||
      bytes(previous)            -- 0 bytes on sequence 1, else hex32(previous)
      || hex32(record) ||
      bytes(b64(receipt))
  )
  ```

  `sealed` enters through `record`, which the check ties to `b64(sealed)` on every row.
- **Set digest:**

  ```
  set_digest = SHA-256(
      str("kyidentity-seen-heads-set/1") ||
      bytes(stream_raw) ||                       -- the 16 bytes the stream ID's 32 hex digits decode to
      hex32(database_sha256) ||
      u64(entry count) ||
      entry_digest_1 || … || entry_digest_n      -- in the chunk order of §4.1
  )
  ```

  Binding the stream ID and the database digest into `set_digest` means the same entries cut
  for another capsule give another digest.

Every variable-length field carries its length, so no choice of user ID (one containing `|`,
a newline or a NUL, say) can make two different rows encode alike. Golden vectors in
`internal/backup/testdata/seen-heads-digests.json` pin these definitions (§12).

**What KyIdentity checks, and what it cannot.** KyIdentity checks structure and hashes only:
decoding, `record` against `b64(sealed)`, the link chain, `log_id`, `head_hash`,
`stored_bytes`, counts, the chunk binding and `set_digest`. It never decrypts an entry and
cannot verify the account's signature inside one. Devices still decrypt every entry, verify
its signature and position, and apply the floor rule (`VerifySeen`, `seen.go:676`). A
restored record that passes KyIdentity's checks is the record the snapshot held; only devices
can say whether its contents are genuine.

### 4.3 The reference (the root of trust)

The instance capsule gains one member, `data/seen-heads-stream.json`:

```json
{
  "format": "kyidentity-seen-heads-stream/1",
  "stream": "<32 hex>",
  "state": "complete",
  "database_sha256": "<hex>",
  "entries": 18432,
  "logs": 211,
  "stored_bytes": 912345678,
  "set_digest": "<hex>",
  "chunks": [
    {"name": "chunk-000000.kycap", "sha256": "<hex>", "size": 33612345, "entries": 95,
     "first": ["<user>", 0, 1], "last": ["<user>", 3, 41]}
  ]
}
```

- `state` is `complete`, `empty` (no entries: `chunks` is `[]`, so "no seen-heads data" and
  "stream missing" never look alike) or `missing` (§5.3), with a fixed `reason` code when
  missing.
- `sha256` and `size` are over the **sealed chunk bytes**. A missing, truncated or
  substituted chunk is caught before any key is used, exactly as `restore -expect-digest`
  checks the instance capsule.
- `database_sha256` is the digest every chunk header must repeat (§4.1).
- The reference is inside the sealed, AEAD-authenticated instance capsule, whose own digest
  KyRecovery records at deposit. The chain is: the operator's expected capsule digest, then
  the reference, then each chunk's digest, then each chunk's header (stream, index and
  database digest), then each entry's `record` and its link chain, then `set_digest`.
  **A chunk is accepted only through this chain:** `restore` fetches exactly the names the
  reference lists, never lists a directory or bucket to find chunks, and ignores anything
  else it finds. `stream.json` (§4.4) is never read by `restore`.
- `first` and `last` hold opaque user IDs. They exist only inside the sealed capsule, as the
  rows themselves did before.
- Per-member digests sit inside the sealed payload, as `capsule` already does, so the
  manifest left in the clear is no confirmation oracle.

### 4.4 Where chunks live

The stream goes to the destinations the instance capsule goes to, with one exception.

| Destination | Capsule | Stream | Layout |
|---|---|---|---|
| `KYIDENTITY_BACKUP_DIR` (self-hosted default) | `<prefix><capsule-id>.kycap` (`recoveryclient.LocalPrefix`) | Yes | `seen-heads/<stream-id>/chunk-NNNNNN.kycap`, plus `seen-heads/<stream-id>/stream.json` written last |
| S3, when configured (new, §4.5) | — | Yes | `<app prefix>/backups/seen-heads/<stream-id>/…`, same names |
| KyRecovery deposit | Yes | **No** (Q6) | — |
| Admin "Export capsule" download | Yes | No; the download page names the stream and where it is | — |

**Whenever any account has a record, at least one stream destination is required** (Q6).
With KyRecovery as the only destination, every run's stream is `missing` with reason
`no_destination`; startup logs a warning naming the setting, and the Backup page says
"Seen-heads record not backed up: KyRecovery takes capsules only. Set a backup directory or
S3."

**`stream.json`** is clear text: `{"stream","capsule_id","created_at","chunks"}`. It is written
after the instance capsule is sealed, because only then is the capsule ID known. It drives
pruning only and is never trusted for restore. It holds no per-account data.

**Pruning** is in §5.4.

**Writes never overwrite.** S3 chunks use `PutIfAbsent`; local chunks use the library's
temporary file and rename. A stream ID is never reused.

**Hosted cells.** On a hosted cell PostgreSQL is backed up by pgBackRest with 14 days of
PITR, and the rows are in it (assumptions A1 and A2, §4.6). D12 says a hosted capsule holds
keys only, which removes the database, and so seen-heads, from the capsule path. KyIdentity
has not built that yet. Until it does, a hosted capsule still carries the database export,
and the stream keeps it under the cap. Q1 recommends that the hosted stream be a bridge only,
written to the cell's local backup volume, and ended by the keys-only hosted capsule.
KyIdentity has no S3 key on hosted cells (A4); this design adds none.

### 4.5 S3 configuration (new, self-hosted)

`KYIDENTITY_BACKUP_S3_ENDPOINT`, `_BUCKET`, `_REGION`, `_PREFIX` and `_ACCESS_KEY_FILE` /
`_SECRET_KEY_FILE` configure the `ky-primitives/s3` client. These are per-host settings, not
shared ones in the replica fingerprint, because a host may use a different key. The prefix
must end in `/` and is checked at start. Startup refuses a bucket whose versioning is not
`Enabled`, because the drill's guarantee rests on versioning. The secret key is never logged,
never in the capsule and never in the config manifest.

### 4.6 Deployment assumptions (ky-kubernetes)

Nothing in KyIdentity enforces these. If one changes, §4.4, §7.4 (the PITR marker) and Q1
change with it.

| # | Assumption | Source |
|---|---|---|
| A1 | Owner decision D12: hosted cells use physical PITR, and capsules hold keys only | [HOSTED-BACKUPS.md, "Owner decision D12"](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L17) and [§4](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L168), at master `daaec43` |
| A2 | pgBackRest keeps 14 days of PITR, so the seen-heads rows are restorable to any point in that window | [HOSTED-BACKUPS.md §1](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L64) |
| A3 | A whole-cell restore starts every app in restore-hold, and KyIdentity's hold runs its restore rules before it serves; this design adds the marker to that step | [HOSTED-BACKUPS.md §6, step 5](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L206) |
| A4 | Per-app S3 keys are proposed for six apps (KyCalendar, KyMessages, KyPost, KyNotes, KyDrive, KyVault), not KyIdentity, behind a cutover gate (`s3_per_app_keys`, off). Until the cutover the shared key is in use, and an app key **can** delete versions; the "app keys cannot delete versions" property holds only after it | [ky-kubernetes #114](https://github.com/Busnes-app/ky-kubernetes/pull/114) (open, head `8a306be`), [HOSTED-BACKUPS.md §2](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L92) |
| A5 | Noncurrent S3 versions are kept 35 days by the bucket's lifecycle rule | [HOSTED-BACKUPS.md §3](https://github.com/Busnes-app/ky-kubernetes/blob/daaec4380a078c2daadf8802e18bd7871f9e477e/docs/HOSTED-BACKUPS.md#L133) |

A4 is why the hosted bridge stays on the cell's local volume and does not wait for an S3 key.

## 5. Consistency: one point in time

### 5.1 The cut

1. **Snapshot.** `CollectSealable` takes the snapshot as today, into the locked scratch
   directory: `VACUUM INTO` on SQLite, or `exportToSQLite` from one `REPEATABLE READ READ
   ONLY` transaction on PostgreSQL (`Store.SnapshotTo`). The snapshot `S` includes
   `seen_head_entries`. The live database is no longer involved from here on, and no live
   transaction stays open while chunks upload.
2. **Capsule database first.** `VACUUM INTO` copies `S` to `D`; on `D`, `DELETE FROM
   seen_head_entries` and `VACUUM`. `D` is the capsule's `data/kyidentity.db`. Its SHA-256 is
   `database_sha256`.
3. **Cut.** The collector reads `S`'s entries in order, packs chunks with the header of §4.1,
   seals each one and writes it to every stream destination as it is sealed. At most one
   chunk is held in memory.
4. **Check.** While reading, it runs §6.2 on `S`, computes every `entry_digest` and
   `set_digest`, and counts. A snapshot that fails is a store bug: the stream is `missing`
   with reason `inconsistent`, and an alert is raised.
5. **Seal.** `S` is deleted. `D` (split into parts as today) and the reference join the
   payload, the library seals and delivers the capsule, and then `stream.json` is written.

**Appends during a backup** are unaffected. SQLite in WAL mode and PostgreSQL MVCC let writers
go on while the snapshot's read transaction runs. An append that commits after the snapshot
point goes into the next backup's stream and is absent from this capsule's `seen_head_logs`
too, so the two always agree.

**Scratch space.** The peak is `S` plus `D` before its vacuum, about twice the database plus
seen-heads usage. Collection checks free space in the scratch filesystem first and fails
loudly when it is short, naming the bytes needed. It does not fill the disk. The instance
budget (§8) is what keeps this bounded.

### 5.2 Ordering of a run

Chunks go first, then the capsule, then `stream.json`, then the restore-point record (§5.4),
then pruning. If a run dies after chunks but before the capsule, it leaves an unreferenced
directory without `stream.json`, which pruning removes after 24 hours. A capsule is never
delivered referencing chunks that were not all written and confirmed: each local write is
fsynced and renamed, and each S3 `PutIfAbsent` succeeded with a version ID.

The run's context is the lease's. The stream writer checks `ctx.Err()` before every chunk,
so a lost lease or shutdown stops the stream. The library's known gap (`Run` writes and
prunes without checking `ctx`, `internal/backup/AGENTS.md`) is fixed in ky-primitives as part
of this work (§9).

### 5.3 Capsules and restore points

The owner's problem is that seen-heads can fail the whole backup. The directory, the keys
and every other table matter more than the record, so a stream failure never stops the
capsule. But a capsule without its stream cannot restore the record without a discard, so it
is not a restore point, and status must say so.

**Two things, named separately everywhere:**

| Term | Meaning |
|---|---|
| **Capsule created** | The instance capsule was sealed and delivered to at least one destination |
| **Complete restore point** | A capsule whose reference is `complete` or `empty`, and whose every chunk was confirmed written to at least one stream destination that is still configured |

**When the stream fails** (a chunk write, the scratch check, or no destination):

- The capsule is still sealed and delivered with `"state":"missing","reason":"<fixed code>"`
  in its reference. Codes: `write_failed`, `inconsistent`, `no_destination`, `scratch_space`,
  `cancelled`.
- The run is audited `admin.backup_run`, outcome `failure`, details `capsule: created`,
  `restorePoint: false`, `seenHeads: missing`, the reason code, entry and byte totals, and
  the age of the newest complete restore point. It is never `success`.
- Alert `seen_heads_backup`, key `install`, is raised (severity in §5.3 policy). It resolves
  when a later run makes a complete restore point.
- The Backup page shows each capsule as "Capsule created" or "Complete restore point", and
  above the list, "Newest complete restore point: <date>". A capsule without one reads
  "Capsule created. Not a complete restore point: the seen-heads record is missing
  (<reason>). Restoring it discards every account's device record."
- `GET /api/admin/backup/status` returns `lastCapsuleAt` and `lastRestorePointAt` separately.
  Gauges `kyidentity_backup_capsule_success_timestamp` and
  `kyidentity_backup_restore_point_timestamp` are separate too.

**Restore-point policy.** Two settings, shared across replicas:

- `KYIDENTITY_SEEN_HEADS_RESTORE_POINT_WINDOW`, default **7 days**, and never less than twice
  the backup interval.
- `KYIDENTITY_SEEN_HEADS_RESTORE_POINT_POLICY`, `fail` or `warn`. Default **`fail`**, on
  hosted cells and on self-hosted installs alike.

After every run, KyIdentity finds the newest complete restore point. If none exists while any
account has a record, or the newest is older than the window:

- under **`fail`**: the run fails outright. `kyidentity backup` and `deposit` exit non-zero,
  Back up now answers `500 restore_point_missing` (the capsule was still delivered, and the
  body says so), the alert is **critical** and mailed at once, and the scheduled drill fails
  until a complete restore point exists;
- under **`warn`**: the same audit and status, the alert stays at warning, and the commands
  succeed with a warning line.

Hosted defaults to `fail` because the bridge runs there unattended. Self-hosted also defaults
to `fail`: a self-hosted install's only copy of the record is its own backups, and a week of
capsules that cannot restore the record without a discard is exactly the gap to surface. An
operator who knowingly accepts it sets `warn`.

### 5.4 Pruning and the protected restore point

Pruning runs in `RunBackup` under `Lease`.

1. **The protected point.** The newest complete restore point is never pruned, capsule or
   stream, until a newer complete restore point exists. It is kept **in addition to** the
   `KEEP` newest capsules, so a run of failed streams cannot push the only restorable copy
   out. The library prunes local capsules inside `WriteLocalCopy` (`recoveryclient/local.go:86`),
   so it gains a protect list (§9, item 4).
2. **Capsules** are pruned by the library to `KEEP`, skipping the protected one.
3. **A stream directory** is deleted when its `stream.json` names a capsule that is no longer
   kept and is not protected. A directory with no `stream.json` (an abandoned run) is deleted
   once it is more than 24 hours old.
4. Only names in this exact layout are touched; anything else in the directory is left alone,
   as the capsule rules already require. On S3 a delete is a delete marker, and versioning
   keeps the old versions (A5 for hosted; the operator's bucket rule for self-hosted).

**Restore-point record.** `seen_heads_streams(stream_id, capsule_id, created_at, chunks_json,
state, restore_point)` records what each run wrote, for the drill and for protection. It is
not trusted for restore. After a restore it is empty, and the first run rebuilds it from the
backup directory's `stream.json` files, each checked against its capsule's reference before
the row is written.

## 6. Restore and drills

### 6.1 Restore order

`kyidentity restore` gains `-seen-heads <dir or s3 URL>`, which defaults to
`<backup dir>/seen-heads`.

1. Check the instance capsule's digest (`-expect-digest`) and gather the shares, as today.
2. Open the instance capsule into the empty target directory and join the database parts.
3. Read `data/seen-heads-stream.json`. A capsule from before this release has none; its
   snapshot already holds the entries, and the restore goes on as today.
4. Compute the SHA-256 of the joined `data/kyidentity.db`, before anything writes to it. It
   must equal the reference's `database_sha256`, or the restore stops.
5. If `state` is `empty`, check that the snapshot has no non-compacted log with a head, and
   go to step 9.
6. If `state` is `complete`, fetch exactly the chunk names the reference lists, from
   `<location>/<stream ID>/`, and check each one's size and SHA-256 against the reference
   **before** any key is used. A chunk that is missing or does not match stops the restore,
   naming the chunk and what was expected.
7. Open each chunk with the **same combined recovery key** (§9, item 1) into a private
   scratch directory. Check its service name, and that its header's `stream` and
   `database_sha256` equal the reference's and its `index` is its position in the list. Insert
   its entries into the restored snapshot's `seen_head_entries`.
8. Run §6.2 against the restored snapshot, and check the entry count, `stored_bytes` and
   `set_digest` against the reference. Any difference stops the restore.
9. Write `data/restored.json` with `seen_heads: complete | empty | discarded`. The server
   applies it at start (§7).

**A stream from another capsule is refused at three independent points**, even when every
chunk opens: its chunk digests are not in this reference (step 6); its headers name another
stream and database (step 7); its entries give another `set_digest` (step 8).

A restore that stops removes everything it wrote, as the library already does. The target
directory is left empty and can be retried. Nothing ever starts a server on a half-imported
record. As a second line, the server runs §6.2 again when it applies `restored.json`. A
record that fails it, or a marker without a `seen_heads` value (a new capsule opened by an
older `restore`), stops the start with a message naming `-seen-heads` and
`-discard-seen-heads`.

### 6.2 The completeness check (no key needed)

The check is the same at backup, restore and drill time, and uses only §4.2. For every
`seen_head_logs` row:

- **Compacted:** no entries, and `stored_bytes` is 0.
- **Not compacted:**
  - the entries are exactly sequences 1 to `head_seq`;
  - each `sealed` and `receipt` decodes as strict, padded standard base64;
  - each `record` is the hex SHA-256 of `b64(sealed)`;
  - each link's `previous` is the link hash of the link before it; sequence 1's `previous`
    is empty;
  - the link hash of sequence 1 is `log_id`, and that of the last link is `head_hash`;
  - the sum of `len(sealed) + len(receipt)`, as stored text, is `stored_bytes`.
- **Every log:** no entry belongs to a log that has no row.
- **Every device pin** names an existing, non-compacted entry.
- **Every account:** the sum of its logs' `stored_bytes` is at most its limit (§8.2).

This proves that the restored record is exactly the one the capsule's snapshot described,
with nothing missing, reordered, swapped or extra. It does not prove that an entry decrypts
or that its signature verifies, and does not need to: devices check those, and the sealed
bytes are the bytes the devices sealed (§4.2, "What KyIdentity checks").

### 6.3 A missing stream: refuse, or discard explicitly

When the reference says `missing`, or the chunks cannot be found, `restore` stops with:

> The seen-heads record for this capsule is not available (stream `<id>`: `<reason>`).
> Restore it with `-seen-heads <location>`, restore an older capsule that is a complete
> restore point, or discard the record with `-discard-seen-heads`. See docs/RESTORE.md,
> "Seen-heads record".

**Discard needs four things.**

1. **`-discard-seen-heads`.**
2. **`-operator <user ID or username>`**: an active administrator in the **restored**
   database. It is resolved to the opaque user ID, which becomes the audit's `actor_id`, as
   for every other audited action. An unknown or inactive name stops the restore.
3. **`-discard-reason <code>`**: one of `stream_lost`, `stream_corrupt`,
   `stream_unreachable`, `other`; and optionally `-ticket <ref>` (1 to 64 of
   `[A-Za-z0-9._-]`). No free text enters the audit.
4. **A confirmation**, after the capsule is open, from counts read in the restored snapshot:
   - **interactive** (a terminal on stdin): `restore` prints

     > Discarding the seen-heads record affects **<A> accounts** and **<P> devices with a record
     > pin**.
     > - Devices with a record pin will refuse to open their workspaces until the user
     >   re-checks each one against the account's other devices.
     > - Devices without a record pin, and new devices, will see "This device has no earlier
     >   record of this workspace" for any workspace they hold no local record of, and must
     >   choose to open it.
     > - Devices that already hold a local record of a workspace keep using it.
     >
     > Type `discard <A> accounts` to continue.

     Anything else stops the restore and removes what it wrote.
   - **non-interactive**: `-discard-seen-heads-confirm <token>`. `restore
     -discard-seen-heads -dry-run` opens the capsule, prints the same text and the token, and
     removes what it wrote. The token is the first 16 hex digits of SHA-256 over
     `str("kyidentity-discard/1") || str(capsule ID) || str(stream ID) || u64(A) || u64(P)`,
     so it is valid only for that capsule, that stream and those counts. A wrong token stops
     the restore.

The server applies the discard in its restore transaction (§7.3), and commits, in the same
transaction:

- `system.restored` with `seenHeads: "discarded"`;
- `system.seen_heads_discarded`, actor the operator's user ID, details `capsuleId`,
  `streamId` (or `"none"` for a pre-stream capsule that cannot apply), `reason`, `ticket`,
  `accounts`, `pinnedDevices` and `confirmation` (`interactive` or `token`). It raises the
  alert `seen_heads_discarded`, mailed to administrators.

Exactly one of `-seen-heads` (explicit or default) and `-discard-seen-heads` takes effect. A
restore never falls back to an empty record silently.

### 6.4 What a drill proves

The in-app drill (`RunRestoreDrill`, `kyidentity backup-drill`, scheduled) gains three checks.

**Restore point.** It fails under the `fail` policy when no complete restore point lies
inside the window (§5.3).

**Stream present.** For the protected restore point and the newest stream, read from
`seen_heads_streams`:

- every chunk named there exists at each destination;
- each chunk's SHA-256 and size match what was recorded at backup. On S3 this means `GET`
  and hashing; an `ETag` is never taken as a digest (`docs/S3.md`).

This catches a lost, truncated, overwritten or hidden chunk, at a cost in reads equal to
the streams' size, so it is bounded by the budget. A failure fails the drill and raises
`seen_heads_backup`.

**Stream format.** The drill already seals the payload to a throwaway key and opens it
(`recoveryclient.Drill`). It now also:

- cuts a stream from its own fresh snapshot, sealing the chunks to the same throwaway key;
- opens the chunks through the library and imports them into the drill's restored copy,
  with the binding checks of §6.1 steps 4 to 8;
- runs §6.2 on the result, and checks it against the reference.

For an instance over 1 GiB of seen-heads, this round trip covers a deterministic sample of
whole logs (up to 1 GiB, chosen afresh each run). The presence check still covers every
chunk.

**What the drill cannot prove** is the same as for the capsule: that the custodians' cards
open the real chunks. Only the quarterly manual drill in `docs/RESTORE.md` ("Drill it") does
that. It now runs `restore` against the protected restore point **with its stream**, and
records the chunk count and time taken.

**Loudly.** A drill check failure is a failed `admin.backup_drill` audit and an open alert,
never a log line only. The Backup page shows each stream's state beside its capsule:
complete, missing or unchecked, and when it was last checked.

## 7. Rollback protection across a restore

### 7.1 What KyIdentity guarantees, and what it does not

A restore brings the record back as of the snapshot time T. KyDrive devices appended after T,
so some devices hold a **record pin** past T (`SeenPin`). KyIdentity guarantees three things:

- **Never an inconsistent record.** §6 guarantees that the restored entries are exactly the
  snapshot's, or explicitly discarded. A log row whose entries are missing (a half-restored
  record that would serve a shortened log as if whole) cannot occur.
- **Announce** the restore (§7.4).
- **Close the replay window** for signed writes (§7.2).

It does **not** guarantee that devices notice. That rests on each device's record pin and
local floors, under the launch read rule (KyDrive §4.2), and the cases are in §7.6. A device
with no record pin and no local floor accepts the restored head; that is KyDrive's launch
residual (KyDrive §1 and decision 7), unchanged by this design and closed only by the
seen-heads witness (row 5).

### 7.2 The generation: a write-replay control, not a proof

Restore rolls device counters and generations back to T. Requests signed by the record key
between T and the incident, and captured by someone who also holds a KyDrive token, would
verify again: pins, unlinks and rotations, none of which carry a time. A replayed pin or
unlink can move compaction (a denial of service within the account), and a replayed rotation
can bring back a key the owner had rotated away. (An append cannot be replayed harmfully: it
names its exact predecessor.)

So every restore sets each account's `key_generation` to `generation + restored_ms`. Every
signed operation names the generation (`docs/SEEN-HEADS.md`, "The record key"), so nothing
signed before the restore verifies afterwards, on the original server or on an earlier
restored copy (whose generations are bounded by its own, smaller `restored_ms` plus its
rotations, which are rate-limited to far fewer than one per millisecond).

**The generation is a server-side control on replayed writes, and nothing else.** It is a
number KyIdentity chooses and serves. A device that sees it rise has learned nothing about
whether KyIdentity holds a newer record than the one the device last saw, or whether a
restore happened at all: a malicious or rolled-back KyIdentity can serve any number. Devices
never use the generation to accept a record, relax a check or skip a refusal (§7.5).

### 7.3 Discard semantics

`-discard-seen-heads` must fail closed, and must not reuse a log position. In the restore
transaction, for every account with a record:

- every `seen_head_logs` row is marked `compacted` with `stored_bytes = 0`. Rows are kept, so
  log indexes are never reused and a device pinned in any of them gets `410 seen_heads_gap`;
- every device **pin** is cleared, and every **counter** is kept, so a replayed pin or unlink
  is still refused;
- `new_log_required = TRUE` with the **same** pinned record key, so the next append must be
  sequence 1 of the next log index. It is what a reset already does, without changing the
  key;
- the generation is raised (§7.2);
- the account's usage counter drops to 0 (§8.5).

What users see is in §7.6, cases 6 to 8. In short: a device with a record pin refuses until
the user re-checks it; the first device to open starts a new log with `continuity: none`;
every device then uses its own local floors, and a device with no local floor for a vault
gets the reduced-assurance prompt. **Not every device refuses**, and user-facing text must
not say so.

**KyIdentity change for discard (S1).** Today a `410` or `404` from GET carries only the
error. It gains the account's `head` and `record_key` (`{fingerprint, generation,
new_log_required}`), exactly as a `200` would, and no entries. A device without a pin needs
both to tell "the record was discarded or reset, start the next log" from "a gap" (§7.5).

### 7.4 The restore marker

Every restore path writes one instance setting, `seen_heads_restore`:

```json
{"restored_ms": 1766000000000, "snapshot_ms": 1765990000000, "record": "complete"}
```

`record` is `complete`, `empty` or `discarded`. The paths that write it:

- **Capsule restore:** `ApplyRestoredState`, in the same transaction as the rest of the
  restore.
- **Hosted whole-cell PITR** (A3): KyIdentity's restore-hold start. It writes the marker with
  `snapshot_ms` set to the recovery target time and raises the generation. PITR restores the
  rows exactly as of T, so `record` is `complete`.
- **A per-org import** (D12 §5), when it is built. It writes the marker for the imported
  org's accounts only.

The marker is kept until the next restore replaces it. `GET /api/v1/drive/seen-heads` (and the
`410`/`404` bodies of S1) add `"restore": {...}`, or `null` when there has been no restore.

**The marker is advisory.** KyIdentity can omit it (that is R8), so a device never uses it to
relax a check (§7.5). A forged marker must not trick users into dropping record pins either:
the re-check stays a deliberate per-device user action, which keeps every local vault floor
and cancelled list (KyDrive §4.2). Binding the marker to an operator-signed notice is Q7.

### 7.5 The KyDrive client state machine

This is what KyDrive devices must do, stated against kydrive-server master `0d3778e`. Line
numbers are in `pkg/vaultclient/seen.go`. "Refuse" always means `ErrSeenRefused`, the vault
stays closed, and **nothing the device stores changes** (the conformance suite already
requires this of every refusal, `vaulttest`). The launch read rule applies: the record is
read live in this open, never from a cache, and there is no seen-heads witness.

**Stored per account (device):** the record pin (`SeenPin`, or none), the local vault floors
and cancelled lists (KyDrive §4.3, §4.4), and, new, the **generation floor** `G`: the highest
`record_key.generation` this device has seen in a verified read.

**Open:**

1. **Read.** GET from the record pin (`log = pin log`, `after = pin seq − 1`), or, without a
   pin, from the start of the head's log. `record_key` and `restore` are taken from this
   answer only.
2. **Generation.** Let `g` be the served generation.
   - `g < G`: **refuse.** No honest restore, rotation or reset lowers the generation (§7.2),
     so this is a rollback that skipped KyIdentity's restore procedure, or tampering. This is
     a tripwire, not a guarantee: a dishonest server can serve any `g ≥ G`.
   - `g ≥ G`: carry on. **A jump is accepted for one purpose only:** the device signs this
     open's writes (append, pin, unlink) with `g`. A jump never relaxes a check, never moves a
     pin and never counts as evidence of freshness.
3. **Error answers.**
   - With a record pin, `404 log_not_found`, `410 seen_heads_gap`, or a `200` whose page is
     empty or does not start at the pin: **refuse** (already so: `vaulttest/device.go:373`,
     and `VerifySeen` at `seen.go:682` and `seen.go:686`). An older log, a missing log and a
     shortened log all land here.
   - Without a record pin, `410` or `404` for the head's log, **and** S1's body shows
     `new_log_required` true **and** `record_key.fingerprint` equals the fingerprint of a key
     this device holds: the record was discarded or reset. Go to step 6.
   - Without a record pin, `410` or `404` otherwise: **refuse** (a gap).
4. **Verify.** `VerifySeen` (`seen.go:676`) as today: digest, chain, decryption, signature,
   position and the floor rule for every entry from the pin or the log's start. **An unknown
   log is refused here:** the last log's ID must be `SeenLog(org, user, fingerprint, index)`
   for a key the device holds (`seenKeys`, `seen.go:780`), and an earlier log is reachable
   only through a successor both keys signed. On success, store the new record pin and set
   `G = max(G, g)`.
5. **Floors and reduced assurance.** For each vault: a device with a local floor uses it, and
   still refuses any feed older than it (KyDrive §4.3). A device with **no** local floor is in
   **reduced assurance** when `SeenRecord.Reduced` is true (`seen.go:655`: no slot for the
   vault, or the chain is `NoContinuity`), and shows KyDrive §4.5's prompt (Open or Cancel).
6. **Start the next log (discard or reset; K1).** Only without a record pin, only after step 3
   routed here, and only to publish (KyDrive §4.4): write sequence 1 and the first entry of
   log `head.log_index + 1`, under the device's current key, with `NoContinuity` true, the
   device's own local floors as slots and its cancelled lists as evidence, `If-Match` the
   served head hash. Then read again from step 1. Every device of the account now reads a
   `continuity: none` log, so step 5 puts every vault without a local floor in reduced
   assurance. Today `StartSeen` (`seen.go:874`) can write only log 0; K1 generalises it.

**Never:**

- start a new log while holding a record pin, or when `new_log_required` is false;
- start a new log with `NoContinuity` false unless its first entry cites the previous log's
  last entry (today's rollover and rotation paths);
- use the restore marker or the generation to accept a record, keep a vault open or skip the
  re-check.

**Re-check (a user action, after a refusal):** the device drops its record pin only. It keeps
its local vault floors, its cancelled lists and `G`, and opens again from step 1 without a
pin. This is KyDrive §4.2's announced-restore path, unchanged except that `G` is kept.

**Reset by the owner** (`docs/SEEN-HEADS.md`, "Reset") reaches step 6 the same way, under the
new key. It is not changed by this design, but it needs K1 too: on master no client can start
a log above 0.

### 7.6 Cases, outcomes and tests

"Shown" is what the user sees. "Refused" is never reduced assurance: the vault stays closed
until the re-check.

| # | Case | Device | Outcome | Shown | Test |
|---|---|---|---|---|---|
| 1 | Restore with a complete stream; the device's pin is after T (an older complete stream) | Record pin after T | **Refused** (step 3): the pin's log is missing, or its page is empty or forks | "Can't check this workspace against your other devices", with the marker's date when present. After the re-check: opens on its own floors | KyIdentity `TestRestoredRecordAnswersPinsPastT`; KyDrive K7 `restore/pinned-past-T` |
| 2 | Same restore | Record pin at or before T | Opens normally. It republishes newer heads it holds (KyDrive §4.4) | Nothing new | K7 `restore/pinned-before-T` |
| 3 | Same restore | No pin, local floor for the vault | Opens on its floors; refuses an older feed | Nothing new | K7 `restore/unpinned-floor` |
| 4 | Same restore | No pin, no local floor, slot present, chain continuous | **Accepts** the restored head: the launch residual | Nothing. Stated as a residual, not a safeguard | K7 `restore/unpinned-no-floor` (asserts the residual, so a change is noticed) |
| 5 | A capsule paired with another capsule's valid stream | — | **Refused at restore** (§6.1 steps 6 to 8), even when every chunk opens; no server starts | The operator sees which check failed; users see nothing | KyIdentity `TestRestoreRefusesStreamFromAnotherCapsule` |
| 6 | Discard, key unchanged | Record pin | **Refused** (`410`) | Refusal text, plus "Your device record was discarded during a restore on <date>" when the marker says `discarded`. After the re-check: case 7 or 8 | KyIdentity `TestRestoreDiscardSeenHeads`; K7 `discard/pinned` |
| 7 | Discard, key unchanged | No pin, local floor for the vault | Starts or reads the new `continuity: none` log; opens on its floors | Nothing new for that vault | K7 `discard/unpinned-floor` |
| 8 | Discard, key unchanged | No pin, no local floor | **Reduced assurance** for that vault | KyDrive §4.5's prompt: "This device has no earlier record of this workspace to compare with…" with Open and Cancel | K7 `discard/unpinned-no-floor` |
| 9 | Served generation below the device's `G` | Any | **Refused** (step 2) | Refusal text | K7 `generation/lower` |
| 10 | Served generation above `G` (any restore, rotation or reset) | Any | Signs with it; nothing else changes | Nothing | K7 `generation/jump-relaxes-nothing`: a jump with an older head is still refused |

Until K1 ships, cases 6 to 8 all refuse: no client can start the next log, so a discard
closes every vault of every account with a record until the client update reaches them.
`docs/RESTORE.md` says so beside the discard flag.

### 7.7 The runbook

`docs/RESTORE.md` gains "Seen-heads record":

- Restore a complete restore point with its stream. If the stream is lost, the choice is a
  discard or an older complete restore point; the Backup page names the newest.
- A discard costs every user one re-check per device with a record pin, plus a
  reduced-assurance prompt on devices with no local record of a workspace. It needs the
  KyDrive client update (K1).
- After any restore, announce it to users (the KyDrive restore-notice channel), with the
  snapshot time. Users whose devices refuse re-check them from a device they trust. Nobody
  needs to reset the record key.
- Never restore a seen-heads stream from one capsule into another capsule's database.
  `restore` refuses it.
- Hosted PITR: the KyIdentity restore-hold writes the marker and raises the generation. No
  stream is involved.

KyDrive's §6.1 drill gains the KyIdentity cases: a restore with a complete stream (a device
pinned after T refuses and recovers by re-check), and a restore with `-discard-seen-heads`.

## 8. Quotas and budgets

### 8.1 One byte measure

Every limit, counter, alert and rate in this section counts the same thing, the **retained
bytes** of §4.2's `stored_bytes`: for each non-compacted entry, `len(sealed) + len(receipt)`
as stored base64 text. The account quota, the floor, the org and instance budgets, the usage
counters and the byte rate all use it. A receipt is a few KiB (a hybrid signature, about
4.5 KB as base64); on the smallest bucket it is about a sixth of the entry.

### 8.2 Per account

| Limit | Today | New |
|---|---|---|
| Retained bytes | 512 MiB (sealed text only) | **1.5 GiB** (`SeenHeadsMaxStoredBytes = 1536 << 20`), §8.1 measure |
| Sealed entry | 2 MiB (base64) | Unchanged |
| Entries per log | 1,024 (the client rolls over at 512) | Unchanged |
| Live pins / device rows | 64 / 256 | Unchanged |

An administrator can **lower** one account's limit (`seen_head_accounts.limit_bytes`, NULL
for the default), but never raise it above 1.5 GiB, which is what the capsule-free stream and
the scratch space are sized for.

### 8.3 Instance and org levels

Let `B` be the instance budget and `R` the reserve (default 10% of `B`). Let `F` be the
floor, 128 MiB: two full logs at the 256-vault bucket are about 94 MB (§1).

| Level | When | Effect |
|---|---|---|
| Warning | Instance usage ≥ 70% of `B` | Alert `seen_heads_budget`, warning, mailed |
| Critical | ≥ 85% of `B` | The same alert, critical, mailed at once |
| Soft limit | An append would take usage above `B` | Growth refused for an account whose retained bytes after the append exceed `F` |
| Reserve | Between `B` and `B + R` | Only accounts at or below `F` grow. This is the headroom kept for small accounts |
| Hard limit | An append would take usage above `B + R` | Growth refused for every account, **except recovery writes** |
| Org (multi-tenant) | An append would take the org above its cap `C`, or `C` + 10% | As soft limit and hard limit, scoped to the org |

**Every check is post-append.** The append transaction computes the account's, the org's and
the instance's retained bytes **after** the append and the compaction it causes, from the
counters plus the exact delta, under the writer lock. The append is refused, and rolled back
whole, when that result passes a level and the append is growth. Nothing is checked against
the pre-append total.

- **Growth** means the account's retained bytes after the append and its compaction exceed
  those before it. Pins, unlinks, rotation, reset and a compacting rollover are never refused
  for budget.
- **Recovery writes** are never refused for budget at any level: the first entry of a new log
  while `new_log_required` is true (after a reset or a discard, §7.5 step 6). Each needs a
  step-up reset or an operator discard first, and writes at most one entry, so they cannot be
  used to fill the instance.
- **Single-tenant** installs have no separate org cap, because the instance is the org.
- **The org storage pool** does not enforce seen-heads bytes. Drive files filling the pool
  must not close every vault in the org (KyDrive decision 3: no record, no open). The staff
  org view reports seen-heads usage beside the pool, for billing (Q3).

### 8.4 Controls and the operator's way out

| Control | Who | How |
|---|---|---|
| Instance budget `B` | Operator | `KYIDENTITY_SEEN_HEADS_BUDGET` is the default. The setting `seen_heads_budget` overrides it live on every replica, from the System page or `kyidentity seen-heads-budget --set <bytes>`; `permAdmin` with step-up, audited `admin.seen_heads_budget_changed` |
| Reserve `R` | Operator | `seen_heads_budget_reserve`, percent of `B`, 0 to 50 |
| Org cap `C` | Staff (multi-tenant) | Per org, in absolute bytes, audited `staff.seen_heads_org_budget_changed`. New orgs take `KYIDENTITY_SEEN_HEADS_ORG_BUDGET_DEFAULT` (Q3) |
| Account limit | Administrator of the account's org | Lower only (§8.2), step-up, audited |
| Account byte rate | Administrator | Raise or lower one account's rate (§8.7), step-up, audited |

**When the instance is full**, the way out does not depend on any device: the operator raises
`B` (no restart), or a large account's owner unlinks old devices or resets the record
(step-up), or an administrator disables an abusive account. Raising `B` is checked against
free scratch space (§5.1) and warns when the next backup would not fit.

### 8.5 Counting and telemetry

- `seen_heads_usage(org_id PRIMARY KEY, bytes)`: one row per org, changed by the append,
  compaction, reset, discard and account deletion transactions by their exact delta. The
  instance total is the sum over a table with one row per org.
- Writes are already serialised by the store's writer lock (or SQLite's single writer), so
  the counter adds no new contention.
- Housekeeping recomputes the rows from `seen_head_logs.stored_bytes` once a day, corrects
  any drift, and logs only that a correction happened.
- `seen_heads_daily(user_id, day, bytes, appends)` keeps per-account committed bytes for 35
  days, for the byte-rate measurement (§8.7). Only aggregates leave the database.
- Metrics, with no per-account labels:
  - gauges `kyidentity_seen_heads_bytes`, `kyidentity_seen_heads_budget_bytes`,
    `kyidentity_backup_restore_point_timestamp`;
  - counter `kyidentity_seen_heads_appends_total{outcome}`, with `outcome` one of
    `committed`, `precondition`, `full_account`, `full_org`, `full_instance`,
    `rate_bytes`, `rate_requests`, `invalid`, `key_refused`;
  - histogram `kyidentity_seen_heads_append_bytes` of committed appends, with buckets at
    the entry sizes of §1;
  - gauges `kyidentity_seen_heads_account_daily_bytes{quantile}` for p50, p95, p99 and max
    over accounts that appended that day, computed by housekeeping.

### 8.6 What a refused append means for KyDrive

The refusal stays `409 seen_heads_full`, with a new field `scope`: `account`, `org` or
`instance`. Nothing else in the body says how full anything is.

- **The vault is held, not corrupted.** The append transaction rolls back whole. The chain,
  head, pins and counters are as they were. The device's write intent stays stored (KyDrive
  §4.4, reconciliation), the vault stays closed under "Can't record this workspace for your
  other devices", and nothing is lost: once space returns, the next open publishes the held
  head.
- **KyDrive's message** names the cause, since retrying will not help. For `account`: "This
  account's device record is full. Remove devices you no longer use, or ask your
  administrator." For `org` and `instance`: "Your organisation's device records are full.
  Tell your administrator." (K6.)
- **Freeing space.** An account fills mainly because an old pin keeps a previous log alive.
  The device unlinks itself (signed), or the 90-day idle unlink releases it, or the owner
  resets the record (step-up), which starts a new log. An administrator cannot unlink
  another person's device; that needs the record key. The staff and admin views show per
  account only retained bytes, the number of logs kept and the age of the oldest live pin.
  Contents are never shown.

### 8.7 Byte rate

Requests are bounded today; bytes are not.

| Route | Per IP | Per account |
|---|---|---|
| Write | burst 60, 2/s (`seen_heads_write`) | burst 30, 2/s (`seen_heads_user_write:`) |
| Read | burst 120, 4/s (`seen_heads_read`) | burst 60, 2/s (`seen_heads_user_read:`) |

At 2 appends a second of 2 MiB each, one account can write 4 MiB/s: 1.5 GiB in under seven
minutes, then churn (roll logs, compact, write again), costing database writes, WAL and
backup volume indefinitely.

**New limit, conservative to start:**

| Bucket | Refill | Burst |
|---|---|---|
| `seen_heads_user_bytes:<user>` | **64 MiB a day** | **32 MiB** |
| `seen_heads_org_bytes:<org>` (multi-tenant) | **1 GiB a day** | **256 MiB** |

**Against real publish sizes.** KyDrive appends one entry per published vault head. At the
§1 entry sizes, 64 MiB a day is:

| Bucket | Entries a day | Burst, in entries |
|---|---|---|
| 16 / 64 | about 2,400 | about 1,200 |
| 64 / 64 | about 1,650 | about 830 |
| 256 / 64 | about 730 | about 360 |
| 1024 / 256 | about 215 | about 108 |
| 4096 / 4096 | about 48 | about 24 |

Accounts with up to 256 vaults get hundreds of publishes a day, which is far above what one
person makes. An account at the largest buckets gets about two an hour; such accounts are
rare and get a per-account raise (§8.4) until measurement says otherwise. The worst case one
account can then reach is 64 MiB of churn a day, against 1.5 GiB before.

**What is charged.** The bucket is spent by the committed append's retained bytes (§8.1), in
the append transaction's statement (the `store.Rates` pattern of `RateLimitWithWrite`), so:

- before the transaction, the bucket is only peeked; an entry it cannot admit is answered
  `429 rate_limit_exceeded` with no write;
- a refused append (`400`, `403`, `409`, `412`, `428`, `429`) spends no bytes. It still spends
  the request buckets above, which bound retries;
- a retry after a lost response re-reads first (KyDrive §4.4). If the first attempt
  committed, nothing new is written or charged; if the retry appends a new entry, that entry
  is charged;
- with replicas the bucket is a `rate_limits` row, shared, as every per-account limit is.

A `429` holds the vault like an outage (§8.6).

**Tuning plan.** The numbers above are placeholders until measured:

1. Ship with the telemetry of §8.5 and the placeholders.
2. Collect two weeks on staging (KyDrive's §6.1 drill profiles) and the first 30 days hosted.
3. Set the account refill to at least four times the p99 of per-account daily bytes and the
   burst to at least twice the p99 hourly peak, never above 256 MiB a day without the owner.
   Set the org rate from the org-level p99 the same way.
4. Record the measured figures and the chosen values, dated, in `docs/SEEN-HEADS.md`, and
   revisit at 90 days.

**Who can abuse it, and the bound:**

- **A stolen KyDrive token alone** cannot append (`docs/SEEN-HEADS.md`): it adds no bytes.
- **The owner, or a compromised client holding the vault key,** can append valid-looking
  garbage, because KyIdentity cannot read entries. The bounds are the account limit, the
  byte rate, and the org and instance levels. The worst it does to others is push the
  instance past the soft limit, where only accounts above the floor are held, and the reserve
  keeps small accounts writing. Abusive accounts are found by the admin view's per-account
  bytes. Remedies: disable the account, lower its limit or rate, or reset its record.
- **Many accounts in one org** acting together are stopped by the org cap and org byte rate
  before the instance is affected. Across orgs, the hard limit is the last bound and the 70%
  and 85% alerts are the warning.
- **Pins** cannot add bytes. They can hold old logs alive, but only within the account's
  limit.

## 9. Changes in ky-primitives

None of them raises a limit (`internal/backup/AGENTS.md`: never raise the library limits).

1. **`recoveryclient`: open further capsules during `Restore`.** `Restore`
   (`recoveryclient/restore.go:21`) combines the shares, opens one capsule and drops the key.
   The stream needs the same key for its chunks, without asking the custodians again and
   without the key leaving the library. Add `RestoreWith(capsulePath, targetDir,
   expectService string, shares []string, stdout io.Writer, more func(open OpenFunc) error)`.
   `OpenFunc(raw []byte, expectService, dir string) (capsule.Manifest, error)` is valid only
   during `more`. The key is held only for the call, as `Restore` holds it now.
   `guardtest.NoDecryptOutside` keeps `cmd/kyidentity/main.go` `restore` as the only caller.
2. **`recoveryclient`: drill further capsules under the throwaway key.** `Drill`
   (`recoveryclient/drill.go:51`) seals and opens its payload with a throwaway key it never
   returns. Add `DrillWith(ctx, scratchRoot, payload, more func(seal SealFunc, open OpenFunc)
   error, checks)`, so the stream's round trip stays inside the library and no product code
   decrypts.
3. **`recoveryclient.Run`: check `ctx` before `WriteLocalCopy` and before `Deposit`.** The
   outstanding follow-up already named in `internal/backup/AGENTS.md`. It matters more once a
   run also writes a large stream.
4. **`recoveryclient`: a protect list for local pruning.** `RunConfig.Protect []string`
   (capsule IDs) and the same argument on `WriteLocalCopy`: a protected capsule is never
   pruned and does not count toward `Keep`. An ID with no file is ignored. This is what keeps
   the latest complete restore point (§5.4).
5. **No change to `capsule`.** A chunk is an ordinary `kycap/3` capsule within today's limits.
6. **No change to `s3`.** `PutIfAbsent`, `Get` with a version and `Delete` (a marker) are
   enough. Hashing a downloaded chunk is product code.

The repository then bumps to the release that carries 1 to 4.

## 10. Migration

1. **Schema version N+1** (appended to `migrations`, both backends):
   - create `seen_heads_usage`, `seen_heads_streams` and `seen_heads_daily`;
   - add `seen_head_accounts.limit_bytes` (NULL);
   - recompute `seen_head_logs.stored_bytes` for every non-compacted log as the §8.1 measure
     (sealed plus receipt text lengths), and backfill `seen_heads_usage` from it, grouped by
     the user's org;
   - add `org_budget` to the org's settings (multi-tenant).

   `TestShippedMigrationsUnchanged` gets the two new lines after it merges.
2. **Constants:** `SeenHeadsMaxStoredBytes` becomes 1.5 GiB on the new measure.
3. **The first backup after upgrade** writes a stream. Capsules sealed before it hold their
   entries inside the snapshot, and still restore as before: step 3 of §6.1 sees no
   reference. A pre-stream capsule counts as a complete restore point.
4. **Older binaries** must not restore a new capsule. They would start on a record whose
   logs have no entries. The new schema version already stops that: a database whose
   highest version is newer than the binary knows refuses to start. `docs/RESTORE.md` says
   "Use this release or newer", as it does for database parts.
5. **Hosted:** no data moves, because the rows stay in PostgreSQL. The stream starts with the
   first hosted capsule after deployment, as Q1's bridge, and stops when the keys-only hosted
   capsule ships.
6. **Existing data volume is small.** The web client that writes records (KyDrive #315) is
   not merged, so live records today come from tests and staging. The rollout needs no
   backfill job and no maintenance window.
7. **Order of rollout:** ky-primitives release (§9), then KyIdentity (stream, restore points,
   restore, drill, budgets, byte rate, S1 and the marker, in one release), then KyDrive's
   client changes (§11), then the runbook. The quota rise ships with the stream, never
   before it: a 1.5 GiB account without the stream would break the capsule.

## 11. Changes needed outside KyIdentity

**KyDrive follow-up work items.** Each names where it lands; `pkg/vaultclient` changes need
the matching web (#315) and `vaulttest` changes.

| # | Item | Where |
|---|---|---|
| K1 | Start log *i* > 0: generalise `StartSeen` (`seen.go:874`) to take the log index, written with `NoContinuity` true under the device's current key, for §7.5 step 6. Needed for discard and for the owner's reset | `pkg/vaultclient`, web |
| K2 | Read S1's `410`/`404` bodies (`head`, `record_key`, `restore`) and route them as §7.5 step 3: pinned refuses; unpinned with `new_log_required` and a matching fingerprint starts the next log; anything else refuses | transport, web, `vaulttest.Transport` |
| K3 | The generation floor `G`: store it per account; refuse when the served generation is below it; sign every write with this open's served generation; never let a jump change anything else | web, `vaulttest.Reference` |
| K4 | Re-check keeps `G` along with floors and cancelled lists, and drops only the record pin | web, `vaulttest` |
| K5 | Show `restore` in the refusal (advisory text only), and "discarded" when the marker says so | web |
| K6 | Map `409 seen_heads_full` by `scope` to the messages in §8.6, and treat the byte-rate `429` as an outage | web |
| K7 | Conformance scenarios for §7.6 cases 1 to 4 and 6 to 10, each in its `launch/` copy, with `TestSuiteCatchesMissingChecks` failing a named scenario when a check is dropped | `pkg/vaultclient/vaulttest` |
| K8 | The §7.7 cases in the §6.1 staging drill | KyDrive runbook |

**Elsewhere.**

| Where | Change |
|---|---|
| ky-primitives | §9, items 1 to 4 |
| ky-kubernetes `HOSTED-BACKUPS.md` §6 | KyIdentity's restore-hold writes the seen-heads restore marker and raises the generation (§7.4, A3) |
| ky-kubernetes #114 | Nothing for this design (A4, Q1) |

## 12. Tests and verification

Store (`internal/store`, both backends):

- `TestSeenHeadsStreamCutMatchesSnapshot`: an append committed during the cut is in neither
  the stream nor the capsule's logs, and is in the next run's.
- `TestSeenHeadsCompletenessCheck`: every §6.2 refusal (a missing sequence, a swapped
  entry, a bad `record`, base64 that is not strict, a broken `previous`, a wrong `head_hash`
  or `log_id`, a `stored_bytes` mismatch, an extra entry, a pin into a missing entry) on a
  planted snapshot.
- `TestSeenHeadsDigestVectors`: the golden vectors for `record`, the link hash,
  `stored_bytes`, `entry_digest` and `set_digest`; two rows whose fields would collide as
  `|`-delimited text (a user ID containing `|`) give different digests.
- `TestSeenHeadsOneByteMeasure`: the account quota, the floor, the budgets, `stored_bytes`
  and the byte rate all equal the sum of sealed and receipt text lengths.
- `TestSeenHeadsQuota1_5GiB`: an append that reaches exactly 1.5 GiB passes, one byte more
  is refused, a rollover that compacts below the quota passes, and a lowered account limit
  applies.
- `TestSeenHeadsBudgetLevels`: warning and critical alerts; checks are post-append (an
  append whose own compaction keeps the total under a level passes); the soft limit refuses
  only accounts above the floor; the reserve admits accounts at or below the floor; the hard
  limit refuses all growth; a recovery write passes at every level; pins, unlinks, reset and
  compacting rollovers pass at every level; `scope` is right.
- `TestSeenHeadsBudgetOverride`: raising `B` takes effect on every replica without a
  restart, needs step-up and is audited.
- `TestSeenHeadsOrgBudget` (multi-tenant): one org at its cap does not affect another; new
  orgs take the default. `TestSingleTenantHasNoSeenHeadsOrgBudget`.
- `TestSeenHeadsByteRate`: a committed append spends its retained bytes; a refused append
  (`400`, `403`, `409`, `412`) spends none; an entry the bucket cannot admit is a `429` with
  no write; replicas share the bucket; a per-account raise applies.
- `TestSeenHeadsUsageCounterExact`: the counter after appends, compaction, idle unlink, reset,
  discard and account deletion equals the recomputed sum; housekeeping repairs a planted drift.
- `TestSeenHeadsGapBodyCarriesHead` (S1): `410` and `404` carry `head`, `record_key` and
  `restore`, and no entries.
- `TestRestoreRaisesSeenHeadsGeneration`: a pin, unlink and rotate signed before the restore
  are refused after it; a fresh one at the new generation passes; a second restore from an
  older capsule is above the first restored copy's generations.
- `TestRestoredRecordAnswersPinsPastT` (§7.6 case 1): after a restore to T, a GET from a pin
  in a log created after T is `404`, and from a pin past the head in an existing log is an
  empty page.
- `TestRestoreDiscardSeenHeads`: logs compacted and kept, pins cleared, counters kept,
  `new_log_required` set, key unchanged, usage 0, GET answers `410` with S1's body for a
  pinned log, the next append must start the next log index and passes at the hard limit,
  and a replayed pin is still refused.
- `TestRestoreMarkerOnEveryPath`: capsule restore and the restore-hold start write it, and GET
  returns it.

Backup and restore (`internal/backup`, `cmd/kyidentity`):

- `TestSeenHeadsLeaveTheCapsule`: a payload over 256 MiB of seen-heads seals a capsule well
  under the cap, with an empty `seen_head_entries` and a `complete` reference.
- `TestSeenHeadsChunkHeaderBinding`: every chunk header names the stream and the capsule
  database's digest, and that digest is the SHA-256 of the capsule's joined database.
- `TestSeenHeadsStreamFailureKeepsTheCapsule`: a failing chunk write delivers the capsule
  with `missing`, audits a failed run with `restorePoint: false`, and opens
  `seen_heads_backup`.
- `TestRestorePointStatus`: status, audit, gauges and the Backup page distinguish "capsule
  created" from "complete restore point".
- `TestPruneKeepsLatestCompleteRestorePoint`: after more than `KEEP` runs with a missing
  stream, the last complete capsule and its stream are still present; once a newer complete
  point exists, they are pruned normally.
- `TestRestorePointPolicy`: under `fail`, a run with no complete point in the window exits
  non-zero, Back up now answers `500 restore_point_missing`, the alert is critical and the
  drill fails; under `warn`, the alert is a warning and the run succeeds with a warning;
  KyRecovery as the only destination gives `no_destination`.
- `TestRestoreWithStream`: a round trip on both backends; the restored record is
  byte-identical, row for row.
- `TestRestoreRefusesIncompleteStream`: a missing chunk, a truncated chunk, a reordered chunk
  list and a changed `set_digest` each stop the restore before any server can start, and
  leave the target empty.
- `TestRestoreRefusesStreamFromAnotherCapsule` (§7.6 case 5): a valid older stream placed
  under this capsule's stream ID is refused by digest; with the digest check bypassed by a
  test hook, the chunks open and are refused by their header's stream and database digest;
  with the headers also forged by a test sealer, `set_digest` refuses. The target is left
  empty each time.
- `TestRestoreDiscardNeedsConfirmation`: without `-operator`, `-discard-reason` or a
  confirmation the restore stops; the interactive text names the account and pinned-device
  counts and both consequences; a mistyped phrase stops; a token for another capsule, stream
  or count stops; `-dry-run` prints the token and leaves the target empty; a confirmed
  discard commits `system.seen_heads_discarded` with operator ID, capsule, stream, reason,
  ticket and confirmation kind, and raises `seen_heads_discarded`.
- `TestOldCapsuleStillRestores`: a capsule with the entries inside its snapshot.
- `TestStreamPruneTouchesOnlyItsOwn`: kept, protected, expired and abandoned stream
  directories, plus foreign files.
- `TestDrillDetectsMissingChunk` (local and MinIO S3): a deleted, truncated or hidden
  (delete marker) chunk fails the drill.
- `TestNothingInTheServerDecrypts` still passes with the new library calls.

KyDrive (K7): the scenarios named in §7.6.

End to end, and recorded as dated evidence:

- `kyidentity backup-drill` on a throwaway data directory holding a generated 2 GiB of
  seen-heads.
- The manual `docs/RESTORE.md` drill with real cards: restore the protected restore point and
  its stream, with the chunk count and time taken.
- KyDrive's §6.1 staging drill with the two KyIdentity cases from §7.7, using two profiles of
  one account.

## 13. Open questions for the owner

| # | Question | Recommended answer |
|---|---|---|
| Q1 | On hosted cells, pgBackRest already backs up the seen-heads rows, and D12 says hosted capsules hold keys only. Should the hosted stream exist at all? | **Bridge only, with a named owner and an end.** Write it to the cell's local backup volume while KyIdentity's hosted capsule still carries the database. The keys-only hosted capsule (D12 §4) is a KyIdentity work item owned by the maintainer of KyIdentity's backup adapter (`internal/backup`), whom the owner names at approval, tracked as its own issue. When it ships, the hosted stream is off and pgBackRest is the seen-heads backup. Do not add KyIdentity to #114 for this (A4) |
| Q2 | The instance budget defaults | **Set from measurement, with conservative placeholders.** Placeholders: 8 GiB self-hosted, 16 GiB per hosted cell, reserve 10%, floor 128 MiB, alerts at 70% and 85%. Measurement plan: the §8.5 gauges weekly on staging and the first 30 days hosted (accounts with a record, p50/p95/p99/max retained bytes, weekly growth); then set each cell's budget to twice the projected 90-day usage, never below the scratch space it can back up, and record the figures in `docs/SEEN-HEADS.md` |
| Q3 | Org caps, and should seen-heads bytes count in the org storage pool? | **Configurable per org, in absolute bytes; not in the pool.** Staff set a cap per org; new orgs take `KYIDENTITY_SEEN_HEADS_ORG_BUDGET_DEFAULT`, 2 GiB until Q2's measurement sets it. Drive files must not close every vault in the org, so the pool does not enforce seen-heads bytes; the staff org view reports them beside it |
| Q4 | A restore whose stream is lost: block it, or allow it? | **Refuse by default; allow a confirmed, audited discard (§6.3)**, on condition that the KyDrive client items K1 to K4 and their K7 tests pass first. Until they do, a discard closes every vault of every account with a record |
| Q5 | A stream failure during a backup: fail the whole backup? | **Deliver the capsule, but never call it a restore point.** Mark the stream `missing`, audit the run as failed, raise `seen_heads_backup`, protect the latest complete restore point from pruning, and under the restore-point policy (default `fail`, hosted and self-hosted) fail the run outright when no complete point lies inside the 7-day window |
| Q6 | Should the stream also go to KyRecovery? | **Not in v1, with a required second destination and clear UI.** KyRecovery takes one capsule per deposit. Whenever any record exists, a backup directory or S3 is required for the stream; without one, every run is `no_destination` and the policy applies. The Backup page shows, per destination, what it holds ("capsule" or "capsule and seen-heads stream"). Revisit once KyRecovery can take multi-object deposits |
| Q7 | The restore marker is KyIdentity's unsigned claim. Should it be signed? | **Advisory now, signed with row 5.** Devices never relax a check because of it, and the re-check stays a user action. When the seen-heads witness ships, bind the marker to an operator-signed notice, as KyDrive §5.1 does |
| Q8 | Full stream on every backup, or reuse chunks of closed logs? | **Full streams in v1.** Closed logs never change, so their chunks could be referenced from earlier streams. Do that once an instance's seen-heads passes about 16 GiB. The reference format can name an earlier stream's chunk without a version change |
| Q9 | The per-account byte rate | **64 MiB a day with a 32 MiB burst per account, and 1 GiB a day with a 256 MiB burst per org**, charged only for committed appends, with per-account raises for very large accounts. Tune from the §8.5 telemetry as in §8.7, and record the result |

## Trust boundary

- **KyIdentity** still never reads an entry. The stream carries the rows as stored.
  KyIdentity checks structure and hashes only (§4.2, §6.2), and devices check content. Its new
  knowledge is aggregate: instance and org totals and daily per-account bytes, which it could
  already compute. Nothing per account enters a log, an alert or a metric beyond what
  `docs/SEEN-HEADS.md` lists. The admin view shows per-account bytes, logs kept and pin age,
  never contents.
- **The generation** is KyIdentity's own control against replayed writes. It gives devices
  no assurance, and devices treat it as none (§7.2, §7.5).
- **Backup destinations** (the local directory, S3, the app key) hold chunks sealed to the
  suite recovery key. They can delete or hide chunks, which the drill and `restore` detect;
  they cannot read, forge or substitute them, because each chunk's digest is inside the
  authenticated instance capsule and each chunk names its capsule's database. `stream.json`
  is clear text and is used only for pruning.
- **Custodians** open the chunks with the same shares, in the same `restore` call. There is
  no new key, card or ceremony.
- **A restore** cannot quietly serve an older or partial record. The restored rows are proven
  identical to the snapshot or explicitly discarded. Every restore raises the generation and
  sets an advisory marker. Devices pinned past the snapshot refuse, as KyDrive designed.
- **Residuals.** These are unchanged: a device with no record pin and no local floor accepts
  the restored head (KyDrive's launch residual, closed by row 5), and the marker is
  KyIdentity's unsigned claim (Q7). These are new: an operator can discard the record
  (confirmed, audited and visible to every device, §7.6); a dishonest KyIdentity can claim a
  discard, which makes pinned devices refuse and unpinned ones show reduced assurance, never
  silent acceptance; and on hosted cells, while Q1's bridge runs, the stream lives on the
  same cell as the database it backs up.
