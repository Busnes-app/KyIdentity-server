# Seen-heads backup stream and budgets

Status: design, 18 Dec 2026, for the owner's review. Nothing is built. It follows the
owner's decision of 18 Dec, **"Own backup stream"**:

- Seen-heads entries are backed up in their own chunked stream, outside the 256 MiB
  instance capsule. Restore and restore drills understand the stream.
- There is an instance-wide seen-heads budget.
- Rollback protection survives a restore. A restore never quietly hands devices a
  seen-heads log older than one they have pinned.

Related documents:

- the contract, [`docs/SEEN-HEADS.md`](../../SEEN-HEADS.md), with the code in
  `internal/store/seen_heads.go` and `internal/api/seen_heads.go`;
- KyDrive's design, kydrive-server
  `docs/superpowers/specs/2026-12-17-vault-rollback-protection-design.md` (§4.2 to §4.5,
  §6.1, §11 decisions 3 and 7, read at #307), and `pkg/vaultclient/seen.go` on master
  (#316, `SeenRead.Launch`);
- KyIdentity's backup adapter, `internal/backup/AGENTS.md`, and the operator runbook
  [`docs/RESTORE.md`](../../RESTORE.md);
- ky-primitives v0.14.0, `capsule` (`docs/CAPSULE.md`), `recoveryclient` and `s3`
  (`docs/S3.md`);
- ky-kubernetes `docs/HOSTED-BACKUPS.md` (owner decision D12) and ky-kubernetes #114
  (per-app S3 keys, open).

## 1. Problem

**The record has outgrown the capsule.** KyIdentity stores each account's seen-heads record
as rows: `seen_head_accounts`, `seen_head_logs`, `seen_head_entries` and `seen_head_devices`.
The sealed entries and their receipts live in `seen_head_entries`.

- The largest entry is about 1.38 MB as stored: a 4096-vault slot bucket and a 4096-item
  evidence bucket, about 1.03 MB of plaintext, age-sealed to two recipients and base64
  encoded. KyDrive rolls a log over at 512 entries, so a full log at the largest buckets is
  about 707 MB.
- Compaction keeps every log from the earliest live device pin onward, and always the
  newest log. A device pinned in the previous log therefore keeps two logs alive, about
  1.41 GB at the largest buckets.
- The per-account limit is 512 MiB today (`SeenHeadsMaxStoredBytes`). It must become
  **1.5 GiB** (1,610,612,736 bytes). That holds two full logs at the largest buckets with
  about 196 MB to spare. KyDrive's row 2b re-checks the figure against `SeenEntrySize`.

**The capsule cannot hold it.** `CollectSealable` snapshots the whole database into the
instance capsule (`data/kyidentity.db`, split into 64 MiB parts when larger). The capsule's
expanded size is capped at 256 MiB (`capsule.MaxExpandedBytes`, ky-primitives). Collection
warns at 80%, but crossing the cap fails the **whole instance backup**: no capsule, so no
deposit, no local copy, no export and no restore drill. One large account can do that. So
can a few hundred ordinary ones: an account at the 64-vault bucket holds about 37 MB in two
logs.

**Nothing bounds the total.** There is no org or instance cap on seen-heads bytes, and the
bytes are not in the org storage pool.

## 2. Decisions this design makes

| # | Decision | Section |
|---|---|---|
| D1 | The capsule's database snapshot carries `seen_head_entries` **empty**. Every other seen-heads table stays in the capsule | §3 |
| D2 | The entries travel in a **stream**: a set of chunk objects, each an ordinary `kycap/3` capsule sealed to the suite recovery key, plus a reference inside the instance capsule that names every chunk by digest | §3, §4 |
| D3 | The stream is cut from the **same scratch snapshot** as the capsule's database, never from the live database. Capsule and stream are one point in time | §5 |
| D4 | A stream failure never fails the instance capsule. The run is reported **failed**, with an alert, and the capsule records that its stream is missing | §5.3 |
| D5 | `restore` refuses a capsule whose stream is missing or incomplete, unless the operator passes `-discard-seen-heads`. That flag starts every account's record afresh and fails closed for every pinned device | §6 |
| D6 | Every restore path (capsule restore and hosted PITR) stamps a seen-heads **restore marker**, raises every account's record-key generation, and announces the restore on the read route | §7 |
| D7 | Per-account limit 1.5 GiB. Instance budget with alerts at 70% and 85%. At 100%, growth is refused for accounts above a 128 MiB floor; at 110% for everyone. A per-org budget in multi-tenant mode only | §8 |
| D8 | A per-account byte-rate limit is added beside today's request limits | §8.5 |
| D9 | On hosted cells, pgBackRest already backs up the rows. The stream runs there only while KyIdentity's hosted capsule still carries the database (open question Q1) | §4.3 |

## 3. What moves where

| Data | Today | With the stream |
|---|---|---|
| `seen_head_accounts` (pinned record key, generation, `new_log_required`) | Capsule | Capsule |
| `seen_head_logs` (one row per log: ID, head, stored bytes, compacted) | Capsule | Capsule |
| `seen_head_devices` (pins and counters) | Capsule | Capsule |
| `seen_head_entries` (link, sealed entry, receipt) | Capsule | **Stream** (the table is present and empty in the capsule's snapshot) |
| Stream reference (`data/seen-heads-stream.json`) | — | Capsule |
| Budget counters (`seen_heads_usage`, §8.3) | — | Capsule |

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
- **One member,** `seen-heads/chunk.jsonl`. The first line is a header:
  `{"format":"kyidentity-seen-heads-chunk/1","stream":"<stream ID>","index":N}`. Each later
  line is one entry: `{"user","log","seq","previous","record","sealed","receipt"}`, exactly
  the row.
- **Order.** Entries are packed in `(user_id, log_index, seq)` order. An entry is never
  split. A chunk closes once its member would pass **32 MiB**. That is half the 64 MiB
  member limit, and keeps `Open`'s memory (raw container, payload and member at once) near
  100 MiB. An entry is at most 2 MiB, so every chunk holds at least 15 entries.
- **Size.** Chunks pack many accounts, so a chunk's size says nothing about one account.
  Only the stream's total size is visible, and it is the instance's seen-heads usage.

### 4.2 The reference (the root of trust)

The instance capsule gains one member, `data/seen-heads-stream.json`:

```json
{
  "format": "kyidentity-seen-heads-stream/1",
  "stream": "<128-bit random ID, hex>",
  "state": "complete",
  "entries": 18432,
  "logs": 211,
  "sealed_bytes": 912345678,
  "set_digest": "<hex SHA-256>",
  "chunks": [
    {"name": "chunk-000000.kycap", "sha256": "<hex>", "size": 33612345, "entries": 95,
     "first": ["<user>", 0, 1], "last": ["<user>", 3, 41]}
  ]
}
```

- `state` is `complete`, `empty` (no entries: `chunks` is `[]`, so "no seen-heads data" and
  "stream missing" never look alike) or `missing` (§5.3).
- `sha256` and `size` are over the **sealed chunk bytes**. A missing, truncated or
  substituted chunk is caught before any key is used, exactly as `restore -expect-digest`
  checks the instance capsule.
- `set_digest` is the SHA-256 of the ordered list of every entry's
  `user|log|seq|link hash`, one line each. It proves the set is complete independently of
  how the entries were chunked.
- The reference is inside the sealed, AEAD-authenticated instance capsule, whose own digest
  KyRecovery records at deposit. So the chain is: the operator's expected capsule digest,
  then the reference, then each chunk's digest, then each entry's `record` (the SHA-256 of
  its sealed bytes) and its link chain. A restore trusts nothing it did not reach this way.
- `first` and `last` hold opaque user IDs. They exist only inside the sealed capsule, as the
  rows themselves did before.
- Per-member digests sit inside the sealed payload, as `capsule` already does, so the
  manifest left in the clear is no confirmation oracle.

### 4.3 Where chunks live

The stream goes to the destinations the instance capsule goes to, with one exception.

| Destination | Capsule | Stream | Layout |
|---|---|---|---|
| `KYIDENTITY_BACKUP_DIR` (self-hosted default) | `<prefix><capsule-id>.kycap` (`recoveryclient.LocalPrefix`) | Yes | `seen-heads/<stream-id>/chunk-NNNNNN.kycap`, plus `seen-heads/<stream-id>/stream.json` written last |
| S3, when configured (new, §4.4) | — | Yes | `<app prefix>/backups/seen-heads/<stream-id>/…`, same names |
| KyRecovery deposit | Yes | **No** (Q6) | — |
| Admin "Export capsule" download | Yes | No; the download page names the stream and where it is | — |

**`stream.json`** is clear text: `{"stream","capsule_id","created_at","chunks"}`. It is written
after the instance capsule is sealed, because only then is the capsule ID known. It drives
pruning only and is never trusted for restore. It holds no per-account data.

**Pruning** runs in `RunBackup` under `Lease`, after the library pruned the capsules to
`KEEP`. A stream directory is deleted when its `stream.json` names a capsule that is no
longer kept. A directory with no `stream.json` (an abandoned run) is deleted once it is more
than 24 hours old. Only names in this exact layout are touched; anything else in the
directory is left alone, as the capsule rules already require. On S3 a delete is a delete
marker (app keys cannot delete versions, ky-kubernetes #114), and the bucket's 35-day
lifecycle rule removes the versions.

**Writes never overwrite.** S3 chunks use `PutIfAbsent`; local chunks use the library's
temporary file and rename. A stream ID is never reused.

**Hosted cells (D12).** On a hosted cell PostgreSQL is backed up by pgBackRest with 14 days
of PITR, and the rows are in it. D12 §4 says a hosted capsule holds keys only, which removes
the database, and so seen-heads, from the capsule path altogether. KyIdentity has not built
that refusal yet. Until it does, a hosted capsule still carries the database export, and the
stream is what keeps it under the cap. The open question is where it should go there (Q1).
KyIdentity has no S3 key today: ky-kubernetes #114 lists six S3 apps, and KyIdentity is not
one of them. If the owner wants the hosted stream in S3, #114 (or a follow-up) adds a
`zentri-s3-kyidentity` key bound to a `kyidentity/` prefix. D12 §2's warning about
app-written backups applies. The app key can read the chunks, which are sealed to the
recovery key, so it learns nothing. It can hide them behind delete markers, which versioning
undoes within 35 days and the drill (§6.4) detects.

### 4.4 S3 configuration (new)

`KYIDENTITY_BACKUP_S3_ENDPOINT`, `_BUCKET`, `_REGION`, `_PREFIX` and `_ACCESS_KEY_FILE` /
`_SECRET_KEY_FILE` configure the `ky-primitives/s3` client. These are per-host settings, not
shared ones in the replica fingerprint, because a host may use a different key. The prefix
must end in `/` and is checked at start. Startup refuses a bucket whose versioning is not
`Enabled`, because the drill's guarantee rests on versioning. The secret key is never logged,
never in the capsule and never in the config manifest.

## 5. Consistency: one point in time

### 5.1 The cut

1. **Snapshot.** `CollectSealable` takes the snapshot as today, into the locked scratch
   directory: `VACUUM INTO` on SQLite, or `exportToSQLite` from one `REPEATABLE READ READ
   ONLY` transaction on PostgreSQL. The snapshot file includes `seen_head_entries`. The live
   database is no longer involved from here on, and no live transaction stays open while
   chunks upload.
2. **Cut.** The collector opens the scratch snapshot, reads the entries in order, packs and
   seals chunks, and writes each one to every stream destination as it is sealed. At most
   one chunk is held in memory.
3. **Check.** While reading, it checks the snapshot against itself (§6.2: every non-compacted
   log is complete from sequence 1 to its head and chains to its `log_id` and `head_hash`),
   computes `set_digest`, and counts. A snapshot that fails this check is a store bug. The
   stream is then `missing` with reason `inconsistent`, and an alert is raised.
4. **Empty.** It runs `DELETE FROM seen_head_entries` on the scratch copy and `VACUUM`s it.
   That copy becomes the capsule's `data/kyidentity.db` (split into parts as today).
5. **Seal.** The reference joins the payload, the library seals the capsule and delivers
   it, and then `stream.json` is written.

**Appends during a backup** are unaffected. SQLite in WAL mode and PostgreSQL MVCC let writers
go on while the snapshot's read transaction runs. An append that commits after the snapshot
point goes into the next backup's stream and is absent from this capsule's `seen_head_logs`
too, so the two always agree.

**Scratch space.** The peak is the full snapshot plus its vacuumed copy, about twice the
database plus seen-heads usage. Collection checks free space in the scratch filesystem first
and fails loudly when it is short, naming the bytes needed. It does not fill the disk. The
instance budget (§8) is what keeps this bounded.

### 5.2 Ordering of a run

Chunks go first, then the capsule, then `stream.json`, then pruning. If a run dies after
chunks but before the capsule, it leaves an unreferenced directory without `stream.json`,
which pruning removes after 24 hours. A capsule is never delivered referencing chunks that
were not all written and confirmed: each local write is fsynced and renamed, and each S3
`PutIfAbsent` succeeded with a version ID.

The run's context is the lease's. The stream writer checks `ctx.Err()` before every chunk,
so a lost lease or shutdown stops the stream. The library's known gap (`Run` writes and
prunes without checking `ctx`, `internal/backup/AGENTS.md`) is fixed in ky-primitives as part
of this work (§9).

### 5.3 A stream failure does not fail the instance backup

The owner's problem is that seen-heads can fail the whole backup. The directory, the keys
and every other table matter more than the record. So:

- If any chunk write fails, or the scratch check fails, the stream is abandoned. The capsule
  is still sealed and delivered with `"state":"missing","reason":"<fixed code>"` in its
  reference.
- The run is audited as **failed** (`admin.backup_run`, outcome `failure`, details
  `seenHeads: missing`, reason code, entry and byte totals). It is never `success`.
- Alert rule `seen_heads_backup`, key `install`, is raised. It resolves when a later run
  writes a complete stream.
- The Backup page shows "Seen-heads record not backed up" on the latest capsule.
- The capsule cap can still be reached by the rest of the database. That is the existing
  80% warning, unchanged.

A capsule whose stream is `missing` restores only with `-discard-seen-heads` (§6.3). An
operator who wants a full restore picks an older capsule whose stream is complete.

## 6. Restore and drills

### 6.1 Restore order

`kyidentity restore` gains `-seen-heads <dir or s3 URL>`, which defaults to
`<backup dir>/seen-heads`.

1. Check the instance capsule's digest (`-expect-digest`) and gather the shares, as today.
2. Open the instance capsule into the empty target directory and join the database parts.
3. Read `data/seen-heads-stream.json`. A capsule from before this release has none; its
   snapshot already holds the entries, and the restore goes on as today.
4. If `state` is `empty`, check that the snapshot has no non-compacted log with a head, and
   go to step 8.
5. If `state` is `complete`, check every chunk's size and SHA-256 against the reference
   **before** any key is used. A chunk that is missing or does not match stops the restore,
   naming the chunk and what was expected.
6. Open each chunk with the **same combined recovery key** (§9, the library change) into a
   private scratch directory, and check its service name, stream ID and index. Insert its
   entries into the restored snapshot's `seen_head_entries`.
7. Run the completeness check (§6.2) against the restored snapshot, and check the entry
   count and `set_digest` against the reference. Any difference stops the restore.
8. Write `data/restored.json` with `seen_heads: complete | empty | discarded`. The server
   applies it at start (§7).

A restore that stops removes everything it wrote, as the library already does. The target
directory is left empty and can be retried. Nothing ever starts a server on a half-imported
record. As a second line, the server runs §6.2 again when it applies `restored.json`. A
record that fails it, or a marker without a `seen_heads` value (a new capsule opened by an
older `restore`), stops the start with a message naming `-seen-heads` and
`-discard-seen-heads`.

### 6.2 The completeness check (no key needed)

KyIdentity cannot read entries, but it can check their structure, and the check is the same
at backup, restore and drill time. For every `seen_head_logs` row:

- **Compacted:** no entries.
- **Not compacted:**
  - the entries are exactly sequences 1 to `head_seq`;
  - each `record` is the SHA-256 of its decoded `sealed`;
  - each link's `previous` is the hash of the link before it;
  - sequence 1's hash is `log_id`, and the last link's hash is `head_hash`;
  - the sum of the sealed lengths is `stored_bytes`.
- **Every log:** no entry belongs to a log that has no row.
- **Every device pin** names an existing, non-compacted entry.

This proves that the restored record is exactly the one the capsule's snapshot described,
with nothing missing, reordered, swapped or extra. It cannot prove that an entry decrypts or
that its signature verifies, and does not need to: devices check those (KyDrive §4.2), and
the sealed bytes are the bytes the devices signed.

### 6.3 A missing stream: refuse, or discard explicitly

When the reference says `missing`, or the chunks cannot be found, `restore` stops with:

> The seen-heads record for this capsule is not available (stream `<id>`: `<reason>`).
> Restore it with `-seen-heads <location>`, or pass `-discard-seen-heads` to restore without
> it. Discarding makes every KyDrive device that recorded a workspace refuse until it is
> re-checked. See docs/RESTORE.md, "Seen-heads record".

`-discard-seen-heads` restores everything else. The server then applies the discard in its
restore transaction (§7.2). It is audited inside `system.restored` as
`seenHeads: "discarded"`, with the reason. Exactly one of the flags is required. A restore
never falls back to an empty record silently.

### 6.4 What a drill proves

The in-app drill (`RunRestoreDrill`, `kyidentity backup-drill`, scheduled) gains two checks.

**Stream present.** For the newest local capsule's stream, read from the drill's own
record, the `seen_heads_streams` row (§8.3):

- every chunk named there exists at each destination;
- each chunk's SHA-256 and size match what was recorded at backup. On S3 this means
  `GET` and hashing; an `ETag` is never taken as a digest (`docs/S3.md`).

This catches a lost, truncated, overwritten or hidden chunk, at a cost in reads equal to
the stream's size, so it is bounded by the budget. A failure fails the drill and raises
`seen_heads_backup`.

**Stream format.** The drill already seals the payload to a throwaway key and opens it
(`recoveryclient.Drill`). It now also:

- cuts a stream from its own fresh snapshot, sealing the chunks to the same throwaway key;
- opens the chunks through the library and imports them into the drill's restored copy;
- runs §6.2 on the result, and checks it against the reference.

For an instance over 1 GiB of seen-heads, this round trip covers a deterministic sample of
whole logs (up to 1 GiB, chosen afresh each run). The presence check still covers every
chunk.

**What the drill cannot prove** is the same as for the capsule: that the custodians' cards
open the real chunks. Only the quarterly manual drill in `docs/RESTORE.md` ("Drill it") does
that. It now runs `restore` against the newest capsule **with its stream**, and records the
chunk count and time taken.

**Loudly.** A drill check failure is a failed `admin.backup_drill` audit and an open alert,
never a log line only. The Backup page shows the newest stream's state beside the capsule:
complete, missing or unchecked, and when it was last checked.

## 7. Rollback protection across a restore

### 7.1 What a restored, older record means

A restore brings the record back as of the snapshot time T. KyDrive devices appended after T,
so some devices hold a **record pin** past T (KyDrive §4.2, `SeenPin`). The restored record's
head is then older than their pin.

| Device | What it sees after a restore to T | Result |
|---|---|---|
| Record pin at or before T | The restored head descends from its pin | Opens normally. It republishes any later vault heads it holds (KyDrive §4.4 step 3), so the record catches up from devices |
| Record pin after T | `GET ?log=<pin log>&after=<pin seq−1>`: a missing log (`404 log_not_found`) or a head older than the pin | **Refuses**: "Can't check this workspace against your other devices". Vaults stay closed until the user re-checks the device (KyDrive §4.2, "An announced KyIdentity restore") |
| Record pin after T, and another device has appended since the restore | A fork from its pin | Refuses (fork), same re-check |
| No record pin, with a local vault floor | The restored head | Opens. Its own floors still refuse any older vault state (KyDrive §4.3) |
| No record pin, no local floor | The restored head | **Accepts** it: KyDrive's stated launch residual (§1, decision 7), unchanged by this design. Row 5 (the seen-heads witness) closes it |

The device side is already fail-closed. KyIdentity's job is to never make it worse, and to
never be the silent party:

- **Never serve an inconsistent record.** §6 guarantees that the restored entries are
  exactly the snapshot's, or explicitly discarded. A log row whose entries are missing (a
  half-restored record that would serve a shortened log as if whole) cannot occur.
- **Announce.** §7.3.
- **Close the replay window.** §7.4.

### 7.2 Discard semantics

`-discard-seen-heads` must also fail closed, and must not reuse a log position. In the
restore transaction, for every account with a record:

- every `seen_head_logs` row is marked `compacted` with `stored_bytes = 0`. Rows are kept,
  so log indexes are never reused and a device pinned in any of them gets
  `410 seen_heads_gap`;
- every device **pin** is cleared, and every **counter** is kept, so a replayed pin or
  unlink is still refused;
- `new_log_required = TRUE` with the **same** pinned record key, so the next append must be
  sequence 1 of the next log index. It is what a reset already does, without changing the
  key;
- the generation is raised (§7.4).

What users see: every device with a record pin refuses until it is re-checked. The first
device to open appends a new log, which cannot link to the lost one, so it is written with
`continuity: none` (KyDrive §4.1). Devices with no local floor for a vault then get KyDrive's
reduced-assurance prompt (§4.5). Nothing is accepted silently. **KyDrive dependency:** the
client must handle a GET whose head log is compacted while `new_log_required` is true, by
starting the next log with `continuity: none` under the unchanged key. Today it does this
only after a key reset (row 2b follow-up, §11).

### 7.3 The restore marker

Every restore path writes one instance setting, `seen_heads_restore`:

```json
{"restored_ms": 1766000000000, "snapshot_ms": 1765990000000, "record": "complete"}
```

`record` is `complete`, `empty` or `discarded`. The paths that write it:

- **Capsule restore:** `ApplyRestoredState`, in the same transaction as the rest of the
  restore.
- **Hosted whole-cell PITR** (ky-kubernetes `HOSTED-BACKUPS.md` §6, step 5): KyIdentity's
  restore-hold start (M9). It writes the marker with `snapshot_ms` set to the recovery target
  time. PITR restores the rows exactly as of T, so `record` is `complete`.
- **A per-org import** (D12 §5), when it is built. It writes the marker for the imported
  org's accounts only.

The marker is kept until the next restore replaces it. `GET /api/v1/drive/seen-heads` adds
`"restore": {...}`, or `null` when there has been no restore. Nothing else changes in the
response. KyDrive uses it to explain a refusal: "Your account's device record was restored
from a backup taken on <date>. Re-check this device with your other devices."

**The marker is advisory.** KyIdentity can omit it (that is R8), so a device must never use
it to relax a check. A forged marker must not trick users into dropping record pins either:
the re-check stays a deliberate per-device user action, which keeps every local vault floor
and cancelled list (KyDrive §4.2). Binding the marker to an operator-signed notice, as KyDrive
§5.1 does for its own restores, is Q7.

### 7.4 Raising the generation

Restore rolls device counters and generations back to T. Requests signed by the record key
between T and the incident, and captured by someone who also holds a KyDrive token, would
verify again: pins, unlinks and rotations, none of which carry a time. An append cannot be
replayed harmfully, because it names its exact predecessor and the original chain's next
entry is genuine. A replayed pin or unlink, though, can move compaction (a denial of service
within the account), and a replayed rotation can bring back a key the owner had rotated away.

So every restore sets each account's `key_generation` to `generation + restored_ms`. Every
signed operation names the generation (`docs/SEEN-HEADS.md`, "The record key"), so nothing
signed before the restore verifies afterwards:

- not on the original server;
- not on an earlier restored copy, whose generations are bounded by its own, smaller
  `restored_ms` plus its rotations, which are rate-limited to far fewer than one per
  millisecond.

Devices read the generation from every GET (`record_key.generation`) and sign with it, so an
honest device continues without any action. **KyDrive dependency:** clients must take the
generation from the GET and must not reject a jump (§11).

### 7.5 The runbook

`docs/RESTORE.md` gains "Seen-heads record":

- Restore with the stream. If the stream is lost, the choice is `-discard-seen-heads` or an
  older capsule. Discarding costs every user one re-check per device, plus reduced assurance
  for new devices.
- After any restore, announce it to users (the KyDrive restore-notice channel), with the
  snapshot time. Users whose devices refuse re-check them from a device they trust. Nobody
  needs to reset the record key.
- Never restore a seen-heads stream from one capsule into another capsule's database. The
  stream IDs differ, and `restore` refuses.
- Hosted PITR: the KyIdentity restore-hold writes the marker. No stream is involved.

KyDrive's §6.1 drill gains the KyIdentity cases: a restore with a complete stream (a device
pinned after T refuses and recovers by re-check), and a restore with
`-discard-seen-heads`.

## 8. Quotas and budgets

### 8.1 Per account

| Limit | Today | New |
|---|---|---|
| Retained sealed bytes | 512 MiB | **1.5 GiB** (`SeenHeadsMaxStoredBytes = 1536 << 20`) |
| Sealed entry | 2 MiB | Unchanged |
| Entries per log | 1,024 (the client rolls over at 512) | Unchanged |
| Live pins / device rows | 64 / 256 | Unchanged |

As today, the account quota counts the sealed bytes retained after an append and its
compaction, so a rollover that releases an old log is never refused for space.

### 8.2 Instance and org budgets

Usage for the budgets counts what a backup has to carry: sealed bytes plus receipts, per
entry. A receipt is a few KiB and is not counted in the account quota today. On small
accounts it is a fifth of the row.

| Level | Setting | Default | At the level |
|---|---|---|---|
| Instance, warning | 70% of `KYIDENTITY_SEEN_HEADS_BUDGET` | Budget: 8 GiB self-hosted; set per cell on hosted (Q2) | Alert `seen_heads_budget`, severity warning, mailed |
| Instance, critical | 85% | | The same alert raised to critical |
| Instance, soft full | 100% | | Growth refused for any account above the **floor** (128 MiB retained) |
| Instance, hard ceiling | 110% | | Growth refused for every account |
| Org (multi-tenant only) | `seen_heads_org_budget`, per org, set by staff | 25% of the instance budget | Growth refused for the org's accounts above the floor |

- **Growth** means the account's retained bytes after the append and its compaction exceed
  those before it. Pins, unlinks, rotation, reset and a compacting rollover are never
  refused for budget.
- **The floor** (128 MiB of retained sealed bytes, counted as the account quota counts)
  covers two full logs at the 256-vault bucket, about 98 MB, so an
  ordinary account keeps working while the instance is over budget, and the accounts that
  made it full are the ones held. The hard ceiling stops the many-small-accounts case.
- **Single-tenant** installs have no separate org budget, because the instance is the org.
- **The org storage pool** does not enforce seen-heads bytes. Drive files filling the pool
  must not close every vault in the org (KyDrive decision 3: no record, no open). The staff
  org view reports seen-heads usage beside the pool, for billing (Q3).

### 8.3 Counting

- `seen_heads_usage(org_id PRIMARY KEY, bytes)`: one row per org, changed by the append,
  compaction, reset and discard transactions by their exact delta. The instance total is the
  sum of a table with one row per org.
- Writes are already serialised by the store's writer lock (or SQLite's single writer), so
  the counter adds no new contention.
- Housekeeping recomputes the rows from `seen_head_entries` once a day, corrects any drift,
  and logs only that a correction happened.
- `seen_heads_streams(stream_id, capsule_id, created_at, chunks_json, state)` keeps what each
  backup wrote, for the drill's presence check. It is pruned with the local capsules.
- Gauges with no labels: `kyidentity_seen_heads_bytes`, `kyidentity_seen_heads_budget_bytes`,
  `kyidentity_seen_heads_refusals_total` and
  `kyidentity_seen_heads_backup_success_timestamp`.

### 8.4 What a refused append means for KyDrive

The refusal stays `409 seen_heads_full`, with a new field `scope`: `account`, `org` or
`instance`. Nothing else in the body says how full anything is.

- **The vault is held, not corrupted.** The append transaction rolls back whole. The chain,
  head, pins and counters are as they were. The device's write intent stays stored
  (KyDrive §4.4, reconciliation), the vault stays closed under "Can't record this workspace
  for your other devices", and nothing is lost: once space returns, the next open publishes
  the held head.
- **KyDrive's message** should name the cause, since retrying will not help. For
  `account`: "This account's device record is full. Remove devices you no longer use, or
  ask your administrator." For `org` and `instance`: "Your organisation's device records are
  full. Tell your administrator." (§11.)
- **Freeing space.** An account fills mainly because an old pin keeps a previous log alive.
  The device unlinks itself (signed), or the 90-day idle unlink releases it, or the owner
  resets the record (step-up), which starts a new log. An administrator cannot unlink
  another person's device; that needs the record key. The staff and admin views show per
  account only retained bytes, the number of logs kept and the age of the oldest live pin.
  Contents are never shown.

### 8.5 Rate limits and abuse

Today's limits:

| Route | Per IP | Per account |
|---|---|---|
| Write | burst 60, 2/s (`seen_heads_write`) | burst 30, 2/s (`seen_heads_user_write:`) |
| Read | burst 120, 4/s (`seen_heads_read`) | burst 60, 2/s (`seen_heads_user_read:`) |

Requests are bounded; bytes are not. At 2 appends per second of 2 MiB each, one account can
write 4 MiB/s. That fills 1.5 GiB in under seven minutes, and it can then churn: roll logs,
compact, and write again. That costs database writes, WAL and backup volume indefinitely.

**New byte-rate limit:** `seen_heads_user_bytes:<user>`, a GCRA bucket spent by the entry's
sealed length (a weighted spend; today's limiter spends one token), with a burst of 1.5 GiB
and a refill of 3 GiB a day. That is two full largest-bucket logs a day, far above what a
person makes: one entry per published vault head. A multi-tenant org gets a matching bucket,
`seen_heads_org_bytes:<org>`, at 4× the per-account rate. Refusal is `429
rate_limit_exceeded`, as today, and holds the vault like an outage.

**Who can abuse it, and the bound:**

- **A stolen KyDrive token alone** cannot append (`docs/SEEN-HEADS.md`): it adds no bytes.
- **The owner, or a compromised client holding the vault key,** can append valid-looking
  garbage, because KyIdentity cannot read entries. The bounds are 1.5 GiB retained, the
  byte rate, and the org and instance levels. The worst it does to others is push the
  instance past soft full, where only accounts above the floor are held. Abusive accounts
  are found by the admin view's per-account bytes. Remedies: disable the account, or reset
  its record (step-up).
- **Many accounts in one org** acting together are stopped by the org budget and org byte
  rate before the instance is affected. Across orgs, the hard ceiling is the last bound and
  the 70% and 85% alerts are the warning.
- **Pins** cannot add bytes. They can hold old logs alive, but only within the account's
  quota.

## 9. Changes in ky-primitives

None of them raises a limit (`internal/backup/AGENTS.md`: never raise the library limits).

1. **`recoveryclient`: open further capsules during `Restore`.** `Restore` combines the shares,
   opens one capsule and drops the key. The stream needs the same key for its chunks, without
   asking the custodians again and without the key leaving the library. Add
   `RestoreWith(capsulePath, targetDir, expectService string, shares []string, stdout io.Writer,
   more func(open OpenFunc) error)`. `OpenFunc(raw []byte, expectService, dir string)
   (capsule.Manifest, error)` is valid only during `more`. The key is held only for the call,
   as `Restore` holds it now. `guardtest.NoDecryptOutside` keeps `cmd/kyidentity/main.go`
   `restore` as the only caller.
2. **`recoveryclient`: drill further capsules under the throwaway key.** `Drill` seals and opens
   its payload with a throwaway key it never returns. Add `DrillWith(ctx, scratchRoot,
   payload, more func(seal SealFunc, open OpenFunc) error, checks)`, so the stream's format
   round trip stays inside the library and no product code decrypts.
3. **`recoveryclient.Run`: check `ctx` before `WriteLocalCopy` and before `Deposit`.** This is
   the outstanding follow-up already named in `internal/backup/AGENTS.md`. It matters more
   once a run also writes a large stream.
4. **No change to `capsule`.** A chunk is an ordinary `kycap/3` capsule within today's limits:
   32 MiB member, 256 MiB expanded and 384 MiB container.
5. **No change to `s3`.** `PutIfAbsent`, `Get` with a version and `Delete` (a marker) are
   enough. Hashing a downloaded chunk is product code.

The repository should then bump to the release that carries 1 to 3.

## 10. Migration

1. **Schema version N+1** (appended to `migrations`, both backends): create
   `seen_heads_usage`, backfilled from `seen_head_logs.stored_bytes` plus receipt lengths,
   grouped by the user's org; create `seen_heads_streams`; add `org_budget` to the org's
   settings (multi-tenant). `TestShippedMigrationsUnchanged` gets the two new lines after it
   merges.
2. **Constants:** `SeenHeadsMaxStoredBytes` becomes 1.5 GiB. No data change.
3. **The first backup after upgrade** writes a stream. Capsules sealed before it hold their
   entries inside the snapshot, and still restore as before: step 3 of §6.1 sees no reference.
4. **Older binaries** must not restore a new capsule. They would start on a record whose
   logs have no entries. The new schema version already stops that: a database whose
   highest version is newer than the binary knows refuses to start. `docs/RESTORE.md` says
   "Use this release or newer", as it does for database parts.
5. **Hosted:** no data moves, because the rows stay in PostgreSQL. The stream starts with the
   first hosted capsule after deployment, unless Q1 turns it off there.
6. **Existing data volume is small.** The web client that writes records (KyDrive #315) is
   not merged, so live records today come from tests and staging. The rollout needs no
   backfill job and no maintenance window.
7. **Order of rollout:** ky-primitives release (§9), then KyIdentity (stream, restore, drill,
   budgets and marker, in one release), then KyDrive's client changes (§11), then the
   runbook. The quota rise ships with the stream, never before it: a 1.5 GiB account
   without the stream would break the capsule.

## 11. Changes needed outside KyIdentity

| Where | Change |
|---|---|
| ky-primitives | §9, items 1 to 3 |
| kydrive-server `pkg/vaultclient` and web (#315) | Handle a compacted head log with `new_log_required` and an unchanged key by starting the next log with `continuity: none` (§7.2). Take the generation from every GET and accept a jump (§7.4). Show `restore` in the refusal (§7.3). Map `409 seen_heads_full` by `scope` to the messages in §8.4. Add the §7.5 cases to the §6.1 drill and `vaulttest` |
| ky-kubernetes #114 | Only if Q1 puts the hosted stream in S3: add `kyidentity` to the S3 apps, with a `zentri-s3-kyidentity` key, a `kyidentity/` prefix and the policy tests |
| ky-kubernetes `HOSTED-BACKUPS.md` §6 | KyIdentity's restore-hold writes the seen-heads restore marker (§7.3) |

## 12. Tests and verification

Store (`internal/store`, both backends):

- `TestSeenHeadsStreamCutMatchesSnapshot`: an append committed during the cut is in neither
  the stream nor the capsule's logs, and is in the next run's.
- `TestSeenHeadsCompletenessCheck`: every §6.2 refusal (a missing sequence, a swapped
  entry, a bad `record`, a broken `previous`, a wrong `head_hash` or `log_id`, a
  `stored_bytes` mismatch, an extra entry, a pin into a missing entry) on a planted snapshot.
- `TestSeenHeadsQuota1_5GiB`: an append that reaches exactly 1.5 GiB passes, one byte more
  is refused, and a rollover that compacts below the quota passes.
- `TestSeenHeadsBudgetLevels`: warning and critical alerts; soft full refuses only accounts
  above the floor; the hard ceiling refuses all; pins, unlinks, reset and compacting
  rollovers pass at every level; the `scope` value is right.
- `TestSeenHeadsOrgBudget` (multi-tenant): one org at its budget does not affect another.
  `TestSingleTenantHasNoSeenHeadsOrgBudget`.
- `TestSeenHeadsUsageCounterExact`: the counter after appends, compaction, idle unlink, reset,
  discard and account deletion equals the recomputed sum; housekeeping repairs a planted drift.
- `TestRestoreRaisesSeenHeadsGeneration`: a pin, unlink and rotate signed before the restore
  are refused after it; a fresh one at the new generation passes; a second restore from an
  older capsule is above the first restored copy's generations.
- `TestRestoreDiscardSeenHeads`: logs compacted and kept, pins cleared, counters kept,
  `new_log_required` set, key unchanged, GET answers `410` for a pinned log, the next append
  must start the next log index, and a replayed pin is still refused.
- `TestRestoreMarkerOnEveryPath`: capsule restore and the restore-hold start write it, and GET
  returns it.

Backup and restore (`internal/backup`, `cmd/kyidentity`):

- `TestSeenHeadsLeaveTheCapsule`: a payload over 256 MiB of seen-heads seals a capsule well
  under the cap, with an empty `seen_head_entries` and a `complete` reference.
- `TestSeenHeadsStreamFailureKeepsTheCapsule`: a failing chunk write delivers the capsule
  with `missing`, audits a failed run and opens `seen_heads_backup`.
- `TestRestoreWithStream`: a round trip on both backends; the restored record is
  byte-identical, row for row.
- `TestRestoreRefusesIncompleteStream`: a missing chunk, a truncated chunk, a chunk from
  another stream, a reordered chunk list and a changed `set_digest` each stop the restore
  before any server can start, and leave the target empty.
- `TestRestoreDiscardNeedsTheFlag`: a `missing` reference without the flag stops; with it,
  the restore succeeds and the audit records it.
- `TestOldCapsuleStillRestores`: a capsule with the entries inside its snapshot.
- `TestStreamPruneTouchesOnlyItsOwn`: kept, expired and abandoned stream directories, plus
  foreign files.
- `TestDrillDetectsMissingChunk` (local and MinIO S3): a deleted, truncated or hidden
  (delete marker) chunk fails the drill.
- `TestNothingInTheServerDecrypts` still passes with the new library calls.

End to end, and recorded as dated evidence:

- `kyidentity backup-drill` on a throwaway data directory holding a generated 2 GiB of
  seen-heads.
- The manual `docs/RESTORE.md` drill with real cards: restore a capsule and its stream, with
  the chunk count and time taken.
- KyDrive's §6.1 staging drill with the two KyIdentity cases from §7.5, using two profiles of
  one account.

## 13. Open questions for the owner

| # | Question | Recommended answer |
|---|---|---|
| Q1 | On hosted cells, pgBackRest already backs up the seen-heads rows, and D12 §4 says hosted capsules hold keys only. Should the hosted stream exist at all? | **Only as a bridge.** Write it to the cell's local backup volume while KyIdentity's hosted capsule still carries the database. Build D12's keys-only hosted capsule next; then the hosted stream is off and pgBackRest is the seen-heads backup. Do not add KyIdentity to #114 for this alone |
| Q2 | The instance budget defaults | 8 GiB self-hosted. On hosted, set explicitly per cell from measured use, starting at 64 GiB. Alerts at 70% and 85%; soft full at 100% with a 128 MiB per-account floor; hard ceiling at 110% |
| Q3 | Should seen-heads bytes count in the org storage pool? | **No enforcement through the pool:** Drive files must not close every vault in the org. Report seen-heads usage beside the pool in the staff org view. Enforce fairness with the multi-tenant org budget, 25% of the instance budget by default, adjustable per org by staff |
| Q4 | A restore whose stream is lost: block it, or allow it? | **Refuse by default; allow `-discard-seen-heads`, explicitly and audited.** The directory must be restorable in a disaster. Discarding fails closed on every pinned device, and the cost is one re-check per device |
| Q5 | A stream failure during a backup: fail the whole backup? | **No.** Deliver the capsule marked `missing`, audit the run as failed, and raise `seen_heads_backup`. That separates the record from the instance backup, which is the point of the decision |
| Q6 | Should the stream also go to KyRecovery? | **Not in v1.** KyRecovery takes one capsule per deposit. Require a backup directory (or S3) whenever seen-heads data exists, and show "Seen-heads record not backed up" on the Backup page when KyRecovery is the only destination. Revisit once KyRecovery can take multi-object deposits |
| Q7 | The restore marker is KyIdentity's unsigned claim. Should it be signed? | **Advisory now, signed with row 5.** Devices never relax a check because of it, and the re-check stays a user action. When the seen-heads witness ships, bind the marker to an operator-signed notice, as KyDrive §5.1 does |
| Q8 | Full stream on every backup, or reuse chunks of closed logs? | **Full streams in v1.** Closed logs never change, so their chunks could be referenced from earlier streams. Do that once an instance's seen-heads passes about 16 GiB. The reference format can name an earlier stream's chunk without a version change |
| Q9 | The per-account byte rate | **3 GiB a day, 1.5 GiB burst** per account, and 4× that per org in multi-tenant mode. Revisit with measured KyDrive publish rates after launch |

## Trust boundary

- **KyIdentity** still never reads an entry. The stream carries the rows as stored. KyIdentity
  checks structure only (§6.2), and devices check content. Its new knowledge is aggregate:
  instance and org seen-heads totals, which it could already compute. Nothing per account
  enters a log, an audit row, an alert or a metric beyond what `docs/SEEN-HEADS.md` lists.
  The new admin view shows per-account bytes, logs kept and pin age, never contents.
- **Backup destinations** (the local directory, S3, the app key) hold chunks sealed to the
  suite recovery key. They can delete or hide chunks, which the drill and `restore` detect;
  they cannot read, forge or substitute them, because each chunk's digest is inside the
  authenticated instance capsule. `stream.json` is clear text and is used only for pruning.
- **Custodians** open the chunks with the same shares, in the same `restore` call. There is
  no new key, card or ceremony.
- **A restore** cannot quietly serve an older or partial record. The restored rows are proven
  identical to the snapshot or explicitly discarded. Every restore raises the generation and
  sets an advisory marker. Devices pinned past the snapshot refuse, as KyDrive designed.
- **Residuals.** These are unchanged: a device with no record pin and no local floor accepts
  the restored head (KyDrive's launch residual, closed by row 5), and the marker is
  KyIdentity's unsigned claim (Q7). These are new: an operator can discard the record
  (explicit, audited and fail-closed), and on hosted cells, while Q1's bridge runs, the
  stream lives on the same cell as the database it backs up.
