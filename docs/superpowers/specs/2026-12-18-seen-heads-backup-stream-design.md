# Seen-heads backup stream and budgets

Status: design, revision 10, 18 Dec 2026. The owner approved Q1 to Q9 on 18 Dec (§13), and no
questions remain open. Revision 10 is for review. Nothing is built. It follows the owner's
decision of 18 Dec, **"Own backup stream"**:

- Seen-heads entries are backed up in their own chunked stream, outside the 256 MiB
  instance capsule. Restore and restore drills understand the stream.
- There is an instance-wide seen-heads budget.
- Rollback protection survives a restore. A restore never quietly hands devices a
  seen-heads log older than one they have pinned.

## Changes in revision 10

A narrow round limited to two items. Nothing else changed.

1. **Only bytes above 512 MiB bypass the aggregate budgets (§8.2, §8.3, §8.4, §8.5, §8.6,
   §8.7, §10, §12, Trust boundary).** Revision 8 exempted a whole cancellation-reserve claim
   from the org budget, the instance budget and the byte rate. A claim can also be made
   anywhere below the account's 512 MiB quota, so a device holding the record key could use
   claims to fill capacity that no budget had set aside, and block other accounts' ordinary
   appends. KyDrive's evidence checks bound only clients that follow the protocol. Now a
   claim's bytes at or below 512 MiB are charged and refused exactly like an ordinary
   append's. Only its bytes above 512 MiB, at most `X` = 8,404,992 bytes (about 8.02 MiB) per
   account, bypass the aggregate levels and the byte rate. Each of those bytes is covered in
   advance. An account's **committed bytes** are its retained bytes below 512 MiB, and
   512 MiB plus `X` once it reaches 512 MiB. Every org and instance level compares committed
   bytes, so the growth that takes an account to 512 MiB must also fit its `X`, and no budget
   can be set below what is already committed. The protected reserve is `N × X`, where `N` is
   the number of accounts at or above 512 MiB: the only accounts that can hold exempt bytes.
   New test `TestSeenHeadsClaimsBelowTheQuotaAreOrdinary`.
   `TestSeenHeadsReserveClaimsPassEveryBudget` is renamed
   `TestSeenHeadsClaimsAboveTheQuotaPassEveryBudget`, and its account starts at 512 MiB.
2. **A raise never lowers an account's generation (§7.2, §7.7, §12, Trust boundary).**
   Rotations and resets can leave an account up to `Δ` above the base.
   `seen-heads-raise-generation --to <n>` checked `n` only against the base and then set every
   account to `n`, so a raise could lower some accounts. It now sets each account to
   `max(its generation, n)`. The alert's suggestion takes the highest generation of any
   account into account as well as the reported floor, capped at `L_s`. The reserve proof
   still holds: after a raise every account is at most `n + Δ`, which is the floor, so each
   later restore still spends exactly `Δ + 1` and 1,024 restores remain. New test
   `TestSeenHeadsRaiseNeverLowersAnAccount`.

## Changes in revision 9

- **The completeness check accepts the cancellation reserve (§6.2, §8.2, §12).** A valid signed
  reserve claim (KyIdentity #475) may take an account past 512 MiB, up to the top tier's
  ceiling. §6.2 now bounds each account by that ceiling (512 MiB plus about 8.02 MiB), not by
  512 MiB, so a reserve-using account backs up, drills and restores as `complete`. New test
  `TestSeenHeadsReserveSurvivesBackupAndRestore`.

## Changes in revision 8

A narrow round limited to one item. Nothing else changed.

1. **Cancellation-reserve claims are never refused by a budget (§8.2, §8.3, §8.6, §8.7, §12,
   Trust boundary).** KyIdentity #475 adds the cancellation reserve: an append signed with
   the tier `evidence` or `hold` may go past the account's retained-bytes limit, up to a fixed
   ceiling per tier. Revision 7's budgets did not mention these claims, so the org budget, the
   instance budget or an enforced byte rate could refuse one. A refused claim leaves KyDrive's
   cancellation evidence out of the shared record, which is the case #475 exists to close. Now
   an append that claims a tier is never refused by the org budget, the instance budget or the
   byte rate. Each budget keeps a protected reserve for these claims, and only the per-account
   tier ceilings bound them. `TestSeenHeadsReserveClaimsPassEveryBudget` is added. This
   revision depends on #475, which defines the tiers, their ceilings and the signed `reserve`
   field.

## Changes in revision 7

A narrow round limited to three items. Nothing else changed.

1. **An `initial` record no longer stands in for a current floor (§7.2, §7.4, §7.7, §10, §12).**
   Revision 6 let a missing floor file be replaced by the snapshot's own "never restored"
   record plus an `initial` floor record, and completed that restore anchored at `W + S + 1`.
   Neither record covers what happened after it was written. After later restores and raises
   whose records are lost, the `initial` record can still be the newest one the operator
   holds, and that path could serve a generation below what devices had pinned. Now only the
   instance's own floor file, present and still `initial`, counts as never restored. Migration
   N+1 adds `seen_heads_instance`, and the file and the records name it. An `initial` file must
   name the snapshot's instance, so the `initial` file a fresh install writes on a replacement
   host is never taken for the lost one. Options 1 and 3 refuse an `initial` floor. With only
   the `initial` record, the ways forward are the guarded clock path (option 2) or, on hosted
   cells, a floor staff set from the cell's history. `TestNeverRestoredFirstDisasterRestore`
   is updated, and `TestInitialRecordCannotLowerTheGeneration` is added.
2. **`-generation-floor <n>` is only a floor term (§7.2, §12).** In revision 6 the guard message
   asked for the computed `N`, but `n` is a term of `N`, so passing it gave `N + 1`. That also
   made a restore after a raise spend `Δ + 2` instead of the `Δ + 1` the reserve assumes. Now
   `n` is always a floor term, and the message prints the floor that decides `N` (`N − 1`)
   with the `N` it gives. Passing that floor accepts the standard guard and leaves `N`
   unchanged, so every restore from the floor file spends exactly `Δ + 1`, and 1,024 restores
   still fit in the reserve. A term above the restore's other terms is new input, and the
   reserve check applies to it. `TestRestoreFloorFailsSafe`,
   `TestSeenHeadsGenerationBehindAlert` and `TestGenerationReserveArithmetic` now use the
   printed floor.
3. **Capsules from before migration N+1 (§7.2, §10, §12).** These capsules have no
   `seen_heads_generation_base`, no marker and no instance. Their record is unknown: it never
   shows a restore and never proves there was none. Such a restore takes the path its floor
   file gives: case 1 with a raised file present, otherwise options 1 to 4. An `initial` file
   counts as absent, because it cannot be matched to the snapshot. `G_snap` counts the absent
   base as 0, and no start creates the floor file while such a restore is applied.
   `TestPreMigrationCapsuleRestores` is added.

## Changes in revision 6

A narrow round limited to three items. Nothing else changed.

1. **Raises leave room for many later restores (§7.2, §7.7, §12).** Revision 5 capped a raise
   at `G_raise = MAX − 2Δ − 1`. An authenticated device could report a floor just below it,
   and following the alert would leave room for one more restore only. `G_raise` is removed.
   A raise, suggested or accepted, is now at most `L = max(B + Δ, C, T) + A`: the current
   base, floor file and checked clock term plus a bounded advance `A = 64Δ`. A reserve
   `H = 1,024 × (Δ + 1)` below `MAX` is kept from every raise and every explicit
   `-generation-floor` above the computed `N`, so at least 1,024 restores always remain. A
   device report beyond `L` (or the reserve) is an investigation case with no suggested
   command. Tests cover the highest suggestion followed by two successive restores, and the
   reserve's arithmetic.
2. **The floor file exists from the first start (§7.2, §7.4, §7.7, §10, §12).** An ordinary
   start or backup run creates it, with floor `Δ`, for a database whose own record shows no
   restore, and mails an `initial` floor record. §7.2 defines the never-restored lineage, and
   explains why the snapshot's record alone does not make a missing floor safe. `restore` and
   the hosted restore-hold recognise the case from the snapshot's record together with the
   `initial` record, and complete anchored without the clock fallback. §10 adds the upgrade
   step. `TestRestoreFloorFailsSafe` is updated, and `TestNeverRestoredFirstDisasterRestore`
   is added.
3. **Decisions (§13).** The owner approved Q1 to Q9 as recommended on 18 Dec. §13 now records
   them as decisions, and no questions remain open.

## Changes in revision 5

A narrow round limited to four items. Nothing else changed.

1. **A suggested raise leaves room for a later restore (§7.2, §7.7, §12).** Revision 4 let
   the `seen_heads_generation_behind` alert suggest a raise up to `MAX − Δ`. A raise there
   puts the floor at `MAX`, and the next restore's `N` would pass the bound, so following the
   alert would stop every later restore. The new constant `G_raise = MAX − 2Δ − 1` caps both
   the suggestion and `seen-heads-raise-generation`, leaving room for one more restore and
   its `Δ`. A device report at or above the cap gets no suggested command. It raises
   `seen_heads_generation_investigate` for the operator to look into.
2. **One stream state per case (§4.3, §4.4, §5.3, §6.1, §6.3, §12, Q1).** A stream verified
   in the local directory but not off-host is now always `complete` with `offhost: false` and
   a `reason` (`no_offhost_destination`, `write_failed` or `readback_failed`). It restores on
   this host, but it is a local restore point only and never satisfies the policy. `missing`
   means no destination holds a verified copy. Its codes no longer include
   `no_offhost_destination`, and now include Q1's `hosted_pitr`. `restore` defaults to the
   local directory for an `offhost: false` reference, and §6.3 refuses only `missing`.
3. **The floor is resolved in two parts (§6.1, §7.2, §12).** `G_snap` exists only once the
   capsule is open. So step 0, before any share is read, handles the floor file or record,
   the clock and reference-time checks, and the guards on the terms already known. Step 2a,
   after opening, reads `G_snap` and finishes `N` with its guards and the record's issuer
   check. `TestRestoreClockFallbackRefusals` says which refusals come at which step.
4. **A lowered account limit never fails the check (§5.1, §6.2, §8.2, §12).** §6.2 compares
   each account against the 512 MiB maximum plus the cancellation reserve tiers (about
   8.02 MiB, revision 9), not its own `limit_bytes`. An administrator may
   still lower the limit below what the account retains: growth is refused, and backups,
   restores and drills of that account go on as normal.

## Changes in revision 4

A narrow round limited to four items. Nothing else changed.

1. **The clock fallback passes its own guard (§7.2, §12).** Revision 3 set the fallback's
   `N` to `W + 2S + 1`, 48 hours ahead of the clock, and then stopped every restore more than
   36 hours ahead, so the fallback could never complete. Each path now has its own guard. The
   36-hour **standard guard** applies to restores from the floor file or a given floor. The
   **fallback guard** requires the restoring host's clock to be checked and the snapshot and
   floor record to lie below `W + 2S`, so the clock term decides `N`. The proof covers both,
   and shows why a fallback's own result is never anchored. Tests cover a completed fallback
   and the refusals.
2. **The lost-floor workflow (§7.2, §7.4, §7.7, §12).** The mailed floor record is the required
   recovery input. `restore` reads it (`-floor-record`), and refuses the clock fallback when
   the record says `anchored: no`. Without any record, the clock fallback needs
   `-accept-generation-refusal-risk` and a typed confirmation. The refusal and raise that may
   follow need one alert and one command, with no restart and no device action. The clock
   bound is now checked in code (the kernel's synchronisation state on every restore, and a
   reference time for the fallback) and in the runbook on every host involved.
3. **Quota sizing (§1, §2, §8.1, §8.2, §8.7, §10, §12).** The per-account quota stays
   **512 MiB**, which the owner set on 18 Dec with KyDrive's launch caps. Two full logs at
   those caps take 468,163,536 bytes (87%). The 1.5 GiB figure and its claim to cover the
   earlier caps are removed. Any later rise in KyDrive's caps needs a new joint calculation
   and an approved change to KyIdentity's quota and budgets.
4. **Hosted `pitr` is gated on A6, A7 and two drills (§2, §4.4, §4.6, §5.3, §5.4, §10,
   §11, §12, Q1).** Until a per-cell confirmation record names A6, A7, a whole-cell PITR drill
   and a capsule-retention drill, hosted cells report their seen-heads backup as
   **unverified**, with a critical alert, and nothing says the off-host guarantee holds.

## Changes in revision 3

1. **Generations never move backward across restores (§7.2, §7.6 case 11, §12).** Revision 2
   took the new generation from the restored snapshot plus the restore time, so restoring a
   newer snapshot and then an older one could serve a generation below a device's floor. A
   restore now takes its generation from a **restore floor** held outside every backed-up
   snapshot (a floor file on the host), the restoring host's clock plus a 24-hour skew
   allowance, an operator-supplied minimum and the snapshot's own highest generation, whichever
   is highest. A cap on rotations and resets bounds every generation any server serves, so
   §7.2 can show that every restore, in any order, lands strictly above every generation any
   device could have seen. If the floor file is lost, `restore` stops until the operator
   chooses the clock fallback or a minimum. Values stay below 2^53 so web clients read them
   exactly.
2. **A complete restore point is off-host (§4.4, §5.3, §5.4, §6.4).** A point counts as
   complete only when its capsule is deposited with KyRecovery **and** every chunk of its stream
   is stored, read back and verified on an off-host S3 destination. The local backup directory
   still receives the stream for fast restores, but it never makes a point complete. Status,
   the Backup page, the 7-day policy, pruning protection and the drill all use this definition.
   The design requires S3 for the stream whenever the capsule goes to KyRecovery. It does not
   deposit chunks with KyRecovery, and §4.4 says why. A restore from the off-host copies alone,
   with the host gone, is a named test.
3. **Discard is gated in code (§6.3, §10).** `-discard-seen-heads` is unavailable until a
   KyIdentity release compiles in the minimum KyDrive release that carries K1 to K4 and K7 with
   their conformance tests passing, **and** the operator sets
   `KYIDENTITY_SEEN_HEADS_DISCARD_KYDRIVE` to a KyDrive release at or above that minimum after
   checking what is deployed. §10's rollout order now matches.
4. **Byte rate ships observe-only (§8.5 to §8.7).** The rate is measured and logged as "would
   refuse" before it refuses anything. Enforcement waits on 30 days of measured publish sizes
   and frequencies and numeric acceptance criteria. Hitting the rate gets a `429` that carries
   the refill time. KyDrive retries on its own and tells the user the workspace is held, not
   broken. Operators get a per-account rate status and a visible, expiring per-account raise.
5. **Open questions (§13)** are updated to match.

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
- KyIdentity #475, the cancellation reserve: the signed `reserve` field on an append, the
  `evidence` and `hold` tiers and their ceilings (`SeenHeadsCancelReserve`,
  `SeenHeadsHoldReserve`), and the reserve section of `docs/SEEN-HEADS.md`. §8.2, §8.3 and
  §8.7 depend on it.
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
- **The per-account quota stays 512 MiB** (536,870,912 bytes, `SeenHeadsMaxStoredBytes`),
  now measured as in §8.1. The owner set it on 18 Dec, with KyDrive's launch caps: 256
  vaults per account, 4,096 evidence items per vault and 5,632 per account. At those caps the
  largest entry stores 455,412 bytes, so two full logs (1,028 entries) take **468,163,536
  bytes, 87% of the quota**. The table's last two rows lie beyond the launch caps. The
  earlier caps (4,096 vaults, 12,288 items) would need about 1.96 GB for two logs, which no
  quota in this design covers.
- **Any later rise in KyDrive's caps** needs a new joint calculation of the two-log worst
  case by KyDrive and KyIdentity, and an approved change to KyIdentity's quota and budgets
  (§8.2, §8.3, Q2), before KyDrive ships it.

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
| D5 | A **complete restore point** is a capsule deposited with KyRecovery whose every stream chunk is stored, read back and verified on an off-host S3 destination. The newest one is never pruned until a newer one exists. A restore-point policy fails the run when none lies inside the window; it is on by default | §4.4, §5.3, §5.4 |
| D6 | `restore` refuses a capsule whose stream is missing or does not match it. A discard is possible only once the code-level gate of §6.3 is open, and then only with a confirmation that names its effect. Discard is audited with operator, capsule, stream and reason | §6 |
| D7 | Every restore path stamps a seen-heads **restore marker** and raises every account's record-key generation above a **restore floor** that no restore can roll back. The generation stops replayed writes; it proves nothing to a device | §7.2, §7.4 |
| D8 | KyDrive devices follow the state machine of §7.5. The client changes are follow-up items K1 to K8 | §7.5, §11 |
| D9 | One byte measure for every limit. Per-account limit 512 MiB, sized to KyDrive's launch caps (§1). Instance budget with alerts at 70% and 85%, a soft limit at 100% for accounts above a 128 MiB floor, a reserve to 110% for small accounts, and recovery writes allowed past it. Per-org caps are configurable, in absolute bytes. Budget figures are provisional until measured (Q2) | §8 |
| D10 | A per-account byte rate, measured in **observe-only** mode first. It is enforced only after 30 days of telemetry meet §8.7's criteria. It is charged only for committed appends, and every raise is visible and expires | §8.7 |
| D11 | On hosted cells, pgBackRest is meant to back up the rows off the cell (A6). Until §4.6's hosted gate is met, a cell reports its seen-heads backup as `unverified`. The stream runs there only as an on-cell bridge, never counted as a restore point, until KyIdentity's keys-only hosted capsule ships (Q1) | §4.4, §4.6, §5.3 |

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
| Restore floor (`seen-heads-restore-floor`, §7.2) | — | A file on the host, outside the data directory and outside every backup. Never in a capsule or a stream |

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
  "offhost": true,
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

- `state` is `complete` (at least one destination holds every chunk, written and read
  back), `empty` (no entries: `chunks` is `[]`, so "no seen-heads data" and "stream missing"
  never look alike) or `missing` (no destination holds a verified copy, §5.3).
- `offhost` is true only when every chunk was stored and read back on an off-host S3
  destination (§4.4) before the capsule was sealed. It is false when only the local directory
  holds the stream. That stream is still restorable from this host (§6.1). It is
  informational for `restore`, which checks every chunk by digest wherever it is fetched
  from. Status uses it, together with the KyRecovery receipt, to decide whether the point is
  complete (§5.3).
- `reason` is a fixed code (§5.3). It is present when `state` is `missing`, saying why no
  copy exists, and when `state` is `complete` with `offhost: false`, saying why there is no
  off-host copy.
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

| Destination | Off-host? | Capsule | Stream | Layout |
|---|---|---|---|---|
| `KYIDENTITY_BACKUP_DIR` (self-hosted default) | **No**: same host | `<prefix><capsule-id>.kycap` (`recoveryclient.LocalPrefix`) | Yes, for fast restores | `seen-heads/<stream-id>/chunk-NNNNNN.kycap`, plus `seen-heads/<stream-id>/stream.json` written last |
| S3, when configured (new, §4.5) | **Yes**, unless the endpoint is on this host (§4.5) | — | Yes | `<app prefix>/backups/seen-heads/<stream-id>/…`, same names |
| KyRecovery deposit | **Yes** | Yes | No (below) | — |
| Admin "Export capsule" download | Not counted: KyIdentity cannot know where the file goes | Yes | No; the download page names the stream and where it is | — |

**What "off-host" means.** A copy is off-host when losing this host, its disks and its data
directory cannot lose it. KyIdentity counts exactly two destinations as off-host: a KyRecovery
deposit (the capsule) and an S3 destination that passes §4.5's checks (the stream). The local
backup directory never counts, even when it is a network mount, because KyIdentity cannot
check where a mount lives.

**The rule: whenever the capsule goes off-host, the stream must too.** With KyRecovery paired
and any account holding a record, an off-host S3 stream destination is **required**:

- startup logs a warning naming `KYIDENTITY_BACKUP_S3_*`, and the Backup page shows "Seen-heads
  record not backed up off this host. Configure S3 for the seen-heads stream." in place of the
  restore-point line;
- every run without one still writes the stream to the local directory. When that copy is
  written and read back, the reference says
  `"state":"complete","offhost":false,"reason":"no_offhost_destination"`. The capsule is then
  a local restore point: `restore` can use it on this host, but it is never a complete restore
  point, and the policy in §5.3 applies. Only when no local directory holds a verified copy
  either is the stream `missing` (§5.3).

An install with no off-host capsule destination (no KyRecovery pairing) has no complete
restore point, whatever happens to the stream. That is already true of its capsules today. The
Backup page says "No off-host restore point: pair KyRecovery and configure S3", and §5.3's
policy applies.

**Why not deposit the chunks with KyRecovery (rejected for v1).** Depositing the stream
wherever the capsule goes would make KyRecovery the one off-host destination. It needs:

- **KyRecovery:** a multi-object deposit. That means a deposit group created by the capsule
  deposit, chunk uploads bound to the group by stream ID and index, and a commit that
  KyRecovery checks against the chunk list. It also needs retention by group, so a capsule is
  never kept without its chunks or the reverse, a per-service storage quota that counts the
  chunks, and drill and ceremony support for fetching a group. The ceremony page must also
  name the stream. KyRecovery today takes one container per deposit
  (`recoveryclient.Client.Deposit`, `recoveryclient/client.go:280`, under a 24-hour deadline,
  `client.go:29`).
- **ky-primitives:** `Client.DepositGroup` (open, put chunk, commit, abort) with the same
  redirect, address and timeout rules, a `RunConfig` hook so `Run` deposits the chunks before
  the capsule commits, and `Restore` support for fetching a group's chunks by digest.
- **Size:** KyRecovery's storage per service grows from at most one 384 MiB container
  (`MaxContainerBytes`) per deposit to that **plus the whole stream**. At Q2's placeholder
  budgets, a full stream is up to 8 GiB self-hosted and 16 GiB per hosted cell. That is
  about 21 to 43 times today's largest deposit. With daily runs and KyRecovery keeping, say,
  14 deposits, it comes to 112 to 224 GiB per instance, against about 5 GiB now. Upload time
  per run grows the same way, inside the one 24-hour deposit deadline.

Requiring S3 needs no change in KyRecovery or ky-primitives (§9), and it keeps KyRecovery's
storage bounded as it is today. Q6 revisits deposit groups once KyRecovery has quotas and
retention by group.

**`stream.json`** is clear text: `{"stream","capsule_id","created_at","chunks"}`. It is written
after the instance capsule is sealed, because only then is the capsule ID known. It drives
pruning only and is never trusted for restore. It holds no per-account data.

**Pruning** is in §5.4.

**Writes never overwrite.** S3 chunks use `PutIfAbsent`; local chunks use the library's
temporary file and rename. A stream ID is never reused.

**Durably stored means read back.** An S3 chunk counts as stored only after `PutIfAbsent`
returns a version ID **and** a `GET` of that exact version, hashed by KyIdentity, matches the
reference's `sha256` and `size`. An `ETag` is never taken as a digest (`docs/S3.md`). A local
chunk counts after fsync, rename and a re-read hash. The read-back doubles the stream's S3
transfer per run. That cost is accepted, because it is the only way the point's status can
claim a verified off-host copy.

**Hosted cells.** On a hosted cell PostgreSQL is backed up by pgBackRest with 14 days of
PITR, off the cell, and the rows are in it (assumptions A1, A2 and A6, §4.6). D12 says a
hosted capsule holds keys only, which removes the database, and so seen-heads, from the
capsule path. KyIdentity has not built that yet. Until it does, a hosted capsule still
carries the database export, and the stream keeps it under the cap. Q1 recommends that the
hosted stream be a bridge only, written to the cell's local backup volume, and ended by the
keys-only hosted capsule. KyIdentity has no S3 key on hosted cells (A4), and this design adds
none. So the bridge stream is **never off-host and never a complete restore point**. Its
reference is `complete` with `offhost: false` and `no_offhost_destination`, or `missing`
when its write fails or the off-switch is set (`hosted_pitr`, Q1). On a
hosted cell, the off-host copy of the seen-heads rows is meant to be pgBackRest's, and the
restore-point policy is `pitr` (§5.3). That rests on A6 and A7, which nobody has confirmed
yet. So `pitr` is active on a cell only while that cell's confirmation record (§4.6) is
valid. Until then, the cell reports its seen-heads backup as **unverified**, with a critical
alert, and claims no off-host copy.

### 4.5 S3 configuration (new, self-hosted)

`KYIDENTITY_BACKUP_S3_ENDPOINT`, `_BUCKET`, `_REGION`, `_PREFIX` and `_ACCESS_KEY_FILE` /
`_SECRET_KEY_FILE` configure the `ky-primitives/s3` client. These are per-host settings, not
shared ones in the replica fingerprint, because a host may use a different key. The prefix
must end in `/` and is checked at start. Startup refuses a bucket whose versioning is not
`Enabled`, because the drill's guarantee rests on versioning. The secret key is never logged,
never in the capsule and never in the config manifest.

**Off-host check.** An endpoint whose host is a loopback or link-local address, or resolves to
one of this host's own interface addresses, is refused as a stream destination. Startup names
it, and the Backup page shows "S3 endpoint is on this host". KyIdentity cannot prove that a
LAN address is another machine. `docs/RESTORE.md` says the bucket must live where losing this
host cannot lose it. It also advises a key that cannot delete object versions, so that a
compromised host cannot erase the stream (the drill still detects a hidden or deleted chunk,
§6.4).

**Restore on a new host** reads the same `KYIDENTITY_BACKUP_S3_*` settings from the restoring
environment, or takes `-seen-heads s3://<bucket>/<prefix>` with the key files given by
`-s3-access-key-file` and `-s3-secret-key-file`. Nothing from the lost host is needed except
the custodians' shares and the capsule's expected digest, which KyRecovery recorded at deposit.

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

| A6 | pgBackRest's repository is off the cell, and ky-kubernetes alerts when the newest pgBackRest backup is older than its schedule allows. **Unconfirmed.** §5.3's `pitr` mode leans on it, so it gates hosted rollout and `pitr` (below) | ky-kubernetes owner; to be recorded in `HOSTED-BACKUPS.md` §1 |
| A7 | KyRecovery keeps each service's deposits for at least twice the restore-point window (14 days at the default), counted by age, not by count. KyIdentity cannot protect a deposit inside KyRecovery (§5.4). **Unconfirmed.** It gates hosted rollout and `pitr` (below) | KyRecovery owner; to be recorded in KyRecovery's retention documentation |

A4 is why the hosted bridge stays on the cell's local volume and does not wait for an S3 key.
The bridge is therefore on-host only (§4.4).

**The hosted gate.** Hosted rollout and `pitr` both wait on four recorded confirmations:

1. **A6**, recorded in `HOSTED-BACKUPS.md` §1 by the ky-kubernetes owner: the pgBackRest
   repository is off the cell, and its staleness alert exists and pages.
2. **A7**, recorded by the KyRecovery owner: deposit retention by age, in days, at least
   twice `KYIDENTITY_SEEN_HEADS_RESTORE_POINT_WINDOW`.
3. **A whole-cell PITR drill** that passed: the cell (or a scratch clone of it) is restored by
   pgBackRest to a target time, KyIdentity's restore-hold finishes, the seen-heads rows pass
   §6.2, and every generation rose above the restore floor (§7.2).
4. **A capsule-retention drill** that passed: a KyIdentity capsule deposited at least twice
   the window ago is fetched from KyRecovery by its recorded digest and opened by the drill.

**Rollout.** Release A (§10) goes to hosted production cells only after 1 and 2 are recorded,
and 3 and 4 have passed on a staging cell built from the same ky-kubernetes release.

**Per cell.** The hosted build keeps a confirmation record per cell, in the stored setting
`seen_heads_hosted_backup_confirmation`. Only `kyidentity seen-heads-hosted-confirm` writes it
(hosted build only, run with the server's environment, actor `kyidentity-cli`, audited
`admin.seen_heads_hosted_backup_confirmed`). It needs all four items, each with its owner or
operator, its date and an evidence link, with both drills run on this cell. It refuses an A7
retention under twice the current window, and a drill dated in the future. The record is
**valid** while both drills are at most 100 days old, so the quarterly drill keeps it
current, and while the window is at most half the recorded retention. When it lapses, the
cell goes back to `unverified` (§5.3) at once.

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
   with reason `inconsistent`, and an alert is raised. An account above a lowered
   `limit_bytes` is not a failure (§6.2, §8.2).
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

Chunks go first, each written and read back (§4.4). Then the capsule is sealed, written
locally and deposited with KyRecovery. Then `stream.json` is written to every stream
destination, then the restore-point record (§5.4), and then pruning runs. If a run dies after
chunks but before the capsule, it leaves an unreferenced directory or S3 prefix without
`stream.json`, which pruning removes after 24 hours. A capsule is never delivered
referencing chunks that were not all written and confirmed. Each local write is fsynced,
renamed and re-read. Each S3 `PutIfAbsent` returned a version ID, and that version was read
back and hashed.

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
| **Local restore point** | A capsule whose stream is `complete` or `empty` in this host's backup directory. Useful for a fast restore on this host. **Never** reported as a restore point, and never satisfies the policy |
| **Complete restore point** | All of these hold. (1) KyRecovery returned a receipt for the capsule's deposit, whose digest equals the sealed capsule's SHA-256. (2) The reference is `empty`, or it is `complete` with `offhost: true`. (3) Every chunk the reference lists was read back and verified on an off-host S3 destination (§4.4), and that destination is still configured. Nothing on this host is needed to restore it: §12's `TestRestoreFromOffHostCopiesOnly` proves it |

A pre-stream capsule (§10, item 4) is complete when its KyRecovery receipt exists, because its
entries are inside it. An `empty` reference needs no S3 destination. That is the only case
where a point is complete without S3.

**When the stream fails or stays on this host** (a chunk write or read-back, the scratch
check, or no off-host destination), each case has exactly one state:

| Case | Reference | The point |
|---|---|---|
| The local copy is written and read back, and no off-host copy is: no off-host destination is configured, or its write or read-back fails | `"state":"complete","offhost":false,"reason":"<code>"`. Codes: `no_offhost_destination`, `write_failed`, `readback_failed` | A **local restore point**. `restore` uses it on this host (§6.1), but it never satisfies the policy |
| No destination holds a verified copy | `"state":"missing","reason":"<code>"`. Codes: `write_failed`, `readback_failed`, `inconsistent`, `no_destination`, `scratch_space`, `cancelled`, `hosted_pitr` (Q1's off-switch, hosted build only) | Neither. `restore` refuses it (§6.3) |

- Either way the capsule is still sealed and delivered, and the run is audited as failed.
- The run is audited `admin.backup_run`, outcome `failure`, details `capsule: created`,
  `restorePoint: false`, `seenHeads: missing | local_only`, the reason code, entry and byte
  totals, and the age of the newest complete restore point. It is never `success`. A run
  whose capsule deposit fails is audited the same way, with `restorePoint: false` and
  `capsuleOffhost: false`.
- Alert `seen_heads_backup`, key `install`, is raised (severity in §5.3 policy). It resolves
  when a later run makes a complete restore point.
- The Backup page shows each capsule as "Capsule created", "Local restore point (this host
  only)" or "Complete restore point (off-host)". Above the list it says "Newest complete
  restore point: <date>", or "None off-host". A capsule without one reads "Capsule created.
  Not a complete restore point: <the seen-heads stream is missing (<reason>) | the seen-heads
  stream is only on this host | the capsule is not deposited off-host>."
- `GET /api/admin/backup/status` returns `lastCapsuleAt`, `lastLocalRestorePointAt` and
  `lastRestorePointAt` separately. The last of these is the off-host definition, and it is the
  only one called a restore point. The gauges `kyidentity_backup_capsule_success_timestamp` and
  `kyidentity_backup_restore_point_timestamp` (off-host) are separate too.

**Restore-point policy.** Two settings, shared across replicas:

- `KYIDENTITY_SEEN_HEADS_RESTORE_POINT_WINDOW`, default **7 days**, and never less than twice
  the backup interval.
- `KYIDENTITY_SEEN_HEADS_RESTORE_POINT_POLICY`, which is `fail`, `warn` or `pitr`. The default
  is **`fail`** on self-hosted installs and **`pitr`** on hosted cells (below). `pitr` is
  refused at start unless the build is the hosted build. On a hosted cell it is **active**
  only while the cell's confirmation record is valid (§4.6, "The hosted gate"). Otherwise the
  cell is in the **`unverified`** state below, whatever the setting says.

After every run, KyIdentity finds the newest **complete** (off-host) restore point. A local
restore point never counts. If none exists while any account has a record, or the newest is
older than the window:

- under **`fail`**: the run fails outright. `kyidentity backup` and `deposit` exit non-zero,
  Back up now answers `500 restore_point_missing` (the capsule was still delivered, and the
  body says so), the alert is **critical** and mailed at once, and the scheduled drill fails
  until a complete restore point exists;
- under **`warn`**: the same audit and status, the alert stays at warning, and the commands
  succeed with a warning line.

- under **`pitr`**, active (hosted only, with a valid confirmation record): the capsule
  bridge's stream is reported as "On-cell bridge; seen-heads off-host copy is the cell's
  PITR (confirmed <date>)" and never as a restore point. Runs do not fail for it. The
  off-host guarantee for seen-heads on a hosted cell is pgBackRest's (A2), and its staleness
  alert is ky-kubernetes' (A6). A stream write failure on the bridge still raises
  `seen_heads_backup` at warning.
- **`unverified`** (hosted, with no valid confirmation record): nothing claims an off-host
  copy of the seen-heads record. The Backup page reads "Seen-heads off-host backup:
  unverified. This cell's PITR is not confirmed to hold the record off the cell. Missing:
  <A6 | A7 | whole-cell PITR drill | capsule-retention drill | a drill over 100 days old>."
  Status returns `seenHeadsHostedBackup: "unverified"`, and the gauge
  `kyidentity_seen_heads_hosted_backup_verified` is 0. Each run is audited with
  `restorePoint: false` and `hostedBackup: unverified`. The platform alert
  `seen_heads_hosted_unverified` (key `install`) is **critical**, mailed to staff at once,
  and stays open until a valid record exists. Runs still deliver the capsule and do not fail
  for this, because no run can fix it. The `pitr` bridge text above is never shown in this
  state. Status fields and `docs/RESTORE.md`'s hosted section say "unverified", never that
  PITR holds the record.

Self-hosted defaults to `fail`. A self-hosted install's only copies of the record are its own
backups, and a week with no off-host copy of the record is exactly the gap to surface. An
operator who knowingly accepts it sets `warn`. That value can be set only as the stored
setting `seen_heads_restore_point_policy`: from the System page (`permAdmin`, step-up), or
with `kyidentity seen-heads-policy --set warn`, run with the server's environment (actor
`kyidentity-cli`). Either way it is audited `admin.seen_heads_restore_point_policy_changed`
and shown on the Backup page as "Policy: warn". The environment variable accepts only `fail`
or `pitr`, so an unaudited `warn` cannot exist. Hosted uses `pitr` because the bridge cannot
be off-host without an S3 key (A4), and pgBackRest is meant to hold the rows off the cell.
That is an assumption until the hosted gate is passed, which is why `unverified` exists.

### 5.4 Pruning and the protected restore point

Pruning runs in `RunBackup` under `Lease`.

1. **The protected point.** The newest complete (off-host) restore point is never pruned,
   until a newer complete restore point exists. That covers its S3 stream, its local capsule
   and its local stream. It is kept **in addition to** the `KEEP` newest capsules, so a run of
   failed or local-only streams cannot push the only off-host restorable copy out. The library
   prunes local capsules inside `WriteLocalCopy` (`recoveryclient/local.go:86`), so it gains a
   protect list (§9, item 4). The newest local restore point is protected the same way on
   this host, for a fast restore.

   **KyRecovery's copy** of the protected capsule is outside KyIdentity's control. Its
   survival rests on A7: KyRecovery keeps deposits for at least twice the window. A7 is
   unconfirmed. Hosted cells stay `unverified` until it is recorded and a capsule-retention
   drill has passed (§4.6). Under the
   default `fail` policy, a gap longer than the window fails every run with a critical alert
   well before A7's retention expires. The quarterly manual drill (§6.4) restores the protected
   point from KyRecovery and S3, and so checks A7 in practice.
2. **Capsules** are pruned by the library to `KEEP`, skipping the protected one.
3. **A stream directory** is deleted when its `stream.json` names a capsule that is no longer
   kept and is not protected. A directory with no `stream.json` (an abandoned run) is deleted
   once it is more than 24 hours old.
4. Only names in this exact layout are touched; anything else in the directory is left alone,
   as the capsule rules already require. On S3 a delete is a delete marker, and versioning
   keeps the old versions (A5 for hosted; the operator's bucket rule for self-hosted).

**Restore-point record.** `seen_heads_streams(stream_id, capsule_id, capsule_sha256,
created_at, chunks_json, state, offhost_verified_at, kyrecovery_receipt_json, restore_point)`
records what each run wrote, for status, the drill and protection. `restore_point` is one of
`none`, `local` or `complete`, with §5.3's definitions. It is not trusted for restore. After
a restore it is empty, and the first run rebuilds it. It reads the S3 prefix's and the backup
directory's `stream.json` files and checks each one against its capsule's reference before
writing the row. `stream.json` therefore also carries `capsule_sha256` and the KyRecovery
receipt's deposit time and digest. These are not secret, and they are checked against the
capsule's own bytes wherever a copy of the capsule is at hand. A rebuilt row starts as
`local` or `none`. It becomes `complete` only after the drill's next presence check (§6.4)
has re-verified its chunks on S3.

## 6. Restore and drills

### 6.1 Restore order

`kyidentity restore` gains `-seen-heads <dir or s3 URL>`. It defaults to the configured S3
destination when there is one and the reference says `offhost: true`, and otherwise to
`<backup dir>/seen-heads`, where a local restore point's stream is (§5.3). Chunks are trusted
only by the reference's digests, so where they are fetched from never changes what is
accepted.

§7.2's restore floor is resolved in two parts, because `G_snap` exists only once the capsule
is open ("When each check runs", §7.2). **Step 0**, before step 1 and so before any share is
read, takes the floor file or floor record, the clock and reference-time checks, and the
guards on the terms known without the capsule. **Step 2a**, after the capsule is opened,
reads `G_snap` and finishes `N` with its guards. Either one stops the restore when a check
fails.

1. Check the instance capsule's digest (`-expect-digest`) and gather the shares, as today.
2. Open the instance capsule into the empty target directory and join the database parts.
   Then **step 2a**: read `G_snap` from the joined database, without writing to it, and finish
   §7.2's floor (the record's issuer, whether a present floor file is this instance's, `N`,
   and the guards that need `G_snap`). A stop here
   removes what the restore wrote, like every stop below.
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
9. Write `data/restored.json` with `seen_heads: complete | empty | discarded` and the new
   generation `N` (§7.2), after the floor file has been raised to `N + Δ` and fsynced. The
   server applies it at start (§7).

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
- **Every account:** the sum of its logs' `stored_bytes` is at most the top reserve tier's
  ceiling, `SeenHeadsMaxStoredBytes + SeenHeadsCancelReserve + SeenHeadsHoldReserve`
  (512 MiB plus about 8.02 MiB, §8.2 "The cancellation reserve"), the most any account may
  hold, since a valid signed reserve claim may take it past 512 MiB. The store cannot tell
  from the snapshot which appends claimed a tier, and does not need to: the record key signed
  each claim when it was made, and the tier ceilings are the hard bound. The account's own
  `limit_bytes` is not used here. An administrator may lower it below what the account already retains (§8.2),
  and the record is still exactly what was stored.

This proves that the restored record is exactly the one the capsule's snapshot described,
with nothing missing, reordered, swapped or extra. It does not prove that an entry decrypts
or that its signature verifies, and does not need to: devices check those, and the sealed
bytes are the bytes the devices sealed (§4.2, "What KyIdentity checks").

### 6.3 A missing stream: refuse, or discard explicitly

A reference that says `complete` with `offhost: false` is not missing. Its stream restores
from `<backup dir>/seen-heads` on this host (§6.1), as any complete stream does. Only the
point's status differs (§5.3). A `hosted_pitr` reference is missing: on a hosted cell the
record comes back through the cell's PITR (§7.4), not through the capsule.

When the reference says `missing`, or the chunks cannot be found, `restore` stops with:

> The seen-heads record for this capsule is not available (stream `<id>`: `<reason>`).
> Restore it with `-seen-heads <location>`, or restore an older capsule that is a complete
> restore point. See docs/RESTORE.md, "Seen-heads record".

While the gate below is closed, that is the whole message: discard is not offered. Once the
gate is open, the message adds "or discard the record with `-discard-seen-heads`".

**The discard gate (code level).** Until KyDrive clients can recover from a discard, a discard
closes every vault of every account with a record (§7.6). So the discard path does not exist
until KyDrive has shipped and proven K1 to K4 and K7. Two keys open it, and both are checked
in code:

1. **A compiled minimum.** `store.SeenHeadsDiscardMinKyDrive` is a KyDrive release version,
   compiled into KyIdentity. It is the empty string in every release until a KyIdentity
   change sets it. That change must cite three things: the KyDrive release that carries K1 to
   K4 and K7, the CI run in which `vaulttest`'s K7 scenarios and
   `TestSuiteCatchesMissingChecks` passed for that release (web and `pkg/vaultclient`), and the
   owner's approval. While it is empty, `restore -discard-seen-heads` exits with "Discard is not
   available in this release: KyDrive clients cannot yet recover from it (docs/RESTORE.md,
   Seen-heads record)". It does so before reading shares and before any other flag is
   checked. The server refuses to start on a `restored.json` that says `discarded`, so a
   hand-edited marker cannot get around the gate. `TestDiscardGate` checks that both
   `restore` and the server refuse whenever the constant is empty.
   `TestDiscardGateHasEvidence` fails unless a non-empty constant appears in
   `docs/SEEN-HEADS.md`, "Discard gate", with the KyDrive release, the CI run and the approval
   date.
2. **An operator attestation.** `KYIDENTITY_SEEN_HEADS_DISCARD_KYDRIVE=<KyDrive release>` must
   be set in the restoring environment, and in the server's when it applies the marker. It
   must parse as a release version **at or above** the compiled minimum. The operator sets it
   only after checking that the KyDrive deployment serving this KyIdentity runs that release or
   newer. Hosted cells check their KyDrive image tag. Self-hosted installs check the KyDrive
   server's version on its health page. KyIdentity cannot see which client builds users run.
   Clients older than the release fail closed (they refuse, §7.5), so the attestation covers
   the deployment, not every device. An unset, unparsable or lower value refuses the discard
   with the same message, naming the variable. The value goes into the discard audit
   (`kydriveAttested`).

The gate governs only the discard. It does not affect a complete restore, or the owner's own
reset (which needs K1 too, §7.5).

**Once the gate is open, discard needs four more things.**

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
  `accounts`, `pinnedDevices`, `confirmation` (`interactive` or `token`) and
  `kydriveAttested`. It raises the alert `seen_heads_discarded`, mailed to administrators.

Exactly one of `-seen-heads` (explicit or default) and `-discard-seen-heads` takes effect. A
restore never falls back to an empty record silently. With the gate closed, the only ways
forward are the stream, or an older complete restore point.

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
`seen_heads_backup`. A failure on the off-host S3 copy also **demotes** the point. It drops to
`local` or `none` in `seen_heads_streams`, status and the gauge move back to the previous
complete point (or to none), and §5.3's policy is re-evaluated at once. A point is never
reported complete on the strength of a check that has since failed.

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
that. It now runs `restore` against the protected restore point **with its stream**, **on a
machine that is not the instance's host**. It uses only the capsule fetched from KyRecovery,
the digest KyRecovery recorded, the chunks from S3 and the custodians' cards. It records the
chunk count, the time taken and the restore floor it used (§7.2). This is the host-loss
rehearsal.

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

So every restore raises every account's `key_generation` to one new value `N`. Every signed
operation names the generation (`docs/SEEN-HEADS.md`, "The record key"), so nothing signed
before the restore verifies afterwards. `N` must also be **strictly above every generation any
device could have seen**, on the original server or on any restored copy, or devices refuse
under their generation floor (§7.5 step 2). Revision 2 took `N` from the restored snapshot
plus the restore time. Restoring a newer snapshot A and then an older snapshot B could
therefore serve less than A's copy had served. Revision 3 takes `N` from a floor that no
snapshot carries.

**Constants.**

| Name | Value | Meaning |
|---|---|---|
| `Δ` | 2^20 = 1,048,576 | Key changes (rotations plus resets) one account may make between two restores |
| `S` | 86,400,000 (24 h in ms) | Clock allowance added at every restore. The clock fallback adds `2S` |
| `R` | 43,200,000 (12 h in ms) | How far a restore may run ahead of `W + S` under the standard guard without the operator's explicit acceptance |
| `ε` | 1 h (3,600,000 ms) | The clock error every restoring host must stay within. The clock check enforces it on the restoring host (below). The proof needs only about 5.8 h on every host |
| `MAX` | 2^53 − 1 | Generations stay at or below it, so JSON readers in the web client read them exactly |
| `A` | 64Δ = 2^26 = 67,108,864 | The bounded advance: the most a raise may set above the current base, floor and checked clock term (`L`, "Fail-safe detection and repair") |
| `H` | 1,024 × (Δ + 1) = 1,073,742,848 | The reserve kept below `MAX` for restores. No raise and no `-generation-floor` term above the restore's other terms may put the floor above `MAX − H` = 9,007,198,180,998,143 |

**Where generations come from.** A generation is written only by:

1. **a restore** (capsule or hosted PITR), which sets every account to `N` and stores `N` as
   the instance setting `seen_heads_generation_base` (0 on a database never restored);
2. **a new record**, whose first `seen_head_accounts` row takes `seen_heads_generation_base`
   (the genesis path, `internal/store/seen_heads.go`, today inserts the account's loaded
   generation). Without this, an account whose record began after the snapshot would restart
   at a generation its devices had already passed;
3. **a rotation or reset**, which adds 1 (unchanged; clients sign `generation + 1`). It is
   **refused** (`409 generation_limit`) when the new value would pass
   `seen_heads_generation_base + Δ`. A new per-account bucket, `seen_heads_key_change:<user>`
   (burst 5, 20 a day), makes `Δ` unreachable: at that rate an account needs more than 140
   years to reach it. The refusal exists so that the bound below is enforced, not assumed.
4. **a raise** (`seen-heads-raise-generation --to <n>`, "Fail-safe detection and repair"),
   which sets the base to `n` and each account to `max(its generation, n)`. A raise never
   lowers an account.

**Invariant I.** Every generation stored by a database whose latest base, written by a
restore or a raise, is `N_k` is at most `N_k + Δ`. A database never restored stores at most
`Δ`. This follows directly from the four writers above: restores and new records write
`N_k`, key changes are capped at `N_k + Δ`, and a raise from base `N_k` to `n > N_k` leaves
each account at `max(g, n) ≤ max(N_k + Δ, n) < n + Δ`, under the new base `n`. Every generation a device has ever seen was stored by some database
in some lineage, so it is bounded the same way.

**The never-restored lineage.** A lineage is **never restored** when no restore, restore-hold
or raise of this release or later has written to any database in it. Its base is 0, so by
Invariant I every generation it served is at most `Δ`. That is far below `W + S` (about
1.8 × 10^12 in December 2026), so the floor's value adds nothing there: any restore computes
`N ≥ W + S + 1 > Δ`. Restores by earlier releases never raised a generation, so they leave a
lineage never restored in this sense. A database carries its own record of this:
`seen_heads_generation_base` is 0 and there is no `seen_heads_restore` marker (§7.4). Only the
restore paths and the raise write either one, in the transaction that raises the generation.
Migration N+1 writes the base explicitly (§10), so every snapshot sealed after it carries the
record.

**Only a current floor shows that no restore followed.** A snapshot's record covers only what
happened **before** the snapshot, and a floor record only what happened before it was
written. Neither shows that nothing happened later. Snapshot S of a never-restored instance
may be restored and served at `N_1`, raised, and restored again. Then the host, the floor file
and every later floor mail may be lost. S still says "never restored", and the `initial`
record is still the newest record the operator holds, but devices saw generations above
`N_1`. So `restore` and the restore-hold never infer that no restore occurred from the
snapshot, from an `initial` record, or from both together:

- **The floor file, present and still `initial`, is the only never-restored case.** Every
  restore, restore-hold and raise raises the file before it can serve a generation, and the
  file never falls. So while the instance's own file still says `floor_source: initial`,
  nothing has used it, and by the single-file premise of the proof's step 1 no restore,
  restore-hold or raise has happened. This is case 1 below with `C = Δ`. When nothing else
  decides, `N = max(Δ, G_snap, M, W + S) + 1 = W + S + 1`, within the standard guard, so the
  restore completes **anchored** without the clock fallback. Any first start creates an
  `initial` file (below), so such a file counts only when its `instance` equals the snapshot's
  `seen_heads_instance` (§10). An `initial` file that names another instance is treated as
  absent, and so is one that cannot be matched because the snapshot predates migration N+1. A
  fresh install on a replacement host creates such a file for its own new database, and that
  file says nothing about the instance being restored.
- **A present `initial` file that the snapshot contradicts stops the restore.** If the
  matching file says `initial` but the snapshot's own record shows a restore (a non-zero base
  or a marker), the file is not the instance's current floor. `restore` stops at step 2a with
  "The floor file says initial, but this snapshot descends from a restore, so the file is not
  this instance's current floor. Restore the current file, or use the newest
  `seen_heads_restore_floor` mail."
- **After the file is lost, an `initial` record goes through the guarded path.** Its floor
  (`Δ` in every real database) lies far below the clock term. Used in option 1, it would add
  nothing to `N`: the restore would be a clock fallback at `S`, with none of the fallback
  guard's checks. So options 1 and 3 refuse an `initial` floor at step 0, and the restore-hold
  stays held. The ways forward are option 1 with a newer record, option 2 with the `initial`
  record (the fallback guard; unanchored), or option 4. On hosted cells, staff set the floor
  from the cell's history (§7.4).
- **A snapshot with no record is unknown.** A capsule sealed by the previous release has no
  `seen_heads_generation_base`, no marker and no `seen_heads_instance` (§10, item 4). Its
  record never shows a restore, and never proves there was none. Its restore takes the path
  its floor file gives:
  - case 1 when a raised (not `initial`) file is present;
  - options 1 to 4 when the file is absent, or is `initial`, because an `initial` file cannot
    be matched to such a snapshot.

  For `G_snap`, an absent base counts as 0, so `G_snap = max(max key_generation, Δ)`. A
  snapshot from before the seen-heads record (schema version 51) has no generations, and its
  `G_snap` is `Δ`.

**The restore floor.** A file outside the data directory and outside every backup:
`KYIDENTITY_SEEN_HEADS_FLOOR_FILE`, default `<KYIDENTITY_BACKUP_DIR>/seen-heads-restore-floor`.
On hosted cells it lives on the cell's backup volume, which a database PITR does not touch.
It holds `{"format":"kyidentity-restore-floor/1","floor":<C>,"anchored":<bool>,"floor_source":"…","instance":"…","updated_at":"…"}`.
`instance` is the `seen_heads_instance` of the database that the creating start or the writing
restore, restore-hold or raise acted on. It is empty when a restore of a capsule from before
migration N+1 wrote the file. It matters only while the file is `initial` (above). A file
whose `instance` names a different instance from the snapshot never counts, `initial` or not.
It is only ever raised: read, take the maximum, write a temporary file, fsync it, rename it
and fsync the directory, all under an exclusive lock. No capsule, stream or database holds
it, so no restore can roll it back.

**Creating the floor file.** It exists from the instance's first start, so a missing file
always means a lost file or a new host, never "not yet created".

- **An ordinary server start** creates it when it is absent **and** the database's own record
  says never restored. It does so before the listener starts, with floor
  `max(Δ, highest stored key_generation)` (that is `Δ` in every real database, §10),
  `anchored: true`, `floor_source: initial` and `instance` set to the database's
  `seen_heads_instance`. The value needs no clock, so it is anchored.
  The start raises `seen_heads_restore_floor` with the `initial` record, mailed to
  administrators once a relay is configured. Until one delivery succeeds, the Backup page
  shows "The initial floor record has not been mailed yet. Configure mail and keep that
  message." The alert is keyed by the floor value, so replicas that each create the same
  initial file raise one alert.
- **Every backup run** checks the file as well, and creates it under the same rule. This
  covers an instance whose backup directory or `KYIDENTITY_SEEN_HEADS_FLOOR_FILE` changed after
  its first start.
- **On a database whose record shows a restore,** neither a start nor a backup run ever
  creates the file. A file created there could lie below the lost floor. They raise the
  critical alert `seen_heads_floor_missing`, naming §7.7's "Floor file lost". The server
  starts and the backup is delivered as usual: the floor is needed only at the next restore,
  restore-hold or raise.
- **A server applying `restored.json`, and the restore-hold, never create it.** `restore`
  writes the floor before the marker. A PITR may have rolled the database back to before a
  restore that only the lost file recorded, so a never-restored database there proves
  nothing about later restores. A start checks for a pending `restored.json` before it
  considers creating the file. On a database restored from a capsule older than migration
  N+1, that migration writes base 0 when the server opens the database. The marker then sets
  the base to `N` in the same start. No creation check reads that 0 in between.
- **A file that names another instance** is never rewritten by a start or a backup run. They
  raise `seen_heads_floor_missing` as for a missing file.

**The clock check** (every restore path, before `N` is computed). `restore` and the hosted
restore-hold read the kernel's clock state (`adjtimex` with no modes, which needs no
privilege). The check passes when the kernel reports the clock synchronised (no
`STA_UNSYNC`) and its maximum error (`maxerror`) is at most `ε`. It prints `W`, the state and
the maximum error, and the audit records `clockChecked`. A failed check stops the clock
fallback. On the other paths the restore proceeds, but is not anchored.

**Anchored.** A restore, or a raise (below), is **anchored** when its clock check passed and
its `N` passed the standard guard without an explicit acceptance. A clock-fallback restore is
never anchored: its `N` is `W + 2S + 1`, beyond the standard guard by construction, and the
proof's step 4 shows that it must be. `anchored` is written to the floor file, the
`system.restored` audit and the floor record.

**Computing `N`** (`restore` steps 0 and 2a, §6.1; and the hosted restore-hold). Let `W` be
the restoring host's UTC clock in ms. Let `G_snap` be the restored snapshot's
`max(max key_generation, seen_heads_generation_base + Δ)` (an absent base counts as 0, above).
Let `M` be `n` from `-generation-floor <n>` if given, else 0. **`M` is only ever a floor
term:** a generation that devices may have seen. It never names `N` itself. `N` is one more
than the largest term, so passing `n` gives at most `n + 1`.

- **Floor file present:** `N = max(C, G_snap, M, W + S) + 1`, under the standard guard. Present
  means readable, of this format, and this instance's: an `initial` file must name the
  snapshot's `seen_heads_instance`, and a file that names another instance never counts
  ("Only a current floor shows that no restore followed", above).
- **Floor file absent, unreadable, of another format or not this instance's:** `restore` stops
  unless one of these is given. It stops before opening the capsule when it can already tell,
  and at step 2a when only the snapshot shows that a present file is not the instance's. The
  stop message names them in this order:
  1. **`-floor-record <file>`, the normal recovery.** The newest floor record (below): the mail
     as received (`.eml`), or its record block alone. `N = max(C_rec, G_snap, M, W + S) + 1`,
     under the standard guard. `floorSource: record`. It **refuses** a record with
     `floor_source: initial` at step 0, with "An initial record cannot show that no restore
     followed it. Use a newer `seen_heads_restore_floor` mail, or add `-generation-floor
     clock`." With only the `initial` record, option 2 is the way forward.
  2. **`-floor-record <file> -generation-floor clock`.** It adds the clock term, for when a
     later restore's record may never have arrived. `N = max(C_rec, G_snap, W + 2S) + 1`,
     under the fallback guard. `floorSource: clock`. It is **refused** when the record says
     `anchored: no`, with "The last floor record is not anchored, so the clock cannot cover
     it. Run again without `-generation-floor clock`." A record counts as `anchored: no` too
     when its `written_at` differs by more than 2 hours from the time the mail was received.
     That time is the date of the topmost `Received:` header, added by the recipient's own
     mail server, or `-floor-record-received <UTC>` for a bare record block. This checks the
     writing host's clock after the fact.
  3. **`-generation-floor <n>`**, a floor copied by hand from a record: as option 1 with
     `C_rec = n` (here `n` is `C_rec`, and there is no separate `M`). It refuses `n ≤ Δ`, an
     `initial` floor, at step 0, with option 1's message. The clock term cannot be combined
     with it, because a bare number carries no `anchored` state.
  4. **No record at all: `-generation-floor clock -accept-generation-refusal-risk`.**
     `N = max(G_snap, W + 2S) + 1`, under the fallback guard. `floorSource: clock_unrecorded`.
     Before opening the capsule, `restore` prints, in a box: "No floor record. This restore
     assumes every earlier restore of this instance was anchored and every host's clock was
     within about 6 hours of true time. If that is wrong, KyDrive devices will refuse this
     workspace until you run `kyidentity seen-heads-raise-generation` (alert
     `seen_heads_generation_behind`). Nothing is lost, but users are locked out until then."
     The operator must type `accept generation refusal risk <first 8 characters of the
     capsule ID>` at the terminal. There is no non-interactive form. A mistyped phrase stops.
     The audit records `riskAccepted: true`, and the restore is unanchored (it is a fallback).
  5. Restore the floor file from the operator's own copy and run again.
- **Standard guard** (floor file, options 1 and 3): if `N > W + S + R + 1`, `restore` stops
  unless the operator's floor term decides `N`, that is `M = N − 1` (in option 3, `n = N − 1`).
  The message prints both numbers: "The restore floor is more than 36 hours ahead of this
  host's clock. Check the clock. If it is right, pass `-generation-floor <N − 1>` to accept.
  The restore then uses generation <N>." Passing that value restates the floor that already
  decides `N`, so `N` does not change. Passing `N` itself would add a term one higher, give
  `N + 1`, and meet the reserve check below. When the floor file or record names a clock
  fallback (`floor_source` `clock` or `clock_unrecorded`) written under 13 hours ago, the
  message adds "A clock fallback on <date> explains this." When it names a raise
  (`floor_source: raise`) written under 32 hours ago, the message adds "A raise on <date>
  explains this." When the operator's term decides `N`, the restore proceeds, and if `N` is
  past the guard it is unanchored (accepted past the guard). A term that decided `N` at step 0
  may stop deciding at step 2a, if `G_snap` is larger. The guard then applies to the new `N`,
  and the restore stops there, printing that `N` and its floor.
- **Reserve** (every path): a term `M` above every other term (`M > max(C, G_snap, W + S)`)
  raises `N` beyond what the restore would compute without it. That is new operator input, as
  a raise is. `restore` refuses it when the floor it would leave passes the reserve,
  `N + Δ > MAX − H`, with "This leaves less than the reserve for later restores." A raise to
  `n` leaves the floor at `n + Δ`, so the two limits agree. The check runs at step 2a, once
  the other terms are known. Accepting the standard guard never meets it, because the
  accepted value is the floor that already decides `N`. Option 3's `n` is `C_rec`, so the
  check does not apply to it either. Values the system already holds (`C`, `C_rec`, `G_snap`
  and the clock) are limited only by the bound below.
- **Fallback guard** (options 2 and 4 only; the standard guard does not apply to them). The
  fallback stops, naming the check that failed, unless all three hold:
  1. the clock check passed;
  2. the operator gives the current UTC time from a clock that is not this host
     (`-reference-utc 2026-12-18T15:04Z`, or typed at the prompt), and it is within `ε` of `W`;
  3. `max(G_snap, C_rec) < W + 2S` (`C_rec = 0` in option 4). So the clock term decides `N`,
     and `N = W + 2S + 1`.

  Check 3 is the justified bound for this path. By step 3 of the proof, every value from an
  anchored lineage is below `W + 2S` while clocks are within the bound. So the check refuses
  nothing a sound fallback needs, and a value at or above `W + 2S` shows the fallback's
  assumption is false: this clock is behind, or the snapshot or record descends from an
  unanchored restore. Only option 1 or 3 is safe then.
- **Bound:** if `N + Δ > MAX`, `restore` stops (a mistyped `-generation-floor`, for example).
- **Write order:** the floor file is raised to `max(C, N + Δ)` and fsynced **before**
  `restored.json` names `N`, and so before any server can serve `N`. A restore that stops after
  this point leaves the floor raised, which is harmless: a floor that is too high costs
  nothing but a larger number.

**When each check runs (`restore`).** `G_snap` is read from the restored snapshot, so it
exists only once the capsule is open and its database joined. `restore` therefore splits
the work in two (§6.1):

- **Step 0, before opening the capsule and before reading shares:** read the floor file, or
  parse the floor record or `-generation-floor` value that the chosen option needs. Stop when
  the floor file is unusable and none of options 1 to 4 is given. Refuse an `initial` record
  (option 1) and `n ≤ Δ` (option 3). Apply the record's `anchored` and received-time rules, run
  the clock check (fallback check 1), take the reference time (check 2) and, for option 4,
  the typed confirmation. Then apply the standard guard, fallback check 3 and the bound to
  the terms already known (`C` or `C_rec`, `M`, and `W + S` or `W + 2S`). `N` can only be
  larger once `G_snap` joins, so a value that fails here would fail later too. It stops
  here, before any custodian is needed.
- **Step 2a, after opening and before anything is written to the restored database:**
  compare the record's issuer with the restored instance's. Read `G_snap`, compute `N`, and
  apply the standard guard or fallback check 3, the reserve, and the bound, in full. For a
  present floor file, check that it is this instance's: a file naming another instance, or
  an `initial` file that does not name the snapshot's `seen_heads_instance`, counts as absent.
  The restore then stops with the message for a missing file. For a matching `initial` file,
  check that the snapshot's own record shows no restore. Only these can stop the restore
  here: a `G_snap` that decides the outcome, an issuer mismatch, the reserve, or a floor file
  that the snapshot does not match or contradicts. A stop removes what
  the restore wrote (§6.1), so a retry needs the shares again.

**The floor record.** Every write of the floor file, by its creation, a restore, the
restore-hold or `seen-heads-raise-generation`, raises the alert `seen_heads_restore_floor`,
mailed to administrators. The mail carries this block, which is what `-floor-record` reads:

```
-----BEGIN KYIDENTITY RESTORE FLOOR RECORD-----
format: kyidentity-restore-floor-record/1
issuer: <KYIDENTITY_ISSUER_URL>
instance: <seen_heads_instance, or empty>
floor: <C>
anchored: yes | no
floor_source: initial | file | record | operator | clock | clock_unrecorded | raise
written_at: <UTC, from the writing host's clock>
-----END KYIDENTITY RESTORE FLOOR RECORD-----
```

`restore` refuses a record whose issuer differs from the restored instance's. The record is unsigned: it is the
operator's own note, read only by `restore`, and a wrong value costs refusals, never
acceptance (below). The newest record is the one to use, so the runbook keeps them all.

**Proof: every restore, in any order, lands above every generation any device saw.** Let `g`
be any generation a device saw. By Invariant I, `g ≤ N_k + Δ` for the restore `k` that
started that database's lineage, or `g ≤ Δ` if it was never restored. Let `ε_j` be host `j`'s
clock error.

1. **Floor file present.** Restore `k` raised the floor to at least `N_k + Δ` before anything
   could serve `N_k`, and the floor never falls. So `C ≥ N_k + Δ ≥ g`, and `N = max(C, …) + 1
   > g`. This does not depend on which snapshot is restored, or in what order: A then an older
   B gives `N_B > C ≥ N_A + Δ`, which is above everything A's copy served. Never-restored
   lineages have `g ≤ Δ < W + S`. This needs the file to be the instance's own, with one file
   per instance. So an `initial` file must name the snapshot's instance, and a file naming
   another instance never counts. Every restore of the instance used the file, or, after the
   file was lost, a record or the clock (steps 2 to 6).
2. **Floor record or operator minimum.** If `C_rec` (or `n`) is the newest floor written, then
   it is at least `N_k + Δ ≥ g` for every earlier restore and raise, and case 1 applies. An
   `initial` floor is never taken as the newest: options 1 and 3 refuse it. Its only use is as
   `C_rec` in option 2, where step 5 applies.
3. **The clock term covers every anchored restore.** An anchored restore or raise `k` has
   `N_k ≤ W_k + S + R + 1`, so its lineage serves `g ≤ W_k + S + R + Δ + 1`. A later restore
   has `W ≥ W_k − ε_k − ε` (true time moves forward). So
   `W + 2S ≥ W_k + 2S − ε_k − ε > W_k + S + R + Δ + 1 ≥ g`
   whenever `ε_k + ε < S − R − Δ − 1 ≈ 11.7 h`. Every host within about 5.8 h is enough. The
   runbook requires `ε ≤ 1 h`, and the clock check enforces it on the restoring host, so an
   earlier host may be off by up to about 10.7 h. The same inequality puts `G_snap` and
   `C_rec` of an anchored lineage below `W + 2S`, so the fallback guard's check 3 passes, and
   so does the fallback's `N = W + 2S + 1`.
4. **Why a fallback's own result is never anchored.** To cover step 3's values, a fallback
   must land more than `S + R + Δ + 1 + ε_k + ε` ahead of its clock. If a guard loose enough
   to admit that also marked it anchored, the next fallback, which may follow at once, would
   have to clear that result, and the one after that a higher one, without bound. So a
   fallback is unanchored, its record says `anchored: no`, and a second clock fallback is
   refused until an anchored restore or raise follows. A later restore from the floor file
   passes the standard guard once `W ≥ W_f + S − R + Δ + 1`, about 12.3 hours after the
   fallback at `W_f`.
5. **Option 2.** `C_rec` covers everything up to the record (step 2). The clock term covers
   anchored restores after it (step 3). It is sound when every clock was within the bound
   and the record is anchored, and when no unanchored restore followed the record without
   its own record arriving. The last condition is the residual. The record's `written_at`
   and received-time check, and the runbook's newest-record rule, narrow it.
6. **Option 4.** Sound only when every restore in the lineage was anchored, which nobody can
   check without a record. Hence the risk acceptance. If it is wrong, the failure is a
   refusal, never acceptance, and the next paragraph repairs it.

**Fail-safe detection and repair.** If a floor is ever wrong, the failure is a refusal, never
silent acceptance. Devices refuse at §7.5 step 2 and change nothing stored. To make that
visible and recoverable without any device losing data:

- **The raise limit.** A raise to `n` needs `B < n ≤ L`, where
  `L = min(max(B + Δ, C, T) + A, MAX − H − Δ)`. `B` is the current
  `seen_heads_generation_base`, `C` the floor file's value where it is read, and `T` is
  `W + 2S` when the clock check passes, else 0. So a raise is a bounded advance from the
  current generation, floor and checked clock, never a jump to a value near `MAX`.
  `A = 64Δ` (about 18.6 hours of the clock term) covers every honest report this design can
  produce. A floor undershoots only when the restore that set it missed an earlier lineage
  (the residuals of the proof's steps 5 and 6). For a missed anchored restore or raise `k`,
  step 3 gives `g ≤ W_k + S + R + Δ + 1 < T`. For a missed clock fallback at `W_f`, with
  `ε_f + ε < 11.7 h` (about 40.2Δ), `g ≤ W_f + 2S + Δ + 1 ≤ T + Δ + 1 + ε_f + ε < T + 42Δ`.
  Both lie below `T + A`. Anything further, such as a missed restore that was itself
  accepted past the standard guard, is an investigation case (below).
- **The reserve.** A raise sets the floor to `n + Δ ≤ MAX − H`. Every account is then at
  most `n + Δ` as well. The raise leaves each one at `max(g, n)`, where `g ≤ B + Δ < n + Δ`,
  and later key changes stop at the new base plus `Δ`, which is `n + Δ`. So every later
  snapshot has `G_snap ≤ C`. From any floor `C ≤ MAX − H`,
  a restore from the floor file gives `N = C + 1` and a new floor `C + Δ + 1`, because
  `G_snap ≤ C` and the clock lies far below. That holds whether or not the restore accepts the
  standard guard, which it must once `C` is far ahead of the clock. To accept, it passes the
  printed floor `C` itself, which leaves `N = C + 1`. Each restore therefore uses exactly
  `Δ + 1`, and every
  one of the next `H / (Δ + 1) = 1,024` restores meets the bound `N + Δ ≤ MAX`:

  | | Value |
  |---|---|
  | `MAX` | 9,007,199,254,740,991 (2^53 − 1) |
  | `H = 1,024 × (Δ + 1)` | 1,073,742,848 |
  | `MAX − H`, the highest floor a raise may leave | 9,007,198,180,998,143 |
  | Highest raise `n = MAX − H − Δ` | 9,007,198,179,949,567 |
  | Floor after the 1,024th restore from `MAX − H` | exactly `MAX`; a 1,025th stops at the bound |

  Restores are never refused by the reserve, only by the bound: the reserve exists for them.
  It is far away in practice. On 18 Dec 2026, `W ≈ 1.7976 × 10^12`, so `L ≈ 1.7978 × 10^12`.
  Each raise moves the floor by at most `A + Δ = 68,157,440`, so about 132 million maximal
  raises, each an operator command, would be needed to reach `MAX − H`, and the clock term
  alone reaches it in about 285,000 years.
- K3 has devices send their floor `G` as the header `KyDrive-Seen-Generation-Floor` on every
  read. When `G` exceeds the served generation, KyIdentity counts
  `kyidentity_seen_heads_generation_behind_total` and raises the critical alert
  `seen_heads_generation_behind`, mailed at once. The alert carries the highest reported `G`
  with `G + 1 ≤ L_s`, the highest generation of any account `G_acc` (instance-wide, read from
  the database), and the exact command to run:
  `kyidentity seen-heads-raise-generation --to <n_s>`, where
  `n_s = min(max(G, G_acc) + 1, L_s)`. Because `G + 1 ≤ L_s`, `n_s` is at least `G + 1`, so
  the refusing devices open. `G_acc ≤ B + Δ`, so `n_s` lies above every account, and the
  raise leaves every account at `n_s`. The only exception is near the reserve, where `L_s` is
  capped. Even there, the raise keeps any account above `n_s` where it is (below). `L_s` is `L` as the server
  computes it: `B` from the database and `T` from its own clock check, without `C`, which may
  live on another host. The command's own `L` is at least `L_s` whenever its clock check
  passes, because the clock only moves forward and `C` only adds, so the suggested command is
  accepted. There is no per-account label. A device can lie about `G`, so it only ever
  informs an operator decision. A lie costs at most `A + Δ` of headroom per operator raise,
  and never the reserve.
- **A report beyond the bounded advance is an investigation case.** A report with
  `G + 1 > L_s` is counted, never suggested. It raises the critical alert
  `seen_heads_generation_investigate`, mailed at once, with no command. The alert says: "A
  device reported a generation floor of <G>, more than the bounded advance above this
  instance's current generation, floor and clock allow (<L_s>). No raise is suggested.
  Compare the report with the newest floor record and this instance's restore history before
  acting (docs/RESTORE.md, Seen-heads record)." That review is the operator's own. If it
  confirms an honest gap, the operator raises in steps, each `--to` at most that moment's
  `L` and each its own audited command. No single command moves the served generation by
  more than `A` above the current base, floor and checked clock.
- While the newest floor record says `anchored: no`, the Backup page and the System page show
  "Generation floor unanchored since <date>. Watch for `seen_heads_generation_behind`."
- `kyidentity seen-heads-raise-generation --to <n>` (CLI, run with the server's environment,
  audited `admin.seen_heads_generation_raised` as `kyidentity-cli`) sets
  `seen_heads_generation_base` to `n` and each account to `max(its generation, n)`, in one
  transaction. It never lowers an account. Rotations and resets can leave an account up to
  `Δ` above the base, so an `n` above the base may still be below some accounts. Those
  accounts keep their generation, and the rest rise to `n`. The audit records `n`, the
  previous base, and the number of accounts raised and kept. It runs the clock check, reads the floor file, raises it
  to `n + Δ` first, and mails a new floor record with `floor_source: raise`. The raise is
  anchored when its clock check passes and `n ≤ W + S + R + 1`. It refuses `n` at or below the
  current base, or above `L`, with "This is more than the bounded advance allows (at most
  <L>), or leaves less than the reserve for later restores. See alert
  `seen_heads_generation_investigate`." When its clock check fails, `T` is 0 and the message
  also names the failed check. Servers read the served generation from the database
  on each request, so it takes effect on every replica without a restart. The devices that
  refused open on their next read: a refusal at step 2 kept their pins and floors, so no
  re-check and no user action are needed. Recovery from a wrong floor is one alert and one
  command.

**What the restore alert carries.** When the server applies `restored.json`, it commits
`system.restored` with `generation`, `floor` (the new `C`), `floorSource` (`file`, `record`,
`operator`, `clock` or `clock_unrecorded`; `file` covers a matching `initial` file, and an
`initial` record is used only by option 2, so it shows as `clock`), `instance`, `anchored`,
`clockChecked` and, for option 4, `riskAccepted`. It raises the alert
`seen_heads_restore_floor` with the same values and the floor record block, mailed to
administrators. That mail is the off-host record that options 1 to 3 rely on.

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
{"restored_ms": 1766000000000, "snapshot_ms": 1765990000000, "record": "complete",
 "generation": 1766086400001}
```

`record` is `complete`, `empty` or `discarded`. The paths that write it:

- **Capsule restore:** `ApplyRestoredState`, in the same transaction as the rest of the
  restore.
- **Hosted whole-cell PITR** (A3): KyIdentity's restore-hold start. It writes the marker with
  `snapshot_ms` set to the recovery target time, and raises the generation to `N` computed
  exactly as in §7.2 from the floor file on the cell's backup volume. PITR restores the rows
  exactly as of T, so `record` is `complete`. The floor file exists from the cell's first
  start, or from release A's first start on an existing cell (§7.2, "Creating the floor
  file"; §10). The restore-hold never creates it: a PITR target may lie before a restore that
  only the lost file recorded. A present `initial` file that names the recovered database's
  `seen_heads_instance` finishes the hold anchored, with `N = W + S + 1`. If that database's
  own record shows a restore, the hold stays held with §7.2's "not this instance's current
  floor" message instead. If the file is missing, or is not this instance's (an `initial` file
  that does not match, which includes every target before migration N+1), the restore-hold
  does not finish. KyIdentity stays held until staff set
  `KYIDENTITY_SEEN_HEADS_GENERATION_FLOOR` to `record:<path>` (a mounted floor record, §7.2
  option 1) or `<n>` (option 3). Both refuse an `initial` floor. On a cell whose newest
  surviving record is the `initial` one, staff take the floor from the cell's restore history:
  the staff archive of floor-record mails and the platform audit. If that history shows a
  restore, restore-hold or raise, staff use its record. If it shows none, staff set `<n>` to
  at least `W + 2S`, read from a clock that is not the cell's: the value option 2 would
  compute. That `n` decides `N`, so it is accepted past the standard guard and is unanchored.
  The restore-hold is not interactive, so it offers no clock fallback of its own (options 2
  and 4): those need a reference time and, without a record, a typed confirmation. Staff keep
  the cell's floor-record mails, the initial one included.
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
   - `g < G`: **refuse.** No honest restore, rotation or reset lowers the generation (§7.2
     proves restores land above every served value), so this is a rollback that skipped
     KyIdentity's restore procedure, a lost restore floor, or tampering. The refusal changes
     nothing stored, and §7.2's raise command repairs an honest mistake without a re-check.
     This is a tripwire, not a guarantee: a dishonest server can serve any `g ≥ G`.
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
| 11 | Restore snapshot A, devices read and rotate on A's copy, then restore an **older** snapshot B | Any device that read A's copy | `N_B` is above every generation A's copy served (§7.2), so step 2 passes. The outcome is then that of cases 1 to 4 for B's snapshot time | As cases 1 to 4. **Never** a generation refusal | KyIdentity `TestRestoreGenerationNeverMovesBackward`; K7 `generation/restore-older-after-newer` |

Cases 6 to 8 are unreachable until the discard gate opens (§6.3). The gate opens only once
K1 to K4 and K7 have shipped in a KyDrive release that the operator attests is deployed.
Clients older than that release refuse in cases 6 to 8 (fail closed) until they update.

### 7.7 The runbook

`docs/RESTORE.md` gains "Seen-heads record":

- Restore a complete restore point with its stream. After losing the host, use only
  off-host copies: the capsule from KyRecovery with the digest KyRecovery recorded, the stream
  from S3, and the custodians' cards (§4.5, "Restore on a new host"). If the stream is lost,
  restore an older complete restore point. A discard is possible only once the gate in §6.3
  is open; the Backup page names the newest complete point.
- **Restore floor.** The first start creates `seen-heads-restore-floor` and mails its
  `initial` record. Keep the file with the host's persistent data, and copy it when moving to
  a new host. Keep every `seen_heads_restore_floor` mail as received, outside the host, the
  initial one included: the floor record in it is the required input when the file is lost.
  The initial record alone never restores anchored, because it cannot show that no restore
  followed it. With only that record, use `-generation-floor clock` (step 2 below). A
  never-restored instance restores anchored only from its kept floor file. A fresh install on
  a replacement host writes a floor file for its own new database; `restore` ignores it.
  Alert `seen_heads_floor_missing` means the file is gone on a restored instance:
  put back your copy, or keep the newest record ready for the next restore.
- **Clock check, on every host involved, before any restore or raise.** The proof in §7.2
  needs every clock within about 5.8 hours of true time, and the runbook requires 1 hour.
  1. **The restoring host:** `timedatectl` (or `chronyc tracking`) shows the clock
     synchronised, and its UTC time is within 1 hour of a clock that is not this host.
     `restore` checks the kernel's state itself and, for a clock fallback, asks for that
     reference time (§7.2, fallback guard).
  2. **Every replica, and every host that may later run a restore, a restore-hold or a raise:**
     the same check, before the servers start. A later anchored restore relies on these clocks.
  3. **The hosts that wrote earlier records:** for the record you use, its `written_at` is
     within 2 hours of the mail's received time. `restore` checks this for `-floor-record`,
     and treats a record that fails as `anchored: no`.
- **Floor file lost.** In this order (§7.2):
  1. `-floor-record <newest mail>`. This is the normal recovery. `restore` refuses it for the
     initial mail.
  2. Add `-generation-floor clock` only when restores after that record may not have mailed
     (always the case when the newest mail is the initial one), the record says
     `anchored: yes`, and the clock checks above pass. `restore` refuses it otherwise.
- **If the standard guard stops a restore** (a floor more than 36 hours ahead of the clock,
  usually after a raise or a clock fallback): check the clock, then pass exactly the floor
  the message prints, `-generation-floor <N − 1>`. That accepts the guard without changing
  `N`. Never pass the printed `N`: that adds one, and near the reserve `restore` refuses it.
  3. With no record at all, `-generation-floor clock -accept-generation-refusal-risk` and the
     typed confirmation. Do this only when users may be locked out of KyDrive until a raise,
     and watch for `seen_heads_generation_behind` afterwards.
- **If devices refuse** (alert `seen_heads_generation_behind`): run the command the alert
  names, `kyidentity seen-heads-raise-generation --to <n>`, with the server's environment.
  It never lowers an account's generation. No restart is needed. The refusing devices open on their next read, without a re-check.
  The command accepts at most the bounded advance `L` (§7.2), so it always leaves the reserve
  of 1,024 restores. The alert `seen_heads_generation_investigate` names no command: compare
  the reported value with the newest floor record and the restore history before doing
  anything (§7.2). If that confirms an honest gap, raise in steps, each within that moment's
  `L`.
- A discard, once allowed, costs every user one re-check per device with a record pin, plus a
  reduced-assurance prompt on devices with no local record of a workspace.
- After any restore, announce it to users (the KyDrive restore-notice channel), with the
  snapshot time. Users whose devices refuse re-check them from a device they trust. Nobody
  needs to reset the record key.
- Never restore a seen-heads stream from one capsule into another capsule's database.
  `restore` refuses it.
- Hosted PITR: the KyIdentity restore-hold writes the marker and raises the generation. No
  stream is involved.

KyDrive's §6.1 drill gains the KyIdentity cases: a restore with a complete stream (a device
pinned after T refuses and recovers by re-check), a restore of a newer snapshot followed by
an older one (case 11: no generation refusal), and, once the gate is open, a restore with
`-discard-seen-heads`.

## 8. Quotas and budgets

### 8.1 One byte measure

Every limit, counter, alert and rate in this section counts the same thing, the **retained
bytes** of §4.2's `stored_bytes`: for each non-compacted entry, `len(sealed) + len(receipt)`
as stored base64 text. The account quota, the floor, the org and instance budgets, the usage
counters and the byte rate all use it. The 512 MiB quota's sizing (two full logs at
KyDrive's launch caps, 468,163,536 bytes, §1) is on this measure. A receipt is a few KiB (a hybrid signature, about
4.5 KB as base64); on the smallest bucket it is about a sixth of the entry.

### 8.2 Per account

| Limit | Today | New |
|---|---|---|
| Retained bytes | 512 MiB (sealed text only) | **512 MiB** (`SeenHeadsMaxStoredBytes = 512 << 20`), §8.1 measure (sealed plus receipt) |
| Sealed entry | 2 MiB (base64) | Unchanged |
| Entries per log | 1,024 (the client rolls over at 512) | Unchanged |
| Live pins / device rows | 64 / 256 | Unchanged |

An administrator can **lower** one account's limit (`seen_head_accounts.limit_bytes`, NULL
for the default), but never raise it above 512 MiB.

Lowering is allowed at any time, including below the bytes the account already retains. It
limits growth only. An append that grows the account past its own limit is refused, by
§8.3's post-append rule. Nothing already stored is removed, and pins, unlinks, rotation,
reset and compacting rollovers still pass. The §6.2 structural check at backup, restore and
drill time compares each account with the top reserve tier's ceiling (512 MiB plus about
8.02 MiB), never with the lowered limit. So
a lowered limit never makes a stream `inconsistent`, fails a run or stops a restore.

**The cancellation reserve (KyIdentity #475).** An append that claims a reserve tier
(`evidence` or `hold`, signed by the record key) may go past the account's limit up to that
tier's ceiling: 512 MiB plus 4 MiB for `evidence`, and plus 4 MiB + 16 KiB more for `hold`,
about 8.02 MiB in all. The tier ceilings are fixed numbers counted from the 512 MiB maximum,
so a lowered account limit does not refuse a claim either. Call the span above 512 MiB `X`:
`SeenHeadsCancelReserve + SeenHeadsHoldReserve` = 4 MiB + 4 MiB + 16 KiB = 8,404,992 bytes.

**Only a claim's bytes above 512 MiB are exempt.** A claim's **exempt bytes** are the bytes of
its entry that lie above 512 MiB after the append and its compaction:
`min(s, max(0, a' − 512 MiB))` for an entry of `s` bytes that leaves the account at `a'`.
Only those bypass the org budget, the instance budget and the byte rate, and only the tier
ceilings bound them. The claim's other bytes, at or below 512 MiB, are charged and refused
exactly like an ordinary append's (§8.3, §8.7). So a claim from an account below 512 MiB is an
ordinary append for every aggregate limit. Only an account that already holds 512 MiB, which
it reached through budgeted growth, can claim past a full budget, and its `X` was set aside
when it reached 512 MiB (§8.3, "Committed bytes"). A claim still needs an exact `If-Match`, and the entry size and log
length limits still apply. On §8.1's measure the hold tier's 8 KiB margin per entry covers
that entry's receipt. KyDrive's sizing of the evidence tier (nine entries at its largest
buckets) must be checked again on §8.1's measure before release A.

**Sizing rule.** 512 MiB is the launch quota for KyDrive's launch caps (256 vaults per
account, 4,096 evidence items per vault, 5,632 per account), where two full logs take
468,163,536 bytes, 87% of it (§1). It is not sized for any larger cap set. A rise in any
KyDrive cap needs, before KyDrive ships it: a new joint calculation of the two-full-log worst
case, agreed by KyDrive and KyIdentity; and an approved change to KyIdentity's quota, its
budgets (§8.3, Q2) and the scratch space and backup window that carry them (§5.1, Q8).
`docs/SEEN-HEADS.md` records the caps the quota was sized for, beside the constant.

### 8.3 Instance and org levels

Let `B` be the instance budget and `R` the reserve (default 10% of `B`). Let `F` be the
floor, 128 MiB: two full logs at the 256-vault bucket are about 94 MB (§1).

**Committed bytes.** Every level below compares **committed bytes**, not retained bytes. An
account's committed bytes are its retained bytes `a` while `a < 512 MiB`, and `512 MiB + X`
once `a ≥ 512 MiB` (§8.2), so they are never less than what it retains. An org's and the
instance's committed bytes, `K`, are the sums over their accounts. Put another way, `K` is the
ordinary bytes (each account's retained bytes up to 512 MiB) plus the **protected reserve**
`P = N × X`, where `N` is the number of accounts at or above 512 MiB. Only those accounts can
hold exempt bytes, and each holds at most `X` of them. So every exempt byte is inside `P`, and
`P` is inside `K`. The System page shows retained bytes, `K` and `P` side by side.

| Level | When | Effect |
|---|---|---|
| Warning | Instance `K` ≥ 70% of `B` | Alert `seen_heads_budget`, warning, mailed |
| Critical | ≥ 85% of `B` | The same alert, critical, mailed at once |
| Soft limit | An append would take `K` above `B` | Growth refused for an account whose retained bytes after the append exceed `F` |
| Reserve | Between `B` and `B + R` | Only accounts at or below `F` grow. This is the headroom kept for small accounts |
| Hard limit | An append would take `K` above `B + R` | Growth refused for every account, **except recovery writes**. A claim by an account already at 512 MiB adds nothing to `K`, so it is never refused here |
| Org (multi-tenant) | An append would take the org's `K` above its cap `C`, or `C` + 10% | As soft limit and hard limit, scoped to the org |

**Every check is post-append.** The append transaction computes the account's retained bytes,
and the account's, the org's and the instance's committed bytes, **after** the append and the
compaction it causes, from the counters plus the exact delta, under the writer lock. The append is refused, and rolled back
whole, when that result passes a level and the append is growth. Nothing is checked against
the pre-append total.

- **Growth** means the account's retained bytes after the append and its compaction exceed
  those before it, for the account limit and the tier ceilings. For the org and instance
  levels, it means the account's committed bytes do. Pins, unlinks, rotation, reset and a
  compacting rollover are never refused for budget.
- **Cancellation-reserve claims are charged below 512 MiB and exempt above it.** A claim
  (`evidence` or `hold`, §8.2, KyIdentity #475) raises the account's committed bytes by its
  bytes at or below 512 MiB, exactly as an ordinary append does, and is refused at the same
  levels with the same `scope`. A claim that takes the account to 512 MiB or past it also
  commits the account's `X`, so it must fit `512 MiB + X` within the level, as an ordinary
  append that reaches 512 MiB must. Once the account is at or above 512 MiB, its committed
  bytes stay at `512 MiB + X`. Its claims, up to the top tier's ceiling, then add nothing to
  `K` and pass every level, the org cap and its 10% included. That is the protected reserve:
  those bytes were committed when the account reached 512 MiB, so they never take capacity
  that another account's ordinary appends rely on. `R` stays headroom for small accounts, not
  for claims. Above 512 MiB, a claim's only refusal for size is `409 seen_heads_full` with
  `scope: account`, at its tier's ceiling.
- **A budget is never set below committed bytes.** `seen-heads-budget --set`, the System page,
  the reserve percentage and a staff org cap refuse a value that puts the hard limit (`B + R`,
  or the org cap plus 10%) below that level's current `K`, with "This budget is below the
  bytes already committed (<K>), which include the cancellation reserve of <N> full
  accounts." Raising is never refused. So `K ≤ B + R` holds once it has held (§10), and the
  bytes stored, which are at most `K`, stay within the hard limit except for recovery
  writes.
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
| Instance budget `B` | Operator | `KYIDENTITY_SEEN_HEADS_BUDGET` is the default. The setting `seen_heads_budget` overrides it live on every replica, from the System page or `kyidentity seen-heads-budget --set <bytes>`; `permAdmin` with step-up, audited `admin.seen_heads_budget_changed`. Never below committed bytes (§8.3) |
| Reserve `R` | Operator | `seen_heads_budget_reserve`, percent of `B`, 0 to 50. Never so low that `B + R` falls below committed bytes |
| Org cap `C` | Staff (multi-tenant) | Per org, in absolute bytes, audited `staff.seen_heads_org_budget_changed`. New orgs take `KYIDENTITY_SEEN_HEADS_ORG_BUDGET_DEFAULT` (Q3). Never so low that `C` + 10% falls below the org's committed bytes |
| Account limit | Administrator of the account's org | Lower only (§8.2), step-up, audited |
| Account byte rate | Administrator | Raise or lower one account's rate, with a reason and an expiry (§8.7, "Per-account raise"), step-up, audited |
| Byte-rate mode | Operator | `observe` (default) or `enforce`, stored setting `seen_heads_byte_rate_mode`, `permAdmin` with step-up, audited `admin.seen_heads_byte_rate_mode_changed`. Enforcement needs §8.7's criteria to be met and recorded first |

**When the instance is full**, the way out does not depend on any device: the operator raises
`B` (no restart), or a large account's owner unlinks old devices or resets the record
(step-up), or an administrator disables an abusive account. Raising `B` is checked against
free scratch space (§5.1) and warns when the next backup would not fit.

### 8.5 Counting and telemetry

- `seen_heads_usage(org_id PRIMARY KEY, bytes, committed_bytes, full_accounts)`: one row per
  org, holding retained bytes, committed bytes (§8.3) and the number of accounts at or above
  512 MiB. The append, compaction, reset, discard and account deletion transactions change it
  by their exact delta. The instance totals are sums over a table with one row per org.
- Writes are already serialised by the store's writer lock (or SQLite's single writer), so
  the counter adds no new contention.
- Housekeeping recomputes the rows from `seen_head_logs.stored_bytes` once a day, corrects
  any drift, and logs only that a correction happened.
- `seen_heads_daily(user_id, day, bytes, appends, peak_hour_bytes, would_refuse_appends,
  would_refuse_bytes, refused_appends)` keeps per-account committed bytes, append counts, the
  busiest clock hour's bytes, and what the byte rate would have refused (observe mode) or did
  refuse (enforce mode). It keeps 35 days, for the byte-rate measurement (§8.7). Only
  aggregates leave the database, except the per-account rate status that administrators
  read (§8.7).
- Metrics, with no per-account labels:
  - gauges `kyidentity_seen_heads_bytes`, `kyidentity_seen_heads_committed_bytes`,
    `kyidentity_seen_heads_protected_reserve_bytes`, `kyidentity_seen_heads_budget_bytes`,
    `kyidentity_backup_restore_point_timestamp`;
  - counter `kyidentity_seen_heads_appends_total{outcome}`, with `outcome` one of
    `committed`, `precondition`, `full_account`, `full_org`, `full_instance`,
    `rate_bytes`, `rate_bytes_observed` (committed, but enforce mode would have refused it),
    `rate_requests`, `invalid`, `key_refused`, `generation_limit`;
  - histogram `kyidentity_seen_heads_append_bytes` of committed appends, with buckets at
    the entry sizes of §1 (the **publish-size distribution**);
  - gauges `kyidentity_seen_heads_account_daily_bytes{quantile}`,
    `kyidentity_seen_heads_account_daily_appends{quantile}` and
    `kyidentity_seen_heads_account_peak_hour_bytes{quantile}`, for p50, p95, p99 and max over
    accounts that appended that day, computed by housekeeping (the **publish-frequency
    distribution**);
  - gauges `kyidentity_seen_heads_rate_would_refuse_accounts` and
    `kyidentity_seen_heads_rate_overrides` (accounts with a raised rate);
  - for capacity (Q8): `kyidentity_backup_seen_heads_stream_bytes`,
    `kyidentity_backup_seen_heads_stream_seconds` (cut, upload and read-back) and
    `kyidentity_seen_heads_weekly_growth_bytes`.
- **Staff cost reporting** (multi-tenant, Q3): the staff org view and the staff usage export
  show, per org, retained seen-heads bytes, bytes committed in the last 30 days (churn), and
  backup bytes attributable to the org. The last is retained bytes times the stream copies
  currently kept: `KEEP` local streams, plus the protected point, plus S3 versions within
  their lifecycle. They sit beside the storage pool figures, labelled "Seen-heads (not in
  pool)". The instance total is on the System page. Contents are never shown.

### 8.6 What a refused append means for KyDrive

The refusal stays `409 seen_heads_full`, with a new field `scope`: `account`, `org` or
`instance`. Nothing else in the body says how full anything is. A cancellation-reserve claim
by an account below 512 MiB is refused like an ordinary append, with any `scope` or the
byte-rate `429`. A claim by an account already at or above 512 MiB gets only
`scope: account`, at its tier's ceiling (§8.3).

- **The vault is held, not corrupted.** The append transaction rolls back whole. The chain,
  head, pins and counters are as they were. The device's write intent stays stored (KyDrive
  §4.4, reconciliation), the vault stays closed under "Can't record this workspace for your
  other devices", and nothing is lost: once space returns, the next open publishes the held
  head.
- **KyDrive's message** names the cause, since retrying will not help. For `account`: "This
  account's device record is full. Remove devices you no longer use, or ask your
  administrator." For `org` and `instance`: "Your organisation's device records are full.
  Tell your administrator." (K6.) The byte rate is different: retrying does help, and its
  messaging is in §8.7.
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

At 2 appends a second of 2 MiB each, one account can write 4 MiB/s: 512 MiB in about two
minutes, then churn (roll logs, compact, write again), costing database writes, WAL and
backup volume indefinitely.

**New limit, placeholders until measured:**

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

These are arithmetic, not measurements. No real publish-size or publish-frequency
distribution exists yet, because the web client that writes records (KyDrive #315) is not
merged. So the rate ships in **observe-only** mode.

**Modes.** `seen_heads_byte_rate_mode` is `observe` (the default in every build) or `enforce`
(§8.4).

- **`observe`:** the buckets are computed and spent exactly as in `enforce`, in the same
  statement, with the same shared rows. An append the bucket would refuse is **committed**
  anyway. It counts `kyidentity_seen_heads_appends_total{outcome="rate_bytes_observed"}`, adds
  to `seen_heads_daily.would_refuse_*`, and logs one line per account per day,
  `seen_heads_byte_rate_would_refuse`. That line carries the opaque user ID, the bytes and the
  bucket, and is allowed by `docs/SEEN-HEADS.md`'s logging list, which this design extends. No
  client sees any difference.
- **`enforce`:** as below, "What is charged" and "When the rate is hit".

**Enforcement gate.** The operator may switch to `enforce` only after every one of these is
met. The owner approves the switch, and the figures, dated, go in `docs/SEEN-HEADS.md`, "Byte
rate", before the setting changes:

1. **At least 30 consecutive days** of observe-mode telemetry on hosted, and the two-week
   staging run of KyDrive's §6.1 drill profiles.
2. **At least 100 accounts** that appended during those 30 days, so p99 means something. With
   fewer, enforcement waits.
3. **The refill** is at least **4×** the measured p99 of per-account daily bytes, and at least
   the measured **maximum** daily bytes of any account the operator has not classified as
   abusive.
4. **The burst** is at least **2×** the measured p99 of per-account peak-hour bytes, and at
   least 4 MiB (two of the largest entries).
5. **Would-refuse rate:** replaying the 30 days against the chosen values gives would-refuse
   appends of at most **0.01%** of committed appends, and would-refuse accounts of at most
   **0.1%** of accounts that appended, on every day. Housekeeping computes the replay from
   `seen_heads_daily` and shows it on the System page beside the mode switch.
6. Nothing above **256 MiB a day** per account without the owner, as before. The org rate is
   set from the org-level figures in the same way.

Until all six hold, the mode stays `observe`, and the placeholders above are only what
observe mode measures against. Revisit at 90 days, and whenever the p99 moves by more than 2×.

**What is charged.** The bucket is spent by the committed append's retained bytes (§8.1), in
the append transaction's statement (the `store.Rates` pattern of `RateLimitWithWrite`), so:

- before the transaction, the bucket is only peeked. In `enforce`, an entry it cannot admit
  is answered `429` with no write (below);
- a refused append (`400`, `403`, `409`, `412`, `428`, `429`) spends no bytes. It still spends
  the request buckets above, which bound retries;
- a retry after a lost response re-reads first (KyDrive §4.4). If the first attempt
  committed, nothing new is written or charged. If the retry appends a new entry, that entry
  is charged;
- with replicas the bucket is a `rate_limits` row, shared, as every per-account limit is;
- **a cancellation-reserve claim (§8.2, KyIdentity #475) is charged and checked only for its
  bytes at or below 512 MiB.** Its exempt bytes, those above 512 MiB, neither wait for nor
  spend the byte buckets, in either mode, at the account or the org bucket. A claim's cost is
  its retained bytes minus its exempt bytes. So a claim by an account below 512 MiB is
  charged, refused (`enforce`) and counted as would-refuse (`observe`) exactly like an
  ordinary append. A claim wholly above 512 MiB costs nothing, is never a would-refuse append
  and is never answered with the byte-rate `429`. Every claim counts in `seen_heads_daily`
  bytes and appends and in the metrics as a committed append. The request buckets above still
  apply, because they bound retries, and KyDrive retries after
  their `Retry-After`.

**When the rate is hit (`enforce`).** The answer is:

```
429 Too Many Requests
Retry-After: <seconds>
{"error":"rate_limit_exceeded","scope":"account_bytes" | "org_bytes",
 "retry_at":"<RFC 3339 UTC>","retry_after_seconds":<n>}
```

- `retry_at` is the earliest moment the bucket admits **this** entry's bytes, computed from the
  GCRA row (`tat` minus the burst, plus this entry's cost). `Retry-After` is the same moment,
  rounded up to whole seconds. Both are exact for this entry. A smaller entry might be
  admitted sooner, but the client does not guess.
- **KyDrive retries by itself (K6).** It keeps its write intent (KyDrive §4.4), waits until
  `retry_at` plus up to 10% jitter, re-reads, and publishes again. It never retries sooner than
  `Retry-After`, and makes at most one attempt per `Retry-After` period. It does not ask the
  user to act.
- **The vault is held, not broken.** The append rolled back whole. The chain, head, pins and
  counters are unchanged, and the device's local copy and write intent are intact. KyDrive
  shows: "Your changes to this workspace are saved on this device. KyDrive is pausing before it
  records them for your other devices, because this account has recorded a lot of changes
  today. It will try again automatically at <local time> (in about <duration>). Nothing is
  lost, and you don't need to do anything." For `org_bytes`, the reason reads "because your
  organisation has recorded a lot of changes today". It never says "full", "error" or
  "failed". "Remove devices" is the full-record message, not this one.
- While held, the workspace behaves as KyDrive §4.4 holds any unpublished head. Other devices
  keep the last published head until the retry succeeds.

**Per-account rate status (operators).** `GET /api/admin/users/{id}/seen-heads` (`permRead`,
scoped to the administrator's org, and staff for any org) returns, per account: the mode;
the effective refill and burst, and whether they are the default or a raise; bytes available
now and the time until the bucket is full; committed bytes and appends for each of the last 7
days, with that day's peak hour; would-refuse (observe) or refused (enforce) appends and bytes
per day; and any active raise, with who set it, why, and when it expires. The admin user page
shows the same as "Device record: rate". It never shows contents. Reading it writes
`staff.read` in multi-tenant mode, as other staff reads do.

**Per-account raise (transparent).** `PUT /api/admin/users/{id}/seen-heads/rate`
(`permAdmin`, step-up) takes `{refill_bytes_per_day, burst_bytes, reason, expires_at}`:

- `reason` is a fixed code (`large_account`, `migration`, `incident`, `other`) plus an
  optional ticket reference. No free text, as for discard;
- `expires_at` is required and at most 90 days out. At expiry the account returns to the
  default, and housekeeping writes `system.seen_heads_rate_expired`. Renewing is a new,
  audited raise;
- raises above 256 MiB a day need a staff administrator (multi-tenant) or the operator
  (single-tenant), and are listed separately;
- the change commits with `admin.seen_heads_rate_changed`, carrying the old and new values,
  reason, ticket, expiry and actor. A new alert rule, `seen_heads_rate_raised`, mails it to
  administrators, and to staff administrators for a raise above 256 MiB;
- every active raise appears on the instance-wide "Seen-heads rate overrides" list (System
  page, and the staff org view per org) with its actor, reason and expiry, and in the
  `kyidentity_seen_heads_rate_overrides` gauge. A raise is never silent and never permanent.

**Who can abuse it, and the bound:**

- **A stolen KyDrive token alone** cannot append (`docs/SEEN-HEADS.md`): it adds no bytes.
- **The owner, or a compromised client holding the vault key,** can append valid-looking
  garbage, because KyIdentity cannot read entries. The bounds are the account limit, the
  byte rate, and the org and instance levels. The worst it does to others is push the
  instance past the soft limit, where only accounts above the floor are held, and the reserve
  keeps small accounts writing. Abusive accounts are found by the admin view's per-account
  bytes. Remedies: disable the account, lower its limit or rate, or reset its record.
  **While the rate is in `observe` mode it bounds nothing.** The bounds are then the 512 MiB
  account limit and the org and instance levels. An account whose would-refuse bytes in one
  day exceed 4× its refill raises the warning alert `seen_heads_rate_observed` (keyed by the
  opaque account ID), so heavy churn is visible before enforcement exists.
- **Many accounts in one org** acting together are stopped by the org cap (and, once
  enforced, the org byte rate) before the instance is affected. Across orgs, the hard limit
  is the last bound and the 70% and 85% alerts are the warning.
- **Pins** cannot add bytes. They can hold old logs alive, but only within the account's
  limit.
- **Cancellation-reserve claims** pass the budgets and the byte rate only for their bytes
  above 512 MiB (§8.2, §8.3). Below 512 MiB a claim is an ordinary append, so a device holding
  the record key gains nothing by claiming there. Above it, an account can add at most `X`
  (about 8.02 MiB), and those bytes were committed in the org's and the instance's `K` when
  the account reached 512 MiB, so they never take capacity from another account's ordinary
  appends. KyIdentity cannot read what a claim holds, so it cannot tell a real cancellation
  from other content, and capacity does not depend on the client. The ceilings bound peak
  retained bytes, not spending over time: churn within the band above 512 MiB is not charged
  to the byte rate, and it costs database writes and backup volume only for accounts that
  already hold 512 MiB. KyDrive's floor rules (kydrive-server #315) refuse any later entry
  that drops earlier evidence or clears or moves a hold, so devices that follow the protocol
  fail closed.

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
   - create `seen_heads_usage`, `seen_heads_streams`, `seen_heads_daily` and
     `seen_heads_rate_overrides(user_id, refill, burst, reason, ticket, expires_at, set_by,
     set_at)`;
   - add `seen_head_accounts.limit_bytes` (NULL);
   - set `seen_heads_generation_base` to 0 when it is absent. Existing generations are left
     alone: they are already at most `Δ` on a database never restored, and revision 2's
     formula was never shipped;
   - set `seen_heads_instance` to a random 128-bit identifier when it is absent. No restore
     path changes it, so every later snapshot carries it. Floor files and floor records name
     it (§7.2);
   - recompute `seen_head_logs.stored_bytes` for every non-compacted log as the §8.1 measure
     (sealed plus receipt text lengths), and backfill `seen_heads_usage` from it, grouped by
     the user's org, with committed bytes and full accounts (§8.3). Volumes are small today
     (item 7), so `K` starts far below `B`. If an instance's `K` exceeds `B + R` at upgrade,
     the start raises the critical `seen_heads_budget` alert naming the shortfall, and all
     growth that adds to `K`, including any account's growth to 512 MiB, is refused until the
     operator raises `B`;
   - add `org_budget` to the org's settings (multi-tenant).

   `TestShippedMigrationsUnchanged` gets the two new lines after it merges.
2. **The restore floor file.** Release A's first ordinary start creates it on every existing
   instance whose database records no restore (§7.2, "Creating the floor file"). That is
   every instance today: item 1 writes the base as 0, and no restore path of this design has
   run yet. The floor is `max(Δ, highest stored key_generation)`, which is `Δ` by item 1, with
   `floor_source: initial` and the database's `seen_heads_instance`, and the start mails the
   `initial` record. On hosted cells the file
   goes on the cell's backup volume at that first start. A backup run creates it as well if
   the start could not, for example because the backup directory was not yet mounted. The
   release notes tell administrators to keep the initial mail outside the host. Until it is
   delivered, the Backup page says so.
3. **Constants:** `SeenHeadsMaxStoredBytes` stays 512 MiB, now on the §8.1 measure.
4. **The first backup after upgrade** writes a stream. Capsules sealed before it hold their
   entries inside the snapshot, and still restore as before: step 3 of §6.1 sees no
   reference. A pre-stream capsule counts as a complete restore point when KyRecovery holds
   it (§5.3). Its database has no `seen_heads_generation_base`, no marker and no
   `seen_heads_instance`. §7.2's rule for such a snapshot applies ("A snapshot with no record
   is unknown"). It never counts as never restored, and its absent base counts as 0 in
   `G_snap`. It restores from a raised floor file (case 1) or through options 1 to 4. An
   `initial` file counts as absent for it, because the file cannot be matched. On an instance
   never restored since the upgrade, restoring such a capsule therefore takes the initial
   record and `-generation-floor clock` (option 2), and is unanchored. When the server
   applies the restore, migration N+1 writes the missing base and instance, and the marker
   then sets the base to `N` in the same start.
5. **Older binaries** must not restore a new capsule. They would start on a record whose
   logs have no entries. The new schema version already stops that: a database whose
   highest version is newer than the binary knows refuses to start. `docs/RESTORE.md` says
   "Use this release or newer", as it does for database parts.
6. **Hosted:** no data moves, because the rows stay in PostgreSQL. The stream starts with the
   first hosted capsule after deployment, as Q1's bridge, and stops when the keys-only hosted
   capsule ships.
7. **Existing data volume is small.** The web client that writes records (KyDrive #315) is
   not merged, so live records today come from tests and staging. The rollout needs no
   backfill job and no maintenance window.
8. **Order of rollout.** Each step starts only when the one before it is done:
   1. **ky-primitives** release (§9).
   2. **KyIdentity release A:** the stream with off-host restore points and S3 read-back,
      restore and the drill, the restore floor and the generation cap, budgets, the byte rate
      in `observe` mode, S1, the marker, and the `KyDrive-Seen-Generation-Floor` header. The
      discard gate is **closed** (`SeenHeadsDiscardMinKyDrive = ""`), so `-discard-seen-heads`
      refuses in every install. The quota stays 512 MiB; only its measure changes (§8.1).
      Any later rise follows §8.2's sizing rule and ships with the stream, never before it.
   3. **Operators** configure an off-host S3 stream destination wherever KyRecovery is paired
      (§4.4). **Hosted:** release A reaches production cells only once §4.6's hosted gate
      is met: A6 and A7 recorded, and the whole-cell PITR drill and capsule-retention drill
      passed on staging. Each cell then reports `unverified` until its own confirmation
      record is written (§5.3).
   4. **KyDrive** ships K1 to K8. K7's conformance scenarios and `TestSuiteCatchesMissingChecks`
      pass in CI for `pkg/vaultclient` and the web client, in one tagged KyDrive release.
   5. **KyDrive deployed:** hosted cells run that release, and self-hosted release notes name
      it.
   6. **KyIdentity release B:** sets `SeenHeadsDiscardMinKyDrive` to that KyDrive release,
      with the evidence `TestDiscardGateHasEvidence` requires. This opens the gate in code.
   7. **Operators** set `KYIDENTITY_SEEN_HEADS_DISCARD_KYDRIVE` only after checking that
      their KyDrive deployment is at or above it (§6.3).
   8. **Runbook:** the discard section of `docs/RESTORE.md` is published with release B. Until
      then, the runbook says discard is unavailable.
   9. **Byte-rate enforcement,** independently, once §8.7's six criteria are met and recorded.

## 11. Changes needed outside KyIdentity

**KyDrive follow-up work items.** Each names where it lands; `pkg/vaultclient` changes need
the matching web (#315) and `vaulttest` changes.

| # | Item | Where |
|---|---|---|
| K1 | Start log *i* > 0: generalise `StartSeen` (`seen.go:874`) to take the log index, written with `NoContinuity` true under the device's current key, for §7.5 step 6. Needed for discard and for the owner's reset | `pkg/vaultclient`, web |
| K2 | Read S1's `410`/`404` bodies (`head`, `record_key`, `restore`) and route them as §7.5 step 3: pinned refuses; unpinned with `new_log_required` and a matching fingerprint starts the next log; anything else refuses | transport, web, `vaulttest.Transport` |
| K3 | The generation floor `G`: store it per account; refuse when the served generation is below it; sign every write with this open's served generation; never let a jump change anything else. Send `G` as `KyDrive-Seen-Generation-Floor` on every read (§7.2, detection only). A refusal for `g < G` keeps everything, so the next read after an operator raise opens without a re-check | web, `vaulttest.Reference` |
| K4 | Re-check keeps `G` along with floors and cancelled lists, and drops only the record pin | web, `vaulttest` |
| K5 | Show `restore` in the refusal (advisory text only), and "discarded" when the marker says so | web |
| K6 | Map `409 seen_heads_full` by `scope` to the messages in §8.6. For the byte-rate `429`, keep the write intent, retry by itself at `retry_at` (plus jitter, never before `Retry-After`), and show §8.7's "held, not broken" text with the retry time | web, `vaulttest` (a scenario asserting no retry before `Retry-After` and no state change) |
| K7 | Conformance scenarios for §7.6 cases 1 to 4 and 6 to 11, each in its `launch/` copy, with `TestSuiteCatchesMissingChecks` failing a named scenario when a check is dropped. Passing K7 for K1 to K4 in a tagged release is what the discard gate's compiled minimum cites (§6.3) | `pkg/vaultclient/vaulttest` |
| K8 | The §7.7 cases in the §6.1 staging drill | KyDrive runbook |

**Elsewhere.**

| Where | Change |
|---|---|
| ky-primitives | §9, items 1 to 4 |
| ky-kubernetes `HOSTED-BACKUPS.md` §6 | KyIdentity's restore-hold writes the seen-heads restore marker and raises the generation from the restore floor (§7.2, §7.4, A3). The floor file sits on the cell's backup volume, which a PITR does not roll back. Staff set `KYIDENTITY_SEEN_HEADS_GENERATION_FLOOR` (`record:<path>` or `<n>`, §7.4) only when the file is lost |
| ky-kubernetes `HOSTED-BACKUPS.md` §1 | Record A6: pgBackRest's repository is off the cell, and its staleness alert exists, because §5.3's `pitr` mode relies on it. Run the whole-cell PITR drill of §4.6 per cell. Both gate hosted rollout |
| KyRecovery | Record A7: deposit retention by age, at least twice the restore-point window. It gates hosted rollout. Deposit groups are Q6's later option (§4.4) |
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
- `TestSeenHeadsReserveSurvivesBackupAndRestore`: an account past 512 MiB through valid
  `evidence` and `hold` claims, up to the top tier ceiling, is backed up, drilled and restored
  with its stream `complete`; one byte past the top ceiling makes the stream `inconsistent`
  (mutation: compare with 512 MiB again, and the reserve account fails).
- `TestSeenHeadsQuota512MiB`: an append that reaches exactly 512 MiB (536,870,912 bytes on
  the §8.1 measure) passes, one byte more is refused; two full logs of 455,412-byte entries
  (468,163,536 bytes, KyDrive's launch-cap worst case) fit, a rollover that compacts below the quota passes, and a lowered account limit
  refuses growth past it. Lowering an account's limit below the bytes it already retains is
  allowed. That account's growth is refused, while its pins, unlinks and compacting
  rollovers pass. §6.2 still passes at backup, restore and drill time: the stream stays
  `complete`, the run does not fail under the `fail` policy, the drill passes, and a restore
  of that snapshot completes.
- `TestSeenHeadsBudgetLevels`: warning and critical alerts; checks are post-append (an
  append whose own compaction keeps the total under a level passes); the soft limit refuses
  only accounts above the floor; the reserve admits accounts at or below the floor; the hard
  limit refuses all growth; a recovery write passes at every level; pins, unlinks, reset and
  compacting rollovers pass at every level; `scope` is right.
- `TestSeenHeadsClaimsAboveTheQuotaPassEveryBudget` (multi-tenant, with a single-tenant variant
  without the org level): an account at exactly 512 MiB, its `X` already committed. With the
  account at its limit, and the org cap and its 10%, the instance hard limit and both
  byte-rate buckets in `enforce` mode all at their refusal thresholds, an
  ordinary append is refused at each level in turn (`409` with each `scope`, and the
  byte-rate `429`). A full-record cancellation's reserve append, an `evidence` claim and then
  a `hold` claim, still commits, and a second device's read of the shared record then
  returns it at the head. Neither claim spends the byte buckets or counts as would-refuse,
  and both count in `seen_heads_daily`. At each tier's ceiling a further claim is `409` with
  `scope: account`, and nothing commits. The same holds in `observe` mode, where the ordinary
  append is a would-refuse append and the claims are not.
- `TestSeenHeadsClaimsBelowTheQuotaAreOrdinary` (multi-tenant, with a single-tenant variant
  without the org level): an account at 400 MiB, with the instance's `K` at the hard limit
  `B + R`. An `evidence` claim is `409 seen_heads_full` with `scope: instance`, and nothing
  commits. With the org's `K` at its cap plus 10% instead, it is `scope: org`. In `enforce`
  mode with the account's byte bucket empty, it is the byte-rate `429`. In `observe` it
  commits, spends the bucket and counts as would-refuse, as an ordinary append does. An
  account at 511 MiB whose claim would cross 512 MiB is refused while `K` has less room than
  `1 MiB + X`, and commits when it has exactly that room. It then spends the byte bucket for
  1 MiB only. An account already at 512 MiB, with `K` at the hard limit and the org at its
  cap, claims up to the top tier ceiling and commits. After every step, the instance's
  retained bytes are at most `K`, `K ≤ B + R`, and the sum over accounts of bytes above
  512 MiB is at most `N × X`. Setting `B`, `R` or the org cap so that the hard limit falls
  below `K` is refused with the "already committed" message, and raising them is not.
  Mutation: treating a whole claim as exempt, as revision 8 did, lets the 400 MiB account's
  claim commit past the hard limit, and the test fails.
- `TestSeenHeadsBudgetOverride`: raising `B` takes effect on every replica without a
  restart, needs step-up and is audited.
- `TestSeenHeadsOrgBudget` (multi-tenant): one org at its cap does not affect another; new
  orgs take the default. `TestSingleTenantHasNoSeenHeadsOrgBudget`.
- `TestSeenHeadsByteRate`: in both modes a committed append spends its retained bytes, a
  refused append (`400`, `403`, `409`, `412`) spends none, and replicas share the bucket. In
  `observe`, an append past the bucket commits, counts `rate_bytes_observed`, adds to
  `would_refuse_*` and logs once per account per day. In `enforce`, it is a `429` with no write,
  and `retry_at` and `Retry-After` are the exact moment the bucket admits that entry: an append
  at `retry_at` passes and one a second earlier does not.
- `TestSeenHeadsByteRateModeGate`: the mode defaults to `observe`; changing it needs step-up
  and is audited; the System page's replay figures match a planted 30-day `seen_heads_daily`.
- `TestSeenHeadsRateStatusAndRaise`: the status route returns the effective rate, bytes
  available, time to full, seven days of history and the active raise; a raise needs a reason
  code and an expiry at most 90 days out, is audited and alerted, and appears on the overrides
  list; at expiry the default returns and `system.seen_heads_rate_expired` is written; a raise
  above 256 MiB a day needs staff (multi-tenant).
- `TestSeenHeadsUsageCounterExact`: the counter after appends, compaction, idle unlink, reset,
  discard and account deletion equals the recomputed sum; housekeeping repairs a planted drift.
- `TestSeenHeadsGapBodyCarriesHead` (S1): `410` and `404` carry `head`, `record_key` and
  `restore`, and no entries.
- `TestRestoreRaisesSeenHeadsGeneration`: a pin, unlink and rotate signed before the restore
  are refused after it; a fresh one at the new generation passes; a record created after the
  restore starts at `seen_heads_generation_base`.
- `TestRestoreGenerationNeverMovesBackward` (§7.6 case 11). Take snapshot B, restore once,
  then take snapshot A. Restore A. On A's copy, simulated devices read and rotate, and each
  records its floor `G`. Then restore the **older** B. Every device's `G` is strictly below
  B's new generation, every device's next open passes §7.5 step 2 (no generation refusal), and
  the floor file reads at least `N_B + Δ`. Run three ways: with the floor file;
  with it deleted and `-floor-record <the newest mail>`; and with it deleted,
  `-floor-record <the newest mail> -generation-floor clock`, the host that restored A running
  5 hours ahead of true time, and the restoring host on true time with a matching
  `-reference-utc`.
- `TestRestoreGenerationOrderProperty`: random sequences of up to 20 restores of randomly
  chosen earlier snapshots, with random rotations, resets and new records between them, over
  one floor file. After each restore, the new generation is above every generation any
  earlier copy served. Also with the file deleted at a random point and the clock fallback
  given the newest record, whenever `restore` admits it; and checking that it refuses the
  fallback exactly when the newest record is unanchored.
- `TestRestoreFloorFailsSafe`: an ordinary first start on a never-restored database creates
  the floor file before the listener starts, with floor `Δ`, `anchored: true` and
  `floor_source: initial`, and raises one `seen_heads_restore_floor` alert carrying the
  `initial` record, also when two replicas start at once; the Backup page says the record is
  unmailed until a delivery succeeds; a backup run creates a missing file under the same rule;
  a start or backup run on a database whose own record shows a restore never creates it, and
  raises `seen_heads_floor_missing`; a server applying `restored.json` and the restore-hold
  never create it. With the floor file absent, unreadable or of another format,
  `restore` stops before reading shares and names the ways forward in §7.2's order. Given an
  `initial` record (option 1), or `-generation-floor <n>` with `n ≤ Δ` (option 3), it stops at
  step 0 with the "initial record" message. A present `initial` file stops the restore at
  step 2a, and leaves the target empty, in two cases:
  - it names another instance: the message for a missing file;
  - the snapshot's own record shows a restore (a non-zero base or a marker): the "not this
    instance's current floor" message.

  A start or backup run that finds a file naming another instance never rewrites it, and
  raises `seen_heads_floor_missing`. A start with `restored.json` pending never creates the
  file. The hosted restore-hold stays held until `record:<path>` or `<n>` is set. It refuses
  `clock`, and it stays held when given an `initial` record or `n ≤ Δ`. A floor `C` more than
  36 h ahead of the clock stops under the standard guard before reading shares. The message
  prints `-generation-floor <C>` and `N = C + 1`. Passing exactly that value completes with
  `N = C + 1` (not `C + 2`) and writes `anchored: false`, and a smaller value still stops;
  a snapshot whose `G_snap` alone puts `N` more than 36 h ahead stops at step 2a, after the
  capsule is opened, and leaves the target directory empty; `N + Δ > 2^53 − 1` stops; the
  floor file is raised and fsynced before `restored.json` is written; it never decreases.
- `TestNeverRestoredFirstDisasterRestore`: a fresh instance's first start creates the floor
  file, naming its `seen_heads_instance`, and mails the `initial` record. Records are written
  and rotated, then the instance backs up to a fake KyRecovery and MinIO. **Delete the data
  directory and the backup directory, keeping a copy of the floor file** as the runbook says.
  Restore on a fresh scratch root with only the off-host copies, the shares and that file: no
  record, no `-generation-floor clock`, no `-accept-generation-refusal-risk` and no
  `-reference-utc`. The restore **completes**. Step 2a matches the file's instance and finds
  the snapshot's own record never restored, `N = W + S + 1` exactly, and the standard guard
  passes. The floor file holds `N + Δ`, and the audit and new mail say `floorSource: file` and
  `anchored: yes`. Every device's `G` (at most `Δ`) is below `N`, and each opens. **Then delete
  the floor file too,** leaving only the `initial` mail. `-floor-record <the initial mail>` is
  refused at step 0, before any share is read, with the "initial record" message. Adding
  `-generation-floor clock`, with the fallback guard's checks, completes with
  `N = W + 2S + 1`, `floorSource: clock` and `anchored: no`. The hosted variant: a whole-cell
  PITR of a never-restored cell finishes the restore-hold anchored with `N = W + S + 1` while
  the floor file is kept. With the file deleted and
  `KYIDENTITY_SEEN_HEADS_GENERATION_FLOOR=record:<the initial record>`, the hold stays held
  with the same message.
- `TestInitialRecordCannotLowerTheGeneration` (§7.2, "Only a current floor shows that no
  restore followed"): a never-restored instance backs up snapshot S and mails the `initial`
  record. Restore S, let devices pin, raise, and restore S twice more from the floor file. Each
  of these is anchored, because the test's clock moves on between them. Devices pin the highest
  generation served, `g_max`. Then delete the data directory, the backup directory, the floor
  file and every floor mail but the `initial` one. On a fresh scratch root, S's own record still
  says never restored, and:
  - `-floor-record <the initial mail>` is refused at step 0, before any share is read, and so is
    `-generation-floor <n>` for every `n ≤ Δ`;
  - a fresh install started first on that root creates an `initial` file for its own database.
    A restore of S with that file present stops at step 2a, because the file names another
    instance, with the message for a missing file. It never computes `N = W + S + 1`, and the
    file is not rewritten;
  - the hosted restore-hold stays held when given `record:<the initial record>`, or with a
    planted `initial` file that names another instance;
  - `-floor-record <the initial mail> -generation-floor clock`, under the fallback guard,
    completes with `N = W + 2S + 1 > g_max`, and every device holding `g_max` opens.

  In no variant does the `initial` record or an unmatched `initial` file give an `N` at or below
  `g_max`. With the original host's floor file kept instead, each restore computes
  `N = C + 1 > g_max`. A planted `initial` file that names S's instance, beside a snapshot taken
  after the first restore, stops at step 2a with the "not this instance's current floor"
  message.
- `TestPreMigrationCapsuleRestores` (§7.2, "A snapshot with no record is unknown"; §10, item 4):
  a capsule sealed by the previous release holds seen-heads records but has no
  `seen_heads_generation_base`, no `seen_heads_restore` marker and no `seen_heads_instance`.
  Then the live instance is upgraded, and its first start creates the `initial` file. The cases:
  - with that `initial` file present, the restore cannot match it and stops at step 2a with
    the message for a missing file. With `-floor-record <the initial mail> -generation-floor
    clock` it completes with `N = W + 2S + 1`, unanchored. The entries restore from the
    snapshot (step 3 of §6.1 sees no reference);
  - after one restore of a newer capsule has raised the file to `N_1 + Δ`, restoring the old
    capsule takes case 1. `G_snap = max(max key_generation, Δ)`, and
    `N = N_1 + Δ + 1` is above everything that restore served;
  - with the file absent and only the `initial` record, option 1 is refused at step 0, and
    option 2 completes as in the first case;
  - when the server applies the restore, migration N+1 writes base 0 and a new instance, the
    marker sets the base to `N` in the same start, and no start creates the floor file. A
    later start sees a restored database;
  - a capsule from before schema version 51 has `G_snap = Δ`.

  The hosted variant: a restore-hold whose PITR target predates migration N+1 stays held
  beside an `initial` file until staff set the floor.
- `TestRestoreClockFallbackCompletes`: back up and restore once (anchored; its mail is the
  record), rotate, then **delete the floor file**. Restore with `-floor-record <that mail>
  -generation-floor clock`, a synchronised clock (fake `adjtimex`, `maxerror` 30 min) and
  `-reference-utc` 20 minutes off `W`. The restore **completes**: the fallback guard passes,
  `N = W + 2S + 1` exactly, the standard guard is not applied, the floor file holds `N + Δ`,
  and the audit and new mail say `floorSource: clock`, `anchored: no`. Every generation the
  earlier copy served is below `N`, and a device holding the highest of them opens. The same
  with a restore after the record whose mail was dropped (anchored, its host 5 hours ahead)
  also lands above it. Repeated with no record, `-accept-generation-refusal-risk` and the
  typed phrase: it completes with `floorSource: clock_unrecorded`, `riskAccepted: true`.
- `TestRestoreClockFallbackRefusals`: the fallback guard and the record rules still stop bad
  values, each naming the failed check, at the step §7.2 ("When each check runs") gives it.
  **At step 0, before reading shares** (the fake custodians are never asked): a kernel clock
  reported unsynchronised, or with `maxerror` over 1 h; a `-reference-utc` 3 hours off `W`;
  a record whose floor is at or above `W + 2S`; a record saying `anchored: no`; a record
  whose `written_at` is 3 hours from its `Received:` date; no record without
  `-accept-generation-refusal-risk`; and the flag with a mistyped phrase. A second clock
  fallback straight after a first is refused here, because the first's record is unanchored.
  **At step 2a, after the capsule is opened and its database joined**, leaving the target
  directory empty: a snapshot whose `G_snap` is at or above `W + 2S` (its lineage began with
  a fallback 10 minutes earlier), and a record for another issuer. A restore from the floor
  file 6 hours after a fallback stops at step 0 under the standard guard with the "clock
  fallback" line; 13 hours after, it passes and is anchored.
- `TestSeenHeadsGenerationCap`: a rotation or reset that would pass base + `Δ` is
  `409 generation_limit`; the `seen_heads_key_change` bucket holds 20 a day.
- `TestSeenHeadsGenerationBehindAlert`: a read whose `KyDrive-Seen-Generation-Floor` exceeds
  the served generation counts the metric and raises `seen_heads_generation_behind` with no
  per-account label, is mailed at once, and names
  `--to <max(highest reported G, highest account generation) + 1>`;
  `seen-heads-raise-generation` raises the base, the floor file and every account below `n`, mails a
  floor record with `floor_source: raise` and the right `anchored`, takes effect on a second
  replica without a restart, refuses a value at or below the base, and is audited. After it,
  a device that refused opens on its next read with no re-check. **At the highest
  suggestion:** with a planted base `B` and a checked clock, a report of exactly `L_s − 1`
  names `--to L_s`, where `L_s = max(B + Δ, W + 2S) + A`. Running that command succeeds and
  sets the floor file to `L_s + Δ`. Then **two successive restores** from the floor file. Each
  accepts the standard guard with the floor its message prints, `-generation-floor <N − 1>`
  (the floor file's value), and both complete: the first with `N_1 = L_s + Δ + 1` (passing
  `L_s + Δ`), the second with `N_2 = N_1 + Δ + 1` (passing `N_1 + Δ`). The floor file ends at
  `N_2 + Δ`,
  and a device holding `L_s` opens after each. **Beyond the bounded advance:** a report of
  `L_s` or higher counts the metric, names no command, and raises
  `seen_heads_generation_investigate` with the reported value and `L_s`. A behind alert open
  at the same time keeps naming only the highest report within `L_s`.
  `seen-heads-raise-generation --to <L + 1>` is refused with the "bounded advance" message,
  and with a failed clock check the command's `L` drops the clock term and the message names
  the check. **At the reserve:** with `B` planted so that `max(B + Δ, W + 2S) + A` exceeds
  `MAX − H − Δ`, the suggestion is capped at `--to MAX − H − Δ`. Running it leaves the floor
  at `MAX − H`, and two successive restores from it complete as above, each spending exactly
  `Δ + 1`. Passing the printed `N` instead of the printed floor adds a term one higher. The
  floor it would leave passes `MAX − H`, so it is refused at step 2a with the reserve message.
  Passing the printed floor itself is not refused.
- `TestSeenHeadsRaiseNeverLowersAnAccount`: with base `B` and three accounts at `B`, `B + 5`
  and `B + Δ` (planted, as rotations leave them), `seen-heads-raise-generation --to B + 3`
  leaves them at `B + 3`, `B + 5` and `B + Δ`. No account goes down. The base is `B + 3`, the
  floor file is at least `B + 3 + Δ`, and the audit counts one account raised and two kept.
  The `B + Δ` account can rotate again up to `B + 3 + Δ`, and is then refused with
  `409 generation_limit`. A behind alert with a report of `B + 1`, while an account is at
  `B + Δ`, names `--to B + Δ + 1`, and running it leaves every account at `B + Δ + 1`. The
  next restore from the floor file then completes with `N = C + 1`, above every account,
  spending exactly `Δ + 1`, and a device holding each account's old generation opens.
  Mutation: setting every account to `n` lowers the `B + 5` and `B + Δ` accounts, and the test
  fails.
- `TestGenerationReserveArithmetic`: the constants are `A = 67,108,864`,
  `H = 1,073,742,848` and `MAX − H = 9,007,198,180,998,143`. From a floor of `MAX − H`, the
  restore computation of §7.2 admits exactly 1,024 successive restores (the last sets the
  floor to `MAX`) and stops the 1,025th at the bound. Each restore accepts the standard guard
  by passing the floor the message prints, which equals the floor file's value, so each
  spends exactly `Δ + 1`. Passing the printed `N` instead is refused by the reserve check from
  the first of them. Every `L` the server or the command computes is at most `MAX − H − Δ`.
- `TestRestoredRecordAnswersPinsPastT` (§7.6 case 1): after a restore to T, a GET from a pin
  in a log created after T is `404`, and from a pin past the head in an existing log is an
  empty page.
- `TestRestoreDiscardSeenHeads` (the gate opened by a test-only constant, as in every
  discard test): logs compacted and kept, pins cleared, counters kept, `new_log_required` set, key unchanged, usage 0, GET answers `410` with S1's body for a
  pinned log, the next append must start the next log index and passes at the hard limit,
  and a replayed pin is still refused.
- `TestRestoreMarkerOnEveryPath`: capsule restore and the restore-hold start write it, with
  the generation, floor and floor source, and GET returns it. The audit carries `anchored`
  and `clockChecked`, and the mail carries a floor record block that `-floor-record` parses.

Backup and restore (`internal/backup`, `cmd/kyidentity`):

- `TestSeenHeadsLeaveTheCapsule`: a payload over 256 MiB of seen-heads seals a capsule well
  under the cap, with an empty `seen_head_entries` and a `complete` reference.
- `TestSeenHeadsChunkHeaderBinding`: every chunk header names the stream and the capsule
  database's digest, and that digest is the SHA-256 of the capsule's joined database.
- `TestSeenHeadsStreamFailureKeepsTheCapsule`: a chunk write failing at every destination
  delivers the capsule with `missing`, audits a failed run with `restorePoint: false`, and opens
  `seen_heads_backup`.
- `TestRestorePointStatus`: status, audit, gauges and the Backup page distinguish "capsule
  created", "local restore point" and "complete restore point (off-host)". A run with only a
  local stream, a run whose KyRecovery deposit failed, a run whose S3 read-back failed and a
  run with S3 on a loopback endpoint are each **not** complete. A pre-stream capsule held
  by KyRecovery is complete. An `empty` reference with a KyRecovery receipt is complete
  without S3. A local-only stream (no S3, or an S3 write or read-back that fails) gives
  `"state":"complete","offhost":false` with that `reason`, never `missing`, and its capsule
  restores on this host from `<backup dir>/seen-heads` with no `-seen-heads` flag. A stream
  that no destination holds gives `missing`, and its capsule is refused (§6.3).
- `TestRestoreFromOffHostCopiesOnly`: the host-loss test. Back up to a fake KyRecovery and
  MinIO, plus a local directory. Then **delete the data directory, the backup directory and
  the floor file**, and start from a fresh scratch root as a new host. Restore with only the
  capsule fetched from the fake KyRecovery, the digest from its receipt, the chunks from
  MinIO, the shares and `-floor-record <the mailed record>`. The record is byte-identical
  row for row, §6.2 passes, and the server starts. The same with the MinIO copy of one chunk
  deleted stops the restore and names that chunk.
- `TestOffHostReadBack`: a chunk whose S3 `GET` of the returned version differs (a fault
  injected by a MinIO proxy) keeps the point from being complete, with `readback_failed`.
- `TestPruneKeepsLatestCompleteRestorePoint`: after more than `KEEP` runs with a missing
  stream, the last complete capsule and its stream are still present; once a newer complete
  point exists, they are pruned normally.
- `TestRestorePointPolicy`: under `fail`, a run with no complete (off-host) point in the
  window exits non-zero, Back up now answers `500 restore_point_missing`, the alert is critical
  and the drill fails; a fresh **local** restore point does not satisfy it. Under `warn`, set
  only through the audited setting, the alert is a warning and the run succeeds with a warning;
  the environment variable refuses `warn`. KyRecovery without S3 gives
  `no_offhost_destination`. `pitr` is refused outside the hosted build, and under it a bridge
  failure warns and never fails the run.
- `TestHostedPitrGate` (hosted build): with no confirmation record, `pitr` is not active.
  Status, the Backup page, the audit and the gauge say `unverified` and name what is
  missing; `seen_heads_hosted_unverified` is critical and mailed to staff; no response, page
  or log line says the cell's PITR holds the record. `seen-heads-hosted-confirm` refuses a
  missing item, an A7 retention under twice the window, a drill dated in the future and a
  drill on another cell, and is audited. With a valid record, `pitr` is active, the bridge
  text carries the date and the alert resolves. A drill 101 days old, or a window raised above
  half the recorded retention, sends the cell back to `unverified` and reopens the alert.
- `TestDrillDemotesALostOffHostCopy`: deleting a chunk's S3 object makes the next drill fail,
  demotes the point, moves `lastRestorePointAt` back and re-applies the policy.
- `TestDiscardGate`: with `SeenHeadsDiscardMinKyDrive` empty, `restore -discard-seen-heads`
  refuses before reading shares, whatever the other flags; the refusal message does not offer
  discard; the server refuses to start on a `restored.json` that says `discarded`. With the
  constant set (test build), an unset, unparsable or lower `KYIDENTITY_SEEN_HEADS_DISCARD_KYDRIVE`
  refuses, and an equal or higher one proceeds to the confirmation. `TestDiscardGateHasEvidence`
  checks that `docs/SEEN-HEADS.md` cites a non-empty constant's release, CI run and approval.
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
- `TestStaffSeenHeadsCostReport` (multi-tenant): the staff org view and export show retained
  bytes, 30-day churn and attributable backup bytes per org, beside the pool and not in it.
- `TestNothingInTheServerDecrypts` still passes with the new library calls.

KyDrive (K7): the scenarios named in §7.6.

End to end, and recorded as dated evidence:

- `kyidentity backup-drill` on a throwaway data directory holding a generated 2 GiB of
  seen-heads.
- The manual `docs/RESTORE.md` drill with real cards, on a machine that is not the instance's
  host: restore the protected restore point from KyRecovery and S3 only, recording the chunk
  count, the time taken and the floor used.
- The Q8 capacity check: measured stream bytes and stream seconds against the destination's
  capacity and the backup interval, as Q8 states.
- KyDrive's §6.1 staging drill with the two KyIdentity cases from §7.7, using two profiles of
  one account.

## 13. Decisions (owner, 18 Dec 2026)

The owner approved Q1 to Q9 as recommended on 18 Dec 2026. No questions remain open. Each
decision binds the sections it names, and changing one needs a new owner decision. The
numbers Q1 to Q9 stay, because the sections above cite them.

| # | Question | Decision |
|---|---|---|
| Q1 | On hosted cells, pgBackRest is meant to back up the seen-heads rows off the cell (A6, unconfirmed), and D12 says hosted capsules hold keys only. Should the hosted stream exist at all? | **Bridge only, with a named owner, an end condition and an off-switch.** **Owner role:** the maintainer of KyIdentity's backup adapter (`internal/backup`). A tracking issue carries the role and names the person holding it. **What it is:** the stream is written to the cell's local backup volume while KyIdentity's hosted capsule still carries the database. It is never off-host and never a restore point (§4.4): its reference is `complete` with `offhost: false` and `no_offhost_destination` (§5.3). The policy runs in `pitr` mode, leaning on pgBackRest (A2, A6). **Gate:** hosted rollout and an active `pitr` both wait on A6 and A7 being recorded and on a whole-cell PITR drill and a capsule-retention drill passing (§4.6). Until a cell has a valid confirmation record, it reports its seen-heads backup as `unverified` with a critical alert, and nothing says the off-host guarantee holds (§5.3). **End condition:** the keys-only hosted capsule (D12 §4) is deployed to every hosted cell, **and** a whole-cell PITR drill has restored a cell whose seen-heads rows pass §6.2 and whose generations rose above the floor. **Off-switch:** `KYIDENTITY_SEEN_HEADS_STREAM=off`, hosted build only. With it, the capsule still carries `seen_head_entries` empty, and the reference says `state: missing, reason: hosted_pitr` (a §5.3 code). The switch is set on every cell in the release that ships the keys-only capsule, and the bridge code is deleted one release later. Do not add KyIdentity to #114 for this (A4) |
| Q2 | The instance budget defaults | **Provisional placeholders until telemetry exists, then set from measurement.** Placeholders: 8 GiB self-hosted, 16 GiB per hosted cell, reserve 10%, floor 128 MiB, alerts at 70% and 85%. They are enforced from release A, because an unbounded instance can fail its own backups, but every status page and `docs/SEEN-HEADS.md` labels them "provisional". No one may change them for any reason except a measured one. The plan: §8.5's gauges weekly on staging and for the first 30 days hosted (accounts with a record, p50/p95/p99/max retained bytes, weekly growth). Then set each cell's budget to twice the projected 90-day usage, never below what its scratch space and backup window can carry (Q8), and record the figures, dated, in `docs/SEEN-HEADS.md`. That record ends "provisional" |
| Q3 | Org caps, and should seen-heads bytes count in the org storage pool? | **Configurable per org, in absolute bytes; not in the pool; the cost is reported to staff.** Staff set a cap per org. New orgs take `KYIDENTITY_SEEN_HEADS_ORG_BUDGET_DEFAULT`, 2 GiB, provisional until Q2's measurement sets it. Drive files must not close every vault in the org, so the pool does not enforce seen-heads bytes. The staff org view and staff usage export show, per org, retained bytes, 30-day churn, and backup bytes attributable to the org (retained bytes times the stream copies kept), beside the pool and labelled "not in pool" (§8.5). So the cost is visible for billing even though it is not charged to the pool |
| Q4 | A restore whose stream is lost: block it, or allow it? | **Refuse. Discard stays unavailable, by a code-level gate, until KyDrive proves recovery.** The gate opens only when a KyIdentity release compiles in the minimum KyDrive release carrying K1 to K4 and K7 with passing conformance tests, **and** the operator attests `KYIDENTITY_SEEN_HEADS_DISCARD_KYDRIVE` at or above it (§6.3). Until then, the ways forward are the stream or an older complete (off-host) restore point. After that, a discard needs §6.3's confirmation and is audited |
| Q5 | A stream failure during a backup: fail the whole backup? | **Deliver the capsule, but never call it a restore point unless the stream is off-host.** A complete restore point is a KyRecovery-deposited capsule whose every chunk is stored, read back and verified on an off-host S3 destination (§5.3). A local-only stream is a "local restore point" and never satisfies the policy. Mark a failed stream `missing`, audit the run as failed, raise `seen_heads_backup`, and protect the newest complete point from pruning. Under the restore-point policy (default `fail` self-hosted, `pitr` hosted), fail the run outright when no complete point lies inside the 7-day window |
| Q6 | Should the stream also go to KyRecovery? | **No. Require an off-host S3 stream destination whenever the capsule goes to KyRecovery.** Without one, every run's stream is local only (`complete`, `offhost: false`, `no_offhost_destination`), and no point is complete. Depositing chunks with KyRecovery would need multi-object deposit groups, retention by group and a quota in KyRecovery, a group API in ky-primitives, and 21 to 43 times today's per-deposit storage (§4.4). Revisit once KyRecovery has quotas and retention by group. The Backup page shows, per destination, what it holds and whether it is off-host |
| Q7 | The restore marker is KyIdentity's unsigned claim. Should it be signed? | **Advisory now, signed with row 5.** Devices never relax a check because of it, and the re-check stays a user action. When the seen-heads witness ships, bind the marker to an operator-signed notice, as KyDrive §5.1 does |
| Q8 | Full stream on every backup, or reuse chunks of closed logs? | **Full streams in v1, confirmed against measured growth.** From the §8.5 gauges (`stream_bytes`, `stream_seconds`, weekly growth), project usage 90 days ahead. Keep full streams only while both hold: (a) projected stream bytes times the copies kept (`KEEP` local, the protected point, and S3 versions within their lifecycle) stay at most 50% of each destination's capacity; and (b) cut, upload and read-back take at most 50% of the backup interval and finish well inside the lease-held run. Review monthly with the Q2 review. Switch to reusing closed-log chunks when either is projected to fail within 90 days, or at 16 GiB of seen-heads, whichever comes first. The reference format can name an earlier stream's chunk without a version change |
| Q9 | The per-account byte rate | **Observe-only first.** Ship with `seen_heads_byte_rate_mode = observe` and placeholders of 64 MiB a day with a 32 MiB burst per account, and 1 GiB a day with 256 MiB per org. Measure publish sizes and frequencies, and what would be refused. Enforce only after 30 days with at least 100 appending accounts, with refill ≥ 4× p99 daily bytes and ≥ the largest non-abusive account's daily bytes, burst ≥ 2× p99 peak-hour bytes, and would-refuse ≤ 0.01% of appends and ≤ 0.1% of accounts on every day (§8.7). When enforced, a `429` carries the refill time; KyDrive retries by itself and tells the user the workspace is held, not broken. Operators see each account's rate status, and per-account raises are reasoned, audited, alerted, listed and expire within 90 days |

## Trust boundary

- **KyIdentity** still never reads an entry. The stream carries the rows as stored.
  KyIdentity checks structure and hashes only (§4.2, §6.2), and devices check content. Its new
  knowledge is aggregate: instance and org totals, and daily per-account bytes, appends and
  peak hour, which it could already compute. Per account, beyond what `docs/SEEN-HEADS.md`
  lists today, only these are added, each keyed by the opaque user ID: the daily
  `seen_heads_byte_rate_would_refuse` log line, the `seen_heads_rate_observed` alert, and
  the rate status administrators read (§8.7). `docs/SEEN-HEADS.md` is extended to list them.
  Metrics carry no per-account label. The admin view shows per-account bytes, logs kept, pin
  age and rate status, never contents. A device's reported generation floor feeds only an
  instance-wide count and alert.
- **Cancellation-reserve claims** (KyIdentity #475) bypass the org budget, the instance budget
  and the byte rate only for their bytes above 512 MiB, at most `X` (about 8.02 MiB) per
  account, and only the per-account tier ceilings bound those bytes (§8.2, §8.3, §8.7). Below
  512 MiB a claim is charged and refused like any append. The bytes above are covered in
  advance: an account's `X` is committed in the org's and the instance's budgets when it
  reaches 512 MiB, and no budget can be set below what is committed. So the server, not the
  client, keeps claims from taking capacity that other accounts rely on. KyIdentity cannot
  decrypt an entry, so a device holding the record key can put any validly sealed content
  under either tier, within those bounds. KyDrive's floor rules (kydrive-server #315) refuse
  any later entry that drops earlier evidence or clears or moves a hold, so devices that
  follow the protocol fail closed.
- **The generation** is KyIdentity's own control against replayed writes. It gives devices
  no assurance, and devices treat it as none (§7.2, §7.5). Its monotonicity across restores
  rests on the restore floor file, which lives on the host outside every backup, or, after
  losing the host, on the operator's mailed record or the clock under §7.2's stated bounds.
  An `initial` record, or an `initial` file that names another instance, never stands in for
  the file. A
  wrong floor makes devices refuse, never accept; the raise command repairs it, one bounded
  advance at a time. It never lowers an account's generation, and always leaves the reserve
  of 1,024 restores.
- **Backup destinations** (the local directory, S3, the app key) hold chunks sealed to the
  suite recovery key. They can delete or hide chunks, which the drill and `restore` detect;
  they cannot read, forge or substitute them, because each chunk's digest is inside the
  authenticated instance capsule and each chunk names its capsule's database. `stream.json`
  is clear text and is used only for pruning and for rebuilding status. Only KyRecovery and a
  checked S3 destination count as off-host. A restore point is called complete only when both
  hold a verified copy (§5.3). An S3 key that can delete versions lets a compromised host
  erase the off-host stream. The drill detects that, and the runbook advises a key that
  cannot.
- **Custodians** open the chunks with the same shares, in the same `restore` call. There is
  no new key, card or ceremony.
- **A restore** cannot quietly serve an older or partial record. The restored rows are proven
  identical to the snapshot or explicitly discarded. Every restore raises the generation and
  sets an advisory marker. Devices pinned past the snapshot refuse, as KyDrive designed.
- **Residuals.** These are unchanged: a device with no record pin and no local floor accepts
  the restored head (KyDrive's launch residual, closed by row 5), and the marker is
  KyIdentity's unsigned claim (Q7). These are new: once the code-level gate is open (§6.3),
  an operator can discard the record (confirmed, audited and visible to every device, §7.6);
  KyIdentity trusts the operator's attestation of the deployed KyDrive release; after losing
  the host, the clock fallback for the generation is sound only within §7.2's clock bound,
  and, without a floor record, only if every earlier restore was anchored (an accepted risk
  whose failure is a refusal);
  a dishonest KyIdentity can claim a
  discard, which makes pinned devices refuse and unpinned ones show reduced assurance, never
  silent acceptance; and on hosted cells, while Q1's bridge runs, the stream lives on the
  same cell as the database it backs up.
