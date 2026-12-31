# KyDrive seen-heads record

KyIdentity keeps each account's cross-device seen-heads record for KyDrive vault rollback
protection. The design is kydrive-server
`docs/superpowers/specs/2026-12-17-vault-rollback-protection-design.md` §4.2. KyIdentity
stores sealed entries it cannot read, checks the hash-chain shape and the account's
record-key signature on every change, and signs a receipt for each append. A second
instance of KyDrive's unchanged `vault-witness` binary checks those receipts.

Code: `internal/api/seen_heads.go` and `internal/store/seen_heads.go`.

## Request authentication

Every `/api/v1/drive/seen-heads` route except the publisher key needs two things.

**A bearer token.** `Authorization: Bearer <access token>`, issued by this KyIdentity to
the `kydrive` client. Access tokens last 15 minutes, so the KyDrive server keeps reading
the record with refresh tokens: on by default for a confidential `kydrive` in hosted
installs, and turned on by an administrator in KyDrive's sign-in policy otherwise
([refresh-tokens-and-reauth.md](refresh-tokens-and-reauth.md), including what happens
when two refreshes race). The token must be signed and unrevoked. An export-only sign-in may
`GET` the record, which the export of encrypted folders needs, and is refused everywhere
else (`401`). It gets no refresh token, so its KyDrive access token lasts as long as its
session: one hour at most and never past the deletion date, for these reads and userinfo
only. The ID token still lasts 15 minutes. Signing out of KyIdentity, a block for abuse and
a passed deletion date each stop these reads at once; a plan that is active again doesn't. Inside
the store transaction KyIdentity checks again, as for `GET /api/keyring/app`:

- the issued token;
- its live session;
- the active ordinary user;
- current KyDrive app access.

**A request signature by a device key.** It uses these headers:

| Header | Value |
|---|---|
| `KyIdentity-Device-Key` | Standard base64 public key: `ky-primitives/hybridsig` or P-256 (SPKI DER or an uncompressed point) |
| `KyIdentity-Date` | Unix milliseconds, within 5 minutes of the server clock |
| `KyIdentity-Nonce` | 16 random bytes, base64url without padding. Accepted once per key across all replicas, using `device_signon_jtis` |
| `KyIdentity-Signature` | Standard base64. A hybridsig key signs under the label `kyidentity/1/seen-heads-request`. A P-256 key gives ASN.1 DER ECDSA over SHA-256 of the message |

The message is `kyidentity-seen-heads-request-v1` followed by these fields, each after a
`|`:

1. the issuer origin (`scheme://host[:port]`, lowercase, with the default port dropped);
2. the method;
3. the request URI, exactly as sent;
4. the date;
5. the nonce;
6. `If-Match`, or `-` when there is none;
7. the hex SHA-256 of the body;
8. the hex SHA-256 of the bearer token.

Each header must appear exactly once. Every failure before the account check is the same
`401 invalid_token`, except that a valid token of another app gets `403 access_denied`.

The device key is taken on first use. It binds a request to one token and stops replay.
**It does not stop a token thief**, who can make a key of their own. The record key
below does that.

## The record key

Every change to the record is signed by the account's **record key**, the account's vault
signing key (`hybridsig`), under the domain `kydrive-seen-heads-op-v1`. That covers
appends, pins, unlinks and rotation. The signed message is the domain and then these
fields, joined by `|`:

```
append|origin|sub|generation|log_index|sequence|previous (or -)|record[|reserve]
pin|origin|sub|generation|device|counter|log_index|sequence
unlink|origin|sub|generation|device|counter
rotate|origin|sub|generation|old key fingerprint|new key fingerprint
reset|origin|sub|new generation|new key fingerprint
```

- `origin` is the issuer origin as above.
- `sub` is the account's KyIdentity subject.
- `generation` is the record key's generation, which GET returns as `record_key.generation`.
- `reserve` is present only on an append that claims the cancellation reserve (see
  Limits): the tier, `evidence` or `hold`. An ordinary append signs four fields.
- A key fingerprint is the hex SHA-256 of the raw public key.

How the record key is set and changed:

- **Pinning.** KyIdentity pins the record key on the record's first append. That PUT
  carries `record_key` (standard base64), and its signature must verify under that key.
- **Rotation.** `POST /api/v1/drive/seen-heads/record-key` takes `{new_key, signature,
  new_signature}`: the old key and the new key both sign `rotate`. The generation then
  rises by one.
- **Reset.** `DELETE /api/user/keyring/seen-heads/record-key` replaces the pinned key
  with the owner's new one. A KyDrive token cannot reach it.
  - **Body:** `{new_key, signature, keep_key}`, where the new key signs `reset` at the
    new generation over its own fingerprint, proving the caller holds it. `keep_key`
    (optional, default false) asks for a record reset only: the server refuses it with
    `400` unless `new_key` is the key already pinned, and leaves the grant unspent.
  - **Authorization:** a KyIdentity session on this origin, plus a step-up grant for
    exactly this operation, created within the last 5 minutes. In a hosted (customer)
    org the grant must have proved TOTP, KyAuth push or a passkey; password-only and
    recovery-code grants are refused and left unspent.

  The account owner uses reset when the vault key is lost, or when someone else's key was
  pinned. In one transaction, the reset:
  - pins `new_key` at a raised generation, so the record is **never unpinned** and
    nothing signed before applies;
  - deletes every device pin and counter, whoever made them;
  - compacts **every** log and keeps its row, as a discard does (backup-stream spec §7.3):
    no log index is reused, a device pinned in any log gets `410`, and the retained bytes
    drop to 0;
  - revokes every KyDrive access and refresh token of the account, deletes its pending
    KyDrive authorization codes, denies approved device codes, and queues KyDrive
    back-channel logout.

  A stolen token therefore dies with the reset. The owner signs in to KyDrive again, and
  the next append, signed by the new key, must start a new log (`continuity: none` in
  the spec): sequence 1 of log `head.log_index + 1`, with `If-Match` on the old head. A
  device with no pin learns that head and the key from the `410` body (below).

  `new_key` may be the pinned key itself. That is the **record reset**: the owner keeps
  their vault key and starts the record afresh, for example when KyDrive's lifetime
  cancellation-evidence cap for the account is reached (kydrive-server
  `docs/VAULT-INTEGRATION.md`, "Record caps"). The generation still rises, so nothing
  signed before the reset verifies, and every log is still compacted. Reset is audited as `keyring.seen_heads_key_reset` with opaque IDs only: the
  account as actor and target, and no IP, user agent or username, in the stored row or
  the console copy.

  **Record reset page.** The vault key lives only in the owner's KyDrive browser, so the
  record reset starts there. KyDrive's vault page signs the reset with the pinned key and
  links to `/seen-heads-reset#key=<base64url>&sig=<base64url>` on KyIdentity. The
  fragment never reaches a server: `captureSeenReset` (run in `main.tsx` before the app
  renders) moves it into `sessionStorage` and strips it from the address bar. The page
  (`web/src/components/SeenHeadsReset.tsx`) needs the owner's own KyIdentity sign-in,
  explains the cost, asks for confirmation and a step-up grant for exactly this
  operation, then sends the body with `keep_key: true`. A link therefore resets only a
  record whose pinned key signed it, and only for the signed-in owner after step-up; it
  cannot pin another key. A lost or replaced vault key needs a reset from a page that
  holds the new key, which has no screen yet.

### What a stolen KyDrive token can and cannot do

Someone who holds an account's KyDrive access token, but not its vault key, **can**:

- read the sealed entries and the metadata below;
- spend the account's rate-limit budget while the token lasts;
- pin their own key on an account whose record is still **empty**, before its first
  append. While that key is pinned, they can also fill device slots and append under it.
  The owner's devices get `403 record_key_refused`. One step-up reset then removes all of
  it: the thief's key, every pin, and the thief's entries once the owner's first append
  starts a new log. Records with any entry are not exposed to this. The reset pins the
  owner's new key in the same transaction and revokes the stolen token, so there is no
  second race to win.

They **cannot**:

- append an entry, so they cannot poison the chain or move the head (which also rules
  out 412 griefing);
- create, move or unlink a device pin, so they cannot reserve device slots, hold back
  compaction or release entries early;
- rotate or reset the key.

A captured pin or unlink can't be replayed while the device's counter is kept, because the
counter must rise; an unlinked device's counter is kept for 180 days. Nothing signed
under an earlier generation (before a rotation or reset) verifies. A captured append
names the exact head, so it can't be replayed.

### What a device holding the record key can do

The record key is the account's own vault signing key, so the server treats whoever holds
it as one of the account's devices. KyIdentity cannot read the sealed entries, so it
cannot tell a correct entry from a wrong one. A device with the key can append any validly
sealed content, including under either reserve tier, up to the per-account ceilings (see
the cancellation reserve under [Limits](#limits)). The defence is on the client: KyDrive's
floor rules (kydrive-server #315) refuse any later entry that drops earlier evidence or
clears or moves a hold, so devices that follow the protocol fail closed.

## Routes

- **`GET /api/v1/drive/seen-heads?log=<i>&after=<seq>`** returns `{log_index, log,
  entries, more, head, record_key, restore, reserve}`. It changes nothing.
  - `entries` holds up to 64 entries of log *i* after `seq`. A page also stops before
    8 MiB, but always holds at least one entry. Each entry is `{link: {sequence,
    previous, record}, sealed, receipt_signature}`.
  - `log` is the log's ID: the hash of its first link.
  - `head` is the account's newest entry, `{log_index, log, sequence, hash}`, or `null`.
  - `record_key` is `{fingerprint, generation, new_log_required}`. The fingerprint is
    `""` when no key is pinned.
  - `restore` is the restore marker (backup-stream spec §7.4). It is always `null` until
    that marker is built.
  - `reserve` is `["evidence", "hold"]`, the cancellation reserve tiers this server takes
    (see Limits). KyDrive opens no encrypted workspace against a server whose reads lack it.
  - A compacted log answers `410 seen_heads_gap`, and a missing one `404 log_not_found`.
    When the record has a head, the body carries `head`, `record_key` and `restore`
    exactly as a `200` would, beside `error`, and no `entries` or `reserve` (S1 of the
    backup-stream spec, §7.3); a device that starts the next log reads `reserve` from that
    log's `200`. A device with a pin refuses on either. A device with no pin restarts at
    the head's log; if that log itself answers `410` or `404`, `new_log_required` is
    true and the fingerprint is of a key the device holds, the record was reset (or,
    later, discarded) and the device starts the next log (§7.5). Anything else is a gap,
    which it refuses.
- **`PUT /api/v1/drive/seen-heads`** appends one entry.
  - The body is `{log_index, link, sealed, signature, record_key?, reserve?}`, with
    `If-Match: <head hash>`. An empty record uses 64 zeros; a missing `If-Match` is `428`.
  - `reserve` claims the cancellation reserve: `evidence` or `hold`, signed as the append's
    fifth field. Any other value is `400 invalid_request`; a claim whose signature does not
    cover the tier is `403 record_key_refused`.
  - `record` must be the hex SHA-256 of the decoded `sealed`.
  - The entry goes only at exactly `sequence = head + 1` with `previous = head` in the
    newest log, or at sequence 1 of the next log (log 0 first; a new log only, after a
    reset). Anything else is `412 precondition_failed`.
  - A signature that does not verify under the pinned key (or the offered genesis key) is
    `403 record_key_refused`.
  - The answer is `{receipt: {log, link, signature}, head}`. The receipt is KyDrive's
    `vault.Receipt`, signed under `kydrive-vault-receipt-v1`. It is signed inside the
    append transaction and stored with the entry, so a client that lost the response
    re-reads and forwards the stored receipt.
- **`PUT /api/v1/drive/seen-heads/pins/{device}`** records a device pin.
  - The body is `{counter, log_index, sequence, signature}`. `device` is the device's own
    random 128-bit ID, as 32 lowercase hex digits.
  - The counter must exceed the device's last one (`412` otherwise).
  - The entry must exist (`404`) and not be compacted (`410`).
- **`DELETE /api/v1/drive/seen-heads/pins/{device}`** unlinks the device. The body is
  `{counter, signature}`. The device's counter is kept, so an old pin cannot be replayed.
- **`POST /api/v1/drive/seen-heads/record-key`** rotates the key (see above).
- **`GET /api/v1/drive/seen-heads/publisher-key`** returns `{publisher_key}`, the base64
  publisher public key that the seen-heads witness's `-publisher-key` takes. It needs no
  authentication. It is derived from the server encryption key (labels
  `kyidentity:seen-heads-publisher:*`), so every replica signs with it, and rotating the
  encryption key rotates it.

## Limits

| Limit | Value |
|---|---|
| Sealed entry | 2 MiB (base64); the append's body has 16 KiB more for the rest |
| Entries per log | 1,024 (the client rolls over at 512) |
| Retained sealed bytes per account | 512 MiB |
| Live device pins | 64 |
| Device rows, including unlinked counters | 256 |
| Cancellation reserve, past the retained bytes | 4 MiB (`evidence`), then 4 MiB + 16 KiB more (`hold`) |

Hitting any of these limits returns `409 seen_heads_full` with `"scope": "account"`. The stored-bytes quota counts what is retained after an append and its compaction, so the first append of a new log (after a reset, say) can release a full old log. Re-pinning an unlinked device needs a free live slot, just as pinning a new one does. The live-pin and device-row limits apply to the pin route only, never to an append. A call with a
token KyIdentity signed for KyDrive counts against its account, also when that token has been
revoked or the device proof is wrong, and once it is proven against KyDrive as a whole, a much
higher limit. Every other call counts against its address: one with no token, a forged or
expired one, or another app's. In front of both, each address has a limit for a flood of calls,
high enough for one KyDrive server to carry 5,000 people. An address that sent 30 tokens which
turned out not to be KyDrive's (then one a second) gets `429` for any token KyIdentity has not
seen valid before, until it stops; calls with tokens that were valid before go on. A refused call gets `429`; nothing
was stored, so it can be sent again a little later.

**The cancellation reserve.** When KyDrive cancels a write but its evidence append is
refused as full, another device could accept the cancelled write once space is freed. So
the device appends again claiming the reserve (`reserve` in the PUT body):

- `evidence` is accepted while the retained bytes after the append and its compaction stay
  within the limit plus 4 MiB (`SeenHeadsCancelReserve`).
- `hold` is accepted within the limit plus 4 MiB plus `SeenHeadsHoldReserve`: two entries
  of the largest sealed size (2 MiB) with 8 KiB each to spare. That is a rollover and the
  next log's first entry. KyDrive claims it for one entry that holds every vault, after
  which no cancellation needs space, so the hold always fits.
- A claim raises only the stored-bytes limit. It still needs an exact `If-Match`, and
  the entry size and log length limits still apply.
- The live-pin and device-row limits never refuse an append, ordinary or claiming a tier:
  an append adds no pin or device row, and only the pin route does. So when those counts are
  used up, a claim is still accepted, and no claim can grow them. A PUT body has no device or
  pin field; one that names either is `400 invalid_request`. The org and instance budgets of the
  backup-stream design are not on this server yet. When they land, a claim must not be
  refused by them.

The record key signs the tier, so a bearer token alone cannot spend the reserve. Only the
account's own devices can. Every read names the tiers in `reserve`; a KyIdentity without the
reserve names none, and KyDrive then opens no encrypted workspace, with a message for the
administrator. (Such a server would also refuse a claim's unknown field with `400`.)

**What the ceilings bound.** They bound the **peak retained bytes**: at no point does an
account hold more than the limit plus about 8.02 MiB (4 MiB + 2 × 2,056 KiB). They do not
bound total spending over time. Each ceiling is a fixed number, not an allowance, so when
compaction frees space, later claims can fill up to the same ceiling again, never past it.

**What the server cannot check.** KyIdentity cannot decrypt an entry, so it cannot tell
whether a claim really records a cancellation or a hold. A device holding the record key
can put any validly sealed content under either tier. This is inherent in an opaque
record; no server rule can close it. The compensating control is on the client:
KyDrive's floor rules (kydrive-server #315) refuse any later entry that drops earlier
evidence or clears or moves a hold. So devices that follow the protocol fail closed:

- if the reserve was spent on other content, a real claim gets `409 seen_heads_full` and
  KyDrive keeps the vault held;
- if an entry drops evidence or clears or moves a hold, the other devices refuse it.

Seen-heads entries live in KyIdentity's database, so every backup carries them. A restored
backup is an older state, which devices that saw a later one refuse. On PostgreSQL
`kyidentity carry-keyrings` brings each person's whole record from the database before the
restore ([RESTORE.md](RESTORE.md#carry-the-keyrings-over)). For people it leaves out,
`kyidentity seen-heads-raise-generation` raises `record_key.generation`
([RESTORE.md](RESTORE.md#device-records-that-were-not-carried)). So a generation can rise by
more than one, and an account without a record key can have one above 0: its first append
is signed for the generation that GET returns.

## Pins and compaction

**A pin is the device's durable position.** The client sends it in this order:

1. Verify the record from its old pin to the head.
2. Save the new pin locally.
3. Report it with a signed `PUT .../pins/{device}`.

So the server's pin is never ahead of the device's saved pin. A crash between steps 2 and
3 leaves the server pin older, which keeps more entries, never fewer. Reads move nothing.

**Compaction.** After every append, pin and unlink, the store deletes the sealed entries
of every log before the earliest live pin's log. The newest log is always kept. With no
live pin, only the newest log is kept.

**Unlinking.** A device is unlinked by its signed `DELETE`. A pin not renewed for
90 days is also unlinked (the spec's idle unlink). A client renews its pin whenever it
verifies the record. An unlinked device's counter is kept for 180 days.

**Account deletion.** Deleting the account deletes its record key, logs, entries and pins,
through a foreign-key cascade.

## Privacy

Nothing about a request body, sealed entry or entry size is logged or audited. Errors log
only the store error. KyIdentity sees:

- the account;
- the times of appends and pins;
- sequence numbers;
- the sealed size, which reveals the vault-count bucket;
- device IDs, which are random and chosen by the client.
