# KyDrive seen-heads record

KyIdentity keeps each account's cross-device seen-heads record for KyDrive vault rollback
protection. The design is kydrive-server
`docs/superpowers/specs/2026-12-17-vault-rollback-protection-design.md` §4.2. KyIdentity
stores sealed entries it cannot read, checks only the hash-chain shape, and signs a receipt
for each append. A second instance of KyDrive's unchanged `vault-witness` binary checks
those receipts.

Code: `internal/api/seen_heads.go` and `internal/store/seen_heads.go`.

## Authentication

Every route except the publisher key needs both of these:

- `Authorization: Bearer <access token>`, issued by this KyIdentity to the `kydrive`
  client. The token must be signed, unrevoked and not export-only. Inside the store
  transaction, the issued token, its live session, the active ordinary user and current
  KyDrive app access are all checked again, as for `GET /api/keyring/app`.
- A **device proof**: the device's key signs the request and the token. The headers are:
  - `KyIdentity-Device-Key`: the public key, standard base64. It is either a
    `ky-primitives/hybridsig` key (ML-DSA-65+Ed25519) or a P-256 key (SPKI DER or an
    uncompressed point).
  - `KyIdentity-Date`: Unix milliseconds, within 5 minutes of the server's clock.
  - `KyIdentity-Nonce`: 16 random bytes, base64url without padding. Each nonce is
    accepted once per device across all replicas, using the `device_signon_jtis` table.
  - `KyIdentity-Signature`: standard base64. A hybrid key signs under the label
    `kyidentity/1/seen-heads-request`. A P-256 key gives an ASN.1 DER ECDSA signature over
    SHA-256 of the message.

The signed message is `kyidentity-seen-heads-request-v1`, then these fields, each after a
`|`:

1. the issuer's origin (`scheme://host[:port]`, lowercase, default port dropped);
2. the method;
3. the request URI, exactly as sent;
4. the date;
5. the nonce;
6. `If-Match`, or `-` when there is none;
7. the hex SHA-256 of the body;
8. the hex SHA-256 of the bearer token.

Each header must appear exactly once. Every failure before the account check is the same
`401 invalid_token`. The device's identity is the hex SHA-256 of its decoded key.

This stands in for the #286 binding token until that token is built. The device key is
taken on first use under a valid KyDrive token. It identifies a device for needed
positions and binds each request to one token, but it does not prove the device is one
KyDrive linked. Cross-origin calls are allowed only from the `kydrive` client's
registered redirect origins, and never with credentials.

## Routes

- `GET /api/v1/drive/seen-heads?log=<i>&after=<seq>` returns
  `{log_index, log, entries, more, head}`:
  - `entries` holds up to 64 entries of log *i* after `seq`. A page also stops before
    8 MiB, but always holds at least one entry.
  - Each entry is `{link: {sequence, previous, record}, sealed, receipt_signature}`.
  - `log` is the log's ID: the hash of its first link.
  - `head` is the account's newest entry, `{log_index, log, sequence, hash}`, or `null`
    when there is no record.

  A compacted log answers `410 seen_heads_gap`, and a missing one `404 log_not_found`.
  The client refuses on either. Neither moves the device's needed position.
- `PUT /api/v1/drive/seen-heads` takes the body `{log_index, link, sealed}` and needs
  `If-Match: <head hash>`.
  - On an account with no entries, `If-Match` is 64 zeros. With no `If-Match` at all, the
    answer is `428`.
  - `record` must be the hex SHA-256 of the decoded `sealed`.
  - The entry is appended only at exactly `sequence = head + 1` with `previous = head` in
    the newest log, or at sequence 1 of the next log (log 0 first). Anything else is
    `412 precondition_failed`.
  - The answer is `{receipt: {log, link, signature}, head}`. The receipt is KyDrive's
    `vault.Receipt`, signed under `kydrive-vault-receipt-v1`.
  - The receipt is signed inside the append transaction and stored with the entry. A
    client that lost the response re-reads and forwards the stored receipt.
- `DELETE /api/v1/drive/seen-heads/device` unlinks the calling device: its needed position
  is forgotten.
- `GET /api/v1/drive/seen-heads/publisher-key` returns `{publisher_key}`: the base64
  publisher public key that the seen-heads witness's `-publisher-key` takes. It needs no
  authentication. The key is derived from the server encryption key (labels
  `kyidentity:seen-heads-publisher:*`). Every replica signs with it, and rotating the
  encryption key rotates it.

## Limits

| Limit | Value |
|---|---|
| Sealed entry | 2 MiB (base64) |
| Entries per log | 1,024 (the client rolls over at 512) |
| Retained sealed bytes per account | 512 MiB |
| Linked devices per account | 64 |

A full record answers `409 seen_heads_full`. Rate limits apply per IP and per account.

## Compaction

- **Needed position.** Every successful GET records the device's position.
  - The **needed position** is the earliest `(log, after)` the device asked for in its
    current or previous 24-hour read window.
  - A window starts at the device's first read after the previous one has run for 24 hours.
  - So a device that pages into log *i+1* and then crashes before saving its pin still
    finds log *i* on its retry. The spec's "records the `after` position" is applied this
    way so that the guarantee holds.
- **What is deleted.** After every read, append and unlink, the store deletes the sealed
  entries of every log before the earliest needed log of any linked device. The newest log
  is always kept. With no linked device, only the newest log is kept.
- **Unlinking.** A device is unlinked by its own `DELETE`, or after 90 days without a read.
- **Account deletion.** Deleting the account deletes its logs, entries and devices (a
  foreign-key cascade).

## Privacy

Nothing about a request body, sealed entry or entry size is logged or audited. Errors log
only the store error. KyIdentity sees the account, append times, sequence numbers and the
sealed size, which shows the vault-count bucket.
