# Short new-browser approval (KYT3)

Status: the owner chose Option A (15 Dec 2026). This draft goes to the Daybreak council before anything is built.

## Problem

Owner, 15 Dec 2026, after testing on staging: adding a second browser works, but "NO
ONE will do it. The pairing code needs to be MUCH shorter, and should be ephemeral."

Today (KYT2, `docs/KEYRING.md` "Approve a new device") the new browser shows
`KYT2.<transfer_id>.<approval_secret>`: a UUID plus 32 random bytes, about 85
characters. The user copies it into Settings → Keyring on a trusted browser. The
secret is the out-of-band check. It authenticates the new browser's X-Wing public key
(`request_mac = HMAC(secret, T)`) and is mixed into the HPKE key schedule, so a
compromised KyIdentity origin that relays the transfer cannot substitute its own
recipient key and receive the Suite Root Key (SRK).

KYT2 is already ephemeral: five-minute expiry, single claim, secret and seed only in
memory. The problem is length and the copy step.

## Goals

- No long code. Ideally nothing to type.
- Keep the guarantee that a relaying server cannot get the SRK by substituting keys,
  at a stated, small success probability per attempt.
- Keep KYT2's lifetime rules: five-minute expiry, one claim, nothing secret stored,
  wiped on completion, cancel or unmount.
- Keep X-Wing HPKE (post-quantum) for the SRK itself.

Non-goals: changing the threat model in `docs/KEYRING.md` (the served JavaScript is
still trusted), device capabilities, PRF passkeys or the Emergency Kit.

## Option A (chosen): compare six digits, tap Approve

A commit-then-reveal short authentication string (SAS), as in ZRTP and Bluetooth
numeric comparison. The user compares two six-digit numbers and taps Approve on the
trusted browser. Nothing is typed or copied.

Notation:
- **N** is the new browser, **A** the trusted (approving) browser, **S** the server.
- `T` is the KYT2 transcript with the label `transfer-sas/3`:
  `["ky-keyring/1","transfer-sas/3",issuer,org_id,user_id,keyring_version,transfer_id,recipient_key]`.

1. **N requests.** N generates the X-Wing pair, `transfer_id` and a 32-byte nonce `n_N`.
   It sends `POST /transfers {keyring_version, id, recipient_key, commit}` with
   `commit = SHA-256("kyidentity/keyring-transfer/3/commit" || 0x00 || T || 0x00 || n_N)`.
   N then shows "Waiting for approval on another browser".
2. **A lists.** Settings → Keyring lists the account's pending transfers from other
   sessions (new `GET /transfers`). Each shows the requesting session's browser,
   coarse location, IP and sign-in time, as `GET /transfers/{id}` does today. The user
   chooses one. A generates a 32-byte nonce `n_A` and sends
   `PUT /transfers/{id}/nonce {n_A}`. The server accepts this only after the commit
   is stored, and only once per transfer.
3. **N reveals.** N polls and receives `n_A`, then sends `POST /transfers/{id}/reveal {n_N}`.
   The server accepts the reveal only after `n_A` is stored, and only once.
4. **Both show the SAS.** A fetches `n_N` and checks it against the commit. Each
   browser computes `SAS = int(SHA-256("kyidentity/keyring-transfer/3/sas" || 0x00 || T || 0x00 || n_N || n_A)[0..4]) mod 10^6`,
   formatted `123 456`. N shows it as "Check that your other browser shows 123 456".
   A shows it beside the device details, with **Approve** and **Deny** buttons.
5. **A approves.** After the user taps Approve (with the existing step-up and device
   capability), A seals the SRK to `recipient_key`. The HPKE info is
   `UTF8("kyidentity/keyring-transfer/3") || 0x00 || T || 0x00 || n_N || n_A`, and the AAD is `T`.
   N claims and opens the result as it does today.

**Why a relaying server gets at most a 1-in-10^6 chance per attempt.** To substitute
keys, the server must sit between both browsers. To A it plays N, with its own key and
a nonce `n_X`. To N it plays A, with a nonce `n_Y`.
- **The A side is fixed early.** The protocol forces the server to commit to `n_X`
  before A releases `n_A`. So the SAS that A shows is fixed as soon as `n_A` exists.
- **The N side is still random.** N's SAS depends on `n_N`, which stays hidden until
  N has already received `n_Y`.

The server therefore picks `n_Y` without knowing what N's SAS will be. The two numbers
match with probability 10^-6, and a mismatch is visible to the user. Each attempt
needs a fresh user-initiated request and a fresh user approval. Requests are capped at
the existing pending-transfer limit and expire in five minutes.

**Required ordering checks**, each enforced by both the clients and the server:
- No `n_A` without a stored commit.
- No reveal without `n_A`.
- Each value is written once.
- A rejects a reveal that fails the commit.
- N never shows a SAS before it has `n_A`.
- A never seals before the user taps Approve on a matching SAS.

## Option B (not chosen): type a short code

N shows a 10-character code such as `K7QX-M2PF-9R`: Crockford base32, 50 bits. The
user types it into Settings → Keyring on A, which then shows the matching pending
request (from the same `GET /transfers` list) for approval.

- The approval secret becomes `Argon2id(code, salt = SHA-256(T), m = 64 MiB, t = 3, p = 1)`.
  Everything else is KYT2 with the label `transfer-short/3`.
- The server sees `request_mac` and could try to guess the code offline. To substitute
  keys it must succeed before A approves, and within the five-minute expiry. Fifty
  bits under that Argon2id setting is not reachable in five minutes.
- Argon2id runs in the browser. Its cost on low-end phones needs measuring, and so does
  WASM availability, because the Go WASM build is already loaded for X-Wing.

B is a smaller protocol change, but it still asks people to type.

## Common changes (both options)

- New `GET /transfers` lists pending transfers from this account's other sessions. It
  gives the same session details as `GET /transfers/{id}`, and nothing secret.
- KYT3 replaces KYT2 for new requests. A migration drops pending transfers, which live
  only five minutes. Existing SRK wrappers, device capabilities and Emergency Kits are
  untouched.
- The handoff page (`KeyringHandoff.tsx`) and Settings (`Keyring.tsx`) change
  accordingly. The plain-words 404 messages from #459 carry over.
- `docs/KEYRING.md` is updated in the same change.

## Tests the build must include

- **Go and the store:** single-write and ordering refusals:
  - nonce before commit;
  - reveal before nonce;
  - a second nonce, or a second reveal;
  - a list that never includes the caller's own session.
- **Web and real WASM:** both browsers derive the same SAS. A failing commit is refused.
  Changing any of `T`, `n_N` or `n_A` changes both the SAS and the HPKE info, so
  opening fails.
- **A simulated relay** that substitutes keys on both legs: the two SAS values differ,
  except for a forced 10^-6 collision in a deterministic test.
- **Expiry, cancel and claim:** the existing transfer tests ported to KYT3.

## Decisions for the owner

1. Option A or B: **A** (owner, 15 Dec).
2. Whether Ky (self-hosted) builds switch as well as Krotri. Recommendation: both,
   because there is one protocol.
