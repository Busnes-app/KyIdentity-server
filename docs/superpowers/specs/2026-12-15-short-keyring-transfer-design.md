# Short new-browser approval (KYT3)

Status: the owner chose Option A (15 Dec 2026). Revised after Daybreak council round 1 (4/10): approver/requester pinning, a per-ceremony bound with abort warnings and a local limit, approver binding with Deny, and an exactly uniform SAS. Nothing is built yet.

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
   N **pins** `T`, the commit and `n_N` locally, then shows "Waiting for approval on
   another browser".
2. **A lists.** Settings → Keyring lists the account's pending transfers from other
   sessions (new `GET /transfers`). Listing requires a live trusted-device capability
   (`X-Ky-Keyring-Device`).
   - Each entry shows only what the session record already holds: browser and
     sign-in time. It is labelled as unverified context. Nothing here
     authenticates, and this design adds no IP or user-agent storage (see the
     hosted privacy rule).
   - The user chooses one. Before sending anything, A **pins**
     `(transfer_id, recipient_key, commit, T)` from that response and generates
     `n_A` locally.
   - A sends `PUT /transfers/{id}/nonce {n_A}` with its device capability. The
     server binds the transfer to that approver session and device.
   - The server accepts the nonce only after the commit is stored, and only once.
3. **N reveals.** N polls for `n_A`.
   - It **pins** the first `n_A` it receives, then sends
     `POST /transfers/{id}/reveal {n_N}`.
   - The server accepts the reveal only after `n_A` is stored, and only once.
   - If a later poll returns a different `n_A`, or any field of N's pinned
     transcript changes, the request ends for good.
4. **Both show the SAS.** Only the bound approver session and device may fetch `n_N`.
   The response carries `n_N` alone, and A checks it against its pinned commit.
   - Each browser computes `h = SHA-256("kyidentity/keyring-transfer/3/sas" || 0x00 || T || 0x00 || n_N || n_A)`.
   - It reads `h` as consecutive 32-bit big-endian words, `w_0, w_1, …`. It takes the
     first word with `w < 4,294,000,000` (a multiple of 10^6) as `SAS = w mod 10^6`.
     That makes the result exactly uniform. A miss in all eight words, which happens
     with probability about 7×10^-30, aborts.
   - The SAS is zero-padded to six digits and shown as `000 042`.
   - N shows "Check that your other browser shows 000 042". A shows it with
     **Approve** and **Deny**.
5. **A approves or denies.**
   - **Approve:** the existing step-up plus the bound device capability. A seals the
     SRK to its **pinned** `recipient_key`. The HPKE info is
     `UTF8("kyidentity/keyring-transfer/3") || 0x00 || T || 0x00 || n_N || n_A`,
     using the pinned `T` and local `n_A`, and the AAD is the pinned `T`. N claims
     and opens the result as it does today.
   - **Deny:** with the bound device capability, A atomically deletes the transfer.
     N then shows "This request was denied".

**Bound: 1 in 10^6 per completed nonce ceremony.** To substitute keys, the server must
sit between both browsers. To A it plays N, with its own key and a nonce `n_X`. To N
it plays A, with a nonce `n_Y`.
- **The A side is fixed early.** A pins the server's commit before releasing `n_A`, and
  ignores any later change. So A's SAS is fixed the moment `n_A` exists.
- **The N side is still random.** N pins the first `n_Y` before revealing `n_N`. N's SAS
  is fixed by `n_N`, which the server did not know when it chose `n_Y`.

The two numbers therefore match with probability exactly 10^-6 per ceremony.

**Selective abort.** A relay can abort every ceremony that doesn't happen to collide,
so the bound is per ceremony, not per approval. Each ceremony requires the user to
pick a request on A. To keep retries visible and rare:
- **On A, after `n_A` is sent:** an abort, a changed field, a commit failure, a
  disappearance or a mismatch shows a persistent warning: "That request ended
  unexpectedly. If you didn't cancel it, someone may be interfering. Start again from
  the new browser."
- **On N:** the same events end the request. N must make a fresh request with new
  keys, nonce and ID.
- **Local limit:** each trusted device counts nonce ceremonies locally. After 3 in
  10 minutes it refuses more, for 10 minutes, and says why.

So an attacker's chance stays at a few in a million per user-visible, warned episode.
If a higher bound is ever needed, the stronger channel is a QR code carrying a random
secret.

**Required ordering checks**, enforced by the server and **independently by both
clients**. A malicious server cannot be trusted to enforce them, so the clients must
detect substitution themselves.
- No `n_A` without a stored commit.
- No reveal without `n_A`.
- Each value is written once, and only by the bound approver session and device.
- A rejects a reveal that fails the pinned commit, or any change to a pinned field.
- N rejects a second, different `n_A`.
- Neither browser shows a SAS before it has both nonces.
- A never seals before the user taps Approve on a matching SAS, and seals only to
  pinned values.
- KYT3 never falls back to KYT2, and never accepts KYT2-shaped state. Mixed-version
  clients fail closed.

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

- New `GET /transfers` (trusted-device capability required) lists pending transfers
  from this account's other sessions. It gives only existing session context, labelled
  unverified, and nothing secret. New `DELETE` by the bound approver denies a request.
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
- **A malicious-server mutation test for each pinned field:** a changed `recipient_key`,
  `T`, commit, second `n_A`, or a response carrying extra fields. Each must abort,
  with no seal.
- **Bound approver:** a second session or device can't list without a capability,
  set the nonce, fetch the reveal, approve or deny another approver's transfer.
  Include concurrent first-writer tests.
- **SAS vectors:** fixed Go and TypeScript vectors, including a zero-leading SAS
  (`000 042`) and a hash whose first word is rejected.
- **The local ceremony limit and the abort warning.**
- **No KYT2 fallback or KYT2-shaped acceptance.**
- **Expiry, cancel and claim:** the existing transfer tests ported to KYT3.

## Decisions for the owner

1. Option A or B: **A** (owner, 15 Dec).
2. Whether Ky (self-hosted) builds switch as well as Krotri. Recommendation: both,
   because there is one protocol.
