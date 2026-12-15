# Short new-browser approval (KYT3)

Status: the owner chose Option A (15 Dec 2026). Daybreak council: round 1 scored 4/10, round 2 7/10, and round 3 8/10 with the verdict BUILD WITH EDITS. The round-3 edits are applied. This revision adds pinning, a per-ceremony bound with durable cross-tab accounting, approver binding, a state machine with tombstones, canonical wire rules, truthful context, and an approval popup on open Krotri Account pages (owner request, 15 Dec). Nothing is built yet.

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

**Wire rules:**
- `T` is the UTF-8 encoding of the compact `JSON.stringify` of that array.
- Each client builds `issuer`, `org_id`, `user_id` and `keyring_version` from its own
  authenticated local context (its session and keyring state), never from a transfer
  response. Only `transfer_id`, `recipient_key` and `commit` come from the server, and
  A pins them.
- `n_N` and `n_A` are each 32 bytes from a cryptographically secure random generator.
- On the wire they, and `commit` (exactly 32 bytes), are canonical unpadded base64url.
  Hashes and HPKE use the decoded raw bytes.
- Every endpoint and both clients reject wrong lengths, noncanonical encodings and
  unknown fields.

1. **N requests.** N generates the X-Wing pair, `transfer_id` and a 32-byte nonce `n_N`.
   It sends `POST /transfers {keyring_version, id, recipient_key, commit}` with
   `commit = SHA-256("kyidentity/keyring-transfer/3/commit" || 0x00 || T || 0x00 || n_N)`.
   N **pins** `T`, the commit and `n_N` locally, then shows "Waiting for approval on
   another browser".
2. **A lists.** Settings → Keyring lists the account's pending transfers from other
   sessions (new `GET /transfers`). Listing requires a live trusted-device capability
   (`X-Ky-Keyring-Device`).
   - Each entry shows only truthful context: "Another session on your account" and its
     sign-in time. Current sessions store no user agent or IP, and this design adds
     none (hosted privacy rule). The copy says: "Approve only a browser you are holding
     and just asked to unlock."
   - **Popup.** A visible, signed-in Krotri Account page on a trusted browser checks for
     pending transfers with the same capability-bound `GET /transfers`.
     - **One poller per account and device across tabs**, elected through a Web Lock
       or BroadcastChannel. It polls every 5 seconds with ±20% jitter and backs off
       exponentially on errors. It stops at once when the page is hidden or signed out.
     - **At most one unsolicited dialog per device and account every 10 minutes.**
       Later requests show as a passive badge on Settings → Keyring.
     - **Dialog:** "A new browser is asking to unlock your keyring." It has two equally
       prominent buttons, **Review** and **Not you? Deny**. Neither is the default or
       focused, and the dialog never selects a request on its own.
     - The dialog never approves, never generates `n_A`, and never counts as a
       ceremony. Dismissed request IDs are kept in IndexedDB, shared across tabs and
       reloads, until they expire.
     - N says "We've let your trusted browsers know". Beneath it, N shows this note
       (owner, 15 Dec): "On your other browser, open Krotri Account and sign in. The
       request appears there." The Ky build uses its identity product name. The popup
       reaches only browsers where Krotri Account is open and signed in.
   - **Auth app:** no phone notification (owner, 15 Dec: popup only).
   - The user chooses one. Before sending anything, A **pins**
     `(transfer_id, recipient_key, commit, T)` from that response and generates
     `n_A` and an Ed25519 signing pair for this transfer, `vk_A`, locally.
   - A sends `PUT /transfers/{id}/nonce {n_A, vk_A}` with its device capability. The
     server binds the transfer to that approver session and device.
   - The server accepts the nonce only after the commit is stored, and only once.
3. **N reveals.** N polls for `n_A`.
   - It **pins** the first `n_A` and `vk_A` it receives, then sends
     `POST /transfers/{id}/reveal {n_N}`.
   - The server accepts the reveal only after `n_A` is stored, and only once.
   - If a later poll returns a different `n_A` or `vk_A`, or any field of N's pinned
     transcript changes, the request ends for good.
4. **Both show the SAS.** Only the bound approver session and device may fetch `n_N`.
   The response carries `n_N` alone, and A checks it against its pinned commit.
   - Each browser computes `h = SHA-256("kyidentity/keyring-transfer/3/sas" || 0x00 || T || 0x00 || n_N || n_A || vk_A)`.
     The commit stays over `T` and `n_N` alone, so N commits before it sees `n_A` or `vk_A`.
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
     `UTF8("kyidentity/keyring-transfer/3") || 0x00 || T || 0x00 || n_N || n_A || vk_A`,
     using the pinned `T` and local `n_A`, and the AAD is the pinned `T`.
   - A signs `"kyidentity/keyring-transfer/3/packet" || 0x00 || T || 0x00 || n_N || n_A || vk_A || sealed`
     and drops the private key. The signature travels with the packet. N verifies it
     under its pinned `vk_A` **before** decrypting; any failure ends the request.
     HPKE base mode does not say who sealed a packet, and every info input is known
     to the server after the reveal, so the signature is what stops a server
     substituting a root it knows. Ed25519 suffices: it only has to resist forgery
     for the transfer's minutes, so there is nothing to record now and forge later.
   - **Deny:** with a trusted-device capability, A ends the transfer as `denied`. Any
     trusted device may deny a transfer before a nonce is set; after that, only the
     bound approver may. Denying from the list doesn't create a nonce or consume a
     ceremony.

**States and terminal races.** A transfer moves through
`pending → nonce_set → revealed → approved → claimed`. Each move is a conditional
update on the current state, so the first writer wins and every later conflicting
write gets `409`.

| Action | Actor | Allowed from | Result |
|---|---|---|---|
| nonce | any trusted device, which becomes the bound approver | `pending` | `nonce_set` |
| reveal | requester session | `nonce_set` | `revealed` |
| approve | bound approver | `revealed` | `approved`, packet stored |
| claim | requester session | `approved` | `claimed`, row deleted |
| deny | any trusted device | `pending` | `denied` |
| deny | bound approver session and device only | `nonce_set`, `revealed` | `denied` |
| cancel | requester session; wipes any packet | `pending`, `nonce_set`, `revealed`, `approved` | `cancelled` |
| expiry | server | `pending`, `nonce_set`, `revealed` and `approved` at 5 min | `expired`, packet wiped |

Each transition commits in one transaction, together with any packet storage or
removal, step-up consumption, and audit.

`denied`, `cancelled` and `expired` keep a non-secret tombstone until the original
five-minute expiry. It holds the ID, state, time and the ownership coordinates needed to
authorize status reads: org, user, requester session and, if bound, approver. Ending a
transfer removes its nonces, recipient key, commit and any packet. N can then say "Denied on your other browser" or "This
request expired". A missing row reads as "This request ended", never as "denied". Once
`approved`, the transfer can't be denied, only the requesting session can cancel it
(when its step-up, claim or opening fails, so it can start again at once), and `claim`
returns the packet exactly once.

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
- **Local limit:** each trusted device counts nonce ceremonies. After 3 in 10 minutes
  it refuses more, for 10 minutes, and says why.
  - The count and any unresolved-ceremony warning live in IndexedDB, scoped to the
    device and account, and shared by every tab.
  - Before sending `n_A`, A reserves an attempt in a single IndexedDB `readwrite`
    transaction. If the reservation fails, A sends nothing. An ambiguous `PUT`, such
    as a network error, still counts.
  - The rolling window, cooldown and warning survive reloads, crashes and unmounts.
  - Time comes from `Date.now()`. A backwards clock jump never shortens the cooldown;
    the reservation keeps the later of the stored and current times.
- **Server throttle:** at most one live request per requesting session, the existing
  cap of four pending per account, and 10 creations an hour per account. The hourly
  count is a durable database ledger shared by all replicas. It counts every creation,
  whether it is later cancelled or expires. So a compromised non-trusted session can't
  keep the slots full or spam popups.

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
  Changing any of `T`, `n_N`, `n_A` or `vk_A` changes both the SAS and the HPKE info, so
  opening fails. A packet the server sealed itself under the pinned inputs, and a
  missing, malformed or foreign signature, are refused before the root is used.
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
- **The local ceremony limit and the abort warning:** two-tab races, reload mid-ceremony,
  an ambiguous `PUT`, a clock moving backwards, and expiry.
- **Terminal races:** concurrent tests for every pair of approve, deny, cancel, reveal,
  claim and expiry. When the two moves conflict, exactly one wins and the other gets
  `409`. When one move leads to a state that allows the other (reveal, then deny), both
  may succeed, in that serial order. With expiry in the pair, the other move wins only
  if it came first. No packet is ever readable after deny, cancel or expiry.
- **Tombstone messages:** denied, expired and missing, with the honest wording for each.
- **Wire rules:** wrong lengths, padding, noncanonical base64url and unknown fields are
  rejected. `T` is built from local context even when the server sends different
  account coordinates.
- **Popup:**
  - It appears for a pending transfer on a trusted device, never on an untrusted one.
  - There is one poller across tabs, and it stops when the page is hidden.
  - There is at most one dialog per 10 minutes, with later requests shown as a badge.
  - Dismissal persists across tabs and reloads.
  - It never sends a nonce, and dismissing it doesn't count as a ceremony.
  - Spam from cancelling and recreating requests is held by the hourly ledger.
- **Deny authorization:** for each source state, test that the right actor can deny and
  every other actor can't. Test that an approved packet is wiped on expiry.
- **No KYT2 fallback or KYT2-shaped acceptance.**
- **Expiry, cancel and claim:** the existing transfer tests ported to KYT3.

## Decisions for the owner

1. Option A or B: **A** (owner, 15 Dec).
2. Whether Ky (self-hosted) builds switch as well as Krotri. Recommendation: both,
   because there is one protocol.
