# Suite keyring wire formats

KyIdentity stores encrypted key envelopes and authorizes access to them. A browser
generates the 32-byte Suite Root Key (SRK), device secrets and the Suite Recovery
Key. The server and applications never receive the SRK or its wrapping secrets.
The Emergency Kit is separate from MFA recovery codes and KyRecovery custodian
cards. A database backup preserves ciphertext and cannot replace either a working
unlock method or the Emergency Kit.

The threat model covers server-side data disclosure, account-only access to
encrypted data, cross-tenant/app access and a relay substituting transfer keys.
Trust the KyIdentity HTTPS origin and the client code it serves, the unlocked
devices and the user's comparison of the six-digit transfer number. An operator who can
change the served JavaScript or compromise an unlocked device can steal client
keys. A relay can deny service or replay old database state. Revocation stops
subsequent server fetches and does not recall locally copied keys or rotate the SRK.

## Encoding

Use unpadded, canonical base64url for binary fields. UUIDs are lowercase
RFC 4122 version 4. The first setup chooses a random `keyring_version` UUID,
which identifies the SRK generation for its lifetime. Keep the issuer stable
so clients can open previously saved envelopes. The session status supplies
the configured `issuer`, opaque `org_id` (including on single-tenant installs)
and immutable `user_id`. These fields come from authentication and configuration.
Setup echoes the organization and subject to bind the request to the account
that started setup.

Every durable wrapper and app envelope is `nonce[12] || AES-256-GCM ciphertext[32] || tag[16]`.
Generate a fresh nonce with the client CSPRNG for each seal. The AEAD additional
data is the UTF-8 encoding of the compact JSON array below (ECMAScript
`JSON.stringify`, no extra whitespace). HKDF means HKDF-SHA-256.

- Device, recovery and PRF AAD is
  `["ky-keyring/1","wrapper",issuer,org_id,user_id,keyring_version,wrapper_id,wrapper_kind]`.
  The HKDF input is the device secret, decoded recovery key or 32-byte WebAuthn PRF
  output, respectively. HKDF salt is 32 zero bytes and HKDF info is the AAD.
- App key AAD is
  `["ky-keyring/1","app",issuer,org_id,user_id,keyring_version,client_id,key_version]`.
  The HKDF input is the SRK, salt is 32 zero bytes and info is the AAD. Generate
  a fresh random 32-byte app subkey per version and encrypt it under the resulting
  KEK. Never give an application the SRK or the KEK for its wrapper.
- A device holds a non-extractable HKDF key in that browser's IndexedDB and an
  independent random 32-byte device access capability. Send the capability as
  `X-Ky-Keyring-Device` only for its own envelope fetch or transfer approval.
  Register SHA-256 of the UTF-8 encoded capability in lowercase hex as `device_hash`. The capability is also
  sent on `POST /api/user/keyring/handoff/{id}/complete` and `.../provision-app`. In combination with the
  correct user session it grants delivery of ciphertext, authorizes the `provision-app` insert of an app's
  first key, and lets the server set `delivered` in the ID token's `keyring_handoff` claim (hosted only).
  It never reads or writes the device secret. A transfer claim is not delivery evidence, because it is not bound
  to the handoff.
- Hosted `provision-app` accepts only `key_version: 1` for an initial key. Any other version returns
  `400 Bad Request`. A valid initial-key request for an existing or revoked slot returns `409 Conflict`.
- Every response carries `Integrity-Policy: blocked-destinations=(script)`. Module workers (`opaque.worker`,
  `pow.worker`) are not covered by the script integrity policy; that is within the documented pre-KyVerify limit.
- The printable recovery key is `KYR1-` followed by 64 uppercase hex digits
  grouped in eight groups of eight. The browser requires confirmation of the
  key before initialization or rotation. Rotation changes only this wrapper.
- PRF is optional. The browser creates a separate keyring passkey at the
  KyIdentity origin with user verification and requests the `prf` extension.
  Evaluate it at `SHA-256(UTF-8("ky-keyring/1:webauthn-prf"))`. Register a
  wrapper only when a 32-byte result is returned. The stored credential ID is
  public and selects the credential for unlock. Such a passkey is no login factor;
  one that is both is a [data passkey](#data-passkeys).

## Data passkeys

`KYIDENTITY_DATA_PASSKEYS_ENABLED` (default `false`) lets one passkey sign its holder in
and open their keyring. The server part is here; the pages do not use it yet. While it is
off, the routes and fields below are refused and `X-Ky-Keyring-Passkey` is ignored.

**The wrapper.** A PRF wrapper is *linked* to a sign-in passkey of the account
(`keyring_wrappers.sign_in_credential`), at most one for each. Whatever deletes the passkey
deletes its wrapper with it, in the database itself. Revoking only the wrapper leaves the
passkey, which then only signs in. A linked wrapper is made in one of three ways, always
with a `capability_hash` and with user verification of the passkey:

- `POST /api/user/passkeys/register/finish` with `keyring`: `{keyring_version, wrapper}`.
  Passkey, wrapper and the step-up are stored and spent together, or not at all.
- `POST /api/user/keyring/passkeys/{id}` for a passkey the account has already. It takes a
  step-up for this path, and an `assertion` of this passkey against a challenge from
  `.../challenge`. A step-up made with this very passkey needs no second assertion. Anything
  else is `403 passkey_not_verified`.
- `passkey` in the keyring step of the guided setup, for the passkey that setup proved.

**The capability.** The browser derives it from the PRF result and sends it in
`X-Ky-Keyring-Passkey` on `POST /api/user/keyring/handoff/{id}/complete` and
`.../provision-app`; the server stores its SHA-256. It shows that the page holds what was
registered with the wrapper: the server cannot check a PRF result. There it does what
`X-Ky-Keyring-Device` does, and nothing else: no transfer, no replaced app key, no wrapper
added or removed, no other step-up.

It counts only in a session signed in with the linked passkey and with user verification.
`sessions.passkey_credential` names that passkey, and holds only while
`sessions.passkey_token_hash` equals the session's present token hash. Every sign-in sets a
new token hash, also on a server that does not know these columns, so a later sign-in in
another way ends the record. A step-up never writes it.

Either capability is checked again in the transaction that writes the app key or the code,
with the session's row locked. If it no longer holds, no key is written, and the code says
`delivered: false`.

**Browsers.** `passkey_browsers` remembers, for 400 days after the last use, in which browsers
an account used a data passkey: a hash over the account and a random cookie
(`__Host-kyidentity_passkey_browser`), with the first and last time. It holds no address,
place or browser name, and the hashes of two accounts in one browser cannot be matched.

**Switching.** It is a shared setting ([RUNNING.md](RUNNING.md)): stop every server, change
it everywhere, run `accept-replica-config`, start. Switch it on only once every server has
the schema version of this feature, and off before going back to an older one, which records no
browser. Off keeps what is stored, and a linked wrapper still opens the keyring in a page
that asks for it, as any PRF wrapper does; the capability then proves nothing.

## Approve a new device

Both browsers must have independent live sessions for the same account. New transfers
use **KYT3** (design: `docs/superpowers/specs/2026-12-15-short-keyring-transfer-design.md`):
the new browser N and a trusted browser A each show six digits, the user checks they
match and taps Approve on A. Nothing is typed or copied. The SRK still travels by HPKE
base X-Wing (KEM `0x647A`, HKDF-SHA256, AES-256-GCM) from `ky-primitives/xwing`,
compiled through `cmd/pqwasm`, with no classical fallback. Migration 50 replaces the
five-minute transfer table, dropping pending KYT2 requests; existing SRK wrappers, app
envelopes, device capabilities and Emergency Kits stay valid. KYT3 never accepts a KYT2
code, `request_mac` or a KYT2-shaped response. Both browsers must reload after upgrading.

**Wire.** `T` is the UTF-8 compact JSON array
`["ky-keyring/1","transfer-sas/3",issuer,org_id,user_id,keyring_version,transfer_id,recipient_key]`.
Each browser builds the account fields from its own session and keyring state, never
from a transfer response. `n_N`, `n_A`, `vk_A` and `commit` are exactly 32 bytes and the
packet signature 64 bytes, in canonical unpadded base64url; hashes, HPKE and Ed25519 use
the raw bytes. The server and both browsers
refuse wrong lengths, noncanonical encodings and unknown fields. With `||` as
concatenation and `0x00` a single zero byte:

- `commit = SHA-256("kyidentity/keyring-transfer/3/commit" || 0x00 || T || 0x00 || n_N)`.
- `h = SHA-256("kyidentity/keyring-transfer/3/sas" || 0x00 || T || 0x00 || n_N || n_A || vk_A)`. Read `h`
  as big-endian 32-bit words; the first word below 4,294,000,000 gives `SAS = w mod 10^6`,
  shown zero-padded as `000 042`. No such word aborts.
- HPKE info is `UTF8("kyidentity/keyring-transfer/3") || 0x00 || T || 0x00 || n_N || n_A || vk_A`; AAD is `T`.
  The packet is `{sender_key: "xwing:1", sealed, signature}`, `sealed` in the shared 1169-byte format.
- `signature` is Ed25519 under `vk_A` over
  `"kyidentity/keyring-transfer/3/packet" || 0x00 || T || 0x00 || n_N || n_A || vk_A || sealed`.
  HPKE base mode does not authenticate the sender, and after the reveal every input to the
  info is known to the server, so without it a server could seal a root of its own choosing.
  N verifies the signature under its pinned `vk_A` before decrypting; any failure ends the
  request. A makes the Ed25519 pair for this one transfer, keeps the private key
  non-extractable and drops it after sealing. Ed25519 only has to resist forgery for the
  transfer's five minutes, so recording traffic now to forge later gains nothing, and a
  post-quantum signature is not needed. The web bundle has no ML-DSA helper.

**Ceremony.**

1. N generates an X-Wing pair, a request UUID and `n_N`, sends `recipient_key` and
   `commit`, and pins `T`, `commit` and `n_N`.
2. A lists pending requests (device capability required) and the user picks one. A pins
   `(transfer_id, recipient_key, commit, T)`, reserves a ceremony, makes this transfer's
   signing pair, then sends its fresh `n_A` with `vk_A`. The server binds the transfer to
   that session and device.
3. N pins the first `n_A` and `vk_A` it sees, then reveals `n_N`. A later, different
   `n_A` or `vk_A` ends N's request.
4. Only the bound approver reads `n_N` (alone), and A refuses it unless it opens the
   pinned commitment. Both browsers then show the SAS.
5. Approve needs a step-up grant and the bound device; A seals only to its pinned
   values and signs the packet. Once approved, N takes its own step-up for trusting the
   browser, then claims the packet once, verifies its signature and opens it. Once its
   request is sent, any failure (a step-up, poll, reveal, claim or opening) makes N cancel
   it best-effort, wiping any packet, so it can start again at once. Deny ends
   the request.

**States.** `pending -> nonce_set -> revealed -> approved -> claimed`. Each move is a
conditional update on the current state in one transaction with its audit, so the
first writer wins and every later write gets 409.

| Move | Who | From |
| --- | --- | --- |
| nonce | any trusted device of another session, then bound | `pending` |
| reveal | requesting session | `nonce_set` |
| approve | bound approver session and device, with step-up | `revealed` |
| claim | requesting session; deletes the row | `approved` |
| deny | any trusted device of another session | `pending` |
| deny | bound approver session and device | `nonce_set`, `revealed` |
| cancel | requesting session; wipes any packet | `pending`, `nonce_set`, `revealed`, `approved` |
| expire | server, five minutes after creation; wipes any packet; audited `keyring.transfer_expired` (actor `expiry`) | every live state, `approved` included |

`denied`, `cancelled` and `expired` leave a tombstone with only the ID, state, expiry
and ownership (org, user, requesting session, approver) until the original expiry;
housekeeping expires live transfers first, then sweeps only tombstones past it. Ending
a transfer wipes its key, commitment, nonces and packet. N reads a tombstone as "Denied
on your other browser" or "This request expired"; a missing row reads "This request
ended", never "denied". Revoking the approving device or signing out either session
deletes the transfer.

**Bound.** A pins the commitment before sending `n_A`, and N pins `n_A` before revealing
`n_N`, so a relay substituting keys on both legs gets matching numbers with probability
10^-6 per completed nonce ceremony. To keep retries visible and rare:

- After A sends `n_A`, any abort, changed field, failed commitment, disappearance or
  denied mismatch shows a persistent warning on A until dismissed: "That request ended
  unexpectedly. If you didn't cancel it, someone may be interfering. Start again from
  the new browser."
- Each trusted browser allows three nonce ceremonies per account in ten minutes, then
  refuses for ten minutes from the third. IndexedDB (`kyidentity-keyring-approvals`,
  keyed by device and account) holds the count, cooldown and warning for every tab; the
  reservation is one readwrite transaction before `n_A` is sent, so an ambiguous send
  still counts. A send the server refuses with 409 or 404 (another trusted browser took
  the request first, or it ended) showed nothing, so it releases the reservation
  without a warning. Time is `Date.now()`, never earlier than the last reading stored.
- The server allows one live request per session, four per account, and ten creations
  an hour per account in the durable `keyring_transfer_ledger` shared by all replicas.

**Approval popup.** A visible, signed-in page on a trusted browser polls the same list:
one tab per device and account holds a Web Lock and polls every 5 s ±20%, backing off on
errors and stopping when hidden or refused. It opens at most one dialog per device and
account every ten minutes, "A new browser is asking to unlock your keyring.", with
**Review** (opens Settings → Suite keyring, where the user picks) and **Not you? Deny**,
neither focused. Later requests show as a badge on that tab. The popup never sends a
nonce or counts as a ceremony, and closing it dismisses its requests in every tab until
they expire. N tells the user to open the identity product on the other browser and sign
in. There is no phone notification.

N's X-Wing seed and `n_N` stay in memory and are wiped on completion, cancel or unmount;
Go/browser memory reclamation cannot promise erasure of every copy.

## HTTP

Account routes have prefix `/api/user/keyring` and require the normal session
cookie and KyIdentity CSRF protection. Sensitive mutations (marked *) require a
fresh grant for the exact method and path in `X-KyIdentity-StepUp`. Successful
writes and their audit, including grant consumption where applicable, commit
together. API responses have `Cache-Control: no-store`. JSON mutations reject
unknown fields, trailing documents and bodies over 4 KiB unless stated. Transfer claim and
`DELETE` take no body; any body is 400.

| Method and path below the prefix | Request and success |
| --- | --- |
| GET (prefix alone) | Account binding and keyring version, empty version before setup, plus wrapper metadata |
| POST (prefix alone) | * `keyring_version`, echoed `org_id` and `user_id`, `device`, `recovery`. Returns 204. |
| POST /wrappers | * `keyring_version`, `wrapper` of kind device or prf. Returns 204. |
| GET /wrappers/{id} | `id`, `kind`, optional `credential_id`, `sealed`. Device fetch requires its capability |
| DELETE /wrappers/{id} | * Revoke a device or PRF wrapper. Returns 204. |
| POST /passkeys/{id}/challenge | A challenge for the passkey with this record ID ([Data passkeys](#data-passkeys)) |
| POST /passkeys/{id} | * `keyring_version`, prf `wrapper` with `capability_hash`, `assertion` unless the step-up was made with this passkey. Body up to 16 KiB. Returns 204. |
| PUT /recovery | * `keyring_version`, `previous_id`, replacement recovery `wrapper` with a fresh ID. Returns 204. |
| GET /apps/{client} | Current `key_version` and `sealed` for an app the account can access |
| PUT /apps/{client} | * `keyring_version`, next `key_version`, `sealed`. Creation starts at 1. An empty string revokes an existing key. Returns 204. |
| POST /transfers | `keyring_version`, `id`, `recipient_key`, `commit`. Returns `expires_at` (Unix seconds) |
| GET /transfers | Device capability. `transfers`: other sessions' pending `id`, `recipient_key`, `commit`, `signed_in_at`, `expires_at` |
| GET /transfers/{id} | Requesting session: `state`, plus `n_a` and `vk_a` once set |
| PUT /transfers/{id}/nonce | Device capability, `n_a`, `vk_a`. Binds the approver. Returns 204. |
| POST /transfers/{id}/reveal | Requesting session, `n_n`. Returns 204. |
| GET /transfers/{id}/reveal | Bound approver and device: `n_n` alone; 409 until revealed |
| PUT /transfers/{id}/approve | * Bound approver and device: `sender_key`, `sealed`, `signature`. Returns 204. |
| POST /transfers/{id}/claim | Requesting session consumes the approval and receives `sender_key`, `sealed`, `signature` |
| DELETE /transfers/{id} | Requesting session cancels; another session denies with a device capability. Returns 204. |
| GET /handoff/{id} | Browser-bound completed authorization interaction details, keyring metadata and current app envelope |
| POST /handoff/{id}/complete | Atomically consumes the handoff interaction and mints a fresh OAuth `code`, `redirect_uri` and `state` |
| DELETE /handoff/{id} | Cancels the handoff interaction and returns `redirect_uri` and `state` |

Wrapper upload fields are `id`, `kind`, `sealed`, plus `device_hash` for a device
or `credential_id` for PRF. The account's app routes resolve the OAuth client ID
through `app_registry` and check `effective_app_access` on every call.
`GET /api/keyring/app` accepts a signed, live KyIdentity OAuth **access token**
in `Authorization: Bearer`. It reads only that token's own client and subject
and verifies its registered token/session and current effective app access.
Apps cannot read SRK wrappers or write app envelopes with their tokens.
App keys are never placed in OIDC tokens or claims; cross-origin apps obtain
their plaintext subkey through the OIDC key handoff below. Rotating a subkey
replaces the prior envelope. Coordinate re-encryption or retention of the old
key in the app before rotation.

## Registering hosted Calendar

Register one confidential OAuth client with ID `kycalendar` and the exact redirect
URI `https://<calendar-host>/api/sso/kysignon/callback`. KyQuickStart's Calendar
catalog supplies this registration during installer setup. For an existing client,
verify its registered URI against the configured Calendar origin. Enable Calendar
for the customer organization and grant the member application access. Its keyring
handoff uses the same client ID, callback and PKCE code exchange as sign-in.
Hosted Calendar key delivery requires an active member browser session in a
customer or default organization. A dedicated administrator in either organization
can also use this handoff after MFA when the account has effective Calendar access
and the exact `kycalendar.admin` role, assigned directly or through a live group.
The administrator sets up the root and Emergency Kit on first use. Settings
shows **Suite keyring** while the session is eligible. Its only app slot is
`kycalendar`. The same device evidence or single-use step-up required for
members is required to attest delivery. KyIdentity rechecks eligibility when
completing the handoff and issuing tokens. An export-only member session gets
Calendar's key as it gets any other app's: only a key that already exists, and
read-only (below). A dedicated administrator has no export-only session here.
Once the organisation is active again, such a session counts as an ordinary one.
Registration alone does not enable the hosted Calendar web client.

## Cross-origin OIDC key handoff

An OIDC client on another origin can receive its own 32-byte plaintext app
subkey during authorization code sign-in without exposing the Suite Root Key
to the app or plaintext keys to the server.

1. Before redirecting the browser to `GET /oauth/authorize`, the app generates
   an ephemeral X-Wing key pair (32-byte seed, 1216-byte public key),
   encodes the public key in canonical unpadded base64url (1622 characters), and passes it as a single `keyring_pk` query parameter alongside
   PKCE (`S256`), `state` and its OIDC `nonce`. An omitted nonce binds as the empty string.
   Retain the private seed through the callback, bound to this sign-in's state/nonce:
   memory works for a popup flow; a top-level redirect needs RP-owned browser storage
   such as IndexedDB with a short expiry. WASM seeds are extractable byte arrays,
   not WebCrypto non-extractable keys. Never send the seed to a server or log it;
   delete it after one callback or expiry.
   Legacy RPs may still send their 65-byte P-256 SEC1 public point (87 characters).
   The key length selects the suite; invalid X-Wing keys fail without a downgrade. `keyring_pk` with `prompt=none` returns
   `interaction_required`; duplicate or invalid values return `invalid_request`.
2. After normal authentication, MFA enrollment, password-change and
   `effective_app_access` checks succeed, KyIdentity checks whether the account
   is eligible for a suite keyring. Hosted Calendar uses the admission rules
   above for members and dedicated administrators. Staff and workstation
   sessions have no keyring access. Other apps omit the handoff for administrators.
   An export-only member session can use an app's handoff, Calendar's included,
   only when the app has a live key, and the page is read-only there: trusted-browser, passkey PRF
   or `KYR1` unlock, no trust, transfer, setup, provisioning or step-up, and the
   code can attest delivery with the active device capability. Eligible member sessions are redirected (`302`,
   `Cache-Control: no-store`) to `/keyring-handoff?interaction=<raw>` bound to
   the `kyidentity_authorization_browser` cookie and the active session
   (ten-minute TTL).
3. On a trusted browser whose local device wrapper and active app subkey exist,
   `/keyring-handoff` unwraps the SRK and target app subkey automatically with
   no extra click. Otherwise it offers inline unlock (passkey PRF, KYT3
   approval from another browser, or `KYR1` Emergency Kit), first-time keyring
   setup, first-time app key provisioning, or, where that is of use, continuing
   without an encryption key.

   `web/src/withoutKey.ts` decides that per app and names what is missing. On
   hosted, Mail, Notes, Drive, Chat and (for members) Calendar open nothing
   without their key, so the page offers only **Cancel sign-in** beside the ways
   to unlock. Vault keeps the way on, because an account may have a Vault master
   password, and so does a dedicated Calendar administrator, who can manage
   Calendar but not sign. Self-hosted installs and other apps always keep it. A
   revoked app key and an export-only session keep it too, unchanged. When an app
   learns to open without its key, or stops doing so, change that file with it.

   Each first-time setup makes a new Emergency Kit, so the page says that only the
   one it shows counts. A setup refused with `409` because a keyring exists
   meanwhile discards that kit and loads the page again to unlock.

   On hosted, KyIdentity tells the app that the key was delivered only on one of
   two proofs. A browser that the account trusts sends its device capability: a
   trusted browser at once, and one that has just been trusted, or has just set
   up the keyring, straight afterwards. Whoever unlocks without trusting the
   browser confirms it with a second factor instead: a step-up grant for exactly
   `POST /api/user/keyring/handoff/{id}/complete`, asked for before the key is
   sent. Cancelling that confirmation completes nothing. Continuing without a key
   sends no proof.

   Right after a first-time setup on hosted, the page makes the first key of this
   sign-in's app through `.../provision-app` without another confirmation, in the
   same page run as the setup and its step-up. An app whose key exists or was
   revoked, a later visit, and every self-hosted install keep the ordinary way:
   the page offers **Enable encryption**.
4. Once the plaintext app subkey is ready, the KyIdentity page calls
   `POST /api/user/keyring/handoff/{id}/complete`, which rechecks app access
   and atomically deletes the interaction while inserting a fresh single-use
   authorization `code`. For an X-Wing recipient, the page seals through `pqwasm` with AAD `H`:
   `["ky-keyring/1","handoff-xwing/2",issuer,org_id,user_id,keyring_version,client_id,key_version,code,redirect_uri,recipient_key,nonce]`.
   HPKE info is `UTF8("kyidentity/keyring-handoff/2") || 0x00 || H`. The nonce is
   supplied from the original authorization interaction, not browser input. Output
   uses the same 1169-byte helper packet as transfer, with `sender_key: "xwing:1"`.
   Domain labels separate handoff from transfer; all account and authorization
   coordinates are authenticated. No zero-salt classical KDF runs on this path.

   **Only for a legacy P-256 recipient**, generate an ephemeral P-256 sender pair,
   derive ECDH and use HKDF-SHA256 with 32 zero salt bytes, AES-256-GCM and the
   unchanged legacy AAD:
   `["ky-keyring/1","handoff",issuer,org_id,user_id,keyring_version,client_id,key_version,code,redirect_uri,recipient_key,sender_key]`.
   Its `sender_key` remains the sender's 65-byte SEC1 point and `sealed` remains
   the 60-byte nonce/ciphertext/tag envelope. This compatibility path cannot be
   selected by a failed X-Wing seal/open.
5. The page zeroes all local key material and redirects via
   `window.location.replace` to
   `<redirect_uri>?code=<code>&state=<state>#kh=<sealed>&kh_pk=<sender_key>&kh_kv=<key_version>&kh_rv=<keyring_version>`.
   Because the sealed subkey lives strictly in the URL fragment, it is never
   sent to any HTTP server or access log. The app clears `window.location.hash`
   immediately, exchanges `code` via PKCE, confirms `issuer`, `org_id`, `sub`
   (`user_id`), `client_id` and `redirect_uri`, opens `kh` with its ephemeral
   private seed (or legacy private key) using the same info/AAD, and discards the ephemeral key pair.

`kh_pk=xwing%3A1` explicitly identifies the new fragment format. Upgraded RPs
must validate that marker and the helper packet version, confirm the original
nonce and authorization coordinates after PKCE exchange, and refuse downgrade.
Existing RPs keep their P-256 fragment byte format until their own JS upgrades.
This repository changes no RP deployment. URL regression tests exercise a full
OIDC authorize/login/complete/exchange flow for both key sizes, and require the
representative authorize and callback URLs to fit 2048 characters. Longer RP
redirect URIs, state or scopes can exceed that budget; verify the actual deployment's
browser/proxy request-line limits (use at least 8 KiB) before rollout.

## Browser build

`web/build-pq.mjs` builds the **go.mod-pinned** `ky-primitives/cmd/pqwasm` with
`-trimpath`, uses the image's exact Go 1.27.4 toolchain, and copies its matching
`wasm_exec.js`. Keep that script toolchain in step with the Docker Go stage. `npm run dev`, `npm test`
and `npm run build` run this first and require Go as well as Node. Docker builds
the same helper in its pinned Go stage before Vite; CI installs that Go version
for the web job. Vite emits content-addressed assets. WASM and `.pq/` are ignored,
never committed; always build the frontend before building a shipping Go binary.
The browser lazily loads same-origin runtime/WASM assets only when X-Wing is used.
CSP allows `wasm-unsafe-eval` for compilation, with JavaScript `unsafe-eval` still
refused. The WASM is about 4.2 MB raw / 1.2 MB gzip; configure proxy compression
for `application/wasm`. The runtime does not use a CDN or fetch third-party code.
Vitest executes the actual WASM against upstream vectors and committed Go/browser
keyring packets; Go independently reconstructs and authenticates the same transcripts.

If `complete` fails, the interaction is still live: the page wipes all key
material and offers **Try again** (reloads the interaction and unlocks again)
and **Cancel sign-in**. If sealing or redirecting fails after `complete`
succeeded, the interaction and its code are spent: the page wipes key material,
drops the code and offers **Restart sign-in**, an OAuth error redirect
(`error=server_error`, `state`, no `code`) so the app starts a fresh
authorization with a new `keyring_pk`.

Missing, unreleased or expired items return 404. Denied access and missing or
spent grants return 403. Conflicts and count limits return 409. Excessive
request rates return 429. The limits are 16 device/PRF wrappers,
one recovery wrapper, 128 app slots (including revoked versions), and four
live transfers per account with at most one per requesting session; an eleventh
transfer creation in an hour returns 429. Transfers expire after five minutes. Revoking an approving device
also cancels its unclaimed approvals. Bearer-token reads are limited to member accounts. Staff have no keyring access.

Disablement ends access and drops transfers. Permanent deletion or erasure purges
that subject's encrypted keyring through scoped deletion and foreign keys. The
restore marker drops transfers and login grants and preserves durable envelopes
from the snapshot. Restoring a snapshot can bring back earlier recovery and
revocation state. An Emergency Kit must match the restored recovery wrapper.
After a restore with PostgreSQL's own tools, `kyidentity carry-keyrings` brings the envelopes
from the database before the restore into the restored one, per person all or none:
[RESTORE.md](RESTORE.md#carry-the-keyrings-over). It copies ciphertext and opens nothing. A linked
wrapper goes along only if the restored database has its passkey, with the same credential, for
the same person. Without the carry, a removed data passkey opens data again after a restore;
`fence-restored-database --drop-passkey-links` deletes every linked wrapper
([RESTORE.md](RESTORE.md#passkeys-that-open-data)).
