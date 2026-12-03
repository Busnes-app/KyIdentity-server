# OPAQUE password sign-in, design

Date: 2026-12-01. **Status: proposed.** The owner decided the move. The defaults in
[Owner decisions](#11-owner-decisions) are recommendations, and the build starts on them
until the owner answers. Nothing here is built yet.

**Owner decision, 1 Dec, verbatim:** "Do a move of KyIdentity directly to OPAQUE. If we can
see a user's key, even briefly, we can be compelled to hand it over."

**The invariant.** No Zentri.me server, KyIdentity included, ever receives a user's password
or anything it can derive offline from it, not even briefly in memory. This holds for
sign-in, sign-up, activation, reset, change, admin set, step-up, recovery and directory
sync. Two limits are stated plainly in [§10](#10-limits):

- the server's stored record still permits offline guessing for whoever holds both the
  record and the OPRF seed;
- the self-hosted upgrade path in [§4](#4-migration-that-never-sees-the-password) receives
  a value the server already stores.

Line references are to KyIdentity-server `master` `6f9f27e` unless a prefix names another
repo. "Unproven" marks a claim this note didn't check in code or by running it.

## 1. Where KyIdentity sees a password today

### 1.1 In this repo

Every path goes through `internal/auth/password.go`. It uses Argon2id with `DefaultParams`
m=64 MiB, t=3, p=4, a 16-byte salt and a 32-byte key. The hash is stored as a PHC string in
`users.password_hash`. There is no pepper.

`password_hash` also serves as a credential version stamp:

- `ProvenPasswordHash` guards session and MFA token creation (`store.go:1237`, `:2218`,
  `mfa.go:812`).
- `QueueDirectoryPassword` uses it for compare-and-swap (`store/ad.go:220-229`).
- `ad_passwords.password_tag` is `sha256(password_hash)` (`store/ad.go:200`).
- The empty string means "no password" (`stepup_handlers.go:66`, `oauth.go:719`,
  `webauthn_handlers.go:114,190`).

OPAQUE needs a credential version for all of these (§4.6).

| # | Path | Where | What it does with the password | OPAQUE replacement |
|---|---|---|---|---|
| P1 | Sign-in | `POST /api/auth/login` (`server.go:168`), `auth_handlers.go:84`, verify `:134`, dummy `:122` | Receives the plaintext and verifies it with Argon2id | OPAQUE login, `login/start` + `login/finish` (§2.4) |
| P2 | Step-up | `POST /api/auth/step-up` (`server.go:210`), `stepup_handlers.go:98`, verify `:139` | Plaintext, verified | The same OPAQUE login, bound to the step-up operation |
| P3 | Activation | `POST /api/auth/activate` (`server.go:169`), `onboarding_handlers.go:148`, hash `:179`, AD `:200` | Plaintext, policy check, hash, sealed to AD by the server | OPAQUE registration authorised by the token. AD is sealed by the client (§5). |
| P4 | Reset | `POST /api/auth/password/reset` (`server.go:170`), same `Redeem` | As P3 | As P3 |
| P5 | Change | `POST /api/user/password` (`server.go:224`), `onboarding_handlers.go:315`, verify `:326`, hash `:351`, AD `:375` | Current and new plaintext | OPAQUE step-up (proves the current password), then OPAQUE registration |
| P6 | Admin create with password | `POST /api/admin/users` (`server.go:328`), `admin_handlers.go:95`, hash `:140` | Plaintext chosen by the admin | Removed. The user gets an activation link (§7). |
| P7 | Admin set | `PUT /api/admin/users/{id}` (`server.go:329`), `admin_handlers.go:189`, hash `:227`, AD `:338` | Plaintext chosen by the admin | Removed. A reset link replaces it (§7). |
| P8 | CLI `bootstrap-admin` | `cmd/kyidentity/main.go:105`, hash `:675` | Reads stdin or generates a password, hashes it | Prints a one-time activation link (§7) |
| P9 | Start-time bootstrap | `BOOTSTRAP_ADMIN_PASS`, `main.go:498`; generated password written to `<data>/first-run-password.txt` | Plaintext in config and on disk | Removed. The first run writes a one-time activation link to the same file, 0600. |
| P10 | `apply-setup` | `setup.go:275` reads `admin.password` / `everyday.password`, hash `:283` | Plaintext files | The setup writes activation links instead of passwords |
| P11 | AD/Samba sync | `queueDirectoryPassword` (`api/ad_handlers.go:22`) → `QueueDirectoryPassword` (`store/ad.go:212`) → `adpass.Seal` (`adpass.go:130`) | The server seals the plaintext to the DC agent's X-Wing key | The client seals to each agent key, and the server relays ciphertext (§5) |
| P12 | Hosted consumer onboarding | `docs/superpowers/specs/2026-11-30-hosted-onboarding-recovery-design.md` §1 and "Forgotten password" (designed, not built) | Would hash a password set at onboarding and at reset | OPAQUE registration with the onboarding grant or reset ticket as authority |

Checked and **not present**:

- A ROPC grant. `/oauth/token` accepts only `authorization_code`, `refresh_token`,
  `jwt-bearer` and the device code (`oauth.go:120`).
- Basic auth for users. Basic auth is only for client credentials
  (`oauth_handlers.go:327,446`).
- An LDAP server. `internal/sync/ad.go` is a client binding with a service account.
- Forward-auth password handling. It uses session and OIDC redirects.
- App or device passwords.
- Passwords in SCIM or HR inbound. A `password` attribute is refused
  (`scim_inbound_handlers.go:326`).
- MFA recovery codes don't involve the password. They are HMACs (`mfa.go:222`).
- Logging. `LOGGING.md:16` forbids logging passwords and bodies, nothing dumps a request,
  and `PasswordHash` fields are `json:"-"`.

### 1.2 Across the org

Every repo was read at `origin/<default>` on 1 Dec.

**No production client outside this repo sends a password to KyIdentity.** The web sign-in
page is the only production password client.

| Client | What it sends to KyIdentity today | Replacement |
|---|---|---|
| KyQuickStart `test/e2e` (master `62855fa`) | Login: `credential_signon_test.go:101` and 10 other `*_kube_test.go` files. Step-up: `identity_admin_kube_test.go:95,101`. Admin create with password: `:164`. Change: `:170`. | A Go OPAQUE client package (§11, PR 4). Admin create becomes an activation link. |
| KyQuickStart bootstrap | `BOOTSTRAP_ADMIN_USER` (`internal/catalog/apps/kyidentity/compose.yaml.tmpl:22`), with the password set by KyIdentity on the server | Read the activation link that P9 writes |
| KyCalendar `e2e/suite` (main `d64d07c`) | Login `kyidentity_test.go:121`. Step-up `:135`. Activate `scenarios_test.go:82`. Login `:299,658`. Change `smoke_test.go:387`. | The same Go client |
| KyMessage-Server `scripts/matrix-acceptance/kyid-admin.sh` (master `439babc`) | Login `:50,67`, step-up `:52`, change `:55` | The Go client, built as a small CLI |
| Browser harnesses (KyQuickStart `notes_browser.mjs:125,139`, KyMessage-Server `e2e.mjs:68`) | Type into the sign-in form | No change. The form runs OPAQUE. |
| Mac workstation, XCreds 5.9 | Auth code + PKCE in a web view. XCreds `get_pw.js` reads the typed password from the element `id="password"` on the KyIdentity page to set the local Mac password. | The password stays in the browser (the client). Keep `<input id="password">` in the sign-in DOM. "Require a password" means an OPAQUE password proof in this interaction. |
| Linux workstation, Himmelblau | Device grant, approved in a browser. The desktop never handles the password. | No change |
| Windows / AD connector | KyIdentity seals the plaintext (P11) | §5 |
| KyAuth Android, iOS, Linux; KyPost Linux and Mac; kydrive-desktop; KyDrive Android (production); KyQuickStart-AI; kyverify; zentri-billing | Nothing found | None |

Outside KyIdentity, other suite servers keep **their own local password accounts**, which
KyIdentity never sees:

- **Plaintext to the app, verified with `ky-primitives/password`:** ky-server-base,
  KyMessage-Server, KyMessages-Native, kydrive-server, KyPulse, KyYard, ky-dashboard,
  kyguard, KyCalendar single-tenant, KyRecovery `/api/auth/login/local` and KyDNS.
- **A client-derived PBKDF2 `authSecret`:** KyPost-Server and KyNotes. It is not plaintext,
  but it is derived from the password and allows offline guessing.

The invariant names every Zentri.me server, so these are owner decision **O9**.

## 2. Protocol

### 2.1 RFC 9807 configuration

RFC 9807, "The OPAQUE Augmented PAKE Protocol", IRTF/CFRG, July 2025
(<https://www.rfc-editor.org/rfc/rfc9807.html>).

| Item | Choice | Why |
|---|---|---|
| OPRF | ristretto255-SHA512 | The first recommended configuration in §7, and the default of both chosen libraries |
| KDF / MAC / Hash | HKDF-SHA-512 / HMAC-SHA-512 / SHA-512 | Matches the OPRF |
| AKE | 3DH over ristretto255 | RFC 9807 §6.4 |
| KSF | Argon2id, m=65536 KiB (64 MiB), t=3, p=4, 64-byte output (Nh), the RFC's 16 zero bytes as salt | RFC 9106 §4's second recommended option, which is also the default in `@serenity-kit/opaque` (`memory-constrained`) and `bytemare/ksf`. The two libraries therefore agree with no custom settings, and the cost matches today's server hash. |
| Context | empty | `@serenity-kit/opaque` hard-codes `None`. Downgrade is prevented instead by one fixed configuration per record version (`opaque_records.version`). Changing anything in this table is a new version with re-registration at the next sign-in. |
| server_identity, client_identity | nil, so each defaults to its public key (RFC 9807 §4) | Usernames and email change, and the user ID isn't known to the client before sign-in. The RFC says applications without other identity notions SHOULD leave them nil. |
| credential_identifier | `users.id` | Stable and never reused, as RFC 9807 §5 requires |

**Go clients must set the salt explicitly.** `bytemare/opaque`'s client default salt
differs from opaque-ke's. Go clients pass `KSFSalt: make([]byte, 16)`, `KSFLength: 64` and
the parameters above. PR 2's cross-implementation test registers with the Go client and
signs in with the browser library, and it fails if the two disagree.

**Argon2id timing.** On a desktop the WASM cost is about 0.2–1 s. Measurements: hash-wasm
at 64 MiB/t=3 takes 165–175 ms; serenity-kit's finish takes about 1 s on an M1. On a
mid-range phone, 1.5–3 s is an **unproven** estimate. PR 3 measures it on a real phone. If
it exceeds about 1.5 s, the fallback is version 2 with m=46 MiB, t=1, p=4, which is above
the OWASP minimum. Each record stores its KSF version, so this is a re-registration, not a
flag day. The work runs in a Web Worker, as #354's proof of work does.

**The server's cost per sign-in falls from 64 MiB of Argon2 to a few group operations.**
This retires the Argon2 slot pool (`argonSlots`), the busy 503 and remediation finding H3
for every password path. An online guesser must now run the KSF itself, once per guess.

### 2.2 Libraries

All facts were checked on 1 Dec 2026.

| Library | Language and reach | Version | RFC 9807 final | Audit | Licence | Maintenance |
|---|---|---|---|---|---|---|
| [`bytemare/opaque`](https://github.com/bytemare/opaque) | Go | v0.18.0, 2026-03-24 | Yes. Maintained by an RFC 9807 author; ships `tests/vectors.json`. | **None.** The README says it isn't independently audited. | MIT | Active, single maintainer. Deps: `bytemare/ecc`, `hash`, `ksf`, `gtank/ristretto255`, `filippo.io/edwards25519`, `x/crypto`. |
| [`opaque-ke`](https://github.com/facebook/opaque-ke) | Rust; WASM through serenity-kit | 4.0.1, 2025-11-03; 5.0.0-pre.0, 2026-11-13 | Yes from 4.0.0, whose tests use the RFC 9807 vectors | [NCC Group, 2021](https://www.nccgroup.com/media/0uspzge5/_ncc_group_whatsappllc_opaque_report_2021-12-10_v13.pdf), of v0.5.0 (an early draft); fixes in 1.2.0. Nothing since. | MIT / Apache-2.0 | Active, Meta |
| [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque) | Browser and Node via WASM; React Native via `react-native-opaque` | 1.1.0, 2026-02-01, on opaque-ke 4.0.0 | Through opaque-ke | [7ASecurity, 2023](https://7asecurity.com/reports/pentest-report-opaque.pdf), OTF-funded: no directly exploitable issues | MIT | Active |
| [`cloudflare/opaque-ts`](https://github.com/cloudflare/opaque-ts) | TypeScript | — | No (draft-07, scrypt) | — | BSD-3 | Rejected |
| [`cloudflare/opaque-core`](https://github.com/cloudflare/opaque-core) | Go | — | No (old draft; "DO NOT use in production") | — | — | Rejected |
| [`libopaque`](https://github.com/stef/libopaque) | C with JS, Java, Python and Go bindings, no Swift | — | Unproven | — | LGPL-3.0 | Rejected: licence and unproven draft level |
| [`aldenml/ecc`](https://github.com/aldenml/ecc) | C with JS and Java | — | No (draft-12) | — | — | Rejected |

CIRCL has an OPRF but no OPAQUE (unproven).

Advisories:

- **opaque-ke:** none.
- **RUSTSEC-2026-0387 (`crypto-bigint`):** reaches only the P-256 path, which we don't use.
- **RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512):** nightly-only, and doesn't affect WASM.
- **bytemare/opaque:** none published.

**Recommendation (O1):**

- **Server:** `bytemare/opaque` v0.18.0, pinned. It is the only RFC-final Go implementation.
- **Browser:** `@serenity-kit/opaque` 1.1.0, pinned. It is opaque-ke under two audits.
- **Native:** nothing needed today (§1.2). If a native client ever handles passwords, it
  wraps the same opaque-ke version with UniFFI, so one KSF implementation serves every
  client.

The server library being **unaudited** is the main risk. Mitigations:

- vectors and a cross-implementation test (below);
- a careful internal review of the server-side code paths: `GenerateKE2`, `LoginFinish`,
  `RegistrationResponse` and fake records;
- an external audit of the integration before hosted launch, which is O1's second half.

### 2.3 Interop proof, required in CI

1. **RFC 9807 Appendix C vectors against the Go server.** These are the C.1 real and C.2
   fake-record vectors for the ristretto255 configuration, from
   [cfrg/draft-irtf-cfrg-opaque `poc/vectors/vectors.json`](https://github.com/cfrg/draft-irtf-cfrg-opaque/tree/master/poc/vectors),
   pinned by commit and SHA-256 in `testdata`. They run in `go test`.
2. **The same vectors against the browser library.** The pinned `@serenity-kit/opaque` is
   driven through its exported functions with fixed randomness where it allows it. Where it
   doesn't, the test checks opaque-ke's own vector run at the pinned version and records
   its result. This runs in the CI `web` job.
3. **Cross-implementation test.** A real `@serenity-kit/opaque` client in Node registers and
   signs in against the Go server code, through a small test binary. It covers:
   - register, then sign in;
   - matching session keys on both sides;
   - matching `export_key` across two sign-ins;
   - a wrong password fails;
   - an unknown user gets a fake record and fails the same way.

   This runs in CI. A test that runs only locally doesn't count.

### 2.4 Messages and routes

Messages are base64url without padding, serenity-kit's wire form. Every route keeps #354's
proof of work, campion's limits and the existing lockout. The lockout reserves an attempt
before KE2. Proof-of-work pricing and spray detection count a failed `finish` or an
unfinished `start` after its 60-second expiry, shared across replicas; they do not count
live handles. See [Proof of work](../../PROOF-OF-WORK.md#password-spraying).

| Route | Request | Response |
|---|---|---|
| `POST /api/auth/opaque/login/start` | `username`, `ke1`, `interaction?`, `operation?` (step-up), PoW | `handle`, `ke2`, `ksf` (version and parameters) |
| `POST /api/auth/opaque/login/finish` | `handle`, `ke3` | Today's login result: MFA challenge, session or interaction redirect |
| `POST /api/auth/opaque/register/start` | Authority (one of: activation or reset token, onboarding grant, a fresh step-up proof bound to `password_change`) plus `registrationRequest` | `registrationResponse`, `ksf`, `directory` (§5) |
| `POST /api/auth/opaque/register/finish` | Authority, `registrationRecord`, `directory` ciphertexts | `204`. In one transaction: spend the authority, store the record, bump the credential version, queue the ciphertexts, revoke other sessions as reset does today. |

`login/start` keeps the 3DH server state, meaning the expected client MAC and session key.
It is sealed under the encryption key in a new `opaque_logins` table, keyed by a random
handle with a 60-second expiry and single use. The state therefore survives across
replicas, and a replayed `ke3` fails.

Unknown, locked and refused accounts get a fake response that looks the same (§3.3), and
fail at `finish`. Timing is constant within the library, and `finish` does the same database
work on every path. A test asserts the response shapes and sizes are equal.

Registration is stateless on the server. `RegistrationResponse` depends only on the seed and
`credential_identifier`.

**The plaintext endpoints are removed in the same PR that adds these routes:**

- `POST /api/auth/login`, `/api/auth/step-up` with `password`, `/api/auth/activate`,
  `/api/auth/password/reset` and `/api/user/password`;
- the admin `password` fields.

A request that still carries a `password` field gets `400 password_not_accepted`, and the
field is never read. A test feeds every route a `password` field, checks no handler struct
has one, and checks no log line contains the sentinel password. It fails if anyone
reintroduces a plaintext field.

## 3. Secrets on the server

### 3.1 Where they live

The server has two OPAQUE secrets:

- the 64-byte `oprf_seed`;
- the ristretto255 AKE key pair.

Both are derived from the existing encryption key, so they need no new file or setting:

```
oprf_seed = HKDF-Expand(DeriveKey(encKey, "kyidentity:opaque:v1:oprf-seed"), "", 64)
ake_sk    = HashToScalar(DeriveKey(encKey, "kyidentity:opaque:v1:ake-key"))
```

- **Backup.** The secrets are backed up with the encryption key, which every install
  already must back up (`docs/RESTORE.md`). Losing the encryption key already makes sealed
  rows unreadable. It now also makes every OPAQUE record unusable, which `RESTORE.md` will
  say.
- **Rotation.** The labels carry `v1`. Because the identities are nil, the server public
  key is bound into each envelope, so rotating the seed or the AKE key means
  re-registration:
  - the server keeps the old version for old records;
  - after a successful sign-in on an old record, the client registers again under the new
    version in the same flow, with no extra prompt;
  - records still old at a set deadline require a reset.

  The encryption key itself has no rotation today. That doesn't change here.

### 3.2 What each leak reveals

| Leak | Reveals | Offline guessing? |
|---|---|---|
| Database only | Each record: client public key, masking key, envelope. Usernames. | **No.** Each user's OPRF key comes from the seed, so no guess can be tested and nothing can be precomputed. Sign-in needs the user's private key, which only the envelope holds, and the envelope opens only with the password. |
| Seed and AKE key only | Nothing about any user | No |
| Database, seed and key | Everything the server has | **Yes, per user, at the full KSF cost** (64 MiB Argon2id per guess per user). There is no cheap precomputation across users. This is inherent to every aPAKE: the server can always test a guess against its own record. It is the same cost as stealing today's Argon2id hashes, but now the attacker needs the key as well as the database. |
| A recorded TLS-protected exchange | Nothing today | Only for a future quantum attacker who also breaks TLS (§10) |

**Backups.** Until the deadline in §4 has passed, existing backups still hold legacy hashes
until they expire, after 14 days of PITR and 35 days for noncurrent objects in the hosted
kit. Self-hosters keep their own retention, and the upgrade notes say so.

### 3.3 Unknown users

RFC 9807 §6.3.2.2 and §9.1 require a fake record for unknown users. The RFC recommends
creating it once and storing it. KyIdentity derives it once from the encryption key instead
(`kyidentity:opaque:v1:fake-client-key` and `fake-mask`), with an all-zero envelope. That
has the same effect: one fixed, secret record per install, with no extra table.

For an unknown username, the server uses that fake record with
`credential_identifier = HMAC(DeriveKey(encKey, "kyidentity:opaque:v1:fake-id"), lower(username))`.
Repeated probes for the same name therefore get the same OPRF key, as a real account would.

## 4. Migration that never sees the password

### 4.1 Hosted

Hosted has no real users yet, and the hosted build is OPAQUE-only from its first release:

- the legacy path below is compiled out under `kyhosted`;
- a hosted install refuses to start if any `users.password_hash` is non-empty.

### 4.2 Self-hosted: the coordinator's proposal, evaluated

The proposal works like this:

1. The server sends the stored salt and parameters, or a deterministic fake for unknown
   accounts.
2. The client computes Argon2id and sends the 32-byte result `H`.
3. The server compares `H` with the stored hash in constant time.
4. The client registers OPAQUE, and the server deletes the hash.

The server learns nothing it didn't already store. Four problems need fixing, though:

1. **Pass-the-hash, and it is a regression.** While the window is open, the stored hash *is*
   a password. Anyone holding `H` can send it and sign in: a database copy, a backup, a
   replica or a log of the column, **including every copy taken before the upgrade**.
   Today a stolen hash still has to be cracked offline. Under the bare proposal it would
   be enough to take over the account, because the thief would also register their own
   OPAQUE record. Keying the column at upgrade time (§4.3 step 1) protects only copies
   made after the upgrade.
2. **Enumeration by response type.** If the server answers "OPAQUE" for upgraded accounts
   and "legacy" for the rest, the answer shows which accounts exist and which have
   upgraded.
3. **Literal reading of the invariant.** `H` is derived from the password, so the server
   *receives* something it could guess against offline, although it already holds the same
   value.
4. **Upgrade observable by polling.** If an account's legacy salt switches from real to fake
   when it upgrades, anyone polling `login/start` learns that the account exists and signed
   in.

Point 3 is a bounded exception to the invariant. It applies only to self-hosted accounts
whose hash the server already holds, and it closes for each account at that account's
first sign-in. **It is owner decision O3. I don't decide it myself.**

### 4.3 The improved proposal (recommended default)

1. **Key the stored hashes at upgrade time.** A new migration rewrites every non-empty
   `password_hash` into `legacy_verifier = HMAC-SHA256(DeriveKey(encKey, "kyidentity:legacy-verifier:v1"), H)`
   and keeps the salt and parameters in their own columns. `password_hash` becomes `''`.
   Two things follow:
   - From the upgrade onward, a database copy alone allows neither offline guessing nor
     pass-the-hash.
   - Even the server compares only `HMAC(K, H_received)` with the stored value.
2. **`H` alone never upgrades an account.** This closes problem 1 for copies made before
   the upgrade. `legacy/finish` with a correct `H` proves only "this caller has the old
   hash". Before any OPAQUE record is stored, the caller must also pass a second, live
   proof:
   - **if the account has an enrolled second factor:** that factor, through the normal MFA
     step (passkey, TOTP or KyAuth). It is required even where policy would skip MFA for
     this sign-in.
   - **if it has none:** a one-time code mailed to the account's verified address, valid
     for 10 minutes and single-use. This is the same proof a reset needs, so the legacy
     path is never weaker than "forgot password".
   - **an account with neither** can't upgrade through this path. It needs an admin-issued
     reset by mail (§7).

   A successful upgrade mails the user ("your sign-in was upgraded"). Without the second
   proof, a pre-upgrade hash is worth no more than it is today: it needs offline cracking,
   and the password alone can't sign in either.
3. **Uniform answers.** While the window is open, `login/start` always returns both:
   - a KE2, which is fake when there is no OPAQUE record;
   - a legacy salt and parameters, which are deterministic fakes, `HMAC(fake-key, lower(username))`,
     when the account never had a legacy hash. An account that upgraded **keeps answering
     with its old real salt**, which stays in the salt column after the verifier is
     deleted. Its answer therefore never changes, which closes problem 4.

   The client tries the envelope first. Only if it can't open the envelope does it compute
   the legacy `H` and send `legacy/finish`. Upgraded, legacy and unknown accounts get the
   same shapes, so nothing tells them apart. The cost is a second Argon2id in the browser
   after a wrong password, and only while the window is open.
4. **One flow.** `legacy/finish` carries `H` and a `registrationRequest`. After the second
   proof it is answered with a `registrationResponse`. `register/finish` then:
   - stores the record;
   - deletes the verifier;
   - bumps the credential version;
   - creates the session; MFA was already passed as the second proof;

   all in one transaction. A failure leaves the account on the legacy verifier, never with
   neither credential.
5. **Bound the window.** One setting picks the mode, `KYIDENTITY_LEGACY_PASSWORDS`:
   - `upgrade` (the default) opens the window. `KYIDENTITY_LEGACY_PASSWORD_UNTIL` defaults
     to the upgrade date plus 90 days and must lie 30–180 days after the upgrade. A value
     outside that range refuses startup rather than being silently clamped.
   - `reset` is O3's option B. It runs no window: at upgrade, every verifier is deleted and
     every account is marked reset-required. `KYIDENTITY_LEGACY_PASSWORD_UNTIL` must be
     unset with `reset`.

   Then:
   - The admin dashboard shows how many accounts haven't upgraded.
   - After the deadline, a startup task deletes every remaining verifier and marks those
     accounts reset-required. Their next step is a reset link, sent by email or issued by
     an admin.
   - The legacy path is removed from the code in the release after the longest window.
6. **The legacy path keeps every sign-in defence:** PoW, limits, lockout and audit.
   `legacy/finish` failures count as failed sign-ins, and so do failed second proofs.
7. **Operators are told** in the upgrade notes that any database or backup copy made before
   the upgrade holds unkeyed hashes. Step 2 means such a copy can't sign anyone in, but it
   still allows offline cracking, as it does today. Those copies should expire on the
   normal schedule.

### 4.4 Rollback that never needs plaintext

- **Additive releases.** Release N adds `opaque_records`, `opaque_logins` and the legacy
  columns, and removes the plaintext routes. Dropping `password_hash` waits for the release
  after the deadline.
- **A binary-only rollback works only between releases with the same schema version.**
  Startup refuses a database newer than the binary (`internal/store/migrations.go:142`), and
  that rule stays.
- **Rolling back across a migration means restoring the database backup taken just before
  the upgrade** (`RESTORE.md`), together with the matching release. Any OPAQUE
  registrations made since are lost, and those users sign in as they did before.
- **Every release from N onward is OPAQUE-only**, so restoring to any of them never needs
  plaintext. Fixes after N ship as new releases (roll forward).
- **Restoring the pre-N backup with a pre-OPAQUE release reopens the plaintext path.** The
  upgrade notes say this is the operator's explicit choice and outside the guarantee.

### 4.5 Why not reset-only?

O3's alternative, B, is a forced reset for every self-hosted account at upgrade, with no
legacy path. It meets the invariant literally from day one. Its cost is real, though:

- every user of every self-hosted install needs a working mailbox and a reset;
- accounts without email need an admin-issued link.

The recommended default is A, the improved proposal. B is the same release with
`KYIDENTITY_LEGACY_PASSWORDS=reset`.

### 4.6 Credential version

The credential version is a new `users.credential_version` integer, bumped on every
registration, legacy upgrade and deadline wipe. It replaces `password_hash` everywhere that
column served as a stamp (§1.1): `ProvenPasswordHash`, the AD compare-and-swap and
`password_tag`. "Has a password" becomes "has an OPAQUE record, or a legacy verifier while
the window is open".

## 5. Directory sync (AD/Samba)

Today the server seals the plaintext to each DC agent's key (P11; `docs/ACTIVE-DIRECTORY.md:23-30`
calls this an accepted risk). Under OPAQUE the server never has it.

**Sealing.** The **browser** seals the new password to each agent's X-Wing key during
`register/start` / `register/finish`. It uses `ky-primitives/cmd/pqwasm`'s `xwingSeal`,
already in the web build. The HPKE `info` stays
`kyidentity-ad-password/<v>\0system\0user\0seq`.

1. `register/start` returns `directory`: for each connector the user is entitled to, it
   gives `system_id`, the agent public key, the key's fingerprint and a **reserved `seq`**.
   The reservation is a row in `ad_passwords` in a reserved state that expires with the
   authority.
2. The client seals to each key and sends the ciphertexts with `register/finish`.
3. The server checks the set of systems and the seqs against the reservation, then signs
   each entry with HybridSig as it does today. It stores the entries in the transaction
   that stores the record. It can't open them.
4. The agent's `GET /api/ad-agent/v1/passwords` and `adpass.Open` are unchanged.

Connectors the user isn't entitled to keep getting the server-generated random lock
(`lockPassword()`), which isn't the user's password. A connector assigned *after* the
password was set still needs a password change, as `ACTIVE-DIRECTORY.md:27` already says.

**How the client gets and verifies agent keys.** A compelled server could hand out its own
key and read the password, so the key's origin matters.

1. **Now.**
   - The agent generates its key on the DC (`dc-agent/main.go:113`) and prints the
     fingerprint.
   - The admin pastes the public key and checks that fingerprint in the admin UI (today's
     flow).
   - The browser takes the key from `register/start`. The web client trusts that key
     exactly as far as it trusts the JavaScript the same server serves, and §10's
     compelled-code limit covers both.
2. **With key transparency** (D7, `ky-transparency`), the target state:
   - The agent's key goes into the cell's KT map under `ad-agent/<org>/<system>` when the
     admin pins it.
   - Clients that verify KT (KyVerify, the native apps) refuse a key without an inclusion
     proof that witnesses have cosigned.
   - The KT log service isn't built yet (ky-transparency README, "Status"), so this step
     waits for it.

O8 asks the owner to confirm this order.

## 6. Password quality without the server seeing the password

- **The check moves to the client.** It reuses sedge's NCSC top-100k list and normaliser
  from #355's history (the commit is posted in `kyidentity-pow`). It runs in the browser on
  activation, reset, change and onboarding, together with the length policy (12–1024).
  `CheckPolicy` leaves the server, because the server has nothing to check.
- **Size.** The list is loaded only on the pages that set a password. If its compressed
  size is above about 300 KB, PR 3 swaps it for a binary fuse filter (about 9 bits per
  entry, about 110 KB, about 0.4% false positives, which refuse a few extra passwords and
  never let a listed one through). The same filter goes into the Go test client.
- **The honest limit.** A modified client can skip the check, and that weakens only its own
  account. Spray detection (#355) stays on the server because it needs no password, and
  PoW stays too.

## 7. Admin-set passwords, bootstrap and recovery

- **Admin set and admin create with password (P6, P7) are removed.**
  - An admin creates the user pending, and the user gets an activation link **by mail to
    the user's own address only** (`AdminIssueLink`, `onboarding_handlers.go:117`).
  - Activation and reset links are **never shown to an admin**. Whoever holds a link sets
    the password, so a link on an admin's screen would let the admin set the user's
    password, and a forced change at first sign-in wouldn't help: the admin would know the
    current password.
  - An account with no mail address can't be activated by an admin. It needs an address
    first (O4).
  - `password_change_required` has no use left on these paths and goes with them.
  - Staff in a customer org already get links by mail only, as the tenancy design says.
- **Bootstrap (P8–P10).**
  - `bootstrap-admin` and first-run print or write a **one-time activation link**, and the
    admin sets the password in a browser.
  - `BOOTSTRAP_ADMIN_PASS` is refused with a clear error naming the replacement.
  - `apply-setup` writes link files.
  - A CLI on the server host is an operator's own process. This still removes it as a
    password handler.
- **Recovery.**
  - Forgotten password → a reset link, or the hosted recovery ticket (P12) → OPAQUE
    registration in the browser.
  - MFA recovery codes stay as they are; they aren't passwords.
  - The Emergency Kit (`KYR1`) is a client-side keyring wrapper and never meets the server.
  - Nothing in recovery routes a password through any server.

## 8. App passwords and legacy protocols

**KyIdentity has no app passwords and no legacy protocol.** Across the suite:

| Protocol | Server | Credential |
|---|---|---|
| CalDAV | KyCalendar (`internal/api/dav_auth.go:288-302`) | A random 256-bit `kc_…` app password (`internal/apppass`), checked locally |
| CardDAV | KyPost-Server (`backend/internal/api/dav_auth.go`) | A dedicated "CardDAV Access" app password, checked locally |
| WebDAV | kydrive-server | Retired (`/dav` is 404). The `drive_app_passwords` table remains. |
| IMAP / SMTP | — | No suite server offers them. KyPost is a *client* to the user's provider. |
| Matrix | KyMessage-Server | MAS uses KyIdentity as its upstream OAuth provider, with passwords off |

**Recommendation (O6):** keep app passwords. They are random credentials the server
generates, at least 128 bits, shown once, scoped per device and protocol, stored as a keyed
hash and revocable. They are never derived from or equal to the user's password, and they
never unlock E2E keys. They fall outside the invariant because they aren't the user's
password. A compelled server sees them on use, so the UI says that they protect the
account, not E2E data.

## 9. E2E key wrapping with `export_key`

`export_key` is computed only on the client, is stable across sign-ins and never reaches
the server. RFC 9807 forbids using it before the peer is authenticated.

**Today the password wraps no key.** The Suite keyring's SRK wrappers are:

- the device secret;
- `KYR1`, the recovery key;
- the WebAuthn PRF ([KEYRING.md](../../KEYRING.md)).

The hosted onboarding spec rules out a password-derived wrapper during setup.

**Recommendation (O7):** later, not in this project.

- `export_key` could add an optional **password wrapper** to the SRK. A new device could
  then open the keyring with the password alone, without `KYR1`.
- That would make the password an E2E secret, so a weak password would weaken E2E. A reset
  can't recover `export_key`, so the wrapper must be dropped on reset; the other wrappers
  survive.
- The Key Steward is unaffected, because it wraps the data keys and not the SRK.
- If adopted, the wrapper is built in the keyring package with its own spec.
- Separately, KyPost and KyNotes today derive keys from their *own* local password with
  PBKDF2. Moving them to KyIdentity sign-in plus `export_key` would let them drop that,
  which is part of O9.

## 10. Limits

These go into `SECURITY.md` in the PR that ships OPAQUE.

- **Compelled code changes.** A compelled or compromised server could serve modified web
  JavaScript that captures the password as it is typed. OPAQUE can't prevent that for the
  web client. Native apps with pinned code, and the KyVerify extension pinning served code
  (D8), close it for their users.
- **Not post-quantum.**
  - The OPRF and 3DH rest on ristretto255 discrete logs. A quantum attacker who recorded
    the inner exchange could recover the OPRF evaluation and run offline guessing, and
    could also break the session key.
  - The outer TLS layer uses a hybrid PQ key exchange (`check-pqc-tls.sh`), so recording
    the inner exchange requires breaking TLS too.
  - PQ aPAKE isn't standard yet. The live work is
    [draft-vos-cfrg-pqpake](https://datatracker.ietf.org/doc/draft-vos-cfrg-pqpake/), an
    individual draft not adopted by CFRG, which defines OQUAKE+ and a hybrid on ML-KEM or
    X-Wing ([ePrint 2025/1343](https://eprint.iacr.org/2025/1343)). PQ OPRFs remain far
    costlier than KEMs ([ePrint 2025/231](https://eprint.iacr.org/2025/231.pdf)).
  - We revisit this when CFRG adopts a hybrid aPAKE. The record version (§2.1) is the
    upgrade path.
- **Online guessing stays possible.** #354's PoW, #355's spray detection, lockout and
  limits remain, and OPAQUE now also makes each online guess cost the attacker a KSF run.
- **The server can guess offline with the seed** (§3.2). It costs a full KSF per guess per
  user, and a database leak alone allows none.
- **The self-hosted upgrade window** (§4) receives a value the server already holds, until
  each account upgrades or the deadline passes. Copies of the database made before the
  upgrade still allow offline cracking until they expire. They can't sign anyone in,
  because §4.3 step 2 requires a live second proof.

## 11. Owner decisions

The build proceeds on the recommended default until an answer arrives.

| # | Question | Options | Recommended default |
|---|---|---|---|
| O1 | Libraries | (a) `bytemare/opaque` server + `@serenity-kit/opaque` browser; (b) opaque-ke on the server through cgo | (a). Commission an external audit of the server integration before the hosted launch. |
| O2 | KSF parameters | 64 MiB / t=3 / p=4; 46 MiB / t=1 / p=4 | 64 MiB/t3/p4; v2 at 46 MiB/t1 if a mid-range phone takes more than 1.5 s |
| O3 | Self-hosted upgrade | (A) §4.3: `H` plus a second live proof (MFA, or a mailed code), within a window; (B) reset-only | **(A)**, 90 days. **This is a bounded exception to the invariant, so the owner must confirm it.** |
| O4 | Admin create and set; accounts without mail | Remove both for links mailed only to the user; or keep them. An account without mail can't be activated, or an admin sees a link. | Remove both, mail only. An account without mail needs an address before activation. |
| O5 | Bootstrap | Activation link; keep the password | Activation link |
| O6 | App passwords | Keep as random per-device credentials; drop them | Keep |
| O7 | `export_key` SRK wrapper | Later; now; never | Later, with its own spec |
| O8 | Directory agent keys | Admin-pinned now, KT when it ships; block AD until KT | Admin-pinned now, KT later |
| O9 | Other servers' local passwords (§1.2) | Hosted refuses local password sign-in in every app and KyPost/KyNotes `authSecret`; or OPAQUE in each app | Hosted refuses them. This is per-app work outside this repo. |
| O10 | Legacy deadline action | Wipe and require reset; keep the verifiers | Wipe and require reset |

## 12. Phases and PRs

Each PR is off `master`, with at most two layers in a stack. Every PR carries a test that
fails if a plaintext password field comes back.

1. **This spec.**
2. **Server core,** in new packages only, so it doesn't collide with #354, #355 or #356:
   - `internal/opaque`: configuration, keys derived from the keyring, fake records, the
     RFC 9807 vector test and a Go client for tests;
   - the cross-implementation test with `@serenity-kit/opaque` in Node;
   - no routes and no schema. The tables `opaque_records` and `opaque_logins` move to PR 3,
     so their migration number is chosen after #354 and #355 (migrations 27 and 28) land.
3. **Wire-in, after #354 and #355 merge** (per `ky-merging`):
   - the tables `opaque_records` and `opaque_logins` in a new migration;
   - the routes in §2.4 and the web client in a Worker;
   - the legacy upgrade and verifier keying, and the credential version;
   - removal of every plaintext route and admin password field;
   - client-side quality, bootstrap links, and `SECURITY.md` and upgrade notes.

   If it's too large for one review, it splits into 3a (routes, web, removal) and 3b
   (legacy upgrade), stacked.
4. **Directory sync** (§5), client sealing, and a CI run of the Samba e2e.
5. **Harness client.** An importable Go OPAQUE client (in `ky-primitives`, so KyQuickStart,
   KyCalendar and KyMessage-Server share it), plus PRs in those three repos.

### Upgrade notes for self-hosters (draft)

- Back up the encryption key and database before upgrading. OPAQUE records are useless
  without the key.
- After the upgrade, each user's next sign-in upgrades them. They confirm with their second
  factor or a mailed code, and their browser spends a little more time once. Accounts not
  signed in by `KYIDENTITY_LEGACY_PASSWORD_UNTIL` (90 days by default) need a reset link.
  `KYIDENTITY_LEGACY_PASSWORDS=reset` skips the window and resets everyone.
- Database copies and backups made before the upgrade still hold unkeyed hashes. They can't
  sign anyone in, but they still allow offline cracking, so let them expire.
- `BOOTSTRAP_ADMIN_PASS` and admin password fields are gone. Use activation and reset
  links.
- Scripts that posted to `/api/auth/login` need the OPAQUE client (PR 5).
- An AD connector keeps working: passwords are sealed in the browser. Check each agent's
  fingerprint in the admin UI.
- To roll back across a schema change, restore the database backup taken before the
  upgrade together with the matching release. Going back to a pre-OPAQUE release reopens the
  plaintext path.
