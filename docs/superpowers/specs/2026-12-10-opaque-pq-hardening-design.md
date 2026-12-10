# OPAQUE post-quantum hardening, design

Date: 2026-12-10. **Status: proposed. Spec only; nothing here is built.** The owner approved
speccing steps 1 and 2 on 10 Dec ("Yes", to saltmarsh's proposal). The work comes after
launch unless the owner says otherwise. It extends
[the OPAQUE design](2026-12-01-opaque-design.md) (cited below as "OPAQUE §n").

Code references are to KyIdentity-server `origin/master` `e0f94f99` unless a prefix names
another repo. ky-primitives references are to the version `go.mod:8` pins
(`v0.13.2-0.20261202181421-28b56c45b98e`). **Unverified** marks a claim this note did not
check in code or by running it.

## Owner decisions needed

The build starts on the recommended defaults until the owner answers.

| # | Question | Options | Recommended default |
|---|---|---|---|
| Q1 | Who holds the hosted KEM private key? | (a) One hosted-wide X-Wing key per key version, generated offline, its seed in every cell's secret store. (b) One key per cell; the bundle pins a map, and the client must know its cell before sign-in. (c) Derived from each cell's encryption key, like the OPAQUE keys (`internal/opaque/opaque.go:56-58`); it can't be pinned at build time. | **(a).** The client doesn't know its cell before sign-in, and (c) can't be pinned. A leaked seed exposes recorded sign-ins in every cell, but those are also under the X25519MLKEM768 TLS that step 0 gives. |
| Q2 | Does self-hosted get step 1? | (a) Yes, with a key derived per install from the encryption key and served to the page (trust on each page load). (b) Hosted only. | **(a)**, as `optional` in the first release and `required` one release later (§7). It closes passive harvest, which is the main threat. It doesn't stop an active attacker who can also change the JavaScript (OPAQUE §10). |
| Q3 | Signature for step 2 | (a) `ky-primitives/hybridsig`, ML-DSA-65 + Ed25519, both must verify. (b) ML-DSA-65 alone. | **(a).** KyIdentity already signs with it: AD password entries (`internal/adpass/adpass.go:201`) and paired-device keys for push and device assertions (`internal/crypto/crypto.go:270-281`). ML-DSA-65 alone saves 96 bytes and about 0.08 ms of verification (§6). |
| Q4 | Existing OPAQUE records (no PQ key yet) | (a) Enrol the PQ key at the next sign-in, authorised by the classical proof. After a deadline, records without a key need a reset. (b) Force a reset for everyone when step 2 turns on. | **(a)**, with a 90-day deadline from the deployment's first `required` start, stored once (§3.3). The enrolment window is when (ii) stays open. |
| Q5 | Sign-in page weight | (a) Load the existing `pq.wasm` on the sign-in page: 6.2 MB, 1.7 MB gzipped, measured below, cached after the first load. (b) First build a smaller Wasm with only X-Wing and hybridsig in ky-primitives. | **(a)** now, (b) as a later size cut. The keyring pages already load the same file (`web/src/pqCrypto.ts:15-38`). |
| Q6 | KEM key rotation | (a) Yearly and on suspected compromise, with a 30-day overlap, on hosted. Self-hosted's derived key rotates only with the encryption key (§2.3). (b) Only on compromise. | **(a).** |
| Q7 | When does hosted go `required`? | (a) After launch, once the ky-cells demo kit speaks the PQ layer and a staging run passes. (b) Before launch. | **(a)**, as the brief says: the first release tagged after PR D merges and the staging run passes. Until then, hosted runs `optional` and refuses `off` (§2.4). |

**Size estimate.** About 2,150–2,450 changed lines with tests, in four PRs (§9): ky-primitives
(~150 lines), KyIdentity step 1 (~1,100), KyIdentity step 2 (~850), and the ky-cells demo kit
(~80). Roughly four worker runs. The extra server CPU per sign-in is about 0.53 ms on a
2.5 GHz i5-6500T (§6). The estimated effect on the ~40 sign-ins/s per-cell ceiling is
1–3 sign-ins/s (§6).

## 1. Threats, and what each step closes

KyIdentity signs in with OPAQUE (RFC 9807). The server is `bytemare/opaque`, and the browser
is `@serenity-kit/opaque` 1.1.0 (`web/package.json:22`) in a Worker
(`web/src/opaque.worker.ts`). The OPRF and the 3DH AKE are both ristretto255
(`internal/opaque/opaque.go:36-38`, OPAQUE §2.1).

| Threat | How it works today | Closed by |
|---|---|---|
| **(i) Harvest now, crack later.** A recorder keeps KE1 and KE2 from a sign-in or registration. | A future quantum computer solves the discrete log Z = k·B and gets the per-credential OPRF key k. Then each password guess unmasks KE2's envelope offline. A recorded `register/finish` also carries the whole record (client key, masking key, envelope). | Step 0 (TLS `X25519MLKEM768`) up to the TLS terminator. **Step 1** covers everything after it, including a CDN that ends TLS before the cell. |
| **(ii) Database theft.** The thief has `opaque_records.record` (`internal/store/opaque.go:15-20`): the client public key pkU, the masking key and the envelope. | A quantum computer gets skU from pkU. With skU, 3DH completes and KE3 verifies with no password, because the server checks only KE3 (`internal/opaque/opaque.go:151-169`). | **Step 2**: the server also requires a hybrid signature under a key that needs the password. |
| **(iii) Server impersonation.** | A quantum computer gets the AKE private key from the server's public key. | **Step 1**: only the holder of the pinned KEM key can read KE1 or produce a KE2 frame the client accepts. |
| **(iv) Active OPRF attack.** A live attacker sends a blinded element to `login/start` and solves the discrete log of the answer. | Gets k for that credential, then guesses offline at the full KSF cost. | **Not closed.** Step 3 explains why this is acceptable for now. |

Today the session key from `LoginFinish` is discarded (`internal/api/opaque_handlers.go:336`),
and the Worker never returns it (`web/src/opaque.worker.ts:136-140`). So nothing downstream
depends on it yet.

## 2. Step 1: a hybrid PQ layer inside the protocol

### 2.1 Construction

Nothing new is invented. Each part is a standard construction from ky-primitives or the Go
standard library:

- **KEM and request sealing:** `ky-primitives/xwing`. That is HPKE base mode (RFC 9180) with
  KEM `MLKEM768X25519` (X-Wing), HKDF-SHA256 and AES-256-GCM, through Go's `crypto/hpke`
  (`xwing/xwing.go:1-18`, `:61-63`). The wire format is `0x01 ‖ enc (1120) ‖ ciphertext`
  (`:8-10`). Every info string must start with a caller label (`:151-160`).
- **The response key and the second round trip:** the HPKE secret exporter (RFC 9180 §5.3),
  used as RFC 9180 §9.8 recommends for replies. The reply key comes from the exporter in the
  same way as Oblivious HTTP's response key (RFC 9458 §4.4): `secret = Export(label, 32)`, a
  random `response_nonce`, and `HKDF-Extract(enc ‖ response_nonce, secret)`, expanded into an
  AES-256-GCM key and nonce. Go has `Sender.Export` and `Recipient.Export` in `crypto/hpke`.
  **ky-primitives/xwing doesn't expose them yet** (`xwing.go:163-206` has only `Seal` and
  `Open`), so PR A adds `SealExport` and `OpenExport` with vectors (§9).
- **The OPAQUE session key mix:** HKDF-Extract (RFC 5869) with the exporter output as salt.

**Labels.** The HPKE info is `"kyidentity/opaque-pq/1" ‖ 0x00 ‖ kind ‖ 0x00 ‖ kid`, where
`kind` is one of `login`, `step-up`, `register` or `legacy`, and `kid` is the KEM key's ID
(`xwing.go:137-146`). The exporter labels are fixed strings:

- `kyidentity/opaque-pq/1 reply`
- `kyidentity/opaque-pq/1 finish`
- `kyidentity/opaque-pq/1 session`

### 2.2 Messages

`n` is a fresh 32-byte `response_nonce` from the server. `seal_E(k, aad, m)` is AES-256-GCM
with the key and nonce derived from exporter value `k`, as in RFC 9458 §4.4.

| Step | Client sends | Server answers |
|---|---|---|
| `login/start` | `username` in the clear, as today (PoW and limits read it before the handler, `internal/api/server.go:250`). `pq = { kid, frame1 }`, where `frame1 = xwing.SealExport(pin[kid], info(login), aad = lower(username) ‖ 0x00 ‖ interaction, KE1)`. | `handle`, `ksf`, `legacy?` as today, plus `n` and `frame2 = seal_E(reply, aad = handle ‖ n, KE2)` |
| `login/finish` | `handle`, `frame3 = seal_E(finish, aad = handle ‖ n, KE3 ‖ step 2 fields)` | Today's result, unsealed. It carries no OPAQUE material. |

`step-up/start` and `step-up/finish` follow the same rules, with the step-up operation as AAD
(`internal/api/stepup_handlers.go:101-103`). Hosted step-up is passkey-only today
(`stepup_handlers.go:187-193`), so there it changes nothing. The registration routes
(`internal/api/opaque_handlers.go:122-202`) and the self-hosted `legacy/finish`
(`server.go:255`) seal `registrationRequest`, `registrationResponse` and `registrationRecord`
the same way, with the authority kind as AAD.

**Registration must be sealed too.** A recorded `register/start` gives the next version's OPRF
key, and the recorded `register/finish` gives the record that key unlocks. That is the
whole offline attack in one capture. `legacy/finish` carries the old Argon2id output H, which
a recorder could crack offline even without a quantum computer.

**State.** At `login/start` (and step-up start) the server computes everything finish will
need and seals it with the OPAQUE state:

- the two exporter outputs `finish` and `session`;
- `n`;
- the step 2 transcript hash
  `T = SHA-256(enc ‖ KE1 ‖ handle ‖ n ‖ KE2 ‖ kind ‖ aad)` (§3.2), from the values it
  received and sent itself.

The OPAQUE state is already sealed under the encryption key in `opaque_logins`
(`opaque_handlers.go:307-315`). It grows from 128 bytes to about 256 bytes. Only `state`
grows, so no schema change is needed. **At finish, the server takes `T` only from this
sealed state, never from the client** (G18).

**The session key mix.** Both sides compute
`session_key' = HKDF-Extract(salt = Export("…session", 32), IKM = OPAQUE session_key)`.
`LoginFinish` returns `session_key'` instead of the bare key. Nothing uses the session key
today (§1). The mix means any future use, for example a keyring channel, gets the KEM's
post-quantum secrecy and isn't bound to ristretto255 alone. serenity-kit 1.1.0 has no
per-session OPAQUE `context` (its `index.d.ts` exposes only `identifiers`), so the KEM can't
be bound into the KE3 MAC itself. Its binding comes from the frames instead (§2.4, G3).

### 2.3 The pin: delivery, rotation, versioning

| Build | Pin | Private key |
|---|---|---|
| Hosted (Krotri bundle, `web/vite.config.ts:9`, `:58-60`; embedded by `web/embed_hosted.go`; the `kyhosted` gate `internal/config/gate_hosted.go:1`) | Compiled into the bundle as a build-time constant, set the way `__PQ_RUNTIME_SRI__` is set (`vite.config.ts:46`): a list of `{kid, publicKey}`, current first | Q1: one X-Wing seed per version, a file mounted from the cell's secret store and read with `ky-primitives/keyfile` like the other key files (**unverified** which mount the chart uses) |
| Self-hosted (Ky bundle) | Served: the sign-in page reads `{kid, publicKey}` from a new `GET /api/auth/opaque/pq-key`, cacheable for 1 hour | `xwing.FromSeed(DeriveKey(encKey, "kyidentity:opaque-pq:v1:kem-seed"))`, the same pattern as the OPAQUE keys (`internal/opaque/opaque.go:56-58`), so there is no new file to back up. It has no rotation of its own (below). |
| Go test client (`internal/opaque/client.go`), ky-cells demo kit | Passed in by the caller | — |

**Why a compiled pin.** The bundle's bytes are what reproducible builds and the KyVerify code
pinning (OPAQUE §10, D8) check. A key inside them is covered by the same check. A served key
isn't. Pages already load under `Integrity-Policy: blocked-destinations=(script)`
(`internal/api/middleware.go:305`) with SRI, so the pin can't be swapped without changing a
script hash.

**Version skew.** The web bundle is embedded in the binary, so the page and the server always
come from the same build. Skew happens only with a page loaded before a deploy, and with
third-party clients.

**Hosted rotation (Q6):**

1. Add the next key's seed to every cell. The server accepts `current` and `next`, and looks
   up `kid` among the keys it holds.
2. Ship a bundle that pins `next` first.
3. After the overlap (30 days, longer than any cached page), remove the old seed. A `kid` the
   server doesn't hold gets `400 pq_key_unknown`, and the client reloads the page once. It
   never falls back to the classical path.

Steps 1 and 3 each change the `kid` set, which is part of the replica fingerprint (below).
So each is rolled out like any shared-setting change: the operator runs
`kyidentity accept-replica-config` for the new set (`AGENTS.md:103`), then rolls the pods.
Pods with the new set that start before that exit until it is accepted. This is the intended
fail-closed behaviour, and the runbook says so.

A compromised seed is removed at once, by the same accept-and-roll step without waiting for
the overlap. Pages still pinning it fail closed and reload.

**Self-hosted: no separate rotation.** The self-hosted seed is derived from the encryption
key under a fixed label and exists only in memory. Anyone who can read it, from the key file
or from process memory, also holds the encryption key and can derive any other label. So
rotating a derived KEM key would protect nothing. A suspected leak needs the encryption
key's own recovery (OPAQUE §3.1), which already covers every sealed row and the OPAQUE keys.
The label changes only in a release that bumps its `v1`, and pages holding the old `kid` then
get `pq_key_unknown`, refetch the key and retry once. `SECURITY.md` §Limits says this (§7).

**Replicas.** Every setting here goes into `replicaShared` (`internal/config/replica.go:32-35`),
so `TestEveryConfigFieldIsClassified` covers it and replicas that disagree refuse to start:

- `KYIDENTITY_OPAQUE_PQ`. One replica on `optional` beside one on `required` would accept the
  classical form on one and refuse it on the other.
- `KYIDENTITY_OPAQUE_PQ_ENROL_DAYS`.
- The hosted KEM key set, compared by its list of `kid`s. The seeds themselves are never
  compared or logged. Replicas holding different sets would answer `pq_key_unknown` at
  random.

The hosted seed file is like the other keys under `KYIDENTITY_REPLICATED` (`AGENTS.md:102`):
it is loaded from outside the data directory and **never generated**. A hosted start with the
file missing refuses and names the variable to set. The self-hosted key is derived from the
encryption key, which replicas already share, so it needs no new file.

### 2.4 Properties that must not get worse

- **Fake records and enumeration.**
  - `frame2` is the same length for real, fake, locked and refused accounts. KE2 already is
    (OPAQUE §2.4), and the frame adds a fixed 32 + 16 bytes.
  - Frame and `kid` errors are answered before the account lookup
    (`internal/api/auth_handlers.go:108`), so they say nothing about the account.
  - The served self-hosted key is the same for every account.
  - Step 2 adds no field to `login/start`'s answer (§3.2).
- **Replay.**
  - A replayed `frame1` is just a new `login/start`. The attacker can't read the `frame2` it
    gets back (no exporter secret), and it costs the account a reserved attempt as any start
    does (`auth_handlers.go:131`).
  - A replayed `frame3` hits a handle that is already spent: `TakeOpaqueLogin` deletes the
    row (`internal/store/opaque.go:112-146`).
  - `frame3`'s key depends on this handle's `n` and this session's exporter. A `frame3`
    from session A doesn't open on handle B (G3).
- **DoS.** The X-Wing open runs inside the handler, after the login gate, PoW and limits
  (`server.go:250`). An unauthenticated caller can't make the server decapsulate more often
  than it can start a sign-in today. Measured cost: 0.18 ms (§6).
- **Downgrade.** One setting, `KYIDENTITY_OPAQUE_PQ` = `off` | `optional` | `required`.
  - **Hosted (`kyhosted` build):**
    - Startup refuses `off`. It accepts only `optional` and `required`, and logs a warning
      at every start while running `optional`.
    - The compiled default is `optional` in the release that ships PR B and PR C. It becomes
      `required` in the first KyIdentity release tagged after PR D (ky-cells kit) merges
      and the staging sign-in passes (phase 2, §7). From that release on, the hosted build
      refuses `optional` too. This mirrors how the legacy window is compiled out under
      `kyhosted` (OPAQUE §4.1).
  - **Self-hosted:** the default is `optional` for one release, then `required` (§7). `off`
    stays available.
  - **Rollback.** `optional` never lifts the enrolled-record refusal below. On self-hosted,
    `off` is the operator's deliberate rollback when the PQ layer itself is broken (for
    example `pq.wasm` failing in some browsers). It suspends step 2 entirely, including the
    enrolled-record refusal and the deadline, logs a warning at every start, and writes an
    audit row the first time a start runs with `off`. Hosted can't run `off`. Its rollback is
    a fixed release, and the bundle and server always ship together (§2.3, "Version skew").
  - Under `required`, a classical `ke1`, `ke3`, `registrationRequest` or
    `registrationRecord` field gets `400 pq_required` before any OPAQUE work. Every route
    already decodes with `DisallowUnknownFields` (`auth_handlers.go:89-90`).
  - A client with a pin never sends the classical form, and refuses an answer without
    `frame2`. A server that drops the layer can't talk the client down.
  - Under `optional` (the self-hosted default for one release), the server takes either
    form, and the self-hosted page always sends the PQ form. Under `off`, `pq-key` answers
    404 and the self-hosted page uses the classical form. An active attacker could fake that
    404, which is the self-hosted limit in §10. The hosted bundle has a compiled pin and
    never uses the classical form.
  - **Step 2 is enforced by the record, not by the form of the request** (except under the
    self-hosted `off` rollback above). Once a record has
    a `pq_public_key`, or once the enrolment deadline has passed (§3.3), a classical
    `login/finish` or `step-up/finish` never signs in. The refusal happens at finish, not at
    start, so `login/start` stays uniform. Under `optional`, the classical form therefore
    serves only records that have not enrolled yet, and only until the deadline (G14).
    - **A wrong or forged KE3** gets `invalid_credentials` and counts as a failed sign-in,
      as today.
    - **A KE3 that verifies** gets `400 pq_required` (or `403 reset_required` for a keyless
      record after the deadline, §3.3), with no session, MFA token or setup credential. The caller proved the password, so the lockout reservation is handed back
      as for a proven password (`auth_handlers.go:224`). A stale tab or old script then
      reloads or updates instead of burning lockout budget. This answer says only that the
      record is enrolled, and only to a caller who already completed KE3.

## 3. Step 2: PQ client authentication

### 3.1 The client key

- **The key: `ky-primitives/hybridsig` (Q3).** ML-DSA-65 (FIPS 204, hedged, empty context)
  and Ed25519 (RFC 8032) both sign `D = SHA-256(label ‖ 0x00 ‖ msg)`, and both must verify
  (`hybridsig/hybridsig.go:1-27`, `:117-127`, `:184-205`). The public key is 2,000 bytes and
  a signature is 3,389 bytes (`:45-47`).
- **Where it lives: derived from OPAQUE's `export_key`.**
  - `mldsaSeed = HKDF-Expand(export_key, "kyidentity/opaque-pq/1 mldsa65", 32)`
  - `edSeed = HKDF-Expand(export_key, "kyidentity/opaque-pq/1 ed25519", 32)`
  - `hybridsig.FromSeeds(mldsaSeed, edSeed)` (`hybridsig.go:94`).
- **Why `export_key` and not a key stored in the envelope.** RFC 9807's envelope has no room
  for an extra private key. `export_key` is the RFC's output for exactly this use:
  application keys that only an opened envelope yields. RFC 9807 derives it from the
  randomized password and the envelope nonce. So the key is "inside the envelope" in the
  sense that matters: only the password, through the server's OPRF, recovers it. Nothing new
  is stored on the client or the server, apart from the public key.
- **Library support.** serenity-kit returns `exportKey` from `finishRegistration` and
  `finishLogin` (`@serenity-kit/opaque` 1.1.0 `index.d.ts:29`, `:43`). The Worker drops it
  today (`web/src/opaque.worker.ts:124-140`). `bytemare/opaque`'s client returns it too:
  `client.go:44` and `:70` discard a value in that position (**unverified** that this value
  is `export_key`; PR C's test asserts it). RFC 9807 forbids using `export_key` before the
  server is authenticated. `finishLogin` returns it only after the server MAC verifies.

### 3.2 Flows

**Every registration** goes through `register/finish` (`opaque_handlers.go:177-201`) or the
legacy upgrade, and every one stores its record through `putOpaqueRecordTx`
(`internal/store/opaque.go:153-175`). That covers activation, reset, change, guided
onboarding, recovery tickets and the self-hosted upgrade.

1. The client derives the key from the new `export_key`.
2. It sends `pqPublicKey` and `pqProof`, label `kyidentity/opaque-register/1`. Both travel
   inside the sealed frame. The proof signs
   `SHA-256(record ‖ registrationContext ‖ authority kind)`. The server rebuilds this at
   finish only from values it already holds: the record bytes it is about to store, the
   sealed `registrationContext` it issued at start and checks with
   `openRegistrationContext` (`opaque_handlers.go:51-62`), and the authority kind it routed
   on. Registration stays stateless. The proof shows possession of the key, and the stored
   record is what it binds to.
3. The server verifies the proof and stores the public key in a new column,
   `opaque_records.pq_public_key`, in the same transaction as the record. This is a new
   migration; merged ones are never edited.

A new password gives a new `export_key`, so it gives a new key pair. The old key goes with the
old record.

**Sign-in and step-up.** After `finishLogin`, the client signs, with label
`kyidentity/opaque-login/1`:

```
msg = T = SHA-256(enc ‖ KE1 ‖ handle ‖ n ‖ KE2 ‖ kind ‖ aad)
```

`frame3` carries `KE3 ‖ sig ‖ pqPublicKey`. `enc` binds the signature to this KEM session,
and `n` and KE2 make it fresh. The client computes `T` from what it sent and received. The
server verifies against the `T` it sealed at start (§2.2), so a signature over another
session's `enc` or KE2 fails. The server always does both checks, in constant order:

- `LoginFinish` on KE3, as today;
- hybridsig `Verify` against the stored key, or against the sent key when the record has
  none.

Fake records verify against the sent key too, so every path does the same work.

**The one sign-in rule.** KE3 must always verify. The signature is **required** when any of
these holds:

- the request uses the PQ form;
- the record has a key;
- the deadline has passed.

When it is required, it must verify, and the sent key must equal the stored key when one is
stored. The only sign-in without a signature is a classical finish on a keyless record,
under `optional`, before the deadline (§2.4, §3.3). A wrong KE3, or a bad signature or key, is today's
`invalid_credentials`, the same as a wrong password (`auth_handlers.go:218-222`). A finish
that can't satisfy step 2 at all follows the single rule in §2.4 (G14): a classical finish
on a record that has a key, or a keyless record after the deadline. Such a finish gets
`pq_required` or `reset_required` with the attempt released when KE3 verifies, and
`invalid_credentials` otherwise.

### 3.3 Migration (Q4)

- **Enrolment happens only after every factor passes.** The server can't check that a sent
  key really comes from `export_key`. So anyone who completes KE3 with a phished password
  could otherwise bind their own key and lock the owner out. The rule:
  - At `login/finish`, a keyless record's sent key is verified against the signature and
    then only **staged**, never stored.
  - If the sign-in goes on to MFA, the key is staged in the sealed MFA token. That is a new
    `mfa_tokens` column, beside `legacy_upgrade` (`internal/store/legacy_passwords.go:52`),
    added by a new migration.
  - It is written to `opaque_records.pq_public_key` only in the transaction that creates the
    session, after every factor and refusal check has passed.
  - It is never written on the `second_factor_required`, pending guided-setup or MFA-pending
    answers (`internal/api/auth_handlers.go:224-231`), nor at step-up. An abandoned MFA step
    leaves the record keyless, and the owner's next sign-in enrols normally.
  - The write is conditional on the column still being empty, so two racing sign-ins can't
    replace a stored key.
  - `login/start` never says whether a record has a key.
- **The window.** A thief who can already break skU could enrol their own key during this
  window. That is (ii) still open. It can't be avoided without a reset, and it needs a
  working quantum computer during the window.
- **The deadline.** It has one anchor, stored once and shared by every replica:
  - **The anchor:** `opaque_pq_required_since` in `system_settings`. The first start running
    `KYIDENTITY_OPAQUE_PQ=required` writes it with `INSERT … ON CONFLICT DO NOTHING`, the
    way the legacy window stores `legacy_passwords_since`
    (`internal/store/legacy_passwords.go:28-30`, `:140`). A restart, a replica or a later
    config change never moves it.
  - **The length:** `KYIDENTITY_OPAQUE_PQ_ENROL_DAYS`, default 90. A value outside 30–180
    refuses startup, like `KYIDENTITY_LEGACY_PASSWORD_UNTIL`. Replicas must agree on it
    (§2.3, "Replicas").
  - **Deadline = anchor + length.** It is set per deployment, and it never starts under
    `optional`. So for hosted, phase 1 (`optional`, §7) doesn't use up the 90 days. The
    clock starts at phase 2.
  - **After the deadline:**
    - a record without a key never signs in, on either form. When KE3 verifies, the answer
      is today's `403 reset_required` ("Your password needs to be set again…",
      `internal/api/auth_handlers.go:418`), and the attempt is released, so the user is told
      to reset and doesn't burn lockout budget. A wrong KE3 is `invalid_credentials`, as
      always;
    - a registration without a key is refused.
  - The admin dashboard counts records without a key, as it counts legacy accounts
    (OPAQUE §4.3 step 5).
- **The self-hosted legacy upgrade** (`internal/store/legacy_passwords.go:16-20`) registers a
  new OPAQUE record, but it stores the record in a later request than the one that brings
  it. The key travels with the record:
  - `legacy/upgrade` receives the record and its `registrationContext`, and checks both
    against the sealed ticket (`internal/api/legacy_handlers.go:310-318`). With them, inside
    its sealed frame, it now also receives `pqPublicKey` and `pqProof`. **The proof is
    verified there**, over `SHA-256(record ‖ registrationContext ‖ "legacy")`, the same
    rule as §3.2 step 2 with the authority kind `legacy`.
  - The verified public key is staged in the same sealed `legacyTicket`
    (`legacy_handlers.go:91-99`), as a new field beside `Record`, which is set at `:349`.
    So it rides in the MFA token's `legacy_upgrade` column or in the mailed-code ticket,
    exactly as the record does today, and nobody can swap one without the other.
  - The later request that stores the record (session creation after MFA, or
    `legacy/verify`) passes both to `putOpaqueRecordTx` in one transaction. A ticket with a
    record but no key is refused when the setting is `required`, or after the deadline (G11).
  - The legacy route isn't on hosted.
- **Hosted user count.** OPAQUE §4.1 said hosted had no real users on 1 Dec. **Unverified**
  today, so the deadline still applies.

## 4. Step 3: the OPRF stays classical

**Why that's acceptable once steps 1 and 2 are in:**

- Harvest (i) now needs ML-KEM-768 **and** X25519 broken (X-Wing), not only ristretto255.
- Database theft (ii) now needs ML-DSA-65 **and** Ed25519 broken, or the password.
- What's left is (iv). It needs a quantum computer working **now**, during a live
  `login/start` against a named account. One discrete log then gives that credential's OPRF
  key, and each guess still costs a full 64 MiB Argon2id run (OPAQUE §2.1). That is no
  worse than a stolen pre-OPAQUE Argon2id hash, for one targeted account.
- (iv) can't be harvested: it needs an online query per account, after the quantum computer
  exists. Each query is priced by PoW and counted by lockout and spray detection, because an
  unfinished start counts (OPAQUE §2.4).
- A password change rotates the OPRF key, because the credential identifier carries the
  version (`internal/store/opaque.go:61-66`).
- Enumeration stays as it is today. The attacker can learn k for a fake record, but can't
  unmask it, because the fake masking key comes from the encryption key
  (`internal/opaque/opaque.go:63-68`).

**What would trigger a swap to a PQ or hybrid OPRF (a new record version, OPAQUE §2.1):**

- CFRG adopts a PQ or hybrid aPAKE or OPRF, with test vectors. OPAQUE §10 names
  draft-vos-cfrg-pqpake, an individual draft not adopted as of 1 Dec (**not re-checked**).
- Implementations exist for both our sides, Go and Rust/WASM (opaque-ke), and at least one
  has an independent audit.
- **Or**, earlier, credible evidence of a quantum computer that can solve discrete logs at
  cryptographic size. Until a swap is ready, the interim response is a higher KSF cost
  (a new record version).

## 5. Interop: who speaks OPAQUE

Every repo was read at `origin/<default>` on 10 Dec, by grepping for the OPAQUE routes and
libraries.

| Client | Speaks OPAQUE? | Needs |
|---|---|---|
| KyIdentity web bundle, both brands (`web/src/opaque.ts`, `opaque.worker.ts`) | Yes, the only production client | The PQ layer in the Worker. The Worker must load `pq.wasm` itself: `loadPQ` adds a `<script>` to `document` (`web/src/pqCrypto.ts:21-27`), which a Worker doesn't have. `sealXwing` accepts only 32-byte messages (`pqCrypto.ts:64-66`). Add pqwasm bindings for `SealExport`/`OpenExport`. AES-GCM and HKDF come from WebCrypto. |
| Native apps: KyMessages for Android, KyPost for Android, Mac and Linux, KyDrive, KyNotes | No. They sign in through the system browser, running the web bundle above. | Nothing. KyMessages-for-Android `AGENTS.md:45` (`14c6a31`): "system browser (never an embedded WebView; no password enters the app or server)". KyPost-for-Android `AGENTS.md:12-13` (`0a8d43fe`). KyPost-for-Mac `KyIdentitySignOnClient.swift:47,59` (`9097739`): sso-config and native sign-on only. |
| KyAuth Android, iOS, Linux | No. They pair by QR or link and never handle the password. | Nothing. No OPAQUE route or library at `8b32e39`, `90d5a4e` or `cff9643`. |
| Go test client (`internal/opaque/client.go`) | Yes | The layer, plus a `Pin` field. This is the reference for vectors. |
| ky-cells demo kit (`demo/kit/lib/kyid.mjs:3-62`, ky-cells `d66faff`) | Yes, serenity-kit in Node | The layer before hosted goes `required` (Q7). Node can load `pq.wasm` with Go's `wasm_exec.js`. |
| KyQuickStart, KyCalendar and KyMessage-Server harnesses (OPAQUE §1.2) | No OPAQUE route found on their default branches | Whatever OPAQUE §12 PR 5 gives them gets the layer from the start. |

If a native OPAQUE client is ever built, the pin is compiled into it like the hosted bundle,
and rotation ships in an app update inside the overlap.

## 6. Size and CPU

**Bytes on the wire, per sign-in.** Today KE1 is 96 bytes, KE2 is 320 and KE3 is 64.

| | Step 1 adds | Step 2 adds |
|---|---|---|
| `login/start` request | 1 + 1,120 + 16 = 1,137 | — |
| `login/start` answer | 32 + 16 = 48 | — |
| `login/finish` request | 16 | 3,389 + 2,000 = 5,389 |
| Stored per user | — | 2,000 (2,667 as base64) |

**Server CPU, measured.** Go 1.27.4 on k83, an Intel i5-6500T at 2.5 GHz, `-benchtime 2s
-count 3` (all three runs within 3%). The benchmark ran from a scratch copy of
`internal/opaque`; it isn't committed.

| Operation | Per call |
|---|---|
| Today: `LoginStart` (`GenerateKE2`) | 0.71 ms |
| Today: `LoginFinish` | 0.08 ms |
| Step 1: X-Wing open + HPKE export | 0.18 ms |
| Step 1: AES-GCM on two frames | under 0.01 ms (not measured separately) |
| Step 2: hybridsig verify | 0.35 ms (ML-DSA-65 alone: 0.27 ms) |
| Total OPAQUE crypto per sign-in | 0.79 ms → about 1.32 ms (+0.53 ms) |

**Effect on the ceiling.** The brief puts Run 19a's ceiling at about 40 sign-ins/s per cell,
CPU-bound. That figure and the CPU it ran on are **unverified** here.

- At 40/s, the OPAQUE crypto is only 32 ms of CPU per second. So the ceiling is set mostly
  by the rest of the sign-in: database, sessions, PoW and admission.
- If a cell's KyIdentity has N cores, each sign-in costs N × 25 ms. Adding 0.53 ms costs
  about 2% at N = 1 and about 8% at N = 0.25.
- **Estimate: the ceiling falls from about 40/s to 37–39/s.** The step 2 enrolment write
  happens once per user, not per sign-in.
- The run that turns on step 1 repeats the Run 19a load test to measure the real effect.

**Client.** hybridsig signing measured 1.0 ms natively, and key derivation 0.42 ms. In Wasm
it should be a few times slower, so about 5–15 ms (**unverified**). That is small next to
the 0.2–1 s Argon2id already in the flow (OPAQUE §2.1). The one-time cost is downloading
`pq.wasm` (Q5).

## 7. Rollout

| Phase | What changes | Who notices |
|---|---|---|
| 0 | ky-primitives `SealExport`/`OpenExport` and pqwasm bindings, with vectors | Nobody |
| 1 | KyIdentity release: step 1 and step 2 code, `KYIDENTITY_OPAQUE_PQ=optional` everywhere (hosted refuses `off` and warns at every start). Hosted and self-hosted bundles send the PQ form. Records start enrolling PQ keys. An enrolled record is refused on the classical form from then on (§2.4). | A page loaded before the deploy keeps working until its user's record enrolls through a new page. After that, the old page gets `pq_required` with the right password and needs a reload. Classical scripts get the same once their account has enrolled. |
| 2 | The first KyIdentity release tagged after PR D merges and a staging Playwright sign-in passes (Q7) compiles hosted's default to `required`, and refuses `optional` on hosted. The mode is a replica-shared setting (§2.3), so the runbook is: run `kyidentity accept-replica-config` with the new release's configuration, then roll the pods. New pods that start before the accept exit, which is the intended fail-closed behaviour. The replica check runs right after the store opens and before anything touches shared state (`AGENTS.md:103`), so the first `required` start can store the deadline anchor (§3.3) only after the fingerprint was accepted. | A page loaded before the deploy, and any third-party client |
| 3 | Hosted deadline: records without a PQ key need a reset | Users who didn't sign in within 90 days |
| 4 | Self-hosted default becomes `required` one release later (replicated installs run `accept-replica-config` first, as in phase 2); its first `required` start stores that install's anchor. `optional` stays available for one more release for classical scripts, but enrolled records are refused on the classical form throughout. The only rollback is `off`, which suspends step 2 (§2.4). | Self-hosters with scripts using bare OPAQUE |

**What breaks for old clients, and how they're told:**

- A `login/start` or `register/*` without the PQ form gets
  `400 {"error":"pq_required","error_description":"Update the client: sign-in needs KyIdentity's post-quantum layer."}`.
  This follows the `password_not_accepted` pattern (`opaque_handlers.go:361`).
- The new web client reloads once on `pq_required` or `pq_key_unknown`. An old page shows
  its generic error, and a reload gets the new bundle.
- Upgrade notes and `SECURITY.md` §Limits say what step 1 doesn't cover: compelled
  JavaScript, and the self-hosted served key under an active attacker.

## 8. Tests

Every safety test gets a revert proof in its PR: the test fails with the guard reverted
and passes with it.

- **RFC 9807 vectors still pass, unchanged.** The OPAQUE configuration doesn't change, so
  `internal/opaque/opaque_test.go` and `interop_test.go` run as they are.
- **New vectors** (`internal/opaque/testdata/pq-vectors.json`, written by Go, checked in Go
  and in the web test job):
  - for a fixed X-Wing seed, `frame1` → KE1, exporter outputs and `session_key'`;
  - for a fixed `n`, KE2 → `frame2` and KE3 → `frame3`;
  - the hybridsig key derived from a fixed `export_key`.
- **ky-primitives PR A** pins `SealExport`/`OpenExport` against `crypto/hpke` with a fixed
  ephemeral key from the RFC 9180 test-vector form. The existing `xwing/testdata/vectors.json`
  pattern carries it.

**Guards and their revert proofs:**

| # | Guard | Test fails when reverted |
|---|---|---|
| G1 | `required` refuses classical `ke1`/`ke3` on login and step-up | A classical login gets 200 |
| G2 | `required` refuses classical `register/*` and `legacy/finish` | A classical registration is stored |
| G3 | `frame3`'s key derives from this handle's `n` and this session's exporter | A `frame3` from session A opens on handle B (key replaced by a constant) |
| G4 | An unknown or retired `kid` is refused, with no classical fallback | A stale `kid` signs in |
| G5 | `frame1`'s AAD binds the username and purpose | Alice's `frame1` replayed as Bob's starts a sign-in for Bob |
| G6 | The one sign-in rule (§3.2): the signature is required for the PQ form, for a record with a key, and after the deadline, and is checked against the stored key; a classical keyless finish under `optional` before the deadline still signs in | A valid KE3 with a bad signature signs in, or the classical keyless sign-in the rollout needs is refused |
| G7 | The sent key must equal the stored key | Another key with its own valid signature signs in |
| G8 | Enrolment only after KE3, the signature **and** every later factor and refusal check pass, written in the session's transaction | A bad KE3 with a good signature stores a key; or, on an MFA account, a correct KE3 with a foreign key and no completed MFA leaves `pq_public_key` set, and the owner's next sign-in fails |
| G9 | After the deadline, a record without a key is refused | A keyless record signs in after the deadline |
| G10 | Uniform answers: `frame2` length and error order match for real, fake, locked and refused accounts | The extended shape-and-size test sees a difference |
| G11 | The registration proof is checked (at `register/finish`, or at `legacy/upgrade` for the legacy path), and the key is stored in the record's transaction, staged in the same sealed ticket on the legacy path | A registration with a bad proof is stored, or a record lands without its key |
| G12 | The client fails closed: no `frame2`, or a `kid` mismatch, is an error, never a classical retry | A web test sees a classical `login/start` after a stripped answer |
| G13 | The session key mix: both sides equal, different from the bare OPAQUE key | The Go client and server keys match the bare key |
| G14 | Step 2 follows the record: under `optional`, a classical `login/finish` or `step-up/finish` on an enrolled record, or on any record after the deadline, never signs in. It is `pq_required`, or `reset_required` for a keyless record after the deadline, with the attempt released, when KE3 verifies, and `invalid_credentials` otherwise | With `optional`, one PQ sign-in enrols a key, then a classical start and finish with the right password signs in; a wrong KE3 gets `pq_required`; or a keyless record after the deadline signs in on either form |
| G15 | The hosted build refuses `off`, warns under `optional`, and from phase 2 refuses `optional`. Self-hosted `off` warns and writes its audit row | A `kyhosted` config test loads with `KYIDENTITY_OPAQUE_PQ=off`, or the unset default differs from §2.4, or a self-hosted `off` start writes no audit row |
| G16 | The deadline anchor is written once, at the first `required` start, and never moves | A restart, a second replica or a changed setting moves the stored anchor |
| G17 | Replicas agree on the PQ mode, the enrolment days and the hosted `kid` set, and a hosted replica never generates a KEM seed | Two replicas with different modes or `kid` sets both start, or a replicated hosted start without the seed file mints one |
| G18 | The sign-in signature is checked against the transcript hash `T` sealed at start, never one built from client data | A `frame3` signed over another start's `enc` or KE2 (a second `login/start` on the same account) signs in when `T` is taken from the client |

**Downgrade-refusal tests** are G1, G2, G4, G12, G14 and G15, on SQLite and PostgreSQL, together with
the cross-implementation test (OPAQUE §2.3) run through the PQ layer.

## 9. PRs

Each PR is off the default branch, with at most two layers.

| PR | Repo | Content | Size |
|---|---|---|---|
| A | ky-primitives | `xwing.SealExport`/`OpenExport` (Go `crypto/hpke` `Export`), pqwasm bindings, vectors | ~150 lines |
| B | KyIdentity-server | Step 1: frames, KEM keyring (hosted key file, self-hosted derived key, `pq-key` route), `KYIDENTITY_OPAQUE_PQ` with the hosted startup rules and replica classification, Worker and Go client, G1–G5, G10, G12, G13, G15, G17, vectors | ~1,100 lines |
| C | KyIdentity-server, stacked on B | Step 2: migration `opaque_records.pq_public_key`, registration proof, sign-in signature, record-based enforcement on both forms, the sealed transcript hash, enrolment staged through MFA (new `mfa_tokens` column), the stored deadline anchor, dashboard count, G6–G9, G11, G14, G16, G18 | ~850 lines |
| D | ky-cells | Demo kit speaks the PQ layer | ~80 lines |

The `web/dist` and `web/hosted/dist` rebuilds in B and C use CI's Node version.

## 10. Limits

- A compelled server can still serve JavaScript that captures the password (OPAQUE §10).
  Step 1 doesn't change that. The hosted pin is only as good as the bundle check (KyVerify,
  D8).
- On self-hosted, an active attacker who can change the served key can also change the
  page, so the served key protects only against passive recording.
- The self-hosted KEM key shares the encryption key's fate. A process-memory or key-file
  compromise needs the encryption key's recovery, not a KEM rotation (§2.3).
- The self-hosted `off` rollback suspends step 2 (§2.4), and the audit log records it.
- (iv) stays open until step 3's trigger (§4).
- Enrolment is trust-on-first-use under the classical proof until the deadline (§3.3).
