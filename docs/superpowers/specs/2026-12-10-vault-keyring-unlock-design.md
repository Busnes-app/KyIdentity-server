# Krotri Vault: Unlock with the Suite Keyring

**Status:** Revision 5, 2026-12-10. **Approved by the owner on 10 Dec** ("Approve all as recommended", D1–D9; D10 decided earlier), after Daybreak Blue's fourth review (9/10). Spec only; the build follows §9.1.
**Request (owner, 10 Dec):** "Please move Vault to offering an SSO option, using our keyring." Vault on the keyring "needs to happen, our direct competitors have this feature". Vault already signs in through Krotri Account (SSO-first). This spec adds the second half: a hosted user **unlocks** the vault with the suite keyring's `#kh=` handoff, so the separate Bitwarden master password becomes optional.
**Builds on:** `2026-12-07-app-keyring-integration-design.md` ("the keyring spec"). Its contract (§1), lifecycle (§1.5), threat model (§5) and tests (§7) apply unless this spec says otherwise. Its §3.2, §5.2 and §6.2 used to keep Vault outside the boundary; this spec's PR updates them to point here. Android follows `2026-12-10-keyring-wave3-native-design.md` ("the Android spec", KyIdentity #422) and changes only what §7 names.
**Audited baselines (`origin/<default>`, re-read 2026-12-10):** `KyVault-backend@74d74a2a` (Rust Vaultwarden fork), `KyVault-web@f4f11ca` (Angular Bitwarden web fork), `KyIdentity-server@6dd8fc45`, `KyNotes-server@55e88c2`, `KyMessages-Native@942004c`, `ky-ui` and `ky-primitives` at their default heads; the Android spec at #422 head `980739d7`; `ky-kubernetes@f7d6890`; upstream `bitwarden/android` at `b620cf47` and as read in the fork research (`2026-12-10-vault-android-fork-vs-scratch.md`, sea-holly-r). Anything not checked against code is marked **unverified**. Revision 4's findings were re-read at `KyVault-backend@74d74a2a` and `KyIdentity-server@919d47b6`.

**Revision 6 (owner, 23 Dec 2026): V2 account keys from the first account.** "As we are starting fresh, and we generate keys from the KyIdentity Keyring, we should build V2 keys from go." New decision D11 and new §1.5. Where §1.5 differs from §§1.1, 1.3, 2.1, 2.3, 5.4, 7.3 or 7.4, §1.5 wins. **Status of §1.5:** approved by the Daybreak council on 23 Dec (round 3, 9/10). **Revision 6.1 (27 Dec 2026):** the server and web parts are merged (KyVault-backend #65, KyVault-web #38), and §§1.3, 1.4, 1.5, 2.1, 2.3 and 5.4 now describe the V2 keys as merged. Android is still to come.

**Revision 5.1 (security review, P2 at `dbe15c48`, plus the earlier fail-safe gap).** §5.4 gains a fourth KyIdentity change, a read-only store scope that lets an eligible export-only session read the keyring metadata, wrappers, app-key ciphertext and handoff claim while every mutation stays on the active-session policy (work item 3, tests 16(a) and 16(f)). It also says how an export-only `KYR1` or passkey unlock counts as delivered: Vault keys off the claim's versions and `#kh=`, never `delivered`. Spec only.

**What revision 5 changes** (Daybreak Blue's fourth review: three Lows, no High or Medium):
1. **Owner sign-off.** D1–D9 are decided as recommended (owner, 10 Dec), and D1 is accepted in writing (Owner decisions, §6).
2. **(Low) No promise about new fingerprints** (§7.4, §7.5, §7.7, A3). The key allows `AUTH_DEVICE_CREDENTIAL`, and Android invalidates on biometric enrolment only for keys that need a biometric, so `setInvalidatedByBiometricEnrollment(true)` would not reliably fire. The spec drops it and does not add a biometric-only key: anyone who can enrol a fingerprint already knows the device credential, which opens the key anyway. A3 now tests lock-screen removal and a missing alias.
3. **(Low) Stock iOS gets a pinned test** (§4.1–4.2, test 8(b)), run on the Mac Mini: keyring-only refusal, and unlock with the optional master password.
4. **(Low) The keyring spec is updated in this PR** (§9.1 row 3): `2026-12-07-app-keyring-integration-design.md` §§3.2, 5.2 and 6.2 now put Vault inside the boundary and point here.

**Revision 4 changed** (each finding re-checked against the code first):
1. **(High) D10 decided by the owner: `minSdk = 31`** ("Android 12, like others"). It supersedes revision 3's `minSdk = 30`. Option B and its API-30 `keyringAvailable()` path are gone. Android 10 and 11 users use the web vault (§7.4, test A9).
2. **(Medium) The binding claim gets its own guard** (§5.4). Confirmed: `ExportHeaders` admits only export-only sessions and `Headers` refuses them (`src/auth.rs:683-702,710-769`), so neither guard could serve a claim that both kinds of session make. `BindingHeaders` admits an active ordinary session or a correctly scoped export-only one; tests 19a–19e.
3. **(Medium) Hosted erasure and purge write tombstones** (§7.6). Confirmed: `erase_personal_data` and `purge_tenant_rows` delete devices directly (`src/tenancy/ops.rs:795,1038`), bypassing `Device::delete_all_by_user`. Every device deletion now goes through one tombstoning primitive, in the caller's transaction; test 20.
4. **(Low) The KyIdentity allow-list matches `r.Pattern`** (§5.4). Confirmed: `exportRouteAllowed` compares `r.URL.Path` (`internal/api/middleware.go:477`), which holds the real ID, so a literal `{id}` entry never matches. Test 16(d) adds near-miss denials.

**Revision 3 changed:**
1. **(Medium) Export-only unlock no longer tries to trust the browser.** Confirmed: KyIdentity's handoff page defaults *Trust this browser* on (`web/src/components/KeyringHandoff.tsx:77`) and runs a step-up and `POST /api/user/keyring/wrappers` before it delivers the key (`:284-306`), which an export-only session can't call, so the unlock fails. Also found: KyIdentity sends every export-only session to its export screen before `/keyring-handoff` can render (`web/src/App.tsx:149,153`). §5.4 now gives export-only sessions a read-only handoff page.
2. **(Medium) Native SSO rows live 18 minutes.** Confirmed: `sso_auth` is unreadable 10 minutes after `created_at` (`KyVault-backend src/sso.rs:23-24`, `src/db/models/sso_auth.rs:120-141,152-158`), but the Android spec's flow lives 18. Native rows now get 18 minutes (§7.2).
3. **(Medium) API level.** Upstream sets `minSdk = "29"` (`bitwarden/android gradle/libs.versions.toml:12` at `b620cf47`), and D9's per-use key needs `setUserAuthenticationParameters` (API 30). Revision 3 recorded `minSdk = 30` and raised D10, because the App Link pre-flight needs `DomainVerificationManager` (API 31). *Superseded by revision 4: `minSdk = 31`.*
4. **(Medium) Every refresh outcome is mapped to a tier** (§7.6). Verified: KyIdentity answers every refresh failure with the same `400 invalid_grant` (`internal/api/oauth_handlers.go:389-413`), and Vault turns every refresh error into `400 invalid_grant` (`src/api/identity.rs:166-171`), including database errors and an unreachable KyIdentity. Only Vault's own signed refresh-token expiry can be an explicit `session_expired`. Everything else that is unknown or refused takes Tier 2.
5. **(Low) Registration has an owner** (§9.1 row 7). **Correction:** Vault already has back-channel logout. Its receiver is the `kyvault-worker` (`worker/internal/server/server.go:78,197-227`), registered by ky-kubernetes (`cell/apps/render.py:57-62,1109-1119`). Revision 2's "none today" came from searching `src/` only. §7.6 reuses that receiver unchanged and adds no new route.

**Revision 2 changed:**
1. **(High)** Stock `POST /api/accounts/set-password` and `POST /api/accounts/keys` were a second, allowance-free first-key write. Hosted mode now refuses every key write on an uninitialised account except one atomic initializer (§2.3). D4 is re-checked.
2. **(Medium)** D6 is web-only. New §7 covers Vault for Android (a fork of `bitwarden/android`) with fingerprint or PIN unlock after one keyring unlock. Estimates are revised.
3. **(Medium)** Export-only sessions with a keyring wrap now expect a handoff (§2.1 step 4, §5.4). KyIdentity needs a small change for that, now verified.
4. **(Low)** §6 now says hostile KyIdentity JavaScript reaches every app key, and ranks the controls.

## Owner decisions

**Owner, 10 Dec: "Approve all as recommended."** Every decision below is decided with its recommended option. D1 is accepted in writing.

| # | Decision | Decided |
|---|---|---|
| D1 | **Vault moves inside the `#kh=` boundary (§6).** Until KyVerify ships, a compromised or compelled `id.krotri.app` can read the vault of any keyring user who unlocks while it is compromised, as it already can for Notes, Drive, Chat and Mail. Today it can't read the vault, because the master password is separate. | **Decided (owner, 10 Dec): accepted in writing**, with the §6 controls and the D5 opt-out. |
| D2 | What a **new hosted user** gets. | **Decided (owner, 10 Dec):** Keyring unlock only, with no master-password screen. A master password is an **optional second wrap**, set in the web vault's Settings by anyone who wants a stock Bitwarden client. |
| D3 | **Existing master-password users.** | **Decided (owner, 10 Dec):** Opt in, never automatic: one offer after a master-password unlock, confirmed with that password (§3.3). |
| D4 | **Stock Bitwarden clients** (revised). | **Decided (owner, 10 Dec):** A stock client can **never initialise** a hosted account: on an uninitialised account `set-password` and `keys` are refused with a message pointing to the web vault or Krotri Vault for Android (§2.3). A keyring-only account is refused by stock clients until its owner sets a master password in the web vault (§4). |
| D5 | The **"vault-only secret"** opt-out. | **Decided (owner, 10 Dec):** Offered. A user who has a master password may delete the keyring wrap and go back to master-password-only separation. |
| D6 | **What locking means in the web vault** (web only; phones are §7). | **Decided (owner, 10 Dec):** A web lock still means proving who you are: *Unlock with Krotri Account* needs a fresh KyIdentity sign-in (`prompt=login`, `max_age=0`, password or passkey), then the silent handoff. The cached key lives only while the vault is unlocked. The alternative is a one-click unlock from the cached key, as Drive and Notes do, which makes the lock a speed bump. |
| D7 | **Personal Recovery Kit.** | **Decided (owner, 10 Dec):** Keep it for accounts that have a master password. Hide it for keyring-only accounts, where the `KYR1` Emergency Kit replaces it (§5). |
| D8 | **User-key rotation while a keyring wrap exists.** | **Decided (owner, 10 Dec):** Refused (`409`) at launch, like suite rotation (keyring spec §1.5). A later spec adds re-wrapping. |
| D9 | **Phone unlock details** (§7.4–7.5). | **Decided (owner, 10 Dec):** The cached user key needs fingerprint or device PIN **on every use** (a per-use Keystore key opened through a `CryptoObject`, `setUserAuthenticationParameters`, API 30, inside D10's `minSdk = 31`). For accounts with a keyring wrap the Krotri build hides Bitwarden's app PIN and the *Never* timeout. A phone with no secure lock screen caches nothing, and each unlock there is a fresh sign-in. |
| — | *Superseded by D10.* The earlier owner decision of 10 Dec ("drop Android 10 from the Vault fork", `minSdk = 30`) is replaced by D10's `minSdk = 31`. | — |
| D11 | **Account key version** (§1.5). | **Decided (owner, 23 Dec):** Every hosted account is created with Bitwarden **V2** keys. No hosted V1 account is created, so none ever needs upgrading. This comes before launch. |
| D10 | **Decided (owner, 10 Dec): "Android 12, like others".** Vault Android sets **`minSdk = 31`**, the same rule as the other four Krotri Android apps. The App Link pre-flight (Android spec §2.3 step 1, test 4) uses `DomainVerificationManager`, which is API 31, so every supported phone can start a handoff. There is no API-30 path. | Android 10 and 11 users can't install Krotri Vault; they use the web vault (§7.4). |
| — | **Decided (owner, 10 Dec):** Vault Android is a fork and rebrand of `bitwarden/android`, started after the other Android apps' keyring work. On phones the user unlocks with the keyring once, then with fingerprint or PIN; the user key is cached behind biometric or device credential and loaded through `InitUserCryptoMethod::DecryptedKey`. There is no fresh Krotri sign-in on every phone unlock. | Built as §7. |

**Size estimate:**
- **Web, three PRs.** KyVault-backend: about 1,500–2,000 lines including tests (the §2.3 guard and race tests add about 250, the §5.4 binding guard about 100; two migrations across four database backends). KyVault-web: about 1,200–1,800 lines including specs. KyIdentity: about 250–300 lines for export-only handoffs (§5.4: the routing fix, a read-only handoff page and the allow-list), 1 day. ky-kubernetes: none expected. Roughly 5.5–7.5 worker-days plus one council round each. The risk is in the web fork's SSO routing and connector page (§2.1 step 3), not in the cryptography.
- **Android, after the other apps' wave 3 work.** KyVault-for-Android: **17–25 worker-days** for the fork and rebrand, from the research report's path A (scaffold, source-built SDK and Google-free flavours 4–6 d; branding and SSO-first sign-in 5–7 d; inherited vault UI, autofill and passkeys polish 2–3 d; keyring unlock 4–6 d; hardening and browser/OEM QA 2–3 d). The fork's `minSdk = 31` (D10) is part of the scaffold step: one line plus its test (§7.4). One KyVault-backend PR for native sign-in, the 18-minute native rows, the refresh tier mapping and revocation, including the one tombstoning device-deletion primitive (§7.2, §7.6): about 1,000–1,400 lines, 3–4 days. Registration (§9.1 row 7): about 0.5 day of ky-kubernetes renderer and check changes, plus staging and production verification. Then **2–4 worker-days a quarter** to merge tagged upstream releases.

---

## 1. How the keyring unlocks the vault

### 1.1 The Bitwarden key chain, unchanged

A Bitwarden account has a 64-byte **user key** (AES-256-CBC-HMAC: `PureCrypto.make_aes256_cbc_hmac_key()`, `libs/legacy-crypto/src/services/legacy-compat-key.service.ts:40-47`). The server stores it wrapped under the master key as `users.akey`. It also stores the RSA private key wrapped under the user key (`users.private_key`, `src/db/models/user.rs:49-51`). Everything else (ciphers, folders, Sends, org keys) hangs off the user key or the RSA key.

This design adds **one more wrap of the same user key**. It does not change the user key, the RSA keypair or any cipher format. Whatever opens the user key, the rest of the chain unlocks exactly as today. Both Bitwarden SDKs already take an opened user key directly: web through `unlockWithDecryptedUserKey` (`libs/unlock/src/unlock.service.ts:85`), Android through `InitUserCryptoMethod::DecryptedKey` (`bitwarden/sdk-internal crates/bitwarden-core/src/key_management/crypto.rs:105`, already used by `bitwarden/android` for biometric unlock). No SDK crypto changes.

### 1.2 Bitwarden's options, and the choice

| Option | Verdict |
|---|---|
| **Trusted Device Encryption** (`TrustedDeviceOption`: a device key in the client, with the server holding the user key wrapped to the device's public key) | **Rejected for launch.** It is zero-knowledge, but the Vaultwarden backend doesn't implement it: the token response carries only `HasMasterPassword` and `MasterPasswordUnlock` (`src/api/identity.rs:666-670`). A first device can only be trusted by admin approval, another device or a master password. Admin approval needs Bitwarden organisations, which hosted mode doesn't mount (D17, `MULTI_TENANCY.md:59-69`). It is device trust, not a suite key, so it can't restore from `KYR1`. It is the natural path if stock clients ever need passwordless unlock; that would be a separate spec. |
| **Key Connector** (a connector server holds the master key) | **Rejected.** Whoever runs the connector can unwrap every vault, which breaks "servers never see a key". The backend marks it unsupported (`src/db/models/organization.rs:214`, `src/db/models/event.rs:59`). No argument makes it safe here: the connector would have to be a server, and the server is exactly what must not hold the key. |
| **A custom option that only our clients read** | **Chosen.** Our web fork and our Android fork unwrap the user key with a KEK derived from the Vault subkey, which only the client holds. The envelope is served by a **hosted-only route** (§1.4), not inside the identity response, so stock clients receive byte-identical token and sync responses. |

### 1.3 The wrap

The Vault subkey arrives through the keyring spec's §1.1–1.2 handoff (on Android, the Android spec's §2.3) and is cached in the browser as a non-extractable HKDF `CryptoKey` (ky-ui `@busnes/ky-ui/keyring`: `consumeHandoff`, `sealEnvelope` and `openEnvelope`, `src/keyring.d.ts:37,52`). The wrapping key is the keyring spec's §1.3 derivation with `app = "vault"` and `purpose = "user-key"`, bound to KyIdentity's `org_id` and `user_id` from the claimed binding:

`HKDF-SHA-256(subkey, salt = 32 zero bytes, info = "vault/keyring-wrap/v1\0" || org_id || "\0" || user_id || "\0user-key\0" || key_version)`

The envelope is `keyring/1`: `0x01 || key_version[4, BE] || nonce[12] || AES-256-GCM(user key[69]) || tag[16]`, exactly **102 bytes**, with the info as AAD. The server checks the length and the version byte, as Notes does (`KyNotes-server internal/httpapi/keyring_handoff.go:30-40`). The 69 bytes are the V2 user key as the SDK encodes and pads it (D11, §1.5). The 97-byte envelope of a 64-byte V1 key is refused.

### 1.4 What the server stores, and what it must never hold

New, all hosted-only. Migrations go to all four backends (`migrations/{sqlite,mysql,postgresql,cockroachdb}`), as new versions; merged migrations are never edited:

- `users.keyring_user_key` (nullable text): base64 of the 102-byte envelope. `users.keyring_key_version` (int, always `1` at launch).
- `sso_auth.keyring_pk` (nullable text): the X-Wing **public** key of a keyring flow. `sso_auth.native` (bool, default false): set only by the Android native start, and it gives the row an 18-minute life instead of 10 (§7.2).
- `sso_keyring_bindings(device_uuid PK, user_uuid, binding, delivered, expires_at)`: the 60-second single-use binding (§2.1). `sso_key_setup(device_uuid PK, expires_at)`: the first-write allowance. Both copy Notes' tables (`keyring_handoff.go:56-123`).
- `sso_stepup`: Vault's SSO step-up record (§3.1), copying Notes (`internal/auth/sso_stepup.go:173-210`).
- For Android (§7, its own PR): `sso_native_flows` (the Android spec §2.3 step 3) and `device_revocations` (100-day tombstones, §7.6).
- New routes, added to `src/api/multi_tenant_routes.txt` (a test fails when the list and the mounted routes differ, `src/api/mod.rs:45-56`):
  - `POST /identity/connect/authorize/keyring`
  - `POST /api/tenancy/keyring/binding`
  - `GET /api/tenancy/keyring`
  - `POST /api/tenancy/keyring/initialize`
  - `PUT /api/tenancy/keyring/wrap` and `DELETE /api/tenancy/keyring/wrap`
  - `POST /api/tenancy/keyring/master-password`
  - the step-up start and finish routes
  - Android PR: `POST /identity/connect/native/start`, `POST /identity/connect/native/exchange`, `GET /auth/android/callback`, `GET /.well-known/assetlinks.json`. Back-channel logout keeps its existing receiver in the worker (§7.6).

**Must never:** the server never receives, logs or stores the subkey, a KEK, the seed, the `#kh=` fragment or an unwrapped user key. Nothing it stores opens the vault: the envelope needs the subkey, which exists only in the client after an X-Wing open (keyring spec §5.2). The access log never sees `keyring_pk`, because flows start by POST only.

### 1.5 V2 account keys from the first account (D11)

Read 2026-12-23 at `bitwarden/sdk-internal@e5d44db`, `dani-garcia/vaultwarden` tag `1.38.0`, and `origin/main` of the Vault repositories. Updated 2026-12-27 to what KyVault-backend #65 and KyVault-web #38 merged.

**What V2 changes.** `WrappedAccountCryptographicState::make` (`crates/bitwarden-core/src/key_management/account_cryptographic_state.rs:332`) creates all of it in one call:

| Part | V1 (before) | V2 |
|---|---|---|
| User key | 64 raw bytes, AES-256-CBC-HMAC | COSE-encoded XAES-256-GCM key, padded; 69 bytes |
| Key pair | RSA-2048 | RSA-2048. The SDK can also make ML-KEM-1024 with ECDH P-384 when its post-quantum flag is on; hosted mode refuses that. |
| Identity | none | ML-DSA-44 signing key, a signed public key and a signed security state |

The algorithms are the SDK's own names at that commit: `SymmetricKeyAlgorithm::XAes256Gcm` (line 342) and `SignatureAlgorithm::MlDsa44` (line 344). The build the web client pins makes the same two. Older descriptions of V2 name XChaCha20-Poly1305 and Ed25519 instead.

**ML-KEM stays off for now.** No released client can read an ML-KEM key pair, so turning it on would lock out stock clients and our own older builds. V2 does not by itself make key sharing post-quantum. The rule is enforced, not assumed: the SDK's own creation calls read the `post-quantum-e2e-crypto-m1` flag, so our creation call passes `false` to `make` whatever the flag says, and the server refuses a public key that is not RSA-2048.

**No RSA transfer of the user key in hosted mode.** No organisation route is mounted and emergency access is always off (§5.1). Login with device is the one path left: hosted mode refuses its sign-in grant, but a signed-in device can still approve a request, which wraps the user key to the requester's RSA key (`put_auth_request`, `src/api/core/accounts.rs`). So in hosted mode `POST /api/auth-requests` and `PUT /api/auth-requests/<id>` answer `403` and store nothing, `GET /api/auth-requests/<id>` and its `/response` answer as for an unknown request, and the two list routes return an empty list, because clients poll them. Hosted users lose nothing: the sign-in this feature serves is already refused.

**The envelope.** Format, KDF, AAD, `purpose` and `key_version = 1` stay as in §1.3. `key_version` names the Vault subkey, not the account version. Only the plaintext grows:

- A V2 envelope is `17 + n + 16` bytes, where `n` is the SDK's encoded user key: **102 bytes** for `n = 69`, the length the pinned SDK makes. The server accepts exactly that length.
- The server refuses a 97-byte envelope on `initialize` and `PUT /wrap`.
- Clients pass the opened bytes to the SDK unchanged. They never split them into encryption and MAC halves, and never strip the padding.

**The initializer (§2.3).** It keeps its proof, its single transaction and its `409`. The payload is `{keyringUserKey, keyVersion, userKeyId, accountKeys}`, where `accountKeys` is upstream's V2 object as the SDK makes it: an RSA-2048 key pair with its signed public key, an ML-DSA-44 signature key pair, and a security state of version 2.

- V2 is all or nothing. A payload that is missing any part, including `userKeyId`, or is V1, gets `400` and changes no row. So does another signature algorithm or security version, or a private or signing key that a V2 user key did not wrap.
- `userKeyId` is the ID the SDK gave the new user key. The guarded `users` update stores it in `users.key_id` with the other keys. Upstream's rotation refuses a stale key only when an ID is stored, so without it two first rotations after a D5 opt-out could mix two user keys.
- The `user_signature_key_pairs` row is written in the **same transaction** as the `users` row and the wrap. Upstream saves it separately, before the user. Copying that would let the loser of a race replace the winner's signing key.
- "Uninitialised" also requires no signature key pair, signed public key or security state.
- The order inside the transaction is: consume the proof, run the guarded `users` update, and only if it changed one row, insert the wrap and the signature key pair. SQLite keeps its `BEGIN IMMEDIATE`. The checks on the wrap and signature tables run after the `users` row is locked, as `user_has_wrap` does today, so MySQL takes no shared gap lock.
- Stock first-key routes stay refused, including upstream's new V2 set-password path.

**Every response carries the whole V2 state.** One function builds the account keys, and each of these uses it: the token response, the profile inside `/api/sync`, `GET`, `PUT` and `POST /api/accounts/profile`, `PUT /api/accounts/avatar`, `GET /api/accounts/keys` and the restricted export. A V1-shaped answer from any of them would lock a V2 account. The web client that loses a first-open race takes the winner's full V2 state from `GET /api/accounts/keys`, and stores it only after the SDK has opened all of it with the key from the winner's envelope.

**No downgrade.** On a hosted account a client refuses to unlock if the opened key is 64 bytes or is not an XAES-256-GCM key, or if the server returns V1 account keys or only part of the V2 state. Length alone does not prove the algorithm. The SDK's V2 initialisation then checks that the key opens both private keys and that the signatures match, so the envelope needs no extra signature. The check applies to every way in: keyring, master password, cached phone key and restricted export. It never falls back to V1. The user sees the existing locked state, not a new-account flow. The same holds for a first open: if making or saving the keys fails, no account is written and the page says so. The web client does all of this; Android follows (step 6).

**Creating the keys takes a small SDK addition.** The SDK has Rust functions that create V2 keys without sending them (`make_user_password_registration` and its siblings, `crypto_client.rs`), but it does not export them to web or Android. What those apps can call is `post_keys_for_*`, which also sends the keys to a stock route. The internal functions also create password, device or connector data we would throw away, and follow the post-quantum flag. So our patch exports one function, `CryptoClient.make_account_keys()`, that returns the user key, its ID and the account keys. It always makes an RSA-2048 key pair, whatever the flag says, and adds no cryptography of its own. KyVault-web installs our build of the SDK commit it used before, plus the patch (`vendor/sdk-internal/`, with the build steps and checksums that CI compares). KyVault for Android already builds its own SDK and takes the same patch. Offer the function upstream, so the patch can be dropped.

**Everything else that assumes V1:**

- Restricted export (§5.4): the export route always returns the complete V2 account keys. Without them a member of a closing organisation could not open their export.
- The optional master password (§3.2) wraps the same V2 user key. Stock clients then need a version that supports V2 accounts; the build records the minimum versions and tests them.
- The Personal Recovery Kit (§5.3) and the "add a keyring wrap" route carry the longer key.
- User-key rotation stays refused while a keyring wrap exists (D8). `rotate-user-account-keys` takes only V2 keys in hosted mode and needs `oldUserKeyId` and `newUserKeyId`, which must differ (`400`); an older key ID gets `409`. The routes `rotate-user-keys` and `GET /api/users/<id>/keys` are not mounted in hosted mode, so the web client offers no rotation there.
- Android's cached record (§7.4) holds the encoded key at its real length and gets a new record version. An old record is deleted, not converted.
- V2 clients store personal items as one sealed block. Hosted mode accepts them from accounts with V2 keys only (`403` otherwise). Size limits, item history, storage accounting and the overwrite rules treat the block like the other format.
- Self-hosted installs keep upstream's behaviour.

**Existing accounts, and the order for erasing them.** Hosted Vault has no customers, so only test accounts can have V1 keys. There is no migration code and no upgrade path. The new server leaves such an account as it is, but the new web client does not open it. So wherever V1 accounts exist:

1. Erase them through KyIdentity, and check that Vault has erased its part.
2. Open no Vault account until step 3 is done: the older versions would make a V1 account again.
3. Put the new server and the new web client live together.
4. Open the accounts again. They get V2 keys.

**Way back.** The change has no database migration, so the older server runs on the same data. Server and web go back together. The older versions do not handle V2 accounts fully, so accounts opened in between are erased, or both go forward again.

**Build order.** Each step needs the one before it.

| # | Repo | Work |
|---|---|---|
| 1 | KyVault-backend | **Done.** Finish the open PRs #46 to #49, which touch the same files. |
| 2 | KyVault-backend | **Done.** Merge Vaultwarden 1.38.0. A trial merge on 2026-12-23: 70 commits, 32 conflicting files, including `accounts.rs`, `ciphers.rs`, `identity.rs`, `auth.rs` and `schema.rs`. No behaviour change of ours in this PR. |
| 3 | SDK build | **Done for web.** The one function above, pinned and reproducible. Web and Android use the same patch, each on the SDK commit its app already uses. |
| 4 | KyVault-backend | **Merged (#65).** V2-only initializer, envelope length, RSA-only public key, the V2 state in every response listed above, and the hosted auth-request refusals. |
| 5 | KyVault-web | **Merged (#38).** V2 creation, unlock and export; the race loser's full V2 state; no-downgrade checks. |
| 6 | KyVault-for-Android | The same, before its first release. It does not hold up the web launch. |

Steps 4 and 5 go live together: an old web build cannot initialise against the new server, and the new one cannot against an old server.

**Tests.** Tests 4 and 5 still need Android. Test 1 with a real sign-in in a real browser, and test 7, have not been run yet.

1. A first open creates a V2 account. After a sign-out, a fresh browser opens it and reads an item.
2. `initialize` with V1 keys, a 97-byte envelope, or any one V2 part missing: `400`, and no row in any table changes.
3. Two initializers at once, on PostgreSQL, the only database hosted mode accepts (`src/config.rs`), and on the SQLite and MySQL that CI already runs: one `200`, one `409`. The stored wrap, key pair and signature key pair all come from the winner, and the loser unlocks with them.
4. A server that returns V1 keys, or drops the signed state, for a V2 account: web and Android both refuse to unlock.
5. An envelope sealed on the web opens on Android, and the reverse, using shared vectors made by the pinned SDK.
6. Restricted export of a V2 account decrypts in the browser.
7. A V2 account with a master password opens in each supported stock client.
8. Each response listed above returns the same complete V2 state for one account, checked by route.
9. In hosted mode a signed-in device cannot create or approve an auth request, with the row unchanged. The list routes return an empty list. Self-hosted keeps today's behaviour.
10. With `post-quantum-e2e-crypto-m1` on, our creation call still makes an RSA-2048 key pair, and `initialize` refuses an ML-KEM one with `400`.
11. A master-password wrap, a Personal Recovery Kit, item history and storage accounting each work on a V2 account.
12. `initialize` stores the new key's ID. After a D5 opt-out, a rotation that names an older key ID is refused and changes no row.
13. Existing tests 1, 6, 13 and 15 pass with V2 keys.

---

## 2. First open

### 2.1 The flow, mapped onto Vault's SSO

Vault is unusual among the apps. The SPA, not the server, finishes sign-in: KyIdentity redirects to the Vault server's `/identity/connect/oidc-signin`, the server forwards the code to `/sso-connector.html`, and the SPA exchanges it at `POST /identity/connect/token`, which creates the **device** and its bearer tokens. So the "session" that carries the binding and the allowance is the **device row** (`src/db/models/device.rs:26-38`), and claims authenticate with the bearer token. Android reaches the same token exchange by a different start (§7.2); steps 4–7 apply to both.

1. **Start, POST only.** In the Krotri build (`KY_BRAND=krotri`), `/#/sso` calls `beginHandoff` (IndexedDB store `ky-vault-keyring`) and POSTs the usual authorize fields plus `keyring_pk` to `POST /identity/connect/authorize/keyring`. That route:
   - validates `keyring_pk` with a Rust port of `ky-primitives/keyringhandoff.ValidatePublicKey` (X-Wing only, never P-256; `keyringhandoff.go:19-23,37`; Vault is Rust, so it can't import the Go package);
   - accepts only `client_id = "web"`, whose callback is the same-origin `/sso-connector.html` (`src/sso.rs:199-200`). `browser`, `desktop`, `mobile` and `cli` are refused, because their callbacks are custom schemes or localhost (`sso.rs:201-208`) and `#kh=` would follow them. Our Android fork uses the native start instead (§7.2);
   - stores `keyring_pk` on `sso_auth`, sets the `VW_SSO_BINDING` cookie exactly as the GET route does (`src/api/identity.rs:1427-1443`), and returns `{url}`. The SPA runs `assertAuthorizeUrl` (issuer origin and its own `keyring_pk`) before it navigates.

   The existing `GET /identity/connect/authorize` (`identity.rs:1412-1445`) answers `400` to any `keyring_pk`. `sso_auth` already lives 10 minutes (`sso.rs:23-24`), the same as the web seed TTL. Web rows keep that limit; a web sign-in that takes longer fails safe and restarts. Only native rows get 18 minutes (§7.2).
2. **Callback.** KyIdentity redirects to `…/identity/connect/oidc-signin?code&state#kh=…`. The server answers `307` to `/sso-connector.html?code&state&scope&iss` with **no fragment** (`identity.rs:1371-1384`), so the browser keeps `#kh=`.
   - **Only that redirect may carry a fragment.** KyIdentity decides whether to deliver `#kh=` from the authorize URL alone, and it accepts `keyring_pk` on any authorize request (`internal/api/oauth_handlers.go:150-158,232-236`). So the start-route check in step 1 is not enough.
   - For every `sso_auth` without `keyring_pk`, or with a `client_id` other than `web`, the callback ends its `Location` with an explicit empty fragment (`#`). A fragment-bearing `Location` replaces the incoming one, so no `#kh=` follows to a custom-scheme or localhost callback.
   - A **native** row (§7.2) never comes through `oidc-signin`, because KyIdentity redirects it straight to the App Link; `oidc-signin` refuses one.
   - **Defence in depth:** the token exchange refuses a grant whose ID token's `keyring_handoff.delivered` is true unless the `sso_auth` has `keyring_pk` **and** is either a `web` row or a native row. A `delivered` handoff on any other row (no `keyring_pk`, or a stock `mobile`, `desktop`, `cli` or `browser` row) is refused.
   - Vault's existing browser-binding cookie check already stops a link that an attacker crafted elsewhere (`identity.rs:1355-1361`); these two rules stop the rest.
3. **Connector page (fork change).** `sso-connector.html` replaces the location with `/#/sso?code=…` (`apps/web/src/connectors/sso.ts:19-28`), which **destroys `#kh=`**. In the Krotri build the connector first calls `captureFragment` (which strips the hash with `replaceState`). It stores the four fields beside the live seed row in the same IndexedDB store, deleted when consumed or when the seed's 10-minute TTL ends, and then navigates. The fields are sealed to the seed, so storing them reveals nothing, and they never go to `sessionStorage`. The browser-extension branch (`sso.ts:12-13`) never carries a handoff (step 1 refuses `browser`). If a fragment arrives there anyway, the connector drops it.
4. **Token exchange records the binding.** When `POST /identity/connect/token` issues tokens to a device (after Vault 2FA, if any) for an `sso_auth` with `keyring_pk`, it writes the binding for that device. The binding is `{handoff_expected, issuer, org_id, user_id, client_id, redirect_uri, code, nonce, keyring_pk}`, where `client_id` is Vault's OIDC client at KyIdentity, `redirect_uri` is the one KyIdentity redirected to (`<domain>/identity/connect/oidc-signin` on web, the App Link on Android), and `code` and `nonce` are the ones KyIdentity issued.
   - `delivered` is read from the ID token's `keyring_handoff` claim, which KyIdentity already issues (`internal/oauth/oauth.go:60-70,739-741`). It is parsed next to `org_id` (`src/sso_client.rs:34`, `src/sso.rs:303-304`).
   - A claim `org_id` that differs from the token's `org_id` is **refused**, as Notes and Chat do.
   - `handoff_expected` is `false` for staff and admin sessions. For an `export_only` session it is **`true` when the account has a keyring wrap** (`keyring_user_key IS NOT NULL`) and `false` otherwise, so a keyring-only user can still open their deletion export (§5.4), which counts as met by the claim's versions and `#kh=`, not by `delivered`. Every other session expects a handoff.
5. **Claim.** The client calls `POST /api/tenancy/keyring/binding` (bearer only, so no CSRF; `Cache-Control: no-store`; `404` on replay or expiry; rate-limited per device), then `consumeHandoff`.
   - The claim deletes the row in its transaction.
   - If `delivered` is true, the session is not `export_only`, and the account is **uninitialised** (§2.3), the claim grants a **60-second single-use allowance** on the device. This is Notes' `registerKeyringBinding` (`keyring_handoff.go:75-123`).
6. **First write.** The client makes the V2 user key and account keys with the SDK (§1.5), seals the envelope, and calls `POST /api/tenancy/keyring/initialize {keyringUserKey, keyVersion: 1, userKeyId, accountKeys}`. Anything but complete V2 keys gets `400` and changes nothing. This is the **only** first-key write in hosted mode (§2.3). The web SPA then calls `unlockWithDecryptedUserKey` (`libs/unlock/src/unlock.service.ts:85`); Android calls `initializeCrypto(DecryptedKey)` (§7.3).
7. **Routing.** The stock SSO component sends a user with no master password to `set-initial-password` (`libs/auth/src/angular/sso/sso.component.ts:501-510`). In the Krotri build, the fork first asks `GET /api/tenancy/keyring` (`{keyVersion, keyringUserKey}` or `404`) and the binding state, and routes keyring accounts to keyring unlock or first open instead. The lock screen gains a `keyring` entry in `UnlockOptions` (`libs/key-management-ui/src/lock/services/lock-component.service.ts:16-29`), shown as *Unlock with Krotri Account* (D6). The master-password entry shows only when the account has one.

**Step-up avoidance never extends beyond step 6.** That one write is the whole allowance, and the same must-never rules as the keyring spec §1.3 apply.

### 2.2 Failure behaviour

These follow the keyring spec §1.2 table.
- `continued_without_key`, `seed_missing` and `binding_expired` leave the vault **locked**. A keyring-only account then offers *Unlock with Krotri Account*. An account with a master password also offers the master password, because that is a wrap the user chose (D2), not a fallback.
- A hosted account with no wrap at all never sees a master-password form in place of first open.
- `decrypt_failed` wipes the seed and never overwrites a stored envelope.

### 2.3 One initializer (fixes the council's High)

**The finding.** `POST /api/accounts/set-password` (`KyVault-backend src/api/core/accounts.rs:447-520`) is mounted in hosted mode (`src/api/multi_tenant_routes.txt:9`). It checks `private_key.is_some() || !password_hash.is_empty()` in Rust (`:452-454`), then writes the master password, `akey` and an optional keypair through `update_active` (`:503-520`). That write is gated only on `(uuid, security_stamp)` (`src/db/models/user.rs:114-150`), and `set_password` is called with `reset_security_stamp = false` (`:463-469`), so two concurrent calls both pass the check and both write. `POST /api/accounts/keys` (`accounts.rs:650-680`, mounted at `multi_tenant_routes.txt:7`) has the same shape for the keypair alone. Either route lets a stolen bearer token, or a stock client that signs in before the web vault ever opens, install keys the user never chose, outside the delivered-only boundary. The result is takeover (an attacker-known master password, or an attacker's public key that later shares encrypt to) or lockout (the keyring first open then gets `409` for ever).

**The rule.** In hosted mode an account is **uninitialised** while
`private_key IS NULL AND public_key IS NULL AND password_hash = '' AND akey = '' AND keyring_user_key IS NULL AND signed_public_key IS NULL AND security_state IS NULL`, and it has no signature key pair.
On an uninitialised account:

| Path | Hosted behaviour |
|---|---|
| `POST /api/accounts/set-password` | **Refused**, `403` with *"Finish setting up Krotri Vault in the web vault or the Krotri Vault app."* It already refuses initialised accounts (`:452-454`), so in hosted mode it never succeeds. It stays mounted so stock clients show a readable message instead of a `404`. |
| `POST /api/accounts/keys` | **Refused**, same `403`. On an initialised account it keeps today's behaviour, but its write gains `private_key IS NULL AND public_key IS NULL` in the `WHERE`, so it is insert-only too. |
| `POST /api/accounts/key-management/user-key-id` (`accounts.rs:1185-1203`) | **Refused**, same `403`: no key metadata before keys exist. |
| `/accounts/password`, `/accounts/kdf`, `rotate-user-account-keys`, `verify-password`, `/tenancy/recovery/personal*` | Already refused: each needs a master-password hash or a kit, and `check_valid_password` against an empty hash is false (`src/crypto.rs:21-24`, ring's `pbkdf2::verify` fails on a length mismatch). A test pins this. |
| `POST /api/emergency-access/<id>/password` | Already refused: emergency access is always off in hosted mode (`MULTI_TENANCY.md:70-71`). |
| Password, API-key and auth-request grants; registration | Already refused or not mounted in hosted mode (`identity.rs:69-72,84-86`; no register route in `multi_tenant_routes.txt`). |
| `POST /api/tenancy/keyring/initialize` | **The one initializer**, below. |

Single-tenant installs keep today's `set-password`, `keys` and `user-key-id` behaviour byte for byte (§8).

**The one transition.** Every permitted initializer (web first open, Android first open, and either of them through step-up instead of the allowance) calls one function, `initialize_hosted_account(device, proof, keys)`, that runs **one database transaction**:
1. **Consume the proof.** For an allowance: `DELETE FROM sso_key_setup WHERE device_uuid = ? AND expires_at > now`. For step-up: `DELETE` the device's `sso_stepup` record with the same freshness test (§3.1). Exactly one row must go, else `400` with the step-up error.
2. **Insert the keys.** One `UPDATE users … WHERE uuid = ? AND <uninitialised>` writes the key pair, its signed public key, the security state and the user key's ID. The keyring envelope and the signature key pair are written in the same transaction. Exactly one row must change, and no envelope or signature key pair may exist yet, else roll back and answer `409`.
3. **Commit.** The `UPDATE` is the serialisation point on all four backends: of two racing transactions, the second matches zero rows once the first commits.

A `409` leaves the account as the winner wrote it. The losing client fetches `GET /api/tenancy/keyring` and `GET /api/accounts/keys`, and unlocks with the stored envelope and the winner's V2 keys (its own subkey is the same Vault subkey, so it opens). Its unused allowance expires within 60 seconds and can no longer write, because the account is initialised. No route writes `akey` or `password_hash` on an uninitialised hosted account; the master password can only be added later, on top of the keyring wrap (§3.2).

**D4, re-checked.** Before this fix, D4's "refused cleanly until the user sets a master password" held only for keyring-only accounts. A stock client that signed in first met an uninitialised account and could initialise it through `set-password` with master-password-only keys, bypassing D2. Now a stock client cannot initialise. A user who signs in first on a stock client sees the `403` message, opens the web vault or Krotri Vault for Android, and first open runs as normal. A user who wants master-password-only separation initialises with the keyring, adds a master password (§3.2) and then deletes the keyring wrap (D5).

---

## 3. Later changes and existing users

### 3.1 Step-up

Vault has no SSO step-up today (`git grep -i step_up` on `src/` finds none). It gains Notes' pattern: a KyIdentity re-authorization with `prompt=login`, `max_age=0` and `acr_values=urn:kysignon:acr:password` (`KyNotes-server internal/httpapi/sso_routes.go:317-319`). Its ID token's `auth_time` must be within 5 minutes and is recorded once against the device (`sso_stepup.go:173-210`). `initialize` consumes the record (§2.3); the other step-up routes may reuse it while it is fresh. A master-password hash is an alternative proof only where the account has a master password, as the Personal Recovery Kit already requires (`src/api/core/tenancy.rs:197,249`).

### 3.2 What each later change needs

| Change | Route | Proof | Guard |
|---|---|---|---|
| Set an optional master password (keyring-only account) | `POST /api/tenancy/keyring/master-password {masterPasswordHash, key, kdf, hint}`, where `key` wraps the **existing** user key | SSO step-up | Insert-only: `password_hash = '' AND akey = '' AND keyring_user_key IS NOT NULL` in the `WHERE`. Stock `set-password` stays refused in hosted mode (§2.3), so it can never mint a second user key. |
| Add a keyring wrap (master-password account, D3) | `PUT /api/tenancy/keyring/wrap {keyringUserKey, keyVersion, masterPasswordHash}` | Master-password hash | Insert-only (`keyring_user_key IS NULL`, else `409`) |
| Remove the keyring wrap (D5) | `DELETE /api/tenancy/keyring/wrap {masterPasswordHash}` | Master-password hash | Refused when the account has no master password: an account never ends up with no wrap |
| Replace or rotate the keyring wrap | none | none | Refused at launch (keyring spec §1.5) |
| Rotate the user key | `rotate-user-account-keys` (`accounts.rs:1038-1043`) | Master-password hash (unchanged) | `409` while a keyring wrap exists (D8). Keyring-only accounts can't reach it, having no master-password hash. |
| Change the master password or KDF | unchanged | unchanged | The user key doesn't change, so the keyring wrap stays valid |

`/api/tenancy/keyring/master-password` is a step-up route because a stolen bearer token could otherwise set a password the thief knows. That password would open the master-password-gated routes, including key rotation, which rewrites every cipher.

### 3.3 An existing user who already has a master password

This user unlocks with the master password as today. Then the Krotri build offers *Unlock with Krotri Account from now on* once.
- If they accept, the SPA runs the keyring sign-in (§2.1 steps 1–5, with no allowance, because the account is initialised), seals the user key it already holds in memory, and calls `PUT /api/tenancy/keyring/wrap` with the master-password hash the user just confirmed.
- Their master password keeps working everywhere, including stock clients.
- Declining is remembered on the device, and Settings can re-offer it.
- There are no production users and staging is wiped (keyring spec §4), so this mainly covers people who set a master password before the build lands.

---

## 4. Stock Bitwarden clients

### 4.1 What each client can do

| Client | Uninitialised account | Keyring-only account | Keyring + master password | Master password only |
|---|---|---|---|---|
| Web vault (our fork) | First open (§2.1) | Sign in, then keyring unlock | Either unlock | Master-password unlock, as today |
| Krotri Vault for Android (our fork, §7) | First open (§7.3) | Keyring unlock, then fingerprint or PIN | Either | Master password, as today |
| Stock browser extension, desktop, CLI | Sign in, then `set-password` **refused** with the §2.3 message | Sign in, then **refused**: *"Unable to complete login"* | Sign in, then master-password unlock, as today | As today |
| Stock Android, iOS (iOS pinned by test 8(b), unverified until it runs) | Sign in, then *Set master password* **refused** with the §2.3 message | Sign in, then *Set master password* **refused** | Master-password unlock, as today | As today |

### 4.2 Why this holds

- **The responses are unchanged.** Token and `/sync` responses are byte-identical in shape to today's: `HasMasterPassword` is `false` and `Key` is omitted when `akey` is empty (`identity.rs:620,666-675`). Nothing unknown is added, so there is nothing to crash on.
  - Even if a field were added later, the extension, desktop and CLI (the shared `libs/common`) read only named properties (`libs/common/src/auth/models/response/user-decryption-options/user-decryption-options.response.ts:36-61`).
  - Upstream `bitwarden/android` parses with `ignoreUnknownKeys = true` (`core/.../CoreModule.kt`) and routes `hasMasterPassword == false` with no TDE or Key Connector to *Set master password* (`UserStateJsonExtensions.kt:261-267`), which posts `set-password` (fork research §2.1; read in upstream source, not on a device). Stock iOS isn't read in source here; test 8(b) pins its behaviour on the Mac Mini, and until that runs the iOS row of §4.1 is **unverified**.
- **What a keyring-only account looks like to a stock web-family client.** It has no master password, no TDE, no Key Connector, an RSA private key, and no user key in memory. The shared SSO strategy classifies that as `TdeOffboardingUntrustedDevice` (`libs/auth/src/common/login-strategies/sso-login.strategy.ts:346-357`), and set-initial-password shows *"Unable to complete login"* (`libs/angular/src/auth/password-management/set-initial-password/set-initial-password.component.ts:206-211`). This is the fork's copy of the upstream code; each upstream release is **unverified**.
- **The server enforces it, whatever the client does.**
  - In hosted mode `set-password`, `keys` and `user-key-id` refuse every uninitialised account, and `set-password` refuses every initialised one (§2.3). A new keypair on an initialised account gets `"User has existing keypair"` (`accounts.rs:656-658`).
  - Password, API-key and auth-request (login-with-device) grants are refused in multi-tenant mode (`identity.rs:69-72,84-86`). No stock path can overwrite keys or sign in another way.
- **The stock-client route:** a keyring user sets an optional master password in the web vault (§3.2), then signs in to stock clients with SSO plus that password. `MULTI_TENANCY.md:139-140` already documents SSO followed by the master password for stock clients.

---

## 5. Organisations, sharing, recovery and export

### 5.1 Organisations and sharing

Hosted mode mounts no organisation, collection or sharing routes, and emergency access is always off (D17: `MULTI_TENANCY.md:59-72`; `src/api/multi_tenant_routes.txt`, where only the three fake-identifier SSO routes at lines 92-94 touch organisations).
- The RSA keypair still exists and is wrapped under the user key, exactly as today. Once any wrap opens the user key, the SDK decrypts the private key and, through it, any org keys, unchanged.
- So if D17 is lifted later, keyring accounts share like any other.
- Self-hosted keeps organisations and emergency access with master passwords only (§8).
- Test 7 below proves the chain: a keyring-opened user key decrypts the RSA private key, and an org key wrapped to that public key opens, in single-tenant test setup.

### 5.2 Recovery

| Situation | Result |
|---|---|
| Every trusted browser and phone lost, `KYR1` kept | Sign in on a new browser or phone, unlock once with `KYR1` on `/keyring-handoff`, and Vault's subkey arrives by `#kh=` and opens the envelope (keyring spec §3.1; on Android the Custom Tab, Android spec §2). No Vault-specific code. |
| `KYR1` and every browser and phone lost, **with** a master password | The vault still opens with the master password, on our forks and on stock clients. The keyring can't be reset (owner, 9 Dec: no keyring reset), so the keyring wrap stays unusable. The user carries on with the master password only, and may delete the dead wrap (D5). |
| `KYR1` and every browser and phone lost, **no** master password | The vault is unrecoverable, like every other keyring app (keyring spec §1.5; accepted by the owner on 9 Dec). The first-open screen and the Step 4 warning already say so. |
| Forgotten master password, keyring still works | The vault still opens with the keyring. Resetting the password uses the Personal Recovery Kit (`/recover-with-kit`), as today; a keyring-based password reset is out of launch scope. |
| One phone lost; other devices or `KYR1` kept | Choose *Log out all sessions* in the web vault (Tier 1 on the phone), or end the user's session in Krotri Account (Tier 2 on the phone, §7.6). Its cached user key needs the phone's fingerprint or PIN (§7.4). Nothing else changes. |

### 5.3 Personal Recovery Kit (D7)

The kit stores the user key wrapped under an offline secret, and resets a forgotten master password (`MULTI_TENANCY.md:77-92`; `src/api/core/tenancy.rs:182-299`).
- **Saving or revoking it needs the master-password hash** (`tenancy.rs:197-198,249-250`), so a keyring-only account can't make one. `KYR1` covers that account.
- **Recommendation: keep the kit for master-password holders**, especially D5 users who chose separation. Hide it in Settings for keyring-only accounts. The routes stay as they are.
- A kit reset rewraps the same user key (`tenancy.rs:292`), so a keyring wrap survives it.

### 5.4 Restricted export

`GET /api/tenancy/export` returns `akey` and the KDF settings for the export screen to unwrap with the master password (`tenancy.rs:313-349`; web `apps/web/src/app/tenancy/AGENTS.md:19-20`).
- It adds `keyringUserKey` and the complete V2 `accountKeys` (§1.5). The export screen opens it through a keyring sign-in, in the browser, and decrypts the ciphers into the export file there. The server still sends only ciphertext.
- Vault sets `handoff_expected = true` for an `export_only` session whose account has a keyring wrap (§2.1 step 4), so a missing handoff shows as a failure, not a silent ciphertext-only export. Vault refuses an export-only session for an account with no keys (`src/api/identity.rs:333-336`).
- **The binding claim needs its own guard.** Today the two request guards split the sessions exactly: `ExportHeaders` admits **only** export-only sessions (`src/auth.rs:683-702`), and ordinary `Headers` refuses them with `403` (`:761-768`). A request-local `ExportRoute` marker fixes the choice for the request (`:687-689,699,712`). So `POST /api/tenancy/keyring/binding` would `403` one kind of session under either guard, yet both ordinary sign-ins and export-only sign-ins must claim their binding.
- **`BindingHeaders`, used by that one route and no other.** It runs the same token, device, user and `tid` checks as `Headers`, then takes the scope from the token's own `export_only` claim:
  - `export_only` absent or false: `check_tenant_active`, as `Headers` does;
  - `export_only` true: `check_tenant_exportable`, as `ExportHeaders` does (`src/tenancy/mod.rs:194-201`);
  - anything else, including a tenant check that fails for the claimed scope, a `tid` mismatch or a disabled user: `403`.
  It sets the `ExportRoute` marker to the token's scope, so another guard resolved later in the same request can't reinterpret it. The cleanest build makes `Headers::from_request` one function with a three-way scope (`Ordinary`, `Export`, `Either`), so the three guards share one code path. The route keeps the session's scope in the claim: an export-only claim never grants the allowance (§2.1 step 5), and `initialize`, `wrap` and `master-password` keep ordinary `Headers`, so that session still can't call them.
  - Tests 19a–19e: an ordinary session and an export-only session of a `deletion_scheduled` org each claim their binding; an export-only token for an org that isn't exportable, an ordinary token for an org that is `deletion_scheduled` (not active), and a token whose `tid` differs from the user's tenant are each refused with `403` and leave the binding row in place.
- **KyIdentity must change (verified at `6dd8fc45`; store policy re-read at `origin/master`, 10 Dec).** Four changes, all in work item 3 (§9.1). Without them, a keyring-only member of a `deletion_scheduled` org could export only ciphertext.
  1. **Routing.** KyIdentity sends every export-only session to its export screen (`web/src/App.tsx:149`) before the `/keyring-handoff` route (`:153`), so today the handoff page never renders for one. On `/keyring-handoff`, an export-only session renders the handoff page in **export-only mode**. On every other path it keeps the export screen.
  2. **Export-only mode is read-only.** Today the page ticks *Trust this browser* by default (`KeyringHandoff.tsx:77`). After a `KYR1` or passkey (PRF) unlock it runs a step-up and `POST /api/user/keyring/wrappers` before it delivers the key (`:284-306`), and both calls are refused for an export-only session, so the unlock fails. In export-only mode:
     - *Trust this browser* is **forced off and hidden**, and `maybeTrustThisBrowser` never runs.
     - Only three unlocks are offered: an already-trusted browser's device wrapper (`:235-244`), `KYR1` (`:335-349`) and a PRF passkey (`:313-333`). Each one only **reads** a wrapper and unwraps the root in the browser.
     - Every mutation is hidden: *Approve from another trusted browser* (`POST …/transfers`), keyring setup (`POST /api/user/keyring`), creating an app key (`provision-app`, `PUT …/apps/{client}`), and the step-ups they need.
     - **`delivered` is false here, and Vault doesn't wait for it.** On a fresh browser the `KYR1` and passkey unlocks finish with no device capability and no step-up, so KyIdentity's claim says `delivered = false` (`internal/api/keyring_handoff.go:286-312` at `origin/master`). The page still seals the subkey into `#kh=` (`KeyringHandoff.tsx:275`). Vault uses `delivered` only to grant the first-write allowance (§2.1 step 5), which an export-only session never gets. Export-only mode adds no step-up and never sets `delivered`.
     - **How an export-only unlock counts as done (resolves the fail-safe gap).** `handoff_expected = true` (§2.1 step 4) is met for an `export_only` session when **all three** hold: the claim says `keyring_handoff` is true with a non-empty `keyring_version` and `key_version > 0` (store change 4 below makes the claim carry them), the sealed `#kh=` is present, and the envelope opens under it. `delivered` is ignored for this session and for no other. A claim with no versions, or no `#kh=`, is the failure state, not a ciphertext-only export. This is safe because the export only **reads** ciphertext the session may already download: a wrong or forged `#kh=` fails the envelope's authenticated decryption and yields nothing, and `delivered` is never what authorises a write.
     - With no keyring, or with no Vault app key or a revoked one, the page shows the locked state with *Cancel*, never a setup or provisioning screen. Such an account has no keyring wrap and expects no handoff (§2.1 step 4), so this only happens if state changed mid-flow.
  3. **Allow-list, matched on the route pattern.** `exportRouteAllowed` (`internal/api/enrollment_policy_handlers.go:162-168`) is called with `r.Method` and `r.URL.Path` (`internal/api/middleware.go:477`). `r.URL.Path` holds the real ID (`/api/user/keyring/handoff/3f…`), so a literal `{id}` entry would never match, and matching path prefixes would be too loose.
     - **The build matches `r.Pattern` exactly.** `RequireAuth` runs inside each `mux.Handle` (`internal/api/server.go:297-352`, `internal/api/keyring.go:54,80-82`), so by then the mux has set `r.Pattern` to the registered pattern, such as `GET /api/user/keyring/handoff/{id}`. The export-only check becomes `exportRouteAllowed(r.Method, r.Pattern)`, a `switch` on the exact registered strings that also requires `r.Pattern` to start with `r.Method + " "`. So a `HEAD` request, which the mux routes to a `GET` pattern, stays refused, as it is today. An empty `r.Pattern` (any future caller outside the mux) matches nothing and is refused. The existing literal entries (`GET /api/auth/me` and the rest) are their own patterns, so they keep working unchanged. The enrollment and password-change allow-lists are untouched.
     - It adds exactly four patterns:
       - `GET /api/user/keyring/handoff/{id}`, `POST /api/user/keyring/handoff/{id}/complete` and `DELETE /api/user/keyring/handoff/{id}`, the handoff lifecycle (`internal/api/server.go:349-352`);
       - `GET /api/user/keyring/wrappers/{id}`, the wrapper read (`internal/api/keyring.go:44`).
     - **Why four are enough (traced at `919d47b6`).** In export-only mode the page makes only these server calls: `GET /api/auth/me` (already allowed), `loadHandoff` → `GET …/handoff/{id}` (`web/src/keyringAPI.ts:106`), whose answer already carries the `wrappers` list and the Vault `app_key` record; `fetchWrapper` → `GET …/wrappers/{id}` (`:98`); and `completeHandoff` or `cancelHandoff` (`:162,177`). The PRF and device-wrapper helpers (`web/src/keyringPRF.ts`, `web/src/keyringDevice.ts`) make no server calls. It never calls `loadRing` (`GET /api/user/keyring`) or `GET …/apps/{client}`. Test 16(a)–(c)'s network spy pins that list.
     - The handlers still validate the ID itself (`keyring.go:60-63` for wrappers); the allow-list decides only which route an export-only session may reach.
  4. **Store authorization: a read-only scope for export-only sessions.** The allow-list only opens the HTTP door. Behind it, every keyring store call goes through `keyringTx` (`internal/store/keyring.go:141`), whose principal query `keyringPrincipalSQL` (`:135-139`) requires `o.status='active'` and `NOT s.export_only`. So for an export-only session `KeyringStatus` returns `ErrKeyringDenied`: `Authorize` (`internal/api/oauth_handlers.go:241`) skips the handoff, and `beginKeyringHandoff` and the handoff GET (`keyring_handoff.go:120`) fail. The wrapper read, the app-key read and the claim (below) are refused the same way, so even with the allow-list open a fresh browser with a valid Emergency Kit gets no decrypted export before the purge.
     - **One new scope, reads only.** Add `keyringReadPrincipalSQL`: `keyringPrincipalSQL` with the org and session predicate `o.status='active' AND NOT s.export_only` replaced by `(o.status='active' AND NOT s.export_only OR s.export_only AND exportOnlySQL('u','o'))` (`internal/store/export_only.go:25-30`, the same eligibility rule `sessionOrgSQL` uses). Every other predicate stays: user is `role='user'`, `active`, not `pending`, no `password_change_required`, not ended; `mfa_session_access.allowed`; org `kind` is `default` or `customer`; session unexpired; and `keyringTx`'s own checks (`s.id`, no `workstation_client_id`, idle and absolute TTL). A `keyringReadTx` is `keyringTx` over that SQL, takes **no** `grant`, no audit event and a `run` that only reads.
     - **Exactly these functions move to the read scope:** `KeyringStatus` (`keyring.go:178`; the `Authorize` check and the handoff GET), `KeyringWrapper` (`:235`; the wrapper read), `KeyringAppKey` (`:305`; the handoff's `app_key`) and `KeyringHandoffClaim` (`keyring_delivery.go:84`, so the claim carries `keyring_version` and `key_version`; today an export-only session falls into `keyringClaim`'s `ErrKeyringDenied` branch and issues a claim with neither, `keyring_handoff.go:305-310`). The first leg of `KeyringDeliveryEvidence` (the device-capability read, `keyring_delivery.go:63`) moves too, so a trusted browser's device wrapper still shows `delivered = true`. Its second leg, `keyringTx(p, grant, …)` (`:70`), spends a step-up and **stays on the active policy**.
     - **Everything else stays on `keyringTx` and `keyringPrincipalSQL`, unchanged:** `InitializeKeyring`, `AddKeyringWrapper`, `RevokeKeyringWrapper`, `RotateKeyringRecovery`, `PutKeyringAppKey`, `ProvisionKeyringAppKey`, every function in `keyring_transfer.go`, and `KeyringAppKeyForToken` (`:331`; the Vault server doesn't call it for export, since the handoff answer already carries the ciphertext, so this is an assumption test 16(a) checks: if it fails, the build stops and the spec is amended, never widened silently). So the scope cannot write, spend a step-up, create a key or add a trusted browser. A mutation by an export-only session is refused twice: by the allow-list (`403 export_only`) and, if a future route slipped through, by the store (`ErrKeyringDenied`).
     - **It adds no new access.** An export-only session may already download the account's ciphertext (`GET /api/tenancy/export`); the wrappers and sealed app key are ciphertext that only the Emergency Kit, a passkey's PRF output or a trusted browser's device secret can open.
     - **An ordinary session is unchanged.** On a non-export session the read scope reduces to today's predicate, so single-tenant and active-org behaviour stays byte-identical (golden tests).

     Nothing else is added. `provision-app`, `POST …/wrappers`, `POST /api/user/keyring`, transfers, `PUT …/apps/{client}` and the step-up routes stay refused. **The allow-list is the guard; hiding the controls is only for clarity.** An export-only session can never create a key, a wrapper or a trusted browser.

---

## 6. Trust boundary (for the owner)

**Today:**
- Compromising Krotri Account (`id.krotri.app`) lets an attacker sign in to a user's vault and download its ciphertext, but not read it. The master password never leaves the client, and Vault's own code is the only code that sees it.
- Compromising Vault's server or web origin can already capture the master password at the next unlock. **That stays the same.**
- For Notes, Drive, Chat and Mail, `id.krotri.app` is already inside the boundary (keyring spec §5.1).

**With keyring unlock:**
- Krotri Account's JavaScript unwraps the **suite root key** in the browser and derives each app's subkey from it (keyring spec §5.1). An attacker or a compelled operator who serves modified JavaScript from `id.krotri.app` therefore gets the **suite root key itself**, and with it **every app key: Notes, Drive, Chat, Mail and Vault**, for every keyring user who signs in to any app while the code is hostile. It is not limited to Vault's subkey, and it is not limited to Vault sign-ins. The same holds on Android, where the same JavaScript runs in the Custom Tab (Android spec §9.1).
- Krotri Account also controls sign-in, so the same party can sign in to Vault as the user, fetch the envelope and the ciphertext, and **read the whole vault**.
- Until KyVerify ships (owner, 8 Dec: after launch), nothing detects this. **Adding Vault puts the vault inside a boundary that already holds every other app's data; the owner accepted that in writing on 10 Dec (D1).**

**It does not change:**
- Servers at rest hold nothing that opens a vault.
- A compromised Notes, Drive, Chat or Mail origin gets only its own subkey. A compromised Vault origin gets only Vault's subkey.
- Self-hosted is untouched.
- Users who keep master-password-only separation (D5) stay outside the boundary.

**Controls, in order of what they stop:**
1. **KyVerify is the first control against a hostile origin.** It is the only planned control that detects an `id.krotri.app` serving code that differs from the published build. Until it ships, a hostile origin is undetected (D1).
2. **Supply-chain hardening, not origin protection: SRI, `Integrity-Policy` and the notice.** SRI and `Integrity-Policy: blocked-destinations=(script)` on Krotri Account and on the Vault web vault stop a tampered sub-resource or an injected script from a source the page didn't name. They don't stop the origin itself serving a new page with new hashes. Vault's CSP already pins `script-src 'self' 'wasm-unsafe-eval'` (`src/util.rs:112`) but sends no `Integrity-Policy`. The notice *"Code not verified: you're trusting Krotri's server for this page"* on Vault's lock and first-open screens, and on every KyIdentity key page (keyring spec §5.3), tells the user what they are trusting; it detects nothing.
3. **The vault-only secret.** Settings explains the trade-off and lets a master-password holder delete the keyring wrap (D5). A user who never wants Vault inside the boundary declines D3 and never adds one.
4. **Web locks re-authenticate (D6),** so a stolen unlocked browser left at the lock screen can't reopen the vault from a cached key. On phones the lock is fingerprint or device PIN (§7.5), as in upstream Bitwarden.
5. **Transport rules from the keyring spec:** flows start by POST only, the binding is single-use and lasts 60 s, `#kh=` is stripped before routing, and the seed is wiped in `finally`.
6. **One initializer (§2.3):** no bearer token alone can install keys on a hosted account.

---

## 7. Krotri Vault for Android

**Basis.** `Busnes-app/KyVault-for-Android` becomes a fork and rebrand of `bitwarden/android` (GPL-3.0-only; the six proprietary Google libraries removed from every flavour; `bitwarden-uniffi` built from source with `--cfg bitwarden_ensure_non_commercial`), per the fork research. It starts after Chat, Notes, Mail and the Drive hooks finish their Android keyring work (Android spec §10.1). This section covers only what the keyring adds; branding, flavours and channels follow the research report and `n1203-android-common.md`. The Ky flavour for self-hosters is unchanged upstream behaviour (§8).

### 7.1 What it reuses from the Android spec (#422), unchanged

Section numbers in this list are the Android spec's.

- App Links only, never custom schemes, for `#kh=`; `DOMAIN_STATE_VERIFIED` plus `isLinkHandlingAllowed` pre-flight; compiled-in hosted origin pin (`vault.krotri.app`, and `vault.staging.krotri.app` in staging builds) (§2.1, §2.3 step 1, §8.1).
- The cert-pinned Custom Tabs allow-list, never an unlisted `ACTION_VIEW` browser (§2.2); tap-to-continue on every native exit (KyIdentity `0b`).
- Seed and PKCE handling, authorize-URL validation, `KeyringCallbackActivity` with the `state` guard, canonical `H`, BouncyCastle 1.87 X-Wing and the hard vector gate (§2.3, §3).
- The three-tier `401` rule and 100-day tombstones (§4, §5); backup exclusion (§4).
- Unlisted-signature builds take the non-keyring path and show the locked state, never a per-app passphrase (§8.1).

### 7.2 Sign-in and handoff: what differs for Vault

Vault's SSO is a two-hop flow (§2.1), and upstream's mobile callback is `bitwarden://sso-callback` (`src/sso.rs:202`), a custom scheme. So Android uses the Android spec's native start and exchange, mapped onto Vault's own SSO and token endpoint:

1. **Native start.** `POST /identity/connect/native/start {keyring_pk, code_challenge, vault_code_challenge, state}` (hosted only, unauthenticated, with the Android spec's prefix quotas and fair eviction, §2.3 step 3). It validates `keyring_pk` (§2.1 step 1), creates an `sso_auth` row exactly as the authorize route does (`client_id = "mobile"`, `native = true`, the client's Bitwarden PKCE challenge `vault_code_challenge`, `keyring_pk`), records the flow in `sso_native_flows` (with `keyring_pk_hash`, 18-minute expiry), and returns the KyIdentity authorize URL whose `redirect_uri` is **`https://vault.krotri.app/auth/android/callback`** and whose PKCE challenge is the app's `code_challenge`.
2. **Callback.** The verified App Link delivers `code`, `state` and `#kh=` to `KeyringCallbackActivity`. `GET /auth/android/callback` on the server is the Android spec's fail-closed fallback page.
3. **Native exchange.** `POST /identity/connect/native/exchange {code, state, code_verifier, keyring_pk}` deletes the flow row, checks PKCE and `keyring_pk_hash`, redeems the code at KyIdentity with Vault's confidential secret and the App Link `redirect_uri`, verifies the ID token as Vault does today (`src/sso.rs:253-350`) plus `org_id` against `keyring_handoff.org_id`, and marks the `sso_auth` authenticated. It returns Vault's own one-time code.
4. **Token.** The app redeems that code at the standard `POST /identity/connect/token` (authorization-code grant, `client_id = "mobile"`, its Bitwarden PKCE verifier). Vault creates the device, runs Vault 2FA if any, and writes the binding (§2.1 step 4) with the App Link as `redirect_uri`. Steps 5–6 of §2.1 then run unchanged over the bearer token.

**Native rows live 18 minutes.** Today an `sso_auth` row can't be read 10 minutes after `created_at`: `find`, `find_by_code` and `delete_expired` all use `SSO_AUTH_EXPIRATION` (`src/db/models/sso_auth.rs:120-141,152-158`, `src/sso.rs:23-24`). A KyIdentity interaction can last 15 minutes before it mints the 60-second code (Android spec §2.3 step 4, `internal/api/authorization_interactions.go:68,85`). So a valid, late Android callback would find its row gone and fail at step 3 or 4. The fix is to match the Android spec's 18 minutes; no shorter limit is safe end to end, because the 15-minute interaction alone outlasts 10 minutes.
- One constant, `NATIVE_FLOW_TTL = 18 min`, sets both `sso_native_flows.expires_at` and the native `sso_auth` limit.
- All three lookups apply each row's own limit: `created_at >= now - 18 min` where `native` is true, `now - 10 min` otherwise. The purge removes a native row only after 18 minutes.
- Only the native start sets `native`. The web POST start and the stock GET authorize never do, so web and stock rows keep 10 minutes.
- The binding (60 s) and the allowance (60 s) are unchanged, and both are created after step 4.

The web start route still refuses `client_id = "mobile"`, and every `mobile` `sso_auth` created by the stock route still gets the empty-fragment callback (§2.1 step 2), so stock and Ky-flavour apps never receive `#kh=`. The exact field mapping between the native routes and `sso_auth` is a build item; the invariants above are fixed.

### 7.3 First open on Android

If the account is uninitialised and the claim grants the allowance, the app makes the user key and RSA keypair with the SDK (the fork's existing new-account key generation; the exact UniFFI call is **unverified** here), seals the `keyring/1` envelope (about 50 lines of JCA HKDF and AES-GCM, vector-tested against `ky-ui`), and calls the same `POST /api/tenancy/keyring/initialize` (§2.3). Then it calls `initializeCrypto(DecryptedKey)`. If another client won the race (`409`), it fetches the stored envelope and unlocks with it. Upstream's *Set master password* screen (`UserStateJsonExtensions.kt:261-267`) is skipped when the account has a keyring wrap or the claim granted the allowance.

### 7.4 The cached user key

After a keyring unlock the app opens the envelope, passes the user key to `DecryptedKey`, zeroes the subkey, and caches **only the 64-byte user key**. The phone never stores the subkey, the seed or `#kh=`.

- **Keystore key:** AES-256-GCM, alias `org.kysecurity.vault.user_key.v1`, StrongBox with TEE fallback, `setRandomizedEncryptionRequired(true)`, `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(true)` with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` (timeout 0: every use needs a fresh fingerprint or device PIN, opened through a `BiometricPrompt` `CryptoObject`). This is the Android spec's D1 opt-in, made mandatory for Vault (D9).
- **What invalidates the key, and what doesn't.** Android invalidates a key that needs user authentication when the secure lock screen is removed. It invalidates on a **new biometric enrolment** only for keys that require a biometric; this key also accepts `AUTH_DEVICE_CREDENTIAL`, so enrolment doesn't reliably invalidate it (Android `KeyGenParameterSpec` documentation; device behaviour is **unverified** until A3 runs). The fork therefore doesn't call `setInvalidatedByBiometricEnrollment` and makes **no** promise about new fingerprints. There is no separate biometric-only key either: enrolling a fingerprint needs the device credential, and the device credential already opens this key, so invalidating on enrolment would stop nobody who could enrol.
- **Stored record:** `noBackupFilesDir/vault-user-key.bin`, written atomically, `0x01 || iv[12] || AES-256-GCM(user key) || tag[16]`, AAD = canonical JSON `["ky-android-vault-user-key/1", packageName, issuer, org_id, user_id, vault_user_uuid, key_version]`. Any scope mismatch deletes the file and the alias. With V2 keys (§1.5) the user key is 69 bytes and the record gets a new version byte; a record of the old version is deleted, not converted.
- **The ciphertext must come from the `CryptoObject`'s own cipher**, so the key is unusable without the authentication, not merely gated by a UI check. Whether upstream's biometric store already does this is **unverified**; if it doesn't, the Krotri flavour replaces that store with this one.
- **No secure lock screen** (`KeyguardManager.isDeviceSecure() == false`): nothing is cached, and each unlock is a keyring sign-in with `prompt=login&max_age=0` (the Android spec's `fresh: true`), matching web D6.
- **API level (owner, 10 Dec, D10): `minSdk = 31`** (Android 12), the same rule as the other four Krotri Android apps. Upstream sets 29 (`gradle/libs.versions.toml:12`). Two things need it:
  - the App Link pre-flight in §7.1 uses `DomainVerificationManager`, which is API 31;
  - the per-use key above needs `setUserAuthenticationParameters` and a `CryptoObject` that accepts the device credential, both API 30. Upstream itself drops to `BIOMETRIC_WEAK` below API 30 (`core/.../biometrics/BiometricsSupportManagerImpl.kt:43-50`).

  There is **no path below API 31**: the app can't be installed on Android 10 or 11, and those users use the web vault. Every installed copy can run the keyring handoff, so the app has no "keyring unavailable" branch.
  - **Dead code, left in place:** with `minSdk = 31`, every upstream check against `Build.VERSION_CODES.R` or `Build.VERSION_CODES.S` always takes its newer branch. The `R` checks are in `BiometricsSupportManagerImpl.kt`, `BitwardenPackageManagerImpl.kt`, `AutoFillViewModel.kt` and the inline-autofill helpers `FillRequestExtensions.kt`, `FilledDataExtensions.kt`, `FilledPartitionExtensions.kt` and `InlinePresentationSpecExtensions.kt` (code search at `b620cf47`). The `S` checks include `CredentialProviderModule.kt`, `CredentialProviderProcessorImpl.kt`, `SdkClientManagerImpl.kt`, `AuthenticatorBridgeProcessorImpl.kt`, `AccountSecurityViewModel.kt`, `AppearanceViewModel.kt` and `ui/.../BitwardenTheme.kt` (GitHub code search on upstream's default branch, 10 Dec, not pinned to a commit). The fork leaves all of them alone, to keep upstream merges small.

### 7.5 Unlock, lock and timeouts

- **Unlock:** `BiometricPrompt` (fingerprint, or device PIN, pattern or password) with the `CryptoObject` → decrypt the record → `initializeCrypto(DecryptedKey)` → zero the plaintext copy. Autofill and passkey requests use the same prompt.
- **Lock:** upstream's vault timeout clears the SDK's in-memory keys, as today. The cached record stays, so the next unlock is fingerprint or PIN.
- **Hidden for accounts with a keyring wrap (D9):** Bitwarden's app PIN (`InitUserCryptoMethod::Pin` / `PinEnvelope`, a key that a short PIN protects and that can be attacked offline after extraction) and the *Never* timeout (an unauthenticated stored key). "PIN" in the owner's rule means the device credential.
- **Invalidation** (`KeyPermanentlyInvalidatedException`, for example after the lock screen is removed), `isDeviceSecure() == false`, or a missing alias (app data or Keystore cleared): delete the record and show *Unlock with Krotri Account*, which runs §7.2 again. Never regenerate or re-initialise the user key.

### 7.6 Logout and revocation: the three tiers

Vault speaks Bitwarden's protocol. The phone renews an expired access token with the `refresh_token` grant at `POST /identity/connect/token`. Today **every** refresh failure answers `400 {"error": "invalid_grant"}`, whatever the cause, because `refresh_login` maps every error to that body (`src/api/identity.rs:150-185`). The hosted backend changes two things:
- it adds a `ky_error` field to that body, with **exactly two values**, `device_revoked` and `session_expired` (stock clients ignore the field);
- it answers server faults with `5xx` instead of `invalid_grant`.

The fork maps each answer onto the Android spec's tiers (its §4):

| Tier | Answer at the phone | The phone deletes |
|---|---|---|
| **1. Confirmed revocation** | Sign-out or account removal in the app; `ky_error: "device_revoked"`; an account or scope change on re-auth | The cached record and alias, the tokens, and upstream's local vault database (upstream logout) |
| **2. Unknown or refused (the default)** | Every other answer from the verified origin: `invalid_grant` with no `ky_error` or an unknown one, any other `4xx`, a `3xx` (redirects are off), an unreadable body, or a `401` on an API call that survives a successful refresh | The cached record, the alias and the tokens. The encrypted local vault stays until re-auth confirms the same account (then it syncs) or a different one (then Tier 1) |
| **3. Explicitly expired, or transient** | `ky_error: "session_expired"`; any `5xx` or `429`; a timeout, DNS, connection or TLS failure before any answer | Nothing. The user signs in again; fingerprint or PIN keeps working offline meanwhile |

**Every refresh outcome.** The table follows the order of the checks in `auth::refresh_tokens` (`src/auth.rs:1463-1498`) and `Device::load_and_touch_for_refresh_tx` (`src/db/models/device.rs:185-249`). In hosted mode `SSO_AUTH_ONLY_NOT_SESSION` is unset (`ky-kubernetes cell/apps/render.py:508-509`; default `false`, `src/config.rs:889`), so every refresh also calls KyIdentity (`src/auth.rs:1488-1490`, `src/sso.rs:471-516`).

| # | Outcome | Today | Hosted, after the Android backend PR | Tier |
|---|---|---|---|---|
| V1 | No `refresh_token` in the form (`identity.rs:156-158`) | `400 invalid_grant` | unchanged | 2 |
| V2 | Refresh JWT fails its signature or issuer check, or is malformed (`auth.rs:139-156,1469-1475`) | `400 invalid_grant` | unchanged | 2 |
| V3 | Refresh JWT has a valid signature but has expired (`ExpiredSignature`, `auth.rs:152`). In SSO mode it expires 30 days after the last refresh (`sso.rs:434-439`, `auth.rs:50`) | `400 invalid_grant` | `ky_error: "session_expired"`, **only if** V5–V12 would all pass for that token. Otherwise the outcome of the first check that fails | 3 |
| V4 | `export_only` refresh claim (`auth.rs:1477-1479`); phones never hold one | `400 invalid_grant` | unchanged | 2 |
| V5 | No device holds the token (`device.rs:196-204`) **and** a tombstone matches | `400 invalid_grant` | `ky_error: "device_revoked"` | 1 |
| V6 | No device holds the token and no tombstone matches. This includes a device fenced by logout (its token was rotated) and a phone whose tombstone was purged after 100 days | `400 invalid_grant` | unchanged | 2 |
| V7 | User row missing (`device.rs:206-208`) | `400 invalid_grant` | unchanged. Erasing an account or purging its tenant deletes its devices through the tombstoning primitive (below), so V5 answers first | 2 |
| V8 | User disabled (`403`, `device.rs:209-211`) | `400 invalid_grant` | unchanged | 2 |
| V9 | User has no tenant, or the token's `tid` differs (`403`, `device.rs:212-216`) | `400 invalid_grant` | unchanged | 2 |
| V10 | Tenant missing, its cell not served, Vault disabled for the org, or the org not active (`403`, `device.rs:217-222`, `src/tenancy/mod.rs:157-180`) | `400 invalid_grant` | unchanged | 2 |
| V11 | Tenant authority cache stale (`503`, `tenancy/mod.rs:182-185`): this cell has lost touch with KyIdentity, which says nothing about the user | `400 invalid_grant` | `503` | 3 |
| V12 | The device's token changed between read and update (`device.rs:225-236`) | `400 invalid_grant` | unchanged | 2 |
| V13 | Auth method isn't SSO (`auth.rs:1491-1494`); can't happen in hosted mode | `400 invalid_grant` | unchanged | 2 |
| V14 | A database or pool error anywhere above (`map_res`) | `400 invalid_grant` | `503` | 3 |
| K1 | KyIdentity answers `400 invalid_grant`. It sends this one body for **every** refresh failure: an unknown, reused or revoked token, a disabled client, an inactive user, a passed re-auth deadline, and its own store errors (`internal/api/oauth_handlers.go:389-413`, `internal/oauth/oauth.go:601-680`). Vault can't tell expiry from revocation here | `400 invalid_grant` | unchanged | 2 |
| K2 | KyIdentity answers `400 invalid_request`, or any other `4xx` except `429` | `400 invalid_grant` | unchanged | 2 |
| K3 | KyIdentity answers `429` (`internal/api/client_limits.go:92-116`) or any `5xx`, or doesn't answer (timeout, connection failure) | `400 invalid_grant` (`sso_client.rs:368-382` flattens every failure to a string) | `503`. The build keeps the error kind (transport or HTTP status) through `exchange_refresh_token_impl`, including in the 30-second `REFRESH_CACHE` (`sso_client.rs:74-75`) | 3 |
| K4 | KyIdentity answers `200` with tokens Vault can't use (no JWT and no `expires_in`, `sso.rs:414-418`) | `400 invalid_grant` | unchanged | 2 |
| K5 | No KyIdentity refresh token was stored, and the access token is near expiry or userinfo refuses it (`sso.rs:493-503`, `sso_client.rs:334-342`). Whether KyIdentity always gives the confidential `kyvault` client a refresh token is **unverified**; if it does, this path never runs | `400 invalid_grant` | unchanged | 2 |

**Rules for the server:**
- `ky_error` is set only **after the refresh JWT's signature verifies** (V3, V5). Only Vault can sign one, so the field is never an oracle for a forged or guessed token.
- `session_expired` is never set when a revocation, a disabled account or a tenant refusal applies (V3). Vault doesn't call KyIdentity for an expired token, since that would extend the session. A KyIdentity-side expiry looks like K1, so it takes Tier 2: the phone wipes the cached key but keeps the encrypted local vault. That costs one keyring sign-in after a long absence.
- Server faults (V11, V14, K3) answer `5xx`, never `invalid_grant`.
- **Tombstones:** `device_revocations(refresh_token_hash PK, user_uuid NULL, revoked_at, expires_at = revoked_at + 100 days)` is written in the same transaction whenever a hosted device row is deleted.
  - **Every deletion path.** Two go through `Device::delete_all_by_user` (`src/db/models/device.rs:384-391`): *Log out all sessions* in the web vault (`POST /api/accounts/security-stamp`, `accounts.rs:1227`, mounted at `multi_tenant_routes.txt:13`) and an admin deauthorising or deleting the user (`src/api/admin.rs:492,508`, `src/db/models/user.rs:510`). Two do **not**: hosted user erasure (`erase_user` → `erase_personal_data`, `src/tenancy/ops.rs:662-675,795`) and tenant purge (`purge_begin` → `purge_tenant_rows`, `ops.rs:824-834,1038`) run their own `diesel::delete(devices::table …)` inside their transactions. Without a change, an erased or purged user's phone meets V6 (Tier 2) instead of a confirmed V5 (Tier 1). Hosted mode mounts no route that removes a single device (`multi_tenant_routes.txt:21-27`).
  - **One primitive.** All device deletion goes through one synchronous function, `delete_devices_with_tombstones(conn: &mut DbConnInner, users, now)`, which runs in the **caller's** transaction:
    1. On PostgreSQL, select the matching device rows `FOR UPDATE`, after the callers' existing user-row lock, so the `tenants -> users -> devices` lock order holds (`ops.rs:787-792,1025-1036`) and no refresh can rotate a token between steps 2 and 3. SQLite serialises writers already.
    2. Insert one tombstone per device with a refresh token: the SHA-256 of the token, computed in Rust (the same on all four backends), `ON CONFLICT DO NOTHING`.
    3. Delete those device rows.

    `Device::delete_all_by_user` wraps it in its own transaction. `erase_personal_data` and `purge_tenant_rows` call it in place of their direct deletes. Today exactly those three sites delete devices (`device.rs:386`, `ops.rs:795,1038`). A source test fails if `diesel::delete(devices::table` appears anywhere else in `src/`, so a later deletion path can't skip the tombstones.
  - **Erasure keeps no user link.** Tombstones written by erasure or purge store `user_uuid = NULL`: the hash of a random token and its expiry are all V5 needs, so the erased user leaves no identifier behind. A scheduled job beside `SsoAuth::delete_expired` (`src/main.rs:933`) deletes tombstones past `expires_at`.
  - Test 20 covers erasure and purge.

**Rules for the phone:** only the exact pairs above (`400` with `ky_error` `device_revoked` or `session_expired`; `5xx`, `429`, no answer) leave Tier 2. Every other answer, including a `ky_error` value added later, is Tier 2.

**Back-channel logout already exists (correction to revision 2).**
- KyIdentity signs a logout token carrying `sub` and `sid` (`internal/oauth/backchannel.go:29-40`) and posts it to the `kyvault-worker` (`KyVault-backend worker/internal/server/server.go:78,197-227`).
- The worker verifies the token, refuses replays, and calls Vault's internal `/users/logout` (`src/api/internal_tenancy.rs:142-151`).
- That runs `fence_user`, which resets the security stamp and rotates the refresh token of **every** device the user has (`src/tenancy/ops.rs:477-508,229-253`).
- ky-kubernetes registers the worker's address as Vault's back-channel logout URI (`cell/apps/render.py:57-62,1109-1119`, `docs/CELL-NETWORK.md` "Back-channel logout").

Revision 2 searched only `src/` and missed all of this. Nothing new is needed:
- a phone fenced by any KyIdentity logout of its user meets V6 at its next refresh, which is Tier 2;
- *Log out all sessions* in the web vault deletes every device row, so the phone meets V5, which is Tier 1.

Registration is checked in §9.1 row 7.

### 7.7 Recovery on a phone

- New or wiped phone: sign in with Krotri Account in the Custom Tab, entering `KYR1` if this browser has never unlocked the keyring (Android spec §2.2), then fingerprint or PIN from then on.
- Lock screen removed, or app data or Keystore cleared: one keyring unlock (§7.5). A newly enrolled fingerprint needs none; it is no weaker than the device PIN, which already opens the key (§7.4).
- Every browser, every phone and `KYR1` lost: as §5.2. The phone adds no recovery path and no new way in.

### 7.8 Deployment

1. Staging first (Android spec D5): `KY_ANDROID_ASSETLINKS_JSON` on `vault.staging.krotri.app` with the staging test certificate only; `https://vault.staging.krotri.app/auth/android/callback` registered on Vault's staging client at KyIdentity, and its back-channel logout URI checked (both §9.1 row 7); the 8 KiB request-line check on Vault's ingress.
2. Live `assetlinks.json` verification on a device, then the staging E2E tests below.
3. Production: the release certificates (Play App Signing, and our GitHub and own F-Droid repository certificates) on `vault.krotri.app`, then the production redirect URI and its verification (§9.1 row 7).
4. Channels: Krotri on Play, GitHub releases and our own F-Droid repository, signed by us and Google-free. The main F-Droid repository's Ky build is unlisted on `vault.krotri.app`: a keyring-only account there gets the locked state; a master-password account unlocks with its password.

### 7.9 Android tests

Each ships with a revert proof. The Android spec's §10.2 tests 1–9 and 14–15 apply as written, with Vault as the app; these are Vault's own:

- **A1. Unlock once, then fingerprint.** Keyring sign-in opens the vault; after a lock, fingerprint or device PIN reopens it with zero KyIdentity calls, offline too.
- **A2. Per-use authentication.** The record can't be decrypted without a `CryptoObject` authenticated for that use; a test with timeout > 0 or without `setUserAuthenticationRequired` fails. No secure lock screen → no record, and unlock requests `prompt=login`.
- **A3. Invalidation.** Each case deletes the record, shows *Unlock with Krotri Account*, and never calls `initialize` or makes a new user key:
  - (a) **Lock screen removed**, on an emulator: cache the record behind a PIN, clear the PIN (`adb shell locksettings clear --old <pin>`), reopen the app. Either the Keystore throws `KeyPermanentlyInvalidatedException` or `isDeviceSecure()` is false; both take this path.
  - (b) **Missing alias:** delete `org.kysecurity.vault.user_key.v1` from the Keystore and leave the record file.
  - (c) A unit test feeds a simulated `KeyPermanentlyInvalidatedException`.
  - No test asserts invalidation on a new fingerprint (§7.4).
  - Revert proof: a handler that keeps the record, or that regenerates the alias and retries with the old record, fails (a) and (b).
- **A4. Three tiers.** `device_revoked` wipes the record, alias, tokens and local database; an unknown `invalid_grant` wipes the record, alias and tokens but keeps the encrypted database; `session_expired`, `5xx`, `429` and no answer keep the record. **Unknown means Tier 2:** a table test feeds the classifier every other status from `300` to `499` except `429`, a `400` with no `ky_error`, `ky_error` values `""`, `"SESSION_EXPIRED"`, `"session_expired "` and `"device_expired"`, a non-JSON body and an empty body, and each one must wipe the record and keep the database. Revert proof: a classifier that keeps the key on any `invalid_grant` fails it. The server side is test 18.
- **A5. No keyring material at rest.** After unlock the phone holds no subkey, seed or `#kh=` on disk or in logs; the only stored secret is the CryptoObject-encrypted record in `noBackupFilesDir`.
- **A6. Android first open and the race.** An Android first open writes through `initialize`; a web and an Android first open started together give one `200` and one `409`, and both end unlocked with the same user key.
- **A7. App PIN and *Never* hidden** for accounts with a keyring wrap.
- **A8. Stock and Ky builds.** A `mobile` `sso_auth` from the stock route gets the empty-fragment callback; an unlisted-signature build never sends `keyring_pk`.
- **A9. No install below API 31 (D10).** A Gradle/unit check asserts the merged manifest's `minSdkVersion` is 31 or more (`minSdk >= 31`). A device check confirms `adb install` on an **API-30** emulator fails with `INSTALL_FAILED_OLDER_SDK`, and the same APK installs on API 31. Revert proof: setting `minSdk = 30` fails both the manifest check and the API-30 install check.

---

## 8. Self-hosted

Single-tenant installs (the Ky flavour and generic OIDC) keep master-password-only unlock:
- every new route is mounted only in multi-tenant mode (`src/main.rs:709-710`);
- `keyring_pk` is refused outside it;
- the forks' keyring code runs only in the Krotri builds;
- token, sync, `set-password`, `keys` and `user-key-id` behaviour, and `UserStatus` (`src/db/models/user.rs:377-381`, which reads "invited" for an empty password, kept for single-tenant and fixed for hosted keyring accounts), stay byte-identical under the existing golden tests.

---

## 9. Work items and tests

### 9.1 Work items

| # | Repo | Touch points | Change |
|---|---|---|---|
| 1 | KyVault-backend (web PR) | `src/api/identity.rs:1412-1445` (POST start, GET refuses `keyring_pk`), token grant; `src/sso.rs:186-215,253-350`; `identity.rs:1342-1384` (empty fragment on non-keyring callbacks); `src/sso_client.rs:34` (`keyring_handoff` claim); `src/api/core/tenancy.rs` (binding, keyring, initialize, wrap, master-password, step-up, export); **`src/auth.rs:683-769` (`BindingHeaders` for the binding claim only: an active ordinary session or a correctly scoped export-only one, §5.4; tests 19a–19e)**; **`src/api/core/accounts.rs:447-520,650-680,1185-1203` (hosted refusals and the insert-only `keys` write, §2.3)**; `accounts.rs:1038-1043` (`409` with a keyring wrap); `src/db/models/user.rs:377` (hosted status); `src/api/multi_tenant_routes.txt`; migrations (4 backends); `src/util.rs:112` (`Integrity-Policy`); `MULTI_TENANCY.md` | §1.4, §2, §3, §5.4. A Rust `keyring_pk` validator, with test vectors shared with `ky-primitives/keyringhandoff`. One `initialize_hosted_account` transaction. |
| 2 | KyVault-web | `apps/web/src/connectors/sso.ts:19-28`; `libs/auth/src/angular/sso/sso.component.ts:501-510`; lock `UnlockOptions`; `apps/web/src/app/tenancy/` (keyring service, Settings, Personal Recovery Kit gating, export); vendored ky-ui `keyring`; an `XWingAdapter`; Vite or webpack SRI | §2–§5. KyVault-web has no X-Wing code (`git grep -il xwing` finds none). Reuse KyIdentity's `cmd/pqwasm` build as Chat does (`KyMessages-Native web/src/chat/keyring.ts:67-79`); WASM is never committed. |
| 3 | KyIdentity-server | `web/src/App.tsx:149,153` (route an export-only session's `/keyring-handoff` to the page); `web/src/components/KeyringHandoff.tsx` (export-only mode: trust off and hidden, read-only unlocks, no transfer, setup or provisioning); `internal/api/enrollment_policy_handlers.go:162-168` and its call at `internal/api/middleware.go:477` (`exportRouteAllowed(r.Method, r.Pattern)`, exact registered patterns with the method checked: handoff read, complete and cancel, and the wrapper read; never `provision-app`; near-miss tests in 16(d)); **`internal/store/keyring.go:135-166` and `keyring_delivery.go:61,84` (store authorization: a read-only `keyringReadPrincipalSQL` and `keyringReadTx`, used only by `KeyringStatus`, `KeyringWrapper`, `KeyringAppKey`, `KeyringHandoffClaim` and the device-capability leg of `KeyringDeliveryEvidence`; every mutation stays on `keyringTx`, §5.4 change 4; tests 16(a) and 16(f))**; the keyring spec §§3.2, 5.2 and 6.2 (already updated by this spec's PR, so no further doc change) | §5.4. About 300–350 lines with tests, 1–1.5 days. |
| 4 | ky-kubernetes | Vault's ingress; later `KY_ANDROID_ASSETLINKS_JSON` | Check that the hosted Vault image's proxy allows the 8 KiB authorize line (keyring spec §1.1). |
| 5 | KyVault-backend (Android PR) | `sso_native_flows`, native start and exchange, `/auth/android/callback`, `/.well-known/assetlinks.json`; `sso_auth.native` with the 18-minute limit in `src/db/models/sso_auth.rs:120-158`; `device_revocations`, written by one primitive, `delete_devices_with_tombstones`, that replaces every device deletion: `Device::delete_all_by_user` (`device.rs:384-391`, reached from `accounts.rs:1227`, `admin.rs:492,508` and `user.rs:510`), hosted erasure (`src/tenancy/ops.rs:795`) and tenant purge (`ops.rs:1038`), each in its caller's transaction, plus a source test that no other device delete exists (test 20); `ky_error` and the `5xx` answers in `identity.rs:150-185`, `auth.rs:1463-1498`, `device.rs:185-249` and `sso_client.rs:359-382` | §7.2, §7.6. No new back-channel route: the worker's receiver stays as it is. About 1,000–1,400 lines, 3–4 days. |
| 6 | KyVault-for-Android | The fork and rebrand (research report path A), including `minSdk = 31` (D10; `gradle/libs.versions.toml:12`, one line plus test A9; the `VERSION_CODES.R` and `S` checks it makes dead stay, §7.4), then `AuthRepositoryImpl.kt` (keyring branch), `UserStateJsonExtensions.kt:261-267`, `VaultUnlock*`, `VaultSdkSource.kt` (`DecryptedKey`), the Keystore record, the tier mapping | §7. 17–25 worker-days including the keyring work. |
| 7 | ky-kubernetes, and KyIdentity client config (platform staff) | `cell/apps/render.py` `oidc_clients` (`:1109-1119`, `--oidc-clients` at `:1295`); `scripts/check-cell-apps.py` `check_backchannel` (`:849-897`); `docs/CELL-NETWORK.md` "Back-channel logout"; KyIdentity `PUT /api/admin/clients/kyvault` (`internal/api/server.go:489`, step-up; `redirectUris` **replaces** the whole list, `internal/api/admin_handlers.go:703,765`) | **Owner:** the worker who builds row 5 also opens the ky-kubernetes PR; platform staff apply it on each cell. **Change:** `--oidc-clients` also prints `kyvault`'s desired `redirectUris`: the existing `https://vault.DOMAIN/identity/connect/oidc-signin` **plus** `https://vault.DOMAIN/auth/android/callback`, so a staff `PUT` can't drop the web redirect. The check fails if either is missing, as it already does for the back-channel URI. Vault stays a confidential client; the back-channel URI is unchanged (the worker). **Verify on staging, before the staging Android build (§7.8 step 1):** read the client back (`GET /api/admin/clients`, both redirects and the worker URI); an authorize request with the App Link redirect is accepted and one with an unregistered redirect is refused; the CELL-NETWORK back-channel acceptance run passes for `kyvault`; then the A4 end-to-end run on a device. **Verify in production, before release (§7.8 step 3):** the same read-back and authorize checks with a staff test account. About 0.5 day plus the two verification runs. |

### 9.2 Tests

Each one ships with a revert proof: the test fails with the guard removed.

1. **Silent first open.** Hosted SSO with `keyring_pk` on a trusted browser reaches an unlocked, initialised vault with no master-password screen. The stored `keyring_user_key` is 102 bytes and opens only under the right `org_id`, `user_id` and `key_version`.
2. **No key reaches the server.** A network spy finds no subkey, KEK, seed or `#kh=` in URLs, headers, bodies or logs. `keyring_pk` never appears in a GET. The cached KEK is non-extractable.
3. **Start and callback hardening.** GET authorize with `keyring_pk` gets `400`. POST start with `client_id` `browser`, `desktop`, `mobile` or `cli` is refused. The SPA aborts on a foreign authorize origin or a foreign `keyring_pk`. `oidc-signin` for `sso_auth` rows with `client_id` `desktop`, `mobile`, `cli` or `browser`, or with `web` and no `keyring_pk`, answers a `Location` ending in `#`. A `web` row with `keyring_pk` answers the fragment-free `/sso-connector.html` redirect. The token exchange refuses a `delivered` grant on a row with no `keyring_pk`, or on a stock (non-native) row with a `client_id` other than `web`, and accepts it on a `web` keyring row and on a native `mobile` row. `oidc-signin` refuses a native row.
4. **Connector keeps `#kh=`.** After `sso-connector.html` the fragment is consumed, not lost. It never reaches `sessionStorage`. The extension branch drops it.
5. **Binding.** It is single-use, lasts 60 s and is device-bound. A replay gets `404`. A claim `org_id` that differs from the token's `org_id` is refused.
6. **Allowance (keyring spec test 8).** Through *Continue without encryption key*, or with a forged `delivered`, `initialize` returns the step-up error. A second `initialize`, or one after 60 s, gets `409` or the step-up error. `initialize` on an account with a master password or a keypair gets `409`. An `export_only` claim grants no allowance.
7. **Key chain.** A keyring-opened user key decrypts the RSA private key and an org key wrapped to it (single-tenant fixture).
8. **Stock clients can't write keys.**
    - (a) **Server.** In hosted mode, on an uninitialised account, `set-password`, `POST /accounts/keys` and `user-key-id` get `403` and leave the row unchanged; on a keyring-only account `set-password` is refused and `keys` gets `"User has existing keypair"`. `check_valid_password` with an empty stored hash is false. The token response equals today's for a no-password account (snapshot).
    - (b) **Stock iOS, pinned. Runs on the Mac Mini** (Xcode and the iOS Simulator; not in Linux CI). The stock Bitwarden iOS app at one pinned release tag (`bitwarden/ios`, built for the Simulator; the tag is recorded in the test and bumped deliberately; the test reruns before each KyVault-backend release that touches sign-in or keys), driven by a scripted UI test against `vault.staging.krotri.app`:
      - a **keyring-only** account signs in with SSO and is refused: no unlocked vault, the account row is unchanged afterwards, and the message shown is recorded;
      - an **uninitialised** account signs in with SSO; *Set master password* gets the §2.3 `403` message and the row stays uninitialised;
      - a **keyring + optional master password** account (§3.2) signs in with SSO, unlocks with that master password, and decrypts a known item.
      - Revert proof: against a staging build with the §2.3 hosted refusal reverted, the uninitialised case initialises the account and the test fails.
9. **Step-up.** `master-password` without a fresh `auth_time` is refused. `PUT /wrap` and `DELETE /wrap` without the master-password hash are refused. `DELETE` on an account with no master password is refused. Rotation with a keyring wrap gets `409`.
10. **Recovery.** Browser A initialises; browser B unlocks with `KYR1` and reads the vault. An account with a master password and a dead keyring still unlocks with the password.
11. **Single-tenant golden.** Every new route answers `404` in single-tenant mode, and the existing SSO, `set-password`, `keys` and unlock tests are unchanged.
12. **Lock (D6, web).** Locking clears the cached KEK. Unlocking requires a fresh KyIdentity authentication.
13. **Two initializers at once** (PostgreSQL and SQLite, real concurrency, not mocks). Two devices of one user, each holding a live allowance, call `initialize` together: exactly one `200`, one `409`, the stored envelope and keypair are the winner's, and the loser then unlocks with the stored envelope. Repeat with one allowance path and one step-up path. Repeat with `initialize` racing `set-password` and `keys` from a third device: only `initialize` writes. Revert proof: removing the `<uninitialised>` predicate from the `UPDATE`, or moving the proof `DELETE` out of the transaction, makes the race test write twice.
14. **Stock client first.** A new hosted user signs in through the stock `mobile` route (no `keyring_pk`) and gets tokens. `set-password` with attacker-chosen keys gets `403` and the row stays uninitialised. The same user then completes a web keyring first open, which succeeds. Revert proof: dropping the hosted refusal lets `set-password` initialise the account and the later first open gets `409`.
15. **Export before purge.** A keyring-only user in a `deletion_scheduled` org signs in with an `export_only` session; the binding says `handoff_expected = true` and the claim accepts that session; KyIdentity serves the handoff (its `exportRouteAllowed` test covers read, complete and cancel, and refuses `provision-app`); the export screen opens `keyringUserKey` and produces a decrypted export in the browser while the server sees only ciphertext; that session's `initialize`, `wrap` and `master-password` calls are refused. Revert proof: setting `handoff_expected = false` for export-only, or removing the KyIdentity allow-list entries, leaves the export as ciphertext and fails the test.
16. **Export-only handoff page (KyIdentity).** A keyring-only user in a `deletion_scheduled` org, signed in with an `export_only` session:
    - (a) on a fresh browser, with `KYR1`; (b) on a fresh browser, with a PRF passkey; (c) on a trusted browser, with its device wrapper. Each one completes the handoff, and Vault opens the export; in (a) and (b) the claim says `delivered = false` but carries `keyring_version` and `key_version > 0`, and Vault counts the handoff as done on those and `#kh=` (§5.4). **(a) runs end to end through the real stack:** the real `/api/oauth/authorize` handler (`Authorize` must start the handoff for the export-only session, not skip it), the real handoff routes behind `RequireAuth` and the real mux, and a real SQLite and PostgreSQL store with a seeded keyring, wrapper and Vault app key. No mock of `KeyringStatus`, `KeyringWrapper`, `KeyringAppKey` or the claim. It ends with a decrypted export file, and the same session's mutations (see (f)) are refused. A network spy sees only `GET /api/auth/me`, the wrapper read and the handoff lifecycle routes, with no step-up and no `POST …/wrappers`. *Trust this browser* is not rendered.
    - (d) Server: for that session, `POST …/handoff/{id}/provision-app`, `POST …/wrappers`, `POST /api/user/keyring`, `POST …/transfers`, `PUT …/apps/{client}` and `POST /api/auth/step-up/start` each get `403 export_only`, and the four allowed routes succeed.
    - (d2) Allow-list near misses, through the real mux: `HEAD` on each allowed `GET` pattern; `POST …/handoff/{id}` (wrong method); `GET …/handoff/{id}/provision-app`; `GET …/handoff/{id}/complete`; `DELETE …/wrappers/{id}`; `GET /api/user/keyring/wrappers` (no ID); and `GET …/handoff/{id}/extra`. Each one is refused with `403 export_only`, or by the mux's `404`/`405` before any handler runs. A unit test proves an empty `r.Pattern` is refused. A malformed ID on an allowed pattern still reaches only that route, whose handler validates it.
    - (f) **Store scope**, direct on the store, SQLite and PostgreSQL: for an eligible export-only session the five read functions of §5.4 change 4 succeed; every mutation function (`InitializeKeyring`, `AddKeyringWrapper`, `RevokeKeyringWrapper`, `RotateKeyringRecovery`, `PutKeyringAppKey`, `ProvisionKeyringAppKey`, the transfer functions) and `KeyringAppKeyForToken` return `ErrKeyringDenied` and change no row. The reads are still refused for: an export-only session of an org that is not `exportOnlySQL`-eligible (the holder who asked for erasure, a `pending` user, an `active` org's export-only flag left stale), an expired or idle session, a `workstation` session, a disabled or ended user, a `mfa_session_access` row that isn't allowed, and a user of another org. An ordinary session on an active org behaves exactly as before.
    - (e) `/keyring-handoff` renders the page in export-only mode; every other path renders the export screen.
    - Revert proofs: turning trust back on by default fails (a) and (b); gating the export on `delivered` fails (a) and (b); adding `provision-app` to the allow-list fails (d); matching `r.URL.Path` again fails the allowed routes in (d); dropping the method check fails the `HEAD` case in (d2); removing the routing change fails (e). Reverting the store scope (`KeyringStatus` back on `keyringTx`) makes (a)–(c) fail at `Authorize` or the handoff GET even with the allow-list open; widening the scope to a mutation function fails (f); dropping `exportOnlySQL` from the read predicate fails the ineligible-org cases in (f); reverting the claim to the active policy leaves the claim without versions and fails (a) and (b).
17. **Native row lifetime.** With a fixed clock:
    - a native `sso_auth` row is found by `find` and `find_by_code` at 17:59 and not at 18:01;
    - a web row is found at 9:59 and not at 10:01;
    - the purge keeps a native row at 17:59 and removes it at 18:01;
    - the web POST start and the stock GET authorize never set `native`.

    End to end, a native flow whose callback arrives at minute 17 completes the exchange and the token grant. Revert proofs: one 10-minute limit for every row fails the 17:59 case, and 18 minutes for every row fails the web 10:01 case.
18. **Refresh outcomes (server, PostgreSQL and SQLite).** One case per row V1–V14 and K1–K5 of §7.6 asserts the status, `error` and `ky_error`, with KyIdentity stubbed to answer `400 invalid_grant`, `400 invalid_request`, `429`, `500`, `502`, a timeout, and an unusable `200`.
    - An expired refresh JWT combined with V5, V8 or V10 must not answer `session_expired`. An expired JWT never reaches KyIdentity: refreshing it there would extend the session.
    - Revert proofs: `session_expired` on every expired JWT fails the V8 combination; K3 answering `invalid_grant` fails; dropping the tombstone write fails V5; a database fault answering `400` fails V14.
19. **Binding guard (Vault).** `POST /api/tenancy/keyring/binding` under `BindingHeaders`, PostgreSQL and SQLite:
    - (a) an ordinary session of an active org claims its binding;
    - (b) an export-only session of a `deletion_scheduled` org claims its binding, and the claim grants no allowance;
    - (c) an export-only token whose org is active (not exportable) gets `403`;
    - (d) an ordinary token whose org is `deletion_scheduled` gets `403`;
    - (e) a token whose `tid` differs from the user's tenant gets `403`.
    In (c)–(e) the binding row stays unclaimed. Every other route keeps its guard: an export-only session still gets `403` from `initialize`, `wrap`, `master-password` and `GET /api/tenancy/keyring`. Revert proofs: using `Headers` on the route fails (b); using `ExportHeaders` fails (a); taking the tenant check from the route instead of the token's scope fails (c) or (d).
20. **Erasure and purge write tombstones (Vault, PostgreSQL and SQLite).** A user with two devices is erased through `erase_user`; a tenant with two users is purged through `purge_begin`. Afterwards each erased device's refresh token answers V5 (`ky_error: "device_revoked"`), not V6; the tombstones exist in the same commit as the deletion (a fault injected after the device delete rolls back both); erasure and purge tombstones carry `user_uuid = NULL`. The source test finds no `diesel::delete(devices::table` outside the primitive. Revert proofs: restoring the direct delete at `ops.rs:795` or `:1038` fails the V5 assertion and the source test.

Android tests are in §7.9. The client half of the tier rule, where unknown means Tier 2, is A4.
