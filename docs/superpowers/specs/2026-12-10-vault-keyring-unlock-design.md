# Krotri Vault: Unlock with the Suite Keyring

**Status:** Revision 2, 2026-12-10, after the Daybreak Blue council (5/10, one High). Spec only; nothing is built until the owner approves it.
**Request (owner, 10 Dec):** "Please move Vault to offering an SSO option, using our keyring." Vault on the keyring "needs to happen, our direct competitors have this feature". Vault already signs in through Krotri Account (SSO-first). This spec adds the second half: a hosted user **unlocks** the vault with the suite keyring's `#kh=` handoff, so the separate Bitwarden master password becomes optional.
**Builds on:** `2026-12-07-app-keyring-integration-design.md` ("the keyring spec"). Its contract (§1), lifecycle (§1.5), threat model (§5) and tests (§7) apply unless this spec says otherwise. Its §3.2 row and §5.2 line that keep Vault outside the boundary are replaced by this spec once it is approved. Android follows `2026-12-10-keyring-wave3-native-design.md` ("the Android spec", KyIdentity #422) and changes only what §7 names.
**Audited baselines (`origin/<default>`, re-read 2026-12-10):** `KyVault-backend@74d74a2a` (Rust Vaultwarden fork), `KyVault-web@f4f11ca` (Angular Bitwarden web fork), `KyIdentity-server@6dd8fc45`, `KyNotes-server@55e88c2`, `KyMessages-Native@942004c`, `ky-ui` and `ky-primitives` at their default heads; the Android spec at #422 head `980739d7`; upstream `bitwarden/android` as read in the fork research (`2026-12-10-vault-android-fork-vs-scratch.md`, sea-holly-r). Anything not checked against code is marked **unverified**.

**What revision 2 changes:**
1. **(High)** Stock `POST /api/accounts/set-password` and `POST /api/accounts/keys` were a second, allowance-free first-key write. Hosted mode now refuses every key write on an uninitialised account except one atomic initializer (§2.3). D4 is re-checked.
2. **(Medium)** D6 is web-only. New §7 covers Vault for Android (a fork of `bitwarden/android`) with fingerprint or PIN unlock after one keyring unlock. Estimates are revised.
3. **(Medium)** Export-only sessions with a keyring wrap now expect a handoff (§2.1 step 4, §5.4). KyIdentity needs a small change for that, now verified.
4. **(Low)** §6 now says hostile KyIdentity JavaScript reaches every app key, and ranks the controls.

## Owner decisions

Each open item has a recommended default. Nothing is built until the owner signs off on D1.

| # | Decision | Recommended default |
|---|---|---|
| D1 | **Vault moves inside the `#kh=` boundary (§6).** Until KyVerify ships, a compromised or compelled `id.krotri.app` can read the vault of any keyring user who unlocks while it is compromised, as it already can for Notes, Drive, Chat and Mail. Today it can't read the vault, because the master password is separate. | **Accept in writing**, with the §6 controls and the D5 opt-out. |
| D2 | What a **new hosted user** gets. | Keyring unlock only, with no master-password screen. A master password is an **optional second wrap**, set in the web vault's Settings by anyone who wants a stock Bitwarden client. |
| D3 | **Existing master-password users.** | Opt in, never automatic: one offer after a master-password unlock, confirmed with that password (§3.3). |
| D4 | **Stock Bitwarden clients** (revised). | A stock client can **never initialise** a hosted account: on an uninitialised account `set-password` and `keys` are refused with a message pointing to the web vault or Krotri Vault for Android (§2.3). A keyring-only account is refused by stock clients until its owner sets a master password in the web vault (§4). |
| D5 | The **"vault-only secret"** opt-out. | Offered. A user who has a master password may delete the keyring wrap and go back to master-password-only separation. |
| D6 | **What locking means in the web vault** (web only; phones are §7). | A web lock still means proving who you are: *Unlock with Krotri Account* needs a fresh KyIdentity sign-in (`prompt=login`, `max_age=0`, password or passkey), then the silent handoff. The cached key lives only while the vault is unlocked. The alternative is a one-click unlock from the cached key, as Drive and Notes do, which makes the lock a speed bump. |
| D7 | **Personal Recovery Kit.** | Keep it for accounts that have a master password. Hide it for keyring-only accounts, where the `KYR1` Emergency Kit replaces it (§5). |
| D8 | **User-key rotation while a keyring wrap exists.** | Refused (`409`) at launch, like suite rotation (keyring spec §1.5). A later spec adds re-wrapping. |
| D9 | **Phone unlock details** (§7.4–7.5). | The cached user key needs fingerprint or device PIN **on every use** (a per-use Keystore key opened through a `CryptoObject`). For accounts with a keyring wrap the Krotri build hides Bitwarden's app PIN and the *Never* timeout. A phone with no secure lock screen caches nothing, and each unlock there is a fresh sign-in. |
| — | **Decided (owner, 10 Dec):** Vault Android is a fork and rebrand of `bitwarden/android`, started after the other Android apps' keyring work. On phones the user unlocks with the keyring once, then with fingerprint or PIN; the user key is cached behind biometric or device credential and loaded through `InitUserCryptoMethod::DecryptedKey`. There is no fresh Krotri sign-in on every phone unlock. | Built as §7. |

**Size estimate:**
- **Web, three PRs.** KyVault-backend: about 1,400–1,900 lines including tests (the §2.3 guard and race tests add about 250; two migrations across four database backends). KyVault-web: about 1,200–1,800 lines including specs. KyIdentity: about 150 lines for export-only handoffs (§5.4), 0.5 day. ky-kubernetes: none expected. Roughly 5–7 worker-days plus one council round each. The risk is in the web fork's SSO routing and connector page (§2.1 step 3), not in the cryptography.
- **Android, after the other apps' wave 3 work.** KyVault-for-Android: **15–25 worker-days** for the fork and rebrand, from the research report's path A (scaffold, source-built SDK and Google-free flavours 4–6 d; branding and SSO-first sign-in 5–7 d; inherited vault UI, autofill and passkeys polish 2–3 d; keyring unlock 4–6 d; hardening and browser/OEM QA 2–3 d). One KyVault-backend PR for native sign-in and revocation (§7.2, §7.6): about 800–1,100 lines, 2–3 days. ky-kubernetes: the `assetlinks.json` setting and Vault's staging callback, under 0.5 day. Then **2–4 worker-days a quarter** to merge tagged upstream releases.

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

The envelope is `keyring/1`: `0x01 || key_version[4, BE] || nonce[12] || AES-256-GCM(user key[64]) || tag[16]`, exactly **97 bytes**, with the info as AAD. The server checks the length and the version byte, as Notes does (`KyNotes-server internal/httpapi/keyring_handoff.go:30-40`). If Bitwarden v2 (COSE) user keys are ever enabled, a new envelope length is added with a test. Today the forks make v1 keys only (above).

### 1.4 What the server stores, and what it must never hold

New, all hosted-only. Migrations go to all four backends (`migrations/{sqlite,mysql,postgresql,cockroachdb}`), as new versions; merged migrations are never edited:

- `users.keyring_user_key` (nullable text): base64 of the 97-byte envelope. `users.keyring_key_version` (int, always `1` at launch).
- `sso_auth.keyring_pk` (nullable text): the X-Wing **public** key of a keyring flow. `sso_auth.native` (bool, default false): set only by the Android native start (§7.2).
- `sso_keyring_bindings(device_uuid PK, user_uuid, binding, delivered, expires_at)`: the 60-second single-use binding (§2.1). `sso_key_setup(device_uuid PK, expires_at)`: the first-write allowance. Both copy Notes' tables (`keyring_handoff.go:56-123`).
- `sso_stepup`: Vault's SSO step-up record (§3.1), copying Notes (`internal/auth/sso_stepup.go:173-210`).
- For Android (§7, its own PR): `sso_native_flows` (the Android spec §2.3 step 3), `devices.sso_sid` and `devices.sso_subject`, and `device_revocations` (100-day tombstones, §7.6).
- New routes, added to `src/api/multi_tenant_routes.txt` (a test fails when the list and the mounted routes differ, `src/api/mod.rs:45-56`):
  - `POST /identity/connect/authorize/keyring`
  - `POST /api/tenancy/keyring/binding`
  - `GET /api/tenancy/keyring`
  - `POST /api/tenancy/keyring/initialize`
  - `PUT /api/tenancy/keyring/wrap` and `DELETE /api/tenancy/keyring/wrap`
  - `POST /api/tenancy/keyring/master-password`
  - the step-up start and finish routes
  - Android PR: `POST /identity/connect/native/start`, `POST /identity/connect/native/exchange`, `GET /auth/android/callback`, `GET /.well-known/assetlinks.json`, `POST /identity/connect/backchannel-logout`

**Must never:** the server never receives, logs or stores the subkey, a KEK, the seed, the `#kh=` fragment or an unwrapped user key. Nothing it stores opens the vault: the envelope needs the subkey, which exists only in the client after an X-Wing open (keyring spec §5.2). The access log never sees `keyring_pk`, because flows start by POST only.

---

## 2. First open

### 2.1 The flow, mapped onto Vault's SSO

Vault is unusual among the apps. The SPA, not the server, finishes sign-in: KyIdentity redirects to the Vault server's `/identity/connect/oidc-signin`, the server forwards the code to `/sso-connector.html`, and the SPA exchanges it at `POST /identity/connect/token`, which creates the **device** and its bearer tokens. So the "session" that carries the binding and the allowance is the **device row** (`src/db/models/device.rs:26-38`), and claims authenticate with the bearer token. Android reaches the same token exchange by a different start (§7.2); steps 4–7 apply to both.

1. **Start, POST only.** In the Krotri build (`KY_BRAND=krotri`), `/#/sso` calls `beginHandoff` (IndexedDB store `ky-vault-keyring`) and POSTs the usual authorize fields plus `keyring_pk` to `POST /identity/connect/authorize/keyring`. That route:
   - validates `keyring_pk` with a Rust port of `ky-primitives/keyringhandoff.ValidatePublicKey` (X-Wing only, never P-256; `keyringhandoff.go:19-23,37`; Vault is Rust, so it can't import the Go package);
   - accepts only `client_id = "web"`, whose callback is the same-origin `/sso-connector.html` (`src/sso.rs:199-200`). `browser`, `desktop`, `mobile` and `cli` are refused, because their callbacks are custom schemes or localhost (`sso.rs:201-208`) and `#kh=` would follow them. Our Android fork uses the native start instead (§7.2);
   - stores `keyring_pk` on `sso_auth`, sets the `VW_SSO_BINDING` cookie exactly as the GET route does (`src/api/identity.rs:1427-1443`), and returns `{url}`. The SPA runs `assertAuthorizeUrl` (issuer origin and its own `keyring_pk`) before it navigates.

   The existing `GET /identity/connect/authorize` (`identity.rs:1412-1445`) answers `400` to any `keyring_pk`. `sso_auth` already lives 10 minutes (`sso.rs:22-23`), the same as the seed TTL.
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
   - `handoff_expected` is `false` for staff and admin sessions. For an `export_only` session it is **`true` when the account has a keyring wrap** (`keyring_user_key IS NOT NULL`) and `false` otherwise, so a keyring-only user can still open their deletion export (§5.4). Every other session expects a handoff.
5. **Claim.** The client calls `POST /api/tenancy/keyring/binding` (bearer only, so no CSRF; `Cache-Control: no-store`; `404` on replay or expiry; rate-limited per device), then `consumeHandoff`.
   - The claim deletes the row in its transaction.
   - If `delivered` is true, the session is not `export_only`, and the account is **uninitialised** (§2.3), the claim grants a **60-second single-use allowance** on the device. This is Notes' `registerKeyringBinding` (`keyring_handoff.go:75-123`).
6. **First write.** The client makes the user key (above) and the RSA keypair with the SDK, seals the envelope, and calls `POST /api/tenancy/keyring/initialize {keyringUserKey, keyVersion: 1, publicKey, encryptedPrivateKey}`. This is the **only** first-key write in hosted mode (§2.3). The web SPA then calls `unlockWithDecryptedUserKey` (`libs/unlock/src/unlock.service.ts:85`); Android calls `initializeCrypto(DecryptedKey)` (§7.3).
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
`private_key IS NULL AND public_key IS NULL AND password_hash = '' AND akey = '' AND keyring_user_key IS NULL`.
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
1. **Consume the proof.** For an allowance: `DELETE FROM sso_key_setup WHERE device_uuid = ? AND expires_at > now`. For step-up: `DELETE` the device's `sso_stepup` record with the same freshness test (§3.1). Exactly one row must go, else `403` with the step-up error.
2. **Insert the keys.** `UPDATE users SET keyring_user_key = ?, keyring_key_version = 1, public_key = ?, private_key = ? WHERE uuid = ? AND <uninitialised>`. Exactly one row must change, else roll back and answer `409`.
3. **Commit.** The `UPDATE` is the serialisation point on all four backends: of two racing transactions, the second matches zero rows once the first commits.

A `409` leaves the account as the winner wrote it. The losing client fetches `GET /api/tenancy/keyring` and unlocks with the stored envelope (its own subkey is the same Vault subkey, so it opens). Its unused allowance expires within 60 seconds and can no longer write, because the account is initialised. No route writes `akey` or `password_hash` on an uninitialised hosted account; the master password can only be added later, on top of the keyring wrap (§3.2).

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
| Stock Android, iOS | Sign in, then *Set master password* **refused** with the §2.3 message | Sign in, then *Set master password* **refused** | Master-password unlock, as today | As today |

### 4.2 Why this holds

- **The responses are unchanged.** Token and `/sync` responses are byte-identical in shape to today's: `HasMasterPassword` is `false` and `Key` is omitted when `akey` is empty (`identity.rs:620,666-675`). Nothing unknown is added, so there is nothing to crash on.
  - Even if a field were added later, the extension, desktop and CLI (the shared `libs/common`) read only named properties (`libs/common/src/auth/models/response/user-decryption-options/user-decryption-options.response.ts:36-61`).
  - Upstream `bitwarden/android` parses with `ignoreUnknownKeys = true` (`core/.../CoreModule.kt`) and routes `hasMasterPassword == false` with no TDE or Key Connector to *Set master password* (`UserStateJsonExtensions.kt:261-267`), which posts `set-password` (fork research §2.1; read in upstream source, not on a device). iOS is **unverified**.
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
| One phone lost; other devices or `KYR1` kept | Revoke the phone from Krotri Account (§7.6). Its cached user key needs the phone's fingerprint or PIN (§7.4). Nothing else changes. |

### 5.3 Personal Recovery Kit (D7)

The kit stores the user key wrapped under an offline secret, and resets a forgotten master password (`MULTI_TENANCY.md:77-92`; `src/api/core/tenancy.rs:182-299`).
- **Saving or revoking it needs the master-password hash** (`tenancy.rs:197-198,249-250`), so a keyring-only account can't make one. `KYR1` covers that account.
- **Recommendation: keep the kit for master-password holders**, especially D5 users who chose separation. Hide it in Settings for keyring-only accounts. The routes stay as they are.
- A kit reset rewraps the same user key (`tenancy.rs:292`), so a keyring wrap survives it.

### 5.4 Restricted export

`GET /api/tenancy/export` returns `akey` and the KDF settings for the export screen to unwrap with the master password (`tenancy.rs:313-349`; web `apps/web/src/app/tenancy/AGENTS.md:19-20`).
- It adds `keyringUserKey`. The export screen opens it through a keyring sign-in, in the browser, and decrypts the ciphers into the export file there. The server still sends only ciphertext.
- Vault sets `handoff_expected = true` for an `export_only` session whose account has a keyring wrap (§2.1 step 4), so a missing handoff shows as a failure, not a silent ciphertext-only export. Vault already refuses an export-only session on every route but the export (`ExportHeaders`, `src/auth.rs:683-690,761-768`) and refuses one for an account with no keys (`src/api/identity.rs:333-336`). The binding claim is the one route added to the export-only set; that session gets no allowance and still cannot call `initialize`, `wrap` or `master-password`.
- **KyIdentity must change (verified at `6dd8fc45`).** An export-only session may call only `GET /api/auth/me`, `POST /api/auth/logout`, `GET /api/user/applications` and the two org-export routes (`internal/api/enrollment_policy_handlers.go:162-168`, enforced at `internal/api/middleware.go:477-481`). The handoff page needs `GET /api/user/keyring/handoff/{id}`, `POST …/complete` and `DELETE …/{id}` (`internal/api/server.go:349-352`), plus the keyring reads it uses to unwrap the suite root key on the device. Those are added to `exportRouteAllowed`; `POST …/provision-app` is **not**, so an export-only session can never create a new app key (an account with no Vault key has no keyring wrap, and expects no handoff). The build lists the exact read routes from `web/src/components/KeyringHandoff.tsx`. Without this change a keyring-only member of a `deletion_scheduled` org could export only ciphertext.

---

## 6. Trust boundary (for the owner)

**Today:**
- Compromising Krotri Account (`id.krotri.app`) lets an attacker sign in to a user's vault and download its ciphertext, but not read it. The master password never leaves the client, and Vault's own code is the only code that sees it.
- Compromising Vault's server or web origin can already capture the master password at the next unlock. **That stays the same.**
- For Notes, Drive, Chat and Mail, `id.krotri.app` is already inside the boundary (keyring spec §5.1).

**With keyring unlock:**
- Krotri Account's JavaScript unwraps the **suite root key** in the browser and derives each app's subkey from it (keyring spec §5.1). An attacker or a compelled operator who serves modified JavaScript from `id.krotri.app` therefore gets the **suite root key itself**, and with it **every app key: Notes, Drive, Chat, Mail and Vault**, for every keyring user who signs in to any app while the code is hostile. It is not limited to Vault's subkey, and it is not limited to Vault sign-ins. The same holds on Android, where the same JavaScript runs in the Custom Tab (Android spec §9.1).
- Krotri Account also controls sign-in, so the same party can sign in to Vault as the user, fetch the envelope and the ciphertext, and **read the whole vault**.
- Until KyVerify ships (owner, 8 Dec: after launch), nothing detects this. **Adding Vault puts the vault inside a boundary that already holds every other app's data; the owner must accept that in writing (D1).**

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

The web start route still refuses `client_id = "mobile"`, and every `mobile` `sso_auth` created by the stock route still gets the empty-fragment callback (§2.1 step 2), so stock and Ky-flavour apps never receive `#kh=`. The exact field mapping between the native routes and `sso_auth` is a build item; the invariants above are fixed.

### 7.3 First open on Android

If the account is uninitialised and the claim grants the allowance, the app makes the user key and RSA keypair with the SDK (the fork's existing new-account key generation; the exact UniFFI call is **unverified** here), seals the `keyring/1` envelope (about 50 lines of JCA HKDF and AES-GCM, vector-tested against `ky-ui`), and calls the same `POST /api/tenancy/keyring/initialize` (§2.3). Then it calls `initializeCrypto(DecryptedKey)`. If another client won the race (`409`), it fetches the stored envelope and unlocks with it. Upstream's *Set master password* screen (`UserStateJsonExtensions.kt:261-267`) is skipped when the account has a keyring wrap or the claim granted the allowance.

### 7.4 The cached user key

After a keyring unlock the app opens the envelope, passes the user key to `DecryptedKey`, zeroes the subkey, and caches **only the 64-byte user key**. The phone never stores the subkey, the seed or `#kh=`.

- **Keystore key:** AES-256-GCM, alias `org.kysecurity.vault.user_key.v1`, StrongBox with TEE fallback, `setRandomizedEncryptionRequired(true)`, `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(true)` with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` (timeout 0: every use needs a fresh fingerprint or device PIN, opened through a `BiometricPrompt` `CryptoObject`), and `setInvalidatedByBiometricEnrollment(true)`. This is the Android spec's D1 opt-in, made mandatory for Vault (D9).
- **Stored record:** `noBackupFilesDir/vault-user-key.bin`, written atomically, `0x01 || iv[12] || AES-256-GCM(user key[64]) || tag[16]`, AAD = canonical JSON `["ky-android-vault-user-key/1", packageName, issuer, org_id, user_id, vault_user_uuid, key_version]`. Any scope mismatch deletes the file and the alias.
- **The ciphertext must come from the `CryptoObject`'s own cipher**, so the key is unusable without the authentication, not merely gated by a UI check. Whether upstream's biometric store already does this is **unverified**; if it doesn't, the Krotri flavour replaces that store with this one.
- **No secure lock screen** (`KeyguardManager.isDeviceSecure() == false`): nothing is cached, and each unlock is a keyring sign-in with `prompt=login&max_age=0` (the Android spec's `fresh: true`), matching web D6.

### 7.5 Unlock, lock and timeouts

- **Unlock:** `BiometricPrompt` (fingerprint, or device PIN, pattern or password) with the `CryptoObject` → decrypt the record → `initializeCrypto(DecryptedKey)` → zero the plaintext copy. Autofill and passkey requests use the same prompt.
- **Lock:** upstream's vault timeout clears the SDK's in-memory keys, as today. The cached record stays, so the next unlock is fingerprint or PIN.
- **Hidden for accounts with a keyring wrap (D9):** Bitwarden's app PIN (`InitUserCryptoMethod::Pin` / `PinEnvelope`, a key that a short PIN protects and that can be attacked offline after extraction) and the *Never* timeout (an unauthenticated stored key). "PIN" in the owner's rule means the device credential.
- **Invalidation** (`KeyPermanentlyInvalidatedException`: new fingerprint enrolled, lock screen removed) or a missing alias: delete the record and show *Unlock with Krotri Account*, which runs §7.2 again. Never regenerate or re-initialise the user key.

### 7.6 Logout and revocation: the three tiers

Vault speaks Bitwarden's protocol, so its signals differ from the other apps': an expired access token is renewed with the `refresh_token` grant, whose failure today is `400 {"error": "invalid_grant"}` (`src/api/identity.rs:152-170`). The hosted backend adds a `ky_error` field to that body (stock clients ignore it) and the fork maps it onto the Android spec's tiers:

| Tier | Signal | The phone deletes |
|---|---|---|
| **1. Confirmed revocation** | Sign-out or account removal in the app; `ky_error: "device_revoked"`; an account or scope change on re-auth | The cached record and alias, the tokens, and upstream's local vault database (upstream logout) |
| **2. Any other failure from the verified origin** | `invalid_grant` with no `ky_error` or an unknown one (including a revoked phone that returns after its 100-day tombstone was purged); a `401` that survives a refresh | The cached record, the alias and the tokens. The encrypted local vault stays until re-auth confirms the same account (then it syncs) or a different one (then Tier 1) |
| **3. Explicitly expired, or transient** | `ky_error: "session_expired"`; network errors and `5xx` | Nothing. The user signs in again; fingerprint or PIN keeps working offline meanwhile |

Server side, in the Android backend PR:
- `device_revocations(refresh_token_hash PK, user_uuid, revoked_at, expires_at = revoked_at + 100 days)` is written in the same transaction whenever a hosted device row is deleted or deauthorised, or the user's security stamp is reset (sign out everywhere).
- `ky_error` is set **only after** the presented refresh token matches a live device or a tombstone in constant time; an unknown token gets plain `invalid_grant`, so there is no enumeration oracle. Vault answers `5xx`, never `invalid_grant`, on database errors.
- `session_expired` is emitted only where Vault itself knows the session aged out. Which outcomes of `auth::refresh_tokens` qualify (including a KyIdentity refresh refused for idleness) is **unverified** and decided in the build; every outcome it can't name falls to Tier 2.
- **Back-channel logout.** KyVault has none today (`git grep -i backchannel src/` at `74d74a2a` finds nothing), so revoking a trusted browser in Krotri Account (Android spec §9.1, rule 2) would not reach Vault. The PR adds hosted-only `POST /identity/connect/backchannel-logout`: it verifies the logout token (issuer, audience, `events`, `sid` or `sub`, no `nonce`), deletes the matching devices by the new `devices.sso_sid` and `devices.sso_subject`, and writes their tombstones. Whether KyIdentity's Vault client is registered for back-channel logout is **unverified**; the deployment step registers it.

### 7.7 Recovery on a phone

- New or wiped phone: sign in with Krotri Account in the Custom Tab, entering `KYR1` if this browser has never unlocked the keyring (Android spec §2.2), then fingerprint or PIN from then on.
- Fingerprint re-enrolled or lock screen removed: one keyring unlock (§7.5).
- Every browser, every phone and `KYR1` lost: as §5.2. The phone adds no recovery path and no new way in.

### 7.8 Deployment

1. Staging first (Android spec D5): `KY_ANDROID_ASSETLINKS_JSON` on `vault.staging.krotri.app` with the staging test certificate only; `https://vault.staging.krotri.app/auth/android/callback` on Vault's staging confidential client at KyIdentity, with back-channel logout registered; the 8 KiB request-line check on Vault's ingress.
2. Live `assetlinks.json` verification on a device, then the staging E2E tests below.
3. Production: the release certificates (Play App Signing, and our GitHub and own F-Droid repository certificates) on `vault.krotri.app`, then the production redirect URI.
4. Channels: Krotri on Play, GitHub releases and our own F-Droid repository, signed by us and Google-free. The main F-Droid repository's Ky build is unlisted on `vault.krotri.app`: a keyring-only account there gets the locked state; a master-password account unlocks with its password.

### 7.9 Android tests

Each ships with a revert proof. The Android spec's §10.2 tests 1–9 and 14–15 apply as written, with Vault as the app; these are Vault's own:

- **A1. Unlock once, then fingerprint.** Keyring sign-in opens the vault; after a lock, fingerprint or device PIN reopens it with zero KyIdentity calls, offline too.
- **A2. Per-use authentication.** The record can't be decrypted without a `CryptoObject` authenticated for that use; a test with timeout > 0 or without `setUserAuthenticationRequired` fails. No secure lock screen → no record, and unlock requests `prompt=login`.
- **A3. Invalidation.** A simulated `KeyPermanentlyInvalidatedException` deletes the record, shows *Unlock with Krotri Account*, and never calls `initialize`.
- **A4. Three tiers.** `device_revoked` wipes the record, alias, tokens and local database; an unknown `invalid_grant` wipes the record, alias and tokens but keeps the encrypted database; `session_expired` keeps the record. Server side: tombstones last 100 days, `ky_error` appears only after a constant-time token match, database faults answer `5xx`, and back-channel logout revokes the phone.
- **A5. No keyring material at rest.** After unlock the phone holds no subkey, seed or `#kh=` on disk or in logs; the only stored secret is the CryptoObject-encrypted record in `noBackupFilesDir`.
- **A6. Android first open and the race.** An Android first open writes through `initialize`; a web and an Android first open started together give one `200` and one `409`, and both end unlocked with the same user key.
- **A7. App PIN and *Never* hidden** for accounts with a keyring wrap.
- **A8. Stock and Ky builds.** A `mobile` `sso_auth` from the stock route gets the empty-fragment callback; an unlisted-signature build never sends `keyring_pk`.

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
| 1 | KyVault-backend (web PR) | `src/api/identity.rs:1412-1445` (POST start, GET refuses `keyring_pk`), token grant; `src/sso.rs:186-215,253-350`; `identity.rs:1342-1384` (empty fragment on non-keyring callbacks); `src/sso_client.rs:34` (`keyring_handoff` claim); `src/api/core/tenancy.rs` (binding, keyring, initialize, wrap, master-password, step-up, export); **`src/api/core/accounts.rs:447-520,650-680,1185-1203` (hosted refusals and the insert-only `keys` write, §2.3)**; `accounts.rs:1038-1043` (`409` with a keyring wrap); `src/db/models/user.rs:377` (hosted status); `src/api/multi_tenant_routes.txt`; migrations (4 backends); `src/util.rs:112` (`Integrity-Policy`); `MULTI_TENANCY.md` | §1.4, §2, §3, §5.4. A Rust `keyring_pk` validator, with test vectors shared with `ky-primitives/keyringhandoff`. One `initialize_hosted_account` transaction. |
| 2 | KyVault-web | `apps/web/src/connectors/sso.ts:19-28`; `libs/auth/src/angular/sso/sso.component.ts:501-510`; lock `UnlockOptions`; `apps/web/src/app/tenancy/` (keyring service, Settings, Personal Recovery Kit gating, export); vendored ky-ui `keyring`; an `XWingAdapter`; Vite or webpack SRI | §2–§5. KyVault-web has no X-Wing code (`git grep -il xwing` finds none). Reuse KyIdentity's `cmd/pqwasm` build as Chat does (`KyMessages-Native web/src/chat/keyring.ts:67-79`); WASM is never committed. |
| 3 | KyIdentity-server | `internal/api/enrollment_policy_handlers.go:162-168` (`exportRouteAllowed`: handoff read, complete, cancel and the unwrap reads; never `provision-app`); the keyring spec §3.2 row and §5.2 line (pointer only, in this PR) | §5.4. About 150 lines with tests. |
| 4 | ky-kubernetes | Vault's ingress; later `KY_ANDROID_ASSETLINKS_JSON` | Check that the hosted Vault image's proxy allows the 8 KiB authorize line (keyring spec §1.1). |
| 5 | KyVault-backend (Android PR) | `sso_native_flows`, native start and exchange, `/auth/android/callback`, `/.well-known/assetlinks.json`, `devices.sso_sid`/`sso_subject`, `device_revocations`, `ky_error` on `invalid_grant`, back-channel logout | §7.2, §7.6. About 800–1,100 lines, 2–3 days. |
| 6 | KyVault-for-Android | The fork and rebrand (research report path A), then `AuthRepositoryImpl.kt` (keyring branch), `UserStateJsonExtensions.kt:261-267`, `VaultUnlock*`, `VaultSdkSource.kt` (`DecryptedKey`), the Keystore record, the tier mapping | §7. 15–25 worker-days including the keyring work. |

### 9.2 Tests

Each one ships with a revert proof: the test fails with the guard removed.

1. **Silent first open.** Hosted SSO with `keyring_pk` on a trusted browser reaches an unlocked, initialised vault with no master-password screen. The stored `keyring_user_key` is 97 bytes and opens only under the right `org_id`, `user_id` and `key_version`.
2. **No key reaches the server.** A network spy finds no subkey, KEK, seed or `#kh=` in URLs, headers, bodies or logs. `keyring_pk` never appears in a GET. The cached KEK is non-extractable.
3. **Start and callback hardening.** GET authorize with `keyring_pk` gets `400`. POST start with `client_id` `browser`, `desktop`, `mobile` or `cli` is refused. The SPA aborts on a foreign authorize origin or a foreign `keyring_pk`. `oidc-signin` for `sso_auth` rows with `client_id` `desktop`, `mobile`, `cli` or `browser`, or with `web` and no `keyring_pk`, answers a `Location` ending in `#`. A `web` row with `keyring_pk` answers the fragment-free `/sso-connector.html` redirect. The token exchange refuses a `delivered` grant on a row with no `keyring_pk`, or on a stock (non-native) row with a `client_id` other than `web`, and accepts it on a `web` keyring row and on a native `mobile` row. `oidc-signin` refuses a native row.
4. **Connector keeps `#kh=`.** After `sso-connector.html` the fragment is consumed, not lost. It never reaches `sessionStorage`. The extension branch drops it.
5. **Binding.** It is single-use, lasts 60 s and is device-bound. A replay gets `404`. A claim `org_id` that differs from the token's `org_id` is refused.
6. **Allowance (keyring spec test 8).** Through *Continue without encryption key*, or with a forged `delivered`, `initialize` returns the step-up error. A second `initialize`, or one after 60 s, gets `409` or the step-up error. `initialize` on an account with a master password or a keypair gets `409`. An `export_only` claim grants no allowance.
7. **Key chain.** A keyring-opened user key decrypts the RSA private key and an org key wrapped to it (single-tenant fixture).
8. **Stock clients can't write keys.** In hosted mode, on an uninitialised account, `set-password`, `POST /accounts/keys` and `user-key-id` get `403` and leave the row unchanged; on a keyring-only account `set-password` is refused and `keys` gets `"User has existing keypair"`. `check_valid_password` with an empty stored hash is false. The token response equals today's for a no-password account (snapshot).
9. **Step-up.** `master-password` without a fresh `auth_time` is refused. `PUT /wrap` and `DELETE /wrap` without the master-password hash are refused. `DELETE` on an account with no master password is refused. Rotation with a keyring wrap gets `409`.
10. **Recovery.** Browser A initialises; browser B unlocks with `KYR1` and reads the vault. An account with a master password and a dead keyring still unlocks with the password.
11. **Single-tenant golden.** Every new route answers `404` in single-tenant mode, and the existing SSO, `set-password`, `keys` and unlock tests are unchanged.
12. **Lock (D6, web).** Locking clears the cached KEK. Unlocking requires a fresh KyIdentity authentication.
13. **Two initializers at once** (PostgreSQL and SQLite, real concurrency, not mocks). Two devices of one user, each holding a live allowance, call `initialize` together: exactly one `200`, one `409`, the stored envelope and keypair are the winner's, and the loser then unlocks with the stored envelope. Repeat with one allowance path and one step-up path. Repeat with `initialize` racing `set-password` and `keys` from a third device: only `initialize` writes. Revert proof: removing the `<uninitialised>` predicate from the `UPDATE`, or moving the proof `DELETE` out of the transaction, makes the race test write twice.
14. **Stock client first.** A new hosted user signs in through the stock `mobile` route (no `keyring_pk`) and gets tokens. `set-password` with attacker-chosen keys gets `403` and the row stays uninitialised. The same user then completes a web keyring first open, which succeeds. Revert proof: dropping the hosted refusal lets `set-password` initialise the account and the later first open gets `409`.
15. **Export before purge.** A keyring-only user in a `deletion_scheduled` org signs in with an `export_only` session; the binding says `handoff_expected = true` and the claim accepts that session; KyIdentity serves the handoff (its `exportRouteAllowed` test covers read, complete and cancel, and refuses `provision-app`); the export screen opens `keyringUserKey` and produces a decrypted export in the browser while the server sees only ciphertext; that session's `initialize`, `wrap` and `master-password` calls are refused. Revert proof: setting `handoff_expected = false` for export-only, or removing the KyIdentity allow-list entries, leaves the export as ciphertext and fails the test.

Android tests are in §7.9.
