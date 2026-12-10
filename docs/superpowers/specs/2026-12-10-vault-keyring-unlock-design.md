# Krotri Vault: Unlock with the Suite Keyring

**Status:** Draft for council, 2026-12-10. Spec only; nothing is built until the owner approves it.
**Request (owner, 10 Dec):** "Please move Vault to offering an SSO option, using our keyring." Vault already signs in through Krotri Account (SSO-first). This spec adds the second half: a hosted user **unlocks** the vault with the suite keyring's `#kh=` handoff, so the separate Bitwarden master password becomes optional.
**Builds on:** `2026-12-07-app-keyring-integration-design.md` ("the keyring spec"). Its contract (§1), lifecycle (§1.5), threat model (§5) and tests (§7) apply unless this spec says otherwise. Its §3.2 row and §5.2 line that keep Vault outside the boundary are replaced by this spec once it is approved.
**Audited baselines (`origin/<default>`, re-read 2026-12-10):** `KyVault-backend@74d74a2a` (Rust Vaultwarden fork), `KyVault-web@f4f11ca` (Angular Bitwarden web fork), `KyIdentity-server@e0f94f99`, `KyNotes-server@55e88c2`, `KyMessages-Native@942004c`, `ky-ui` and `ky-primitives` at their default heads. Anything not checked against code is marked **unverified**.

## Owner decisions needed

Each item has a recommended default. Nothing is built until the owner signs off on D1.

| # | Decision | Recommended default |
|---|---|---|
| D1 | **Vault moves inside the `#kh=` boundary (§6).** Until KyVerify ships, a compromised or compelled `id.krotri.app` can read the vault of any keyring user who unlocks while it is compromised. Today it can't, because the master password is separate. | **Accept in writing**, with the §6 mitigations and the D5 opt-out. |
| D2 | What a **new hosted user** gets. | Keyring unlock only, with no master-password screen. A master password is an **optional second wrap**, set in Settings by anyone who wants a stock Bitwarden client. |
| D3 | **Existing master-password users.** | Opt in, never automatic: one offer after a master-password unlock, confirmed with that password (§3.3). |
| D4 | **Stock Bitwarden clients for keyring-only accounts.** | Refused cleanly until the user sets a master password (§4). |
| D5 | The **"vault-only secret"** opt-out. | Offered. A user who has a master password may delete the keyring wrap and go back to master-password-only separation. |
| D6 | **What locking means.** | A lock still means proving who you are: *Unlock with Krotri Account* needs a fresh KyIdentity sign-in (`prompt=login`, `max_age=0`, password or passkey), then the silent handoff. The cached key lives only while the vault is unlocked. The alternative is a one-click unlock from the cached key, as Drive and Notes do, which makes the lock a speed bump. |
| D7 | **Personal Recovery Kit.** | Keep it for accounts that have a master password. Hide it for keyring-only accounts, where the `KYR1` Emergency Kit replaces it (§5). |
| D8 | **User-key rotation while a keyring wrap exists.** | Refused (`409`) at launch, like suite rotation (keyring spec §1.5). A later spec adds re-wrapping. |

**Size estimate:** two build PRs. KyVault-backend: about 1,200–1,600 lines including tests (two migrations across four database backends). KyVault-web: about 1,200–1,800 lines including specs. KyIdentity: docs only. ky-kubernetes: none expected. Roughly 4–6 worker-days plus one council round each. The risk is in the web fork's SSO routing and connector page (§2.1 step 3), not in the cryptography.

---

## 1. How the keyring unlocks the vault

### 1.1 The Bitwarden key chain, unchanged

A Bitwarden account has a 64-byte **user key** (AES-256-CBC-HMAC: `PureCrypto.make_aes256_cbc_hmac_key()`, `libs/legacy-crypto/src/services/legacy-compat-key.service.ts:40-47`). The server stores it wrapped under the master key as `users.akey`. It also stores the RSA private key wrapped under the user key (`users.private_key`, `src/db/models/user.rs:49-51`). Everything else (ciphers, folders, Sends, org keys) hangs off the user key or the RSA key.

This design adds **one more wrap of the same user key**. It does not change the user key, the RSA keypair or any cipher format. Whatever opens the user key, the rest of the chain unlocks exactly as today.

### 1.2 Bitwarden's options, and the choice

| Option | Verdict |
|---|---|
| **Trusted Device Encryption** (`TrustedDeviceOption`: a device key in the client, with the server holding the user key wrapped to the device's public key) | **Rejected for launch.** It is zero-knowledge, but the Vaultwarden backend doesn't implement it: the token response carries only `HasMasterPassword` and `MasterPasswordUnlock` (`src/api/identity.rs:666-670`). A first device can only be trusted by admin approval, another device or a master password. Admin approval needs Bitwarden organisations, which hosted mode doesn't mount (D17, `MULTI_TENANCY.md:59-69`). It is device trust, not a suite key, so it can't restore from `KYR1`. It is the natural path if stock clients ever need passwordless unlock; that would be a separate spec. |
| **Key Connector** (a connector server holds the master key) | **Rejected.** Whoever runs the connector can unwrap every vault, which breaks "servers never see a key". The backend marks it unsupported (`src/db/models/organization.rs:214`, `src/db/models/event.rs:59`). No argument makes it safe here: the connector would have to be a server, and the server is exactly what must not hold the key. |
| **A custom option that only our web fork reads** | **Chosen.** The fork unwraps the user key with a KEK derived from the Vault subkey, which only the browser holds. The envelope is served by a **hosted-only route** (§1.4), not inside the identity response, so stock clients receive byte-identical token and sync responses. |

### 1.3 The wrap

The Vault subkey arrives through the keyring spec's §1.1–1.2 handoff and is cached as a non-extractable HKDF `CryptoKey` (ky-ui `@busnes/ky-ui/keyring`: `consumeHandoff`, `sealEnvelope` and `openEnvelope`, `src/keyring.d.ts:37,52`). The wrapping key is the keyring spec's §1.3 derivation with `app = "vault"` and `purpose = "user-key"`, bound to KyIdentity's `org_id` and `user_id` from the claimed binding:

`HKDF-SHA-256(subkey, salt = 32 zero bytes, info = "vault/keyring-wrap/v1\0" || org_id || "\0" || user_id || "\0user-key\0" || key_version)`

The envelope is `keyring/1`: `0x01 || key_version[4, BE] || nonce[12] || AES-256-GCM(user key[64]) || tag[16]`, exactly **97 bytes**, with the info as AAD. The server checks the length and the version byte, as Notes does (`KyNotes-server internal/httpapi/keyring_handoff.go:30-40`). If Bitwarden v2 (COSE) user keys are ever enabled, a new envelope length is added with a test. Today the fork makes v1 keys only (above).

### 1.4 What the server stores, and what it must never hold

New, all hosted-only. Migrations go to all four backends (`migrations/{sqlite,mysql,postgresql,cockroachdb}`), as new versions; merged migrations are never edited:

- `users.keyring_user_key` (nullable text): base64 of the 97-byte envelope. `users.keyring_key_version` (int, always `1` at launch).
- `sso_auth.keyring_pk` (nullable text): the X-Wing **public** key of a keyring flow.
- `sso_keyring_bindings(device_uuid PK, user_uuid, binding, delivered, expires_at)`: the 60-second single-use binding (§2.1). `sso_key_setup(device_uuid PK, expires_at)`: the first-write allowance. Both copy Notes' tables (`keyring_handoff.go:56-123`).
- `sso_stepup`: Vault's SSO step-up record (§3.1), copying Notes (`internal/auth/sso_stepup.go:173-210`).
- New routes, added to `src/api/multi_tenant_routes.txt` (a test fails when the list and the mounted routes differ, `src/api/mod.rs:45-56`):
  - `POST /identity/connect/authorize/keyring`
  - `POST /api/tenancy/keyring/binding`
  - `GET /api/tenancy/keyring`
  - `POST /api/tenancy/keyring/initialize`
  - `PUT /api/tenancy/keyring/wrap` and `DELETE /api/tenancy/keyring/wrap`
  - `POST /api/tenancy/keyring/master-password`
  - the step-up start and finish routes

**Must never:** the server never receives, logs or stores the subkey, a KEK, the seed, the `#kh=` fragment or an unwrapped user key. Nothing it stores opens the vault: the envelope needs the subkey, which exists only in the browser after an X-Wing open (keyring spec §5.2). The access log never sees `keyring_pk`, because flows start by POST only.

---

## 2. First open

### 2.1 The flow, mapped onto Vault's SSO

Vault is unusual among the apps. The SPA, not the server, finishes sign-in: KyIdentity redirects to the Vault server's `/identity/connect/oidc-signin`, the server forwards the code to `/sso-connector.html`, and the SPA exchanges it at `POST /identity/connect/token`, which creates the **device** and its bearer tokens. So the "session" that carries the binding and the allowance is the **device row** (`src/db/models/device.rs:26-38`), and claims authenticate with the bearer token.

1. **Start, POST only.** In the Krotri build (`KY_BRAND=krotri`), `/#/sso` calls `beginHandoff` (IndexedDB store `ky-vault-keyring`) and POSTs the usual authorize fields plus `keyring_pk` to `POST /identity/connect/authorize/keyring`. That route:
   - validates `keyring_pk` with a Rust port of `ky-primitives/keyringhandoff.ValidatePublicKey` (X-Wing only, never P-256; `keyringhandoff.go:19-23,37`; Vault is Rust, so it can't import the Go package);
   - accepts only `client_id = "web"`, whose callback is the same-origin `/sso-connector.html` (`src/sso.rs:199-200`). `browser`, `desktop`, `mobile` and `cli` are refused, because their callbacks are custom schemes or localhost (`sso.rs:201-208`) and `#kh=` would follow them;
   - stores `keyring_pk` on `sso_auth`, sets the `VW_SSO_BINDING` cookie exactly as the GET route does (`src/api/identity.rs:1427-1443`), and returns `{url}`. The SPA runs `assertAuthorizeUrl` (issuer origin and its own `keyring_pk`) before it navigates.

   The existing `GET /identity/connect/authorize` (`identity.rs:1412-1445`) answers `400` to any `keyring_pk`. `sso_auth` already lives 10 minutes (`sso.rs:22-23`), the same as the seed TTL.
2. **Callback.** KyIdentity redirects to `…/identity/connect/oidc-signin?code&state#kh=…`. The server answers `307` to `/sso-connector.html?code&state&scope&iss` with **no fragment** (`identity.rs:1371-1384`), so the browser keeps `#kh=`.
   - **Only that redirect may carry a fragment.** KyIdentity decides whether to deliver `#kh=` from the authorize URL alone, and it accepts `keyring_pk` on any authorize request (`internal/api/oauth_handlers.go:150-158,232-236`). So the start-route check in step 1 is not enough.
   - For every `sso_auth` without `keyring_pk`, or with a `client_id` other than `web`, the callback ends its `Location` with an explicit empty fragment (`#`). A fragment-bearing `Location` replaces the incoming one, so no `#kh=` follows to a custom-scheme or localhost callback.
   - **Defence in depth:** the token exchange refuses a grant for such an `sso_auth` whose ID token's `keyring_handoff.delivered` is true.
   - Vault's existing browser-binding cookie check already stops a link that an attacker crafted elsewhere (`identity.rs:1355-1361`); these two rules stop the rest.
3. **Connector page (fork change).** `sso-connector.html` replaces the location with `/#/sso?code=…` (`apps/web/src/connectors/sso.ts:19-28`), which **destroys `#kh=`**. In the Krotri build the connector first calls `captureFragment` (which strips the hash with `replaceState`). It stores the four fields beside the live seed row in the same IndexedDB store, deleted when consumed or when the seed's 10-minute TTL ends, and then navigates. The fields are sealed to the seed, so storing them reveals nothing, and they never go to `sessionStorage`. The browser-extension branch (`sso.ts:12-13`) never carries a handoff (step 1 refuses `browser`). If a fragment arrives there anyway, the connector drops it.
4. **Token exchange records the binding.** When `POST /identity/connect/token` issues tokens to a device (after Vault 2FA, if any) for an `sso_auth` with `keyring_pk`, it writes the binding for that device. The binding is `{handoff_expected, issuer, org_id, user_id, client_id, redirect_uri, code, nonce, keyring_pk}`, where `client_id` is Vault's OIDC client at KyIdentity, `redirect_uri` is `<domain>/identity/connect/oidc-signin`, and `code` and `nonce` are the ones KyIdentity issued.
   - `delivered` is read from the ID token's `keyring_handoff` claim, which KyIdentity already issues (`internal/oauth/oauth.go:60-70,739-741`). It is parsed next to `org_id` (`src/sso_client.rs:34`, `src/sso.rs:303-304`).
   - A claim `org_id` that differs from the token's `org_id` is **refused**, as Notes and Chat do.
   - `handoff_expected` is `false` for staff, admin and `export_only` sessions (but see §5.4).
5. **Claim.** The SPA calls `POST /api/tenancy/keyring/binding` (bearer only, so no CSRF; `Cache-Control: no-store`; `404` on replay or expiry; rate-limited per device), then `consumeHandoff`.
   - The claim deletes the row in its transaction.
   - If `delivered` is true and the account is uninitialised (`private_key IS NULL AND password_hash = '' AND keyring_user_key IS NULL`), the claim grants a **60-second single-use allowance** on the device. This is Notes' `registerKeyringBinding` (`keyring_handoff.go:75-123`).
6. **First write, insert-only.** The SPA makes the user key (above) and the RSA keypair with the SDK, seals the envelope, and calls `POST /api/tenancy/keyring/initialize {keyringUserKey, keyVersion: 1, publicKey, encryptedPrivateKey}`.
   - The write is one conditional `UPDATE … WHERE private_key IS NULL AND password_hash = '' AND keyring_user_key IS NULL`. It succeeds only if exactly one row changes (else `409`), and it deletes the allowance in the same transaction.
   - Without a live allowance, the route needs the SSO step-up (§3.1).
   - The SPA then calls `unlockWithDecryptedUserKey` (`libs/unlock/src/unlock.service.ts:85`).
7. **Routing.** The stock SSO component sends a user with no master password to `set-initial-password` (`libs/auth/src/angular/sso/sso.component.ts:501-510`). In the Krotri build, the fork first asks `GET /api/tenancy/keyring` (`{keyVersion, keyringUserKey}` or `404`) and the binding state, and routes keyring accounts to keyring unlock or first open instead. The lock screen gains a `keyring` entry in `UnlockOptions` (`libs/key-management-ui/src/lock/services/lock-component.service.ts:16-29`), shown as *Unlock with Krotri Account* (D6). The master-password entry shows only when the account has one.

**Step-up avoidance never extends beyond step 6.** That one write is the whole allowance, and the same must-never rules as the keyring spec §1.3 apply.

### 2.2 Failure behaviour

These follow the keyring spec §1.2 table.
- `continued_without_key`, `seed_missing` and `binding_expired` leave the vault **locked**. A keyring-only account then offers *Unlock with Krotri Account*. An account with a master password also offers the master password, because that is a wrap the user chose (D2), not a fallback.
- A hosted account with no wrap at all never sees a master-password form in place of first open.
- `decrypt_failed` wipes the seed and never overwrites a stored envelope.

---

## 3. Later changes and existing users

### 3.1 Step-up

Vault has no SSO step-up today (`git grep -i step_up` on `src/` finds none). It gains Notes' pattern: a KyIdentity re-authorization with `prompt=login`, `max_age=0` and `acr_values=urn:kysignon:acr:password` (`KyNotes-server internal/httpapi/sso_routes.go:317-319`). Its ID token's `auth_time` must be within 5 minutes and is recorded once against the device (`sso_stepup.go:173-210`). A master-password hash is an alternative proof only where the account has a master password, as the Personal Recovery Kit already requires (`src/api/core/tenancy.rs:197,249`).

### 3.2 What each later change needs

| Change | Route | Proof | Guard |
|---|---|---|---|
| Set an optional master password (keyring-only account) | `POST /api/tenancy/keyring/master-password {masterPasswordHash, key, kdf, hint}`, where `key` wraps the **existing** user key | SSO step-up | Insert-only: `password_hash = ''` in the `WHERE`. The stock `POST /api/accounts/set-password` keeps refusing an initialised account (`src/api/core/accounts.rs:452-454`), so it can never mint a second user key. |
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

| Client | Keyring-only account | Keyring + master password | Master password only |
|---|---|---|---|
| Web vault (our fork) | Sign in, then keyring unlock | Either unlock | Master-password unlock, as today |
| Browser extension, desktop, CLI | Sign in, then **refused**: *"Unable to complete login"* | Sign in, then master-password unlock, as today | As today |
| Android, iOS | Sign in, then **refused** (**unverified** screen) | Sign in, then master-password unlock, as today (**unverified**: same response as today) | As today |

### 4.2 Why this holds

- **The responses are unchanged.** Token and `/sync` responses are byte-identical in shape to today's: `HasMasterPassword` is `false` and `Key` is omitted when `akey` is empty (`identity.rs:620,666-675`). Nothing unknown is added, so there is nothing to crash on.
  - Even if a field were added later, the extension, desktop and CLI (the shared `libs/common`) read only named properties (`libs/common/src/auth/models/response/user-decryption-options/user-decryption-options.response.ts:36-61`).
  - The Android and iOS parsers are **unverified** here.
- **What a keyring-only account looks like to a stock client.** It has no master password, no TDE, no Key Connector, an RSA private key, and no user key in memory. The shared SSO strategy classifies that as `TdeOffboardingUntrustedDevice` (`libs/auth/src/common/login-strategies/sso-login.strategy.ts:346-357`), and set-initial-password shows *"Unable to complete login"* (`libs/angular/src/auth/password-management/set-initial-password/set-initial-password.component.ts:206-211`). This is the fork's copy of the upstream code; each upstream release is **unverified**.
- **The server enforces it, whatever the client does.**
  - A stock client that tries to set a master password gets `"Account already initialized"` (`accounts.rs:452-454`). A new keypair gets `"User has existing keypair"` (`accounts.rs:656-658`).
  - Password, API-key and auth-request (login-with-device) grants are refused in multi-tenant mode (`identity.rs:69-72,84-86`). No stock path can overwrite keys or sign in another way.
- **The stock-client route:** a keyring user sets an optional master password in the web vault (§3.2), then signs in to stock clients with SSO plus that password. `MULTI_TENANCY.md:139-140` already documents SSO followed by the master password for stock clients.

---

## 5. Organisations, sharing, recovery and export

### 5.1 Organisations and sharing

Hosted mode mounts no organisation, collection or sharing routes, and emergency access is always off (D17: `MULTI_TENANCY.md:59-72`; `src/api/multi_tenant_routes.txt`, where only the three fake-identifier SSO routes at lines 92-94 touch organisations).
- The RSA keypair still exists and is wrapped under the user key, exactly as today. Once any wrap opens the user key, the SDK decrypts the private key and, through it, any org keys, unchanged.
- So if D17 is lifted later, keyring accounts share like any other.
- Self-hosted keeps organisations and emergency access with master passwords only (§7).
- Test 7 below proves the chain: a keyring-opened user key decrypts the RSA private key, and an org key wrapped to that public key opens, in single-tenant test setup.

### 5.2 Recovery

| Situation | Result |
|---|---|
| Every trusted browser lost, `KYR1` kept | Sign in on a new browser, unlock once with `KYR1` on `/keyring-handoff`, and Vault's subkey arrives by `#kh=` and opens the envelope (keyring spec §3.1). No Vault-specific code. |
| `KYR1` and every browser lost, **with** a master password | The vault still opens with the master password, on the web vault and on stock clients. The keyring can't be reset (owner, 9 Dec: no keyring reset), so the keyring wrap stays unusable. The user carries on with the master password only, and may delete the dead wrap (D5). |
| `KYR1` and every browser lost, **no** master password | The vault is unrecoverable, like every other keyring app (keyring spec §1.5; accepted by the owner on 9 Dec). The first-open screen and the Step 4 warning already say so. |
| Forgotten master password, keyring still works | The vault still opens with the keyring. Resetting the password uses the Personal Recovery Kit (`/recover-with-kit`), as today; a keyring-based password reset is out of launch scope. |

### 5.3 Personal Recovery Kit (D7)

The kit stores the user key wrapped under an offline secret, and resets a forgotten master password (`MULTI_TENANCY.md:77-92`; `src/api/core/tenancy.rs:182-299`).
- **Saving or revoking it needs the master-password hash** (`tenancy.rs:197-198,249-250`), so a keyring-only account can't make one. `KYR1` covers that account.
- **Recommendation: keep the kit for master-password holders**, especially D5 users who chose separation. Hide it in Settings for keyring-only accounts. The routes stay as they are.
- A kit reset rewraps the same user key (`tenancy.rs:292`), so a keyring wrap survives it.

### 5.4 Restricted export

`GET /api/tenancy/export` returns `akey` and the KDF settings for the export screen to unwrap with the master password (`tenancy.rs:317-349`; web `apps/web/src/app/tenancy/AGENTS.md:19-20`).
- It adds `keyringUserKey`, and the export screen unwraps it through a keyring sign-in.
- This needs KyIdentity to deliver `#kh=` on an `export_only` authorization, and Vault to set `handoff_expected = true` for an `export_only` session whose account has a keyring wrap. Whether KyIdentity does this is **unverified**; the KyIdentity item in §8 checks it. If it doesn't, a keyring-only member of a `deletion_scheduled` org can export only ciphertext.

---

## 6. Trust boundary (for the owner)

**Today:**
- Compromising Krotri Account (`id.krotri.app`) lets an attacker sign in to a user's vault and download its ciphertext, but not read it. The master password never leaves the browser, and Vault's own web origin is the only code that sees it.
- Compromising Vault's server or web origin can already capture the master password at the next unlock. **That stays the same.**

**With keyring unlock:**
- Krotri Account's JavaScript unwraps the suite root key and seals Vault's subkey (keyring spec §5.1). An attacker or a compelled operator who serves modified JavaScript from `id.krotri.app` can take Vault's subkey at the user's next handoff.
- Krotri Account also controls sign-in, so the same party can sign in to Vault as the user, fetch the envelope and the ciphertext, and **read the whole vault**.
- Until KyVerify ships (owner, 8 Dec: after launch), nothing detects this. **That is the new exposure, and the owner must accept it in writing (D1).**

**It does not change:**
- Servers at rest hold nothing that opens a vault.
- A compromised Notes, Drive, Chat or Mail origin gets only its own subkey.
- Self-hosted is untouched.
- Users who keep master-password-only separation (D5) stay outside the boundary.

**Mitigations:**
1. **SRI and `Integrity-Policy`** (`blocked-destinations=(script)`) on Krotri Account and on the Vault web vault. Vault's CSP already pins `script-src 'self' 'wasm-unsafe-eval'` (`src/util.rs:112`) but sends no `Integrity-Policy`.
2. **The notice** *"Code not verified: you're trusting Krotri's server for this page"* on Vault's lock and first-open screens, and on every KyIdentity key page (keyring spec §5.3).
3. **The vault-only secret.** Settings explains the trade-off and lets a master-password holder delete the keyring wrap (D5). A user who never wants Vault inside the boundary declines D3 and never adds one.
4. **Locks re-authenticate (D6),** so a stolen unlocked browser left at the lock screen can't reopen the vault from a cached key.
5. **Transport rules from the keyring spec:** flows start by POST only, the binding is single-use and lasts 60 s, `#kh=` is stripped before routing, and the seed is wiped in `finally`.

---

## 7. Self-hosted

Single-tenant installs (the Ky flavour and generic OIDC) keep master-password-only unlock:
- every new route is mounted only in multi-tenant mode (`src/main.rs:709-710`);
- `keyring_pk` is refused outside it;
- the fork's keyring code runs only in the Krotri build;
- token, sync and set-password behaviour, and `UserStatus` (`src/db/models/user.rs:377-381`, which reads "invited" for an empty password, kept for single-tenant and fixed for hosted keyring accounts), stay byte-identical under the existing golden tests.

---

## 8. Work items and tests

### 8.1 Work items

| # | Repo | Touch points | Change |
|---|---|---|---|
| 1 | KyVault-backend | `src/api/identity.rs:1412-1445` (POST start, GET refuses `keyring_pk`), token grant; `src/sso.rs:186-215,253-350`; `identity.rs:1342-1384` (empty fragment on non-keyring callbacks); `src/sso_client.rs:34` (`keyring_handoff` claim); `src/api/core/tenancy.rs` (binding, keyring, initialize, wrap, master-password, step-up, export); `src/api/core/accounts.rs:1038-1043` (`409` with a keyring wrap); `src/db/models/user.rs:377` (hosted status); `src/api/multi_tenant_routes.txt`; migrations (4 backends); `src/util.rs:112` (`Integrity-Policy`); `MULTI_TENANCY.md` | §1.4, §2.1, §3, §5.4. A Rust `keyring_pk` validator, with test vectors shared with `ky-primitives/keyringhandoff`. |
| 2 | KyVault-web | `apps/web/src/connectors/sso.ts:19-28`; `libs/auth/src/angular/sso/sso.component.ts:501-510`; lock `UnlockOptions`; `apps/web/src/app/tenancy/` (keyring service, Settings, Personal Recovery Kit gating, export); vendored ky-ui `keyring`; an `XWingAdapter`; Vite or webpack SRI | §2–§5. KyVault-web has no X-Wing code (`git grep -il xwing` finds none). Reuse KyIdentity's `cmd/pqwasm` build as Chat does (`KyMessages-Native web/src/chat/keyring.ts:67-79`); WASM is never committed. |
| 3 | KyIdentity-server | the keyring spec §3.2 row and §5.2 line (pointer only, in this PR); verify `#kh=` on `export_only` authorizations (§5.4) | Docs now. Code only if the §5.4 check fails. |
| 4 | ky-kubernetes | none expected | Check that the hosted Vault image's proxy allows the 8 KiB authorize line (keyring spec §1.1). |

### 8.2 Tests

Each one ships with a revert proof: the test fails with the guard removed.

1. **Silent first open.** Hosted SSO with `keyring_pk` on a trusted browser reaches an unlocked, initialised vault with no master-password screen. The stored `keyring_user_key` is 97 bytes and opens only under the right `org_id`, `user_id` and `key_version`.
2. **No key reaches the server.** A network spy finds no subkey, KEK, seed or `#kh=` in URLs, headers, bodies or logs. `keyring_pk` never appears in a GET. The cached KEK is non-extractable.
3. **Start and callback hardening.** GET authorize with `keyring_pk` gets `400`. POST start with `client_id` `browser`, `desktop`, `mobile` or `cli` is refused. The SPA aborts on a foreign authorize origin or a foreign `keyring_pk`. `oidc-signin` for `sso_auth` rows with `client_id` `desktop`, `mobile`, `cli` or `browser`, or with `web` and no `keyring_pk`, answers a `Location` ending in `#`. A `web` row with `keyring_pk` answers the fragment-free `/sso-connector.html` redirect. The token exchange refuses a non-keyring grant whose ID token says `delivered`.
4. **Connector keeps `#kh=`.** After `sso-connector.html` the fragment is consumed, not lost. It never reaches `sessionStorage`. The extension branch drops it.
5. **Binding.** It is single-use, lasts 60 s and is device-bound. A replay gets `404`. A claim `org_id` that differs from the token's `org_id` is refused.
6. **Allowance (keyring spec test 8).** Through *Continue without encryption key*, or with a forged `delivered`, `initialize` returns the step-up error. A second `initialize`, or one after 60 s, gets `409` or the step-up error. `initialize` on an account with a master password or a keypair gets `409`.
7. **Key chain.** A keyring-opened user key decrypts the RSA private key and an org key wrapped to it (single-tenant fixture).
8. **Stock clients can't overwrite.** For a keyring-only account, `set-password` and `POST /accounts/keys` are refused, and the token response equals today's for a no-password account (snapshot).
9. **Step-up.** `master-password` without a fresh `auth_time` is refused. `PUT /wrap` and `DELETE /wrap` without the master-password hash are refused. `DELETE` on an account with no master password is refused. Rotation with a keyring wrap gets `409`.
10. **Recovery.** Browser A initialises; browser B unlocks with `KYR1` and reads the vault. An account with a master password and a dead keyring still unlocks with the password.
11. **Single-tenant golden.** Every new route answers `404` in single-tenant mode, and the existing SSO, set-password and unlock tests are unchanged.
12. **Lock (D6).** Locking clears the cached KEK. Unlocking requires a fresh KyIdentity authentication.
