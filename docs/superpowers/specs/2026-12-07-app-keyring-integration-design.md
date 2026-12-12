# App Keyring Integration Design (Hosted Krotri — Option A)

**Status:** Revised after council round 4 (2026-12-09). Amended 2026-12-10 for hosted Vault (owner-approved, `2026-12-10-vault-keyring-unlock-design.md`).
**Owner decisions:** **7 Dec, option A:** one keyring and one `KYR1` Emergency Kit for the suite, no per-app prompts, KyVault keeps its Master Password (for hosted Vault, superseded on 10 Dec, below). **8 Dec:** KyVerify ships after launch. **9 Dec: Mail setup is fully automatic and every hosted user gets an OpenPGP v6 post-quantum key.** **9 Dec, §5.4 option A:** revoking a trusted browser also signs out every other session. **8 Dec, Messages option (b):** the keyring key replaces the 56-character recovery key in Chat's existing wrap fields, for both seeds, so one kit restores Chat. **10 Dec, Vault:** hosted Vault unlocks with the keyring too, and its Master Password becomes an optional second wrap ("Approve all as recommended", `2026-12-10-vault-keyring-unlock-design.md` D1–D10).

Every hosted web app (Drive, Notes, Chat, Mail) receives its own 32-byte subkey from KyIdentity's existing OIDC keyring handoff (`keyring_pk` → `/keyring-handoff` → X-Wing HPKE `#kh=` fragment) and drops its own passphrase or recovery-key setup. Hosted Vault does the same through its own flow (`2026-12-10-vault-keyring-unlock-design.md`). The `#kh=` handoff and every wrap are post-quantum (X-Wing HPKE: ML-KEM-768+X25519, HKDF-SHA-256, AES-256-GCM; `keyringCrypto.ts:232-251`); gaps: §5.2. Calendar: see §3.2. Native/desktop: Wave 3.

**Audited baselines (`origin/<default>`):** `KyIdentity-server@acd7609d`, `ky-primitives@f9e50bc`, `ky-ui@dab71e2`, `KyDrive-server@43b9bf7` (`kydrive-server` in `~/git`), `KyNotes-server@ef36c04c`, `KyMessages-Native@def4b03`, `KyPost-Server@36c6f5be`, `KyVault-web@b01017a`. Every `file:line` was re-read against these heads on 2026-12-09.

**Launch scope:** no KyVerify. Launch keeps CSP, SRI, `Integrity-Policy` and the *"Code not verified: you're trusting Krotri's server for this page"* notice on every page that handles keys.

---

## 1. The Contract Every App Implements

KyIdentity already ships the zero-knowledge Suite Keyring and the X-Wing handoff (`docs/KEYRING.md:129-196`, `internal/api/oauth_handlers.go:150-158,231-241`, `internal/api/authorization_interactions.go:87-128`, `internal/api/keyring_handoff.go:37-276`, `web/src/keyringCrypto.ts:204-312`). No app consumes it today; each runs a server-side confidential OIDC callback.

### 1.1 Authorize request

Server-side callbacks: Drive `internal/api/sso_handlers.go:24-262`; Notes `internal/httpapi/sso_routes.go:240-311`; Messages `internal/api/sso_handlers.go:102-125`; Post `backend/internal/api/sso_handlers.go:460-570`. The X-Wing seed never leaves the browser (`docs/KEYRING.md:139-143`), so:

1. **Browser.** The shared helper (`@busnes/ky-ui/keyring`) generates an X-Wing keypair (`keyring_pk`, 1622-char canonical base64url), stores `{keyring_pk, seed, expiresAt}` in RP-origin IndexedDB (10-minute TTL, `keyringHandoffTTL`, `authorization_interactions.go:85`), and moves any client `#hash` of `returnTo` into `sessionStorage`.
2. **Start by POST only.** The SPA POSTs `keyring_pk` to the app's start route (Notes `POST /api/v1/auth/oidc/login`, Messages `POST /api/sso/kyidentity/login`; Drive and Post add one). It returns the authorize URL.
   - **GET start routes reject `keyring_pk`**, so it never reaches an access log.
   - **The SPA checks the URL before navigating:** its origin is the configured KyIdentity issuer origin and its `keyring_pk` is the one the SPA generated. Otherwise it aborts.
   - The server validates `keyring_pk` with `ky-primitives/keyringhandoff.ValidatePublicKey` (X-Wing only, never P-256), stores it in the signed host-only SSO flow cookie beside `verifier` and `nonce`, and appends it to `/oauth/authorize`. The SSO client's `BuildAuthURL` (Messages `internal/sso/kyidentity.go:79` over `internal/sso/oauth.go:139-146` `authCodeURL`, the same in each app) gains an optional keyring parameter.
   - **One TTL:** Drive and Messages flow cookies live 300 s (`sso_handlers.go:114-117` in Messages; Drive `internal/sso/oauth.go:74-110`), the handoff 10 minutes. For a `keyring_pk` flow they use the handoff TTL, and Drive's login-cookie check (`sso_handlers.go:149-156`) follows it. No `keyring_pk` with `prompt=none` (`oauth_handlers.go:171-174`).
   - **`returnTo` is a same-origin relative path** for `keyring_pk` flows: `#kh=` follows any fragment-free `Location`, so an absolute URL would hand the key to another origin. Refuse `//host` and backslash forms such as `/\host` too.
   - The authorize URL is about 2.4 KB; proxies must allow 8 KiB lines (`oauth_handlers.go:72`).

### 1.2 Receiving `#kh=`

KyIdentity seals the subkey and redirects with `window.location.replace` to `<redirect_uri>?code=…&state=…#kh=<sealed>&kh_pk=xwing%3A1&kh_kv=<key_version>&kh_rv=<keyring_version>`. The AAD is `H = JSON(["ky-keyring/1","handoff-xwing/2",issuer,org_id,user_id,keyring_version,client_id,key_version,code,redirect_uri,recipient_key,nonce])`, `info = "kyidentity/keyring-handoff/2\0" || H` (`docs/KEYRING.md:165`, `keyringCrypto.ts:232-244`).

1. **Server callback.** Exchanges `code` (secret and PKCE), verifies the ID token (`iss`, `aud`, `sub`, `nonce`, and `org_id` from the `keyring_handoff` claim in §1.3), applies the usual org checks, and mints the session. When the flow carried `keyring_pk`, it records a **single-use 60-second binding** on the session record in the app's shared database (every app has one; deleted atomically on first claim): `{handoff_expected, issuer, org_id, user_id, client_id, redirect_uri, code, nonce, keyring_pk}`. The claim returns the spent `code` and public `nonce`, so the browser uses server-verified coordinates, not URL parameters. It then answers `302` to the validated `returnTo` **without a fragment**, so browsers keep `#kh=`. Drive keeps the fragment on `Location` today (`sso_handlers.go:254-257`) and strips it for `keyring_pk` flows.
2. **SPA landing (before the router mounts).** Capture and strip `location.hash` with `history.replaceState`; claim the binding with `POST /api/auth/sso/keyring-binding` (same-origin, CSRF, `no-store`, 404 on replay or expiry, rate-limited per session); load the seed by `binding.keyring_pk` and delete the row in `finally`; refuse any `kh_pk` other than `xwing:1`, a non-UUIDv4 `kh_rv`, a `kh_kv` outside `[1, 2147483647]`, or `kh` that is not 1169 bytes with version byte `0x01` (`pqCrypto.ts:45`); rebuild `H` and `info` from the binding; `xwingOpen`; zero the seed.
3. **`handoff_expected` is server-asserted.** For admin, staff and export-only sessions it is `false` and the app continues without E2EE surfaces. A hosted member's session never offers E2EE without a key: with no key and no `CachedAppKEK`, the app locks every E2EE surface, writes no plaintext, and shows *Unlock with Krotri Account*, whatever `handoff_expected` says. **Retry:** if the first write fails after `CachedAppKEK` is stored, the allowance is gone; with a cache but no server key, the app restarts SSO with `keyring_pk` once, then shows a retry screen. A compromised app server can lie about the flag but gains only denial of E2EE, never plaintext writes.

| Code | Cause | Required behaviour |
|---|---|---|
| `continued_without_key` | binding claimed, no `#kh=` (user chose *Continue without encryption key*) | Locked screen with *Unlock with Krotri Account* (restarts SSO with `keyring_pk`). |
| `downgrade_refused` | `kh_pk` not `xwing:1`, or bad packet version | Hard fail; ask to restart sign-in. |
| `binding_expired` | binding `404` (over 60 s or replayed) | Wipe seed; one-click *Finish unlocking*. |
| `seed_missing` | no live seed (storage cleared, other tab, over 10 min) | One-click *Retry sign-in*. |
| `decrypt_failed` | AEAD failure (wrong `client_id`, tampered coordinate or key) | Hard fail; wipe seed; never overwrite local cache. |
| `rate_limited` | `429` | Honour `Retry-After` with jitter, 3 tries, then a retry banner. |
| `storage_unavailable` | IndexedDB blocked |Ask the user to allow site storage. |

### 1.3 What the subkey is for, and the first write

The subkey is a **KEK root** for each app's existing key material; no content, file, message, mail or event ciphertext format changes. A wrapping key is `HKDF-SHA-256(ikm = subkey, salt = 32 zero bytes, info = "<app>/keyring-wrap/v1\0" || org_id || "\0" || user_id || "\0" || purpose || "\0" || key_version)` used as AES-256-GCM, non-extractable. A new `keyring/1` envelope is `0x01 || key_version[4, BE] || nonce[12] || ciphertext || tag[16]` with the info as AAD. (Messages keeps its wrap format, §3.2.)

**First-write authorization.** Drive's `POST /api/devices/approve` (`devices.go:28`, `requireStepUp`, 5-minute window `step_up.go:12`), Notes' `PUT /api/v1/me/identity` (`identity_routes.go:143`) and Post's `POST /api/pgp/identity/client` (`withPGPActionDigest`, `server.go:1003`) require step-up even for a first key (Post removed its carve-out on purpose, `pgp_stepup.go:25-39`). A stolen cookie must not install a key, so:

- KyIdentity adds an ID-token claim `keyring_handoff: {org_id, keyring_version, key_version, delivered}` **only on authorizations that carried `keyring_pk`** (single-tenant tokens do not change). `delivered` is set by KyIdentity, never by the browser: `POST /api/user/keyring/handoff/{id}/complete` sets it only when the call carries `X-Ky-Keyring-Device` (the device **capability**, a 32-byte value checked against `device_hash`, `docs/KEYRING.md:44-47`; the secret is a non-extractable `CryptoKey`, `keyringDevice.ts:6,47-49`) for an active device wrapper, or a step-up or WebAuthn assertion the server verifies, **and** only with a live, unrevoked app key. A KYT2 claim is not delivery evidence (revised in review: it is not bound to the handoff, and a session-wide claim let a cookie thief plant a key); it fails safe to the normal step-up. *Continue without encryption key* sends no capability, and every other case gives `false`. It is stored with the code row and read at exchange, so a code issued without evidence never exchanges to `delivered: true`.
- The app server then grants a **60-second, single-use `initial_key_setup` allowance** on the session, for the **insert-only first write**. It is a flag on the session record, consumed in the last write's transaction (Post: after the `pqc` commit, best-effort within the 60 s; its file-locked store cannot share the transaction). It skips exactly one check per app: Drive `requireStepUp` on `POST /api/devices/approve` (`devices.go:28`; `approve` only links a device (`devices.go:41-72`), so `approve` itself consumes the allowance and checks *no vault key enrolled at approve time*, and atomicity comes from the insert-only enrolment; the key is enrolled later by device-signed `PUT /api/vault-keys` (`client.ts:113-119`), which is insert-only, and so is the device-signed recovery-envelope write, §3.2); Notes `RequireUserActionStepUp` on `PUT /api/v1/me/identity` (`identity_routes.go:143`), where insert-only means `replace=false`; Post `requirePGPStepUp` (`pgp_stepup.go:125`) on the ordered pair in §3.2 (the allowance lasts for those two writes, no more). It needs the binding claimed within 60 s, `delivered = true`, and no existing key. It does **not** require `auth_time`/`acr` freshness: the device capability is the evidence, and it grants nothing beyond that write. **Messages is not in the set:** a new SSO session already passes `e2eeFresh` (`e2ee_identity_handlers.go:76-77`), so Chat's first write is gated by session age only (existing behaviour) and is exempt from the `delivered` must-never and from test 8.
- **Linking a new browser to an account that already has a Drive key** is not a first write, and no app prompts for it. Drive's `devices/approve` accepts the server-derived `delivered = true` as evidence, like the allowance, so it is silent whatever the sign-in's age; a single-use, approve-only flag on the session record carries it. Like the allowance, it needs the binding claimed within 60 s and `delivered = true`, expires 60 s after the grant, and is cleared by the first `approve`. It covers only `platform == drive.VaultBrowserPlatform` (`internal/drive/devices.go:34`): `approve` also links computers and other credentials (`internal/api/devices.go:40-65`), and those always take the normal step-up. `StepUpAt` is untouched: every other `requireStepUp` route (service tokens, public and guest links, phone codes, admin backup: `step_up.go:24-31`, `public_links.go:24`, `guest.go:25`, `server.go:446-450`) keeps its own step-up. With `delivered = false` it takes the normal step-up. Notes, Post and Chat only read an existing envelope.
- **Must never:** the allowance never exposes or accepts the device secret (only its capability), never covers a replace, rotate or delete (one exception: Post's `pqc` write skips the no-key check only against the fingerprint and revision its own first write created), and never outlives 60 s or its first write; the Drive approve-only flag has the same limits.
- Every change to an existing key (replace, rotate, delete, legacy export) keeps full step-up.
- Test: SSO through *Continue without encryption key*, and through a non-fresh KyIdentity session with no device wrapper and a forged client-sent `delivered: true`; claim the binding; call the first write; assert the step-up error (Messages excepted).

### 1.4 Per-device caching

After `xwingOpen` the helper imports the subkey as a **non-extractable HKDF `CryptoKey`** (`keyringCrypto.ts:58-65`), zeroes the bytes, and stores `{scope: [issuer, org_id, user_id, client_id], keyring_version, key_version, kek, cachedAt}` in RP IndexedDB (`ky-<app>-keyring`). Never store the subkey, a derived key or an unwrapped private key as raw bytes in web storage or cookies. Reload needs no KyIdentity call. Drive's Go WASM unwraps into a short-lived buffer and zeroes it; Post (armored string, `bridge.go:23`) and Messages (base64, §3.2) make no zeroing promise.

### 1.5 Lifecycle

| Event | Behaviour |
|---|---|
| **New browser** | No `CachedAppKEK`, so the app redirects with `keyring_pk`. With no local device wrapper `/keyring-handoff` shows `unlock` (`KeyringHandoff.tsx:207`): one unlock by passkey PRF, `KYT2` approval or `KYR1`, with *Trust this browser* **checked by default** (`KeyringHandoff.tsx:73`). Later apps in that browser get `#kh=` with no click. |
| **Sign-out** | The RP deletes its `CachedAppKEK` and app-local wrapped caches and wipes WASM/JS keys on sign-out, back-channel logout (`401` on `/api/auth/me`) or a scope change. KyIdentity's own logout keeps the browser's device wrapper. |
| **Revoked device** | `DELETE /api/user/keyring/wrappers/{id}` (`internal/store/keyring.go:260-265`): the browser's next handoff gets `404`, calls `forgetKeyringDevice`, and falls to `unlock`. |
| **KyIdentity unreachable** | A browser with a session and `CachedAppKEK` works fully. Any other fails closed with a retry banner (loop cookie, ky-primitives `ssoroute/loop.go:20-33`), never a passphrase form, a second identity or unencrypted mode. |
| **Key version** | **Rotation is off at launch.** Nothing re-wraps the stored `keyring/1` envelopes when `key_version` rises, so in multi-tenant mode `PUT /api/user/keyring/apps/{client}` refuses `key_version > 1` **when `sealed` is non-empty** (`internal/api/keyring.go:298-315`). Revocation is the same `PUT` with `key_version+1` and empty `sealed` (`internal/store/keyring.go:335-358`) and stays allowed; and the envelope's `key_version` field is kept so a later spec can add re-wrap. |
| **Lost kit and every browser** | There is **no keyring reset** at launch. A user who loses the `KYR1` kit and every trusted browser sees `/keyring-handoff` unable to unlock; every app stays locked and its encrypted data is unrecoverable. Chat alone offers its existing master-key reset (§3.2). **Owner decision, 9 Dec: accepted for launch.** There is no support reset; nobody, Krotri included, can recover it. The user sees the locked `/keyring-handoff` screen and the Step 4 warning. |

---

## 2. KyIdentity Changes

### 2.1 First open needs no pre-provisioning

Guided onboarding writes `keyrings` plus the `device` and `recovery` wrappers and no `keyring_app_keys` rows (`internal/store/guided_onboarding.go:445-465`, `GuidedKeyringTx`), so each app's first open reaches `provision_app` (`KeyringHandoff.tsx:149-169`). **Covered without changing onboarding (test 1 proves it; if a first open prompts, restore pre-provisioning in Step 4):** the browser already holds the device wrapper and capability from Step 4, so the silent `provision-app` below creates each `v1` key with no prompt (Step 4's spec, `2026-11-30-hosted-onboarding-recovery-design.md:40`, is unchanged).

Add `POST /api/user/keyring/handoff/{id}/provision-app`, bound to the `kyidentity_authorization_browser` cookie, the live handoff interaction `{id}`, the session and CSRF:
- Accepts `{keyring_version, key_version: 1, sealed}`. Any other initial `key_version` returns `400 Bad Request`. Requires `X-Ky-Keyring-Device` (the capability) checked against `device_hash` for an **active** wrapper, as for `/complete` (§1.3), or a fresh step-up token (spent in the insert's transaction). Without one: `403`, and the browser falls back to the step-up-gated `PUT /api/user/keyring/apps/{client}`.
- Rechecks `ClientAccessAllowed` (`internal/store/keyring.go:280-281`) and `maxKeyringAppKeys`, then `INSERT … ON CONFLICT DO NOTHING` (`RowsAffected == 1`, else `409`). Revoked rows keep their row and version (`keyring.go:335-336`), so it never overwrites, rotates or un-revokes a key.
- `KeyringHandoff.tsx` calls it automatically when `app_key === null` and `root` is unlocked, then `finishWithSubkey`; on `409` it reloads the handoff once: a committed `v1` is delivered; a revoked slot (empty `sealed`) is **permanently locked at launch** (no re-provision, no rotation), and the app shows a locked screen and does not reload.

### 2.2 Rate limits and audit

Today `/complete` and `DELETE` allow 30 burst, 0.5/s per IP (`server.go:348-350`); four apps cost four `/complete` and up to four `provision-app` writes per user. **Decision:** keep hosted ceilings, measure first (`provision-app` gets the `/complete` ceiling; single-tenant ceilings stay, golden tests).

Audit (never log `kh`, `keyring_pk`, `code`, `nonce`, `seed` or subkeys): `keyring.app_key_provisioned` (`actor=user_id`, `target=client_id`, `meta={"source":"handoff_auto","key_version":1}`).

**Docs:** amend `docs/KEYRING.md:44-47`: the capability is also sent on `/complete` and `provision-app`, and its "grants delivery of ciphertext only" line (`:47`) becomes false, since it also authorizes the `provision-app` insert and sets `delivered`.

---

## 3. Recovery and Per-App Changes

### 3.1 One recovery path

Losing every trusted browser needs only the `KYR1` kit from Step 4. On a new browser the user signs in, opens any app (or Settings → Suite keyring), enters `KYR1` once, and trusts the browser; KyIdentity delivers each subkey by `#kh=` and each app unwraps its stored `keyring/1` envelope. No per-app recovery key. The limit is in §1.5.

### 3.2 What each app changes for hosted users

| App | Dropped for hosted | Replaced by |
|---|---|---|
| **KyDrive** | The vault passphrase prompt (`web/src/vault/EncryptedDrive.tsx:280-283`, `client.ts:105-113`) and `localStorage` key `kydrive-vault-key:<user>` (`client.ts:31,108`); the separate age recovery-key display (`EncryptedDrive.tsx:293-300`, `client.ts:128-136`). | The recovery identity (`AGE-SECRET-KEY-PQ-1…`, `/api/vault-recovery` and the `hybridsig` chain unchanged, `2026-11-22-e2e-vault-design.md:554-576`) is wrapped under the `#kh=` KEK as a `keyring/1` envelope stored as a new field of `POST /api/vault-recovery` (`commitVaultRecovery`, `internal/api/vault_recovery.go:46-56`; `drive.VaultRecovery`). That route is **device-signed** (`vault.go:46-47`, `client.ts:80` `credentials:'omit'`), not session-authenticated, so it needs no allowance once `devices/approve` has run. **The passphrase-sealed local key** (`createKey`, `client.ts:105-108`; `restore`, `client.ts:156-162`) is sealed instead under the cached KEK in IndexedDB, and `restore` opens the server copy with the KEK rather than a typed recovery key and passphrase. The `vault-browser` WASM `createKey`/`unlock`/`recoveryRestore` take a KEK-derived secret in place of the passphrase. The new field is not covered by the `hybridsig` signature (`Record` holds only a hash of `Copy`); its integrity is the AES-GCM AAD. |
| **KyNotes** | The *"Set up your encryption key"* banner (`web/src/main.tsx:3392`); the 28-char recovery code (`RecoveryCode.tsx:108-140`, `recovery.ts:14-87`); the device-only `wrapAlg: "none"` (`identity.ts:9,117`, `identity_routes.go:31,151-158`). | `wrapAlg: "keyring/1"` on `PUT/GET /api/v1/me/identity` (`identity_routes.go:143-196`); the PQ identity is generated silently and wrapped under the KEK on first open using the allowance; `keyring/1` counts as recoverable (`identity.ts:148-152`, `keyService.ts:45-49`). **GET** `/api/v1/me/identity` never returns `wrappedPrivateKey` to a session cookie (`identity_routes.go:100-102,131`) and SSO accepts only `none` on PUT (`:175`); GET returns it **for `keyring/1` only**, because a 256-bit KEK cannot be guessed offline, and PUT checks the exact `keyring/1` length (3411 bytes: the 3378-byte PQ private key, `PQPrivateBytes`, plus 33 bytes of framing). Password copies stay withheld, with a test. |
| **KyMessages** | The *"Set up encryption"* banner and modal (`EncryptionIdentity.tsx:48-99,408-414`); the 56-char recovery key and its *"I saved my recovery key"* checkbox (`identity.ts:918-959`, `e2eeid.go:280-302`). | **Owner option (b), 8 Dec.** A 32-byte key derived from the `#kh=` subkey (`HKDF`, info `messages/keyring-wrap/v1`, org and user bound) **replaces the recovery key in both existing wrap fields**: it is the secret passed to `recoveryWrap(…, 'master-key', …)` and `recoveryWrap(…, 'backup-key', …)` (`identity.ts:934-935`) and to `recoveryUnwrap` on restore (`identity.ts:974-975`). Both seeds are wrapped so one kit restores Chat (the backup needs the master seed). **No server change; lengths unchanged** (`wrapOK`, `e2ee_identity_handlers.go:37-38,265,289-292`; `sealSym`, `e2eeid.go:362-380`). **Encoding:** `recoveryWrap` takes a base64 string of the 32-byte key (`call.go:497-503`); the app derives it with `deriveBits` from the cached non-extractable key. The two wraps use distinct info labels (`…\0master`, `…\0backup`). Chat keeps its wrap format, not `keyring/1`; no key version is stored (rotation is off, §1.5). **A master-key reset stays visible to colleagues** (`PUT /api/v1/keys/master`, `expected_version > 0`, drops the backup, pins and cross-signatures, `e2ee_identity_handlers.go:235-238`); a user who loses the kit and every browser has only that. |
| **KyPost** | The `/setup/encryption` wizard (`EncryptionSetupPage.tsx:16-90`, `App.tsx:666-671`); the 12-char mail passphrase and per-reload unlock (`MailKeys.tsx:60,298-305`, `keyVault.ts:41-75`); the `kypost-pgp-recovery-v1/v2` file (`MailKeys.tsx:938,1077`, `keyVault.ts:82-88`). | **No `keyring` slot exists:** the slot API accepts only `recovery` and `device:<id>` (`users.go:265-272`), and the name collides with `PGPKeyring` (`pgp_client_keys.go:359-368`). **Design:** store the `keyring/1` envelope as the identity's **primary `wrapped`**. `PGPProtection()` stays `client` (many sites test `== "client"`, `users.go:181`); the server only checks non-empty (`pgp_client_keys.go:91-93`). `HasKey` already holds for any non-empty `wrapped` (`encryption_setup.go:129`). **Mail is automatic OpenPGP v6 post-quantum (ML-KEM-768+X25519), no setup UI and no import.** Today's write yields v4; v6 comes only from `POST /api/pgp/identity/pqc` (`server.go:1002`), which needs step-up, a v4 fingerprint, a v2 keyring and a `recoveryEnvelope` (`pgp_pqc.go:23-52,84-88`). **First open, an ordered insert-only pair under the allowance**, run after the mailbox address exists (otherwise `pqc` returns `400`, `pgp_pqc.go:61-66`, and the account lands in the retry): (1) `POST /api/pgp/identity/client`, the v4 certificate plus a `keyring/1` `wrapped` over the v4 keyring; (2) `POST /api/pgp/identity/pqc`, the v6 certificate and a **new** `keyring/1` envelope over the full v2 keyring (v4 and v6) as `wrapped`, with the same plaintext sealed as `recoveryEnvelope`, since no recovery file exists. `pqc` cannot keep the first `wrapped`: `CommitPGPKeyring` requires a non-empty `PasswordEnvelope`, overwrites `PGPPrivateKeyWrapped` with it and rewrites the `recovery` slot (`users/pgp_keyring.go:91-101,231-245`), and the browser unlocks from that copy (`pgpSession.ts:204`). A successful `pqc` writes the `recovery` slot, so `HasRecovery` (`encryption_setup.go:130`) holds with **no server change**. **Setup completes only after the pair:** an account with a key but no `publicKeyV6` keeps `KeySetupGate` set and shows `/setup/encryption`, repurposed as a retry-only screen (*Finish email encryption setup*) that runs step (2) under a normal step-up. A hosted session carries `sess.SSOKySignOn`, so `requirePGPStepUp` takes `confirmSSOStepUp`, not `kysignon_required` (`pgp_stepup.go:135`). Incoming encryption is untouched (`pgp_incoming.go:81`; hosted native mail already counts as enabled, `encryption_setup.go:148-152`). |
| **KyCalendar** | Nothing. | No launch work: Calendar's `keyring/1` slot is in its P2+ spec (`2026-11-29-calendar-client-e2ee-design.md:80-86`). |
| **KyVault** (owner, 10 Dec) | For new hosted users, the Bitwarden Master Password setup; the Master Password becomes an optional second wrap, set in the web vault's Settings for stock clients. | A 97-byte `keyring/1` envelope over the Bitwarden user key, the one atomic hosted initializer, and the stock-client refusals: `2026-12-10-vault-keyring-unlock-design.md` §1–§4. The `#kh=` contract here applies, except where that spec says otherwise. |

**Self-hosted stays as it is:** local-password and generic-OIDC installs keep per-app setup, golden tests unchanged.

---

## 4. Migration

There are no production users and staging is wiped before validation, so there is no legacy-key migration. One rule holds: **never silently overwrite, reset or discard an existing app key.** A legacy key (no `keyring/1` slot) is unsupported at launch: staging accounts are wiped, and an account that still has one sees a locked screen, never a passphrase fallback (§1.2). The first-write allowance requires that no key exists (§1.3).

---

## 5. Threat Model

### 5.1 Trade-off

Before, compromising `id.krotri.app` could hijack sign-ins but did not expose existing app keys. Now `id.krotri.app` serves JavaScript that unwraps the SRK and seals subkeys (`docs/KEYRING.md:12-16`). **An attacker or compelled operator serving modified JavaScript from `id.krotri.app` can take the SRK at the next unlock or handoff and derive every wired app's subkey**, a suite-wide compromise for any user who visits an unverified page. One `KYR1` protects all apps; losing it and every browser loses all encrypted data (§1.5).

### 5.2 What stays isolated

- **Server at rest** (DB, WAL, replicas, backups, S3): zero-knowledge holds; no server sees the SRK, `KYR1`, device secrets, seeds or subkeys.
- **One app origin:** a compromised `notes.krotri.app` gets only Notes' subkey (independent random subkeys, client-bound AAD).
- **KyVault** is inside the boundary like the other apps (owner, 10 Dec, Vault D1): a compromised `vault.krotri.app` gets only Vault's subkey, and a hostile `id.krotri.app` reaches the vault of any keyring user who unlocks while it is hostile (`2026-12-10-vault-keyring-unlock-design.md` §6). A user who keeps master-password-only separation (Vault D5) stays outside.
- **Post-quantum gaps:** (a) authentication is classical (TLS, ID-token signatures, WebAuthn, OPAQUE), with a PQ-signature follow-up; (b) KyIdentity still accepts the legacy P-256 `keyring_pk` (`KEYRING.md:144-145,172-178`, `keyringCrypto.ts:227`); hosted RPs never send it; follow-up: refuse it in multi-tenant mode.

### 5.3 Mitigations

1. **Notice.** Pages that handle keys (KyIdentity `/onboarding`, `/keyring-handoff`, Settings → Suite keyring, every wired app page) show *"Code not verified: you're trusting <suite>'s server for this page"* (Drive `EncryptedDrive.tsx:23-25`).
2. **CSP, SRI, `Integrity-Policy`.** KyIdentity's CSP already has no third-party or `unsafe-*` scripts. Add Vite SRI and `Integrity-Policy: blocked-destinations=(script)` on KyIdentity and every RP.
3. **Transport.** Seed deleted in `finally`; `#kh=` stripped before the router mounts; binding single-use, 60 s; the cache holds a non-extractable `CryptoKey`.
4. **Flow starts.** POST only, URL origin and own-`keyring_pk` check in the SPA, `keyring_pk` rejected on GET (§1.1). KyIdentity accepts `keyring_pk` on any authorize URL, so an RP whose callback redirects onward must also give every non-keyring flow an explicit empty fragment (amendment, 10 Dec; Vault's case is in `2026-12-10-vault-keyring-unlock-design.md` §2.1).

### 5.4 Residual risks, by app

**A lost or stolen trusted browser. Owner decision, 9 Dec (option A): revoking a trusted browser's device wrapper also signs out every other browser session.** It reuses the existing path (*Sign out every other browser session*, `web/src/components/DeviceSettings.tsx:137`, `POST /api/user/sessions/revoke-others`, `server.go:327`) with back-channel logout, so each app wipes its `CachedAppKEK`. The stolen browser loses access at once; the user re-signs in elsewhere, and the revoke dialog says so. There is no wrapper-to-session link, and rotation stays off.

**A compromised app server can redirect the browser.** It can 302 to `/oauth/authorize` with its own `keyring_pk` (silent on a trusted browser, `KeyringHandoff.tsx:191-199`) and then 302 its callback off-origin; URL fragments survive cross-origin redirects, so it receives that app's `#kh=`. A compromised app origin can already read that app's keys, so this is accepted; it gains only that app's subkey.

| App | Guarantee | Under Option A |
|---|---|---|
| **KyDrive** | Server-blind files and names; signed recovery chain. | **Preserved.** Trust expands from `drive` to `{drive, id}.krotri.app`, narrowed by SRI and CSP. `KYR1` replaces the Drive recovery key. |
| **KyNotes** | Server-blind notebooks, peer key pinning. | **Preserved.** The server holds a `keyring/1` copy under a 256-bit KEK in place of `wrapAlg: "none"` and the 28-char code. |
| **KyMessages** | Olm/Megolm, ML-DSA-65+Ed25519 master key, X-Wing backup, safety numbers. | Forward secrecy, server-blindness and safety numbers **preserved**. **Accepted by the owner (8 Dec): until KyVerify ships, a compromised `id.krotri.app` bundle can derive the key that wraps the master seed, sign as the user in Chat, and add trusted devices without warning.** A master-key reset stays visible to colleagues. |
| **KyPost** | Server-blind OpenPGP key and incoming mail. | **Preserved**; no passphrase retyped per reload. Trust expands from `mail` to `{mail, id}.krotri.app`. |

### 5.5 After launch: KyVerify

Enroll the `id.krotri.app` bundles in KyVerify (`kyverify:docs/specs/2026-11-29-kyverify-design.md:458-459`); until then §5.3 limits a hostile bundle but does not detect it.

---

## 6. Shared Helpers, Work List, and PR Order

### 6.1 Placement

- **`ky-primitives`:** new Go package `keyringhandoff` next to `ssoroute` and `oidcverify`: `ValidatePublicKey`, authorize option, and `Binding` struct. The 60 s single-use binding lives in the app's own database, with a fake in tests; no shared table (self-hosted never runs this flow).
- **`ky-ui`:** new export `@busnes/ky-ui/keyring` (`src/keyring.js`, `.d.ts`): begin and consume the handoff, the `CachedAppKEK` load and clear, wrap-key derivation, `keyring/1` seal and open, typed errors, the IndexedDB seed and key cache, hash stripping and the transcript. It takes an injected `XWingAdapter` (`generate`, `open`) so each app plugs in its **existing** Go WASM (Notes and Messages `cmd/pqwasm`; Post `backend/cmd/pgpwasm/main.go:13`; Drive `cmd/vault-browser`), with no second WASM download.

### 6.2 Work items

| # | Repo | Touch points | Change |
|---|---|---|---|
| 1 | `ky-primitives` | `keyringhandoff/`; `xwing/xwing.go` | Validator, authorize option, `Binding`. |
| 2 | `ky-ui` | `package.json:7-20`; `src/keyring.js`, `.d.ts`; `scripts/sync-consumers.mjs` | Shared `#kh=` protocol, cache, `keyring/1` helpers, typed errors. |
| 3 | `KyIdentity-server` | `internal/api/keyring_handoff.go:198-276`; `internal/oauth/oauth.go:63-67` (`addOrg`); `internal/api/server.go:348-350`; `internal/api/keyring.go:298-315`; `internal/store` (new migration: `delivered` on the code row, SQLite and PostgreSQL); `KeyringHandoff.tsx:149-169,407-429`; `internal/api/middleware.go:301`; Vite SRI; `docs/KEYRING.md:44-47` | `keyring_handoff` ID-token claim with server-derived `delivered`; `provision-app`; hosted `key_version > 1` refusal; hosted `/complete` and `provision-app` IP ceilings; `keyring.app_key_provisioned` audit; wrapper revoke also calls `revoke-others` with back-channel logout (§5.4); SRI, `Integrity-Policy`, notice; amend `KEYRING.md:44-47`. |
| 4 | `KyDrive-server` | `internal/sso/oauth.go:74-136`; `internal/api/sso_handlers.go:24-262`; `internal/api/vault_recovery.go:46-56`; `internal/drive` (`VaultRecovery` field); `internal/api/step_up.go:12,30` (approve-only flag; `StepUpAt` untouched); `cmd/vault-browser/`; `web/src/pages/HostedSignIn.tsx:19`; `web/src/vault/EncryptedDrive.tsx:137-165,277-300`; `web/src/vault/client.ts:31,84-164`; `2026-11-28-whole-drive-e2e-decisions.md:31,59-68` | POST SSO start, fragment-free callback, binding route, allowance; wrap the recovery identity and local key under the KEK (§3.2); wipe cache on logout. |
| 5 | `KyNotes-server` | `internal/httpapi/sso_routes.go:240-315`; `identity_routes.go:129-210`; `web/src/identity.ts:9,104-152`; `keyService.ts:45-49`; `main.tsx:1006-1015,3392,3814`; `RecoveryCode.tsx:108-140` | Keyring start, binding, allowance; `wrapAlg: "keyring/1"`; silent identity; suppress banner and code. |
| 6 | `KyMessages-Native` | `internal/sso/kyidentity.go:79`; `internal/api/sso_handlers.go:102-125`; `internal/sso/oauth.go:139-146`; `internal/api/e2ee_identity_handlers.go:37-38,235-292`; `internal/e2eeid/call.go:497-503`; `web/src/crypto/identity.ts:918-981`; `web/src/components/chat/EncryptionIdentity.tsx:48-99,408-425` | Keyring start and binding; keyring-derived key as the wrap secret for both seeds (§3.2); no server wrap change; suppress banner, modal and 56-char key. |
| 7 | `KyPost-Server` | `backend/internal/sso/sso.go:684-697`; `backend/internal/api/sso_handlers.go:460-570`; `pgp_client_keys.go:91-93`; `users.go:181`; `server_auth_session.go:586-588`; `server.go:1003`; `backend/cmd/pgpwasm/main.go:13`; `frontend/src/lib/keyVault.ts:41-95`; `EncryptionSetupPage.tsx:16-90`; `MailKeys.tsx:60,938,1077`; `App.tsx:666-671` | POST start, binding, allowance; `keyring/1` primary `wrapped`, the §3.2 ordered pair (v4 then v6, the `pqc` write re-wrapping v4+v6), retry-only `/setup/encryption`; no `HasRecovery` change. |

Calendar: no launch work. KyVault: its work items (KyVault-backend, KyVault-web, KyIdentity's export-only handoff, ky-kubernetes, and later Android) and tests are in `2026-12-10-vault-keyring-unlock-design.md` §9; they need rows 2 and 3 here.

Wave 1 (rows 1–3) runs in parallel; Wave 2 (rows 4–7) starts when they merge. **Staging gate:** all four apps verified end to end on `fsn1` staging, with the notice, SRI and `Integrity-Policy`.

---

## 7. Tests Every App Must Have

Each Wave 2 PR and the KyIdentity PR ships tests for items 1 to 9 as they apply to its repo (item 10 is KyIdentity only, item 11 is Messages only, item 12 per app; Calendar is outside the gate), and for each safety property shows the test **fails without the guard** (mutation or revert) and passes with it.

1. **No prompt on first open on a trusted browser.** Complete Step 4, open the app: SSO with `keyring_pk`, silent `provision-app`, `#kh=` stripped, unlocked workspace with no passphrase, recovery modal or setup banner. Reload opens from `CachedAppKEK` with zero calls to KyIdentity. A `returnTo` of `/#/settings/devices` keeps `#kh=` and restores the fragment. Post: the first open leaves an OpenPGP v6 post-quantum key. Drive linking a new browser to an existing key is silent, whatever the session age.
2. **Subkey never reaches an app server.** A network spy from SSO start through the first write finds no raw subkey (base64, base64url, hex) and no `#kh=` in URLs, headers, cookies, bodies or logs; the stored envelope fails AES-GCM under any wrong key, `org_id`, `user_id` or `key_version`; `CachedAppKEK.kek.extractable === false`; no key material in `localStorage` or `sessionStorage`.
3. **Wrong client, tampered coordinates, downgrade refused.** KyIdentity: handoff and `provision-app` refuse a client the user lacks access to (`403`) or a mismatched interaction (`404`); `provision-app` returns `400` for a first `key_version` other than 1 and `409` for a valid version-1 request targeting an existing or revoked slot; after a revoked slot the app shows the locked screen without looping. RP: any altered coordinate, a replayed binding or a non-`xwing:1` `kh_pk` fails with `decrypt_failed`, `binding_expired` or `downgrade_refused`, wipes the seed, and never unlocks.
4. **Revoked device refused.** After revocation the next handoff gets `404`, forgets the device and shows `unlock`. Revoking a wrapper ends the user's other sessions, and the app's cached key is gone on its next open (§5.4). RP logout or back-channel logout wipes `CachedAppKEK` and in-memory keys.
5. **Recovery through the kit.** Browser A creates content; browser B with empty storage signs in, unlocks once with `KYR1`, and reads it with no app-specific code. For Chat this includes restoring the backup, which needs the master seed from the keyring-wrapped master field.
6. **Fail closed.** KyIdentity `502` shows a retry screen and never a passphrase or a duplicate key. A failing first write restarts SSO once, then stops on a retry screen. *Continue without encryption key* leaves a hosted member on the locked gate and writes no plaintext, even when the server answers `handoff_expected: false` for a member; admin, staff and export-only sessions continue without E2EE surfaces.
7. **Single-tenant golden parity.** Existing local-password and generic-OIDC setup and unlock tests stay unchanged and green.
8. **No first write without proven delivery** (Chat excepted). SSO through *Continue without encryption key*, and through a non-fresh KyIdentity session with no device wrapper, claim the binding, attempt the first write, assert the step-up error; the test fails with the `delivered` check reverted. KyIdentity: `provision-app` with a session and CSRF but no device capability, `KYT2` claim or step-up returns `403` and creates no row; `/complete` with a client-set `delivered: true` and no evidence exchanges to `keyring_handoff.delivered == false`.
9. **Flow-start hardening.** A GET start with `keyring_pk` is rejected; the SPA aborts on an authorize URL of another origin or with another `keyring_pk`; a `keyring_pk` flow cookie survives 10 minutes (Drive and Messages); a `returnTo` that is absolute, protocol-relative or a backslash form such as `/\host` is refused for `keyring_pk` flows; the flow cookie with `keyring_pk` stays under 4 KB (about 2.3 KB).
10. **Hosted rotation off.** In multi-tenant mode `PUT /api/user/keyring/apps/{client}` with `key_version > 1` and non-empty `sealed` is refused, while revoking (empty `sealed`, `key_version+1`) still works; single-tenant behaviour is unchanged.
11. **Chat wraps.** The server accepts a master-key `PUT` whose two wraps are sealed under the derived 32-byte key (lengths unchanged), a restore with the wrong derived key fails to unwrap, and the master and backup wraps use distinct info labels.
12. **Per-app server.** Drive: the recovery envelope round-trips through `POST /api/vault-recovery`. Post: a failure between the two writes leaves `KeySetupGate` set and the retry screen showing; after the pair the v6 certificate is present, `wrapped` and `recoveryEnvelope` are both `keyring/1` envelopes over v4+v6 (a reload still unlocks v6 mail), and no `imported` path exists. Drive: the approve-only flag opens `devices/approve` and no other `requireStepUp` route; after 60 s or one `approve`, `approve` returns the step-up error (fails with the expiry reverted). A non-`vault-browser` platform with the flag set returns the step-up error (fails with the platform check reverted).
