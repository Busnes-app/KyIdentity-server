# Keyring Wave 3: Android Apps on the Suite Keyring

**Status:** Draft for council, 2026-12-10. Spec only; no app code changes until council and owner sign-off.
**Request (owner, 10 Dec):** "Please have Neon update the mobile apps to the new Keyring standard."
**Builds on:** [App Keyring Integration Design (`2026-12-07-app-keyring-integration-design.md`)](2026-12-07-app-keyring-integration-design.md) ("the Wave 1–2 keyring spec") and [Suite keyring wire formats (`docs/KEYRING.md`)](../../KEYRING.md). The wire contract, X-Wing HPKE handoff (`#kh=`), `keyring/1` envelope format, lifecycle rules, and owner decisions (7–9 Dec) carry forward unchanged unless this spec explicitly defines a native equivalent.

**Audited baselines (`origin/<default>`, verified 2026-12-10):**
- `KyIdentity-server@e0f94f99` (includes Wave 1 `#417` `a8e75cfd`)
- `ky-primitives@8a0bebe` (`keyringhandoff`, `xwing`)
- `ky-ui@92ef5c0` (`src/keyring.js`)
- `KyDrive-server@59bdb64` (`#282`), `kynotes-server@55e88c24` (`#254`), `KyMessages-Native@942004c` (`#108`)
- `KyPost-Server@0a6e9865` (`origin/main`) and PR `#870` branch `origin/feat/keyring-w2-kypost@38c04d97` (in review; Mail Android implementation waits for `#870` to land)
- `KyDrive-for-Android@1c60a47`, `KyNotes-for-Android@41d32e0`, `KyMessages-for-Android@14c6a31`, `kypost-android@0a8d43fe`, `kyauth-android@8b32e39`
- `ky-cells@d66faff`

Anything that could not be verified directly in these checkouts is marked **unverified**.

---

## Scope & Out of Scope

- **In scope (Wave 3 Android — Krotri `play` flavour only):**
  - **Drive:** `KyDrive-for-Android` (`org.kysecurity.drive`) + `KyDrive-server`
  - **Notes:** `KyNotes-for-Android` (`org.kysecurity.notes`) + `kynotes-server`
  - **Chat:** `KyMessages-for-Android` (`org.kysecurity.messages`) + `KyMessages-Native`
  - **Mail:** `kypost-android` (`org.kysecurity.mail`) + `KyPost-Server` (post-`#870`)
- **KyAuth (`kyauth-android`, `org.kysecurity.authenticator`): no code changes needed in Wave 3.**
  - KyAuth holds no data keys. Today "Sign in with Krotri Auth" (`AccountManager`, `KyIdentityAuthenticator.kt:61-90`, `TokenClient.kt:34-38`) exchanges a device-signed `jwt-bearer` assertion at KyIdentity `/oauth/token` (`internal/api/oauth_handlers.go:281-313`) for an ID token — with no interactive browser session, no Suite Root Key (SRK), and no `#kh=` handoff.
  - Carrying `#kh=` through KyAuth would require giving KyAuth custody of the SRK (violating `docs/KEYRING.md:9-10`, "no app ever receives the SRK", and turning KyAuth into a suite-wide key compromise target). Keeping KyAuth optional (owner rule, 4 Dec) and running `#kh=` through Chrome Custom Tabs keeps SRK custody inside `id.krotri.app` and lets all four Krotri apps share one browser device wrapper on the phone.
  - On Mail (`kypost-android`), if a user pairs via "Sign in with Krotri Auth" (`KyIdentitySignOnActivity.kt:35-95`), Mail still runs the one-tap Custom Tabs keyring handoff to obtain `#kh=` (or prefers the single-tap Custom Tabs "Sign in with Krotri Account" path that yields both the native session and `#kh=` in one round trip).
- **Out of scope (post-launch mobile):** Vault Android, Calendar Android, and all iOS/iPhone apps (`KyAuth-iOS`, future iOS Drive/Notes/Chat/Mail/Calendar/Vault).
- **Out of scope (later desktop wave):** Electron desktop wrappers, `KyPost-for-Mac`, `kypost-Linux`, `kydrive-desktop`, and `KyAuth-Linux`.

---

## Owner Decisions Needed

Each item has a recommended default. No Phase 2 implementation starts until council review and owner sign-off.

| # | Decision | Recommended default |
|---|---|---|
| D1 | **Keystore `setUserAuthenticationRequired` on the cached 32-byte app subkey (§4).** Require OS biometric/device-credential auth on every subkey unwrap, or match each app's existing lock model? | **Match each app's lock model + opt-in Settings toggle.** Drive, Notes and Chat default to StrongBox/TEE hardware-backed Keystore without per-use biometric (so background sync and push decryption work while each app's App Lock gates the UI), with an opt-in Settings toggle to enable `setUserAuthenticationRequired(true)`. Mail keeps its existing per-use `BiometricPrompt` / `DEVICE_CREDENTIAL` gate (`EnrollmentVault.kt:160-163`). |
| D2 | **Existing pre-keyring Android installs on Krotri (§7).** Build one-time passphrase/recovery-key adoption UI on Android, or fail closed on legacy non-keyring server keys (matching Wave 2 §4)? | **Fail closed, no legacy adoption UI at launch.** There are no hosted Krotri production users yet and staging is wiped before validation. Never silently overwrite or reset an existing key. |
| D3 | **Drive Android E2EE Vault prerequisite (§1, §6, §10).** `KyDrive-for-Android@1c60a47` has no E2EE Vault client today (plaintext `/api/drive/*` only). | **Ship Chat → Notes → Mail first; build Drive Android's Vault client directly on the keyring** (skipping passphrase/age-recovery UI on Android), split as a scoped Vault prerequisite + keyring wiring. |
| D4 | **Adding `androidx.browser:browser` (Custom Tabs) to the four Android repos (§2).** Required by the Android dependency rule for any new library. | **Approve `androidx.browser:browser` (AndroidX Custom Tabs, UI/IPC glue only, zero network/crypto code); do NOT add `net.openid:appauth`.** |
| D5 | **App Link infrastructure (`assetlinks.json` + KyIdentity redirect URIs, §2.4).** Host `/.well-known/assetlinks.json` via each app server's cell config (Play App Signing SHA-256 on `*.krotri.app`; test cert ONLY on `*.staging.krotri.app`) and append `https://<app>.krotri.app/auth/android/callback` to each confidential client's `redirect_uris_json` in KyIdentity. | **Approve.** |

**Size estimate:** ~4,200–5,800 LOC across 8 PRs for Chat, Notes, Mail (server + Android each) plus vectors/cell config (~7–10 worker-days), **plus** Drive server (~350 LOC, 1 day) and the prerequisite `KyDrive-for-Android` native E2EE Vault client + keyring wiring (~3,000–4,500 LOC, ~5–8 worker-days; see §10).

---

## 1. Today's State on `origin/main` (Android vs Web)

Every Krotri (`play` flavour) Android app currently opens the web server's OIDC login URL in the external system browser via `Intent.ACTION_VIEW` and relies on manual QR/code pairing back into the app. None receives `#kh=`, none uses `androidx.browser` Custom Tabs or AppAuth, and none declares `android:autoVerify="true"` App Links.

| App | Current Auth on Krotri (`play`) | Current E2EE Key Creation, Storage & Recovery | Prompts Shown Today | Key Differences vs Merged Web Client |
|---|---|---|---|---|
| **Drive** (`KyDrive-for-Android@1c60a47`) | `HOSTED_SERVER = "https://drive.krotri.app"` (`app/build.gradle.kts:62`). Tapping sign-in launches `$base/api/sso/kysignon/login` via `ACTION_VIEW` (`MainActivity.kt:486-496`), then pairs via `kydrive://link?srv=…&code=…` → `POST /api/devices/token` (`core/Api.kt:46-50`, `MainActivity.kt:576-613`). Uses a Keystore P-256 signing key (`DeviceSigningKey.kt:35-46`, TEE, non-auth-bound) and StrongBox/TEE AES-GCM `Session.kt:111-128`. | **None.** On `origin/main`, Drive Android calls only legacy plaintext routes `/api/drive/*` (`core/Drive.kt:47-89`). No `/api/vault/*`, no `PUT /api/vault-keys`, no `POST /api/vault-recovery`, no age-PQ crypto. | Optional local App Lock PIN/biometric offer (`MainActivity.kt:617-625`); zero E2EE prompts. | Web (`KyDrive-server@59bdb64`, `web/src/vault/client.ts:71-215`, `web/src/vault/keyring.ts:13-129`) runs full whole-drive E2EE Vault over `cmd/vault-browser`, sealing its `AGE-SECRET-KEY-PQ-1…` recovery identity (`purpose="recovery"`) and local secret (`purpose="local"`) under the `#kh=` KEK. Android lacks the Vault client entirely. |
| **Notes** (`KyNotes-for-Android@41d32e0`) | `DEFAULT_HOSTED = true` (`app/build.gradle.kts:57`, `AuthApi.HOSTED_ORIGIN = "https://notes.krotri.app"`, `AuthApi.kt:572`). Opens `/api/v1/auth/oidc/login` via `ACTION_VIEW` (`ui/SignInScreen.kt:206-215`, `MainActivity.kt:171`), then pairs via `kynotes://pair` → `POST /api/v1/devices/register` (`AuthApi.kt:201-230`, `AuthMode.PAIRED_DEVICE`). | Self-hosted password (`AuthMode.SESSION`): derives `userKek` (`LoginDerivation.kt`), unwraps/uploads `wrapAlg: "pbkdf2-aesgcm-v1"` PQ identity via `PUT /api/v1/me/identity` (`AuthApi.kt:323-402`), stores in `IdentityVault` (`storage/IdentityVault.kt:69-92`) under StrongBox/TEE AES-GCM (`storage/KeystoreCipher.kt:54-78`). Hosted `PAIRED_DEVICE` generates a device PQ keypair (`SignInController.kt:202-223`) and sets **`identity = null`** (`SignInController.kt:226`). | Browser handoff + QR/link pairing; no 28-char recovery-code UI. | Web (`kynotes-server@55e88c24`, `web/src/appKeyring.ts:11-151`) unwraps/uploads `wrapAlg: "keyring/1"` on `GET/PUT /api/v1/me/identity` silently. Android `PAIRED_DEVICE` cannot call cookie-only `/api/v1/me/identity` (`identity_routes.go:130`, `session.go:132`), has `identity = null` (blocking `AppShell.kt:206-208`), and only understands password `wrapAlg` (`AuthApi.kt:366`). |
| **Chat** (`KyMessages-for-Android@14c6a31`) | `DEFAULT_HOSTED = true` (`app/build.gradle.kts:55`, `ui/SignInScreen.kt:57-61,87`). Opens `/api/sso/kyidentity/login?web=1` via `ACTION_VIEW` (`core/AuthApi.kt:68-71`), then pairs via `POST /api/devices/pair/verify` (`AuthApi.kt:155-160`, `SignInController.kt:258-273`), receiving a Bearer session token (`AuthApi.kt:549`). | `CryptoEngine.setupIdentity` (`CryptoEngine.kt:301-390`) generates ML-DSA-65+Ed25519 master + X-Wing backup seeds (BC 1.87 `XWing.kt:16-101`, `HybridSig.kt`; Rust `vodozemac` in `native/kymessages-crypto/`), generates a random 32-byte recovery key formatted as 56-char Crockford base32 (`E2eeId.kt:297-315`), wraps both via `E2eeId.wrapRecovery` (`E2eeId.kt:418-426`), uploads `PUT /api/v1/keys/master`. Stores locally in `AndroidCryptoStorage` via StrongBox/TEE `KeystoreCipher.kt:17-86`. | Settings card (`EncryptionSettingsCard.kt:59-380`) + `KyMessagesApp.pendingRecoveryKey` (`KyMessagesApp.kt:85-108`) prompt to set up encryption, copy/acknowledge the 56-char recovery key, or paste it / scan QR to restore. | Web (`KyMessages-Native@942004c`, `web/src/chat/keyring.ts:16,192-201`, `web/src/crypto/identity.ts:922-998`) derives distinct `master` and `backup` 32-byte secrets from `#kh=` (`app="messages"`), suppresses the setup modal and 56-char recovery key completely, and sets up or restores silently. Android still shows the 56-char recovery UI and cannot unwrap web's keyring-wrapped seeds. |
| **Mail** (`kypost-android@0a8d43fe`) | `HOSTED_SERVER = "https://mail.krotri.app"` (`app/build.gradle.kts:70`). `PushPairingActivity` (`push/PushPairingActivity.kt:72,238`) offers browser `/api/auth/oidc/login`, optional KyAuth `AccountManager` (`KyIdentitySignOnActivity.kt:35-95` → `POST /api/auth/native/signon`), or QR `kypost://native-pair`. Auth uses `X-Device-Id`/`X-Device-Secret` (`withMailAuth`, `server_auth_session.go:1219`). | Android **never generates** a PGP key today. It receives a key from web Settings via 14-char SAS Device Enrollment (`DeviceEnrollmentActivity.kt:37-125`, `XWingEnvelope.kt:14-37`) and seals the `kypost-pgp-keyring-v1/v2` plaintext (`PgpKeyring.kt:16-17`) into `EnrollmentVault` (`EnrollmentVault.kt:67-105`, Keystore AES-256-GCM with `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`, `EnrollmentVault.kt:160-163`). | `EncryptionSetupGate.kt:9-34` blocks on `403 encryption_setup_required` telling the user to set up on web; otherwise 14-char SAS enrollment screen (`brand-strings.xml:65`). | Web (`KyPost-Server` `#870` `38c04d97`, `frontend/src/lib/hostedKeyring.ts:31-256`) unwraps `"keyring/1:"` `wrappedPrivateKey` from `GET /api/pgp/bootstrap` and auto-generates v4+v6 (ML-KEM-768+X25519) via the ordered pair `POST /api/pgp/identity/client` + `POST /api/pgp/identity/pqc` under the 60 s allowance. Android's `PgpBootstrapDto` (`PgpBootstrapClient.kt:30-39`) currently ignores `wrappedPrivateKey`/`publicKeyV6`/`pgpRevision`, has no v4+v6 keygen, and `withAuth` routes reject device headers (`server.go:679,1009-1010`). |

---

## 2. How a Native App Receives `#kh=`

### 2.1 Why App-Server-Mediated OIDC + Verified Android App Links Is Mandatory

Two hard invariants in `KyIdentity-server@e0f94f99` dictate the native OIDC flow:

1. **Same `client_id`, confidential client:** `keyring_app_keys` is keyed by `(org_id, user_id, client_id)` (`internal/store/keyring.go:301`), and `CreateOAuthClient` forbids making suite clients public (`requireConfidential`, `internal/api/admin_handlers.go:609-615`). A separate public `*-android` client ID would receive a *different* app subkey and break web↔Android interoperability. Embedding `client_secret` in an Android APK is forbidden. Therefore the app server MUST perform the `code` → token exchange using its confidential `client_secret`, while the Android client holds the PKCE `code_verifier` and ephemeral X-Wing seed.
2. **Verified Android App Links ONLY — never a custom URL scheme:** Any installed Android app can register an `<intent-filter>` for `kydrive://`, `kynotes://`, `kymessages://`, or `kypost://` and intercept `#kh=` (or trick the user via a chooser). Only an `https://` **Android App Link** (`android:autoVerify="true"` verified by `DomainVerificationManager` against `https://<app>.krotri.app/.well-known/assetlinks.json`) binds the callback URI to the exact signed `org.kysecurity.<product>` package.

### 2.2 Chrome Custom Tabs (Not AppAuth) and Fragment Preservation

**Choice:** Use **`androidx.browser:browser` (Chrome Custom Tabs)** directly with a small (~120 LOC) Kotlin flow helper — **not** `net.openid:appauth`.

- **Fragment preservation:** AppAuth's `AuthorizationResponse.fromUri` drops non-standard fragment parameters (`#kh=`, `kh_pk`, `kh_kv`, `kh_rv`), and its `AuthorizationManagementActivity` forwards the full `Intent.data` URI across an extra Activity/IPC hop. Launching Custom Tabs directly and receiving the App Link in a dedicated `KeyringCallbackActivity` preserves the full HTTPS URI including `uri.encodedFragment` in one hop.
- **Shared browser trust on the phone:** Chrome Custom Tabs shares Chrome's cookies, WebAuthn passkeys, and `id.krotri.app` IndexedDB device wrapper. Unlocking `id.krotri.app` once on the phone (e.g. during Step 4 onboarding or the first Krotri app sign-in with *Trust this browser* checked) makes the other three Krotri Android apps receive `#kh=` silently with zero `KYR1`/`KYT2` prompt.
- **Dependency discipline:** `androidx.browser:browser` is official AndroidX UI/IPC glue with no network or crypto stack; no Ky Android app ships AppAuth today (`gradle/libs.versions.toml` across all 4 repos).
- **Fallback browser when no Custom Tabs provider is installed:** Fall back to `Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)` only if `CustomTabsClient.getPackageName` returns null; App Links still route back to `KeyringCallbackActivity`.

**Unverified Chrome Custom Tabs edge case (must be tested on device in Phase 2 first PR):** KyIdentity's `/keyring-handoff` redirects via JS `window.location.replace(outcome.target)` (`web/src/components/KeyringHandoff.tsx:145`) after `fetch(complete)`. On silent auto-unlock (no fresh user tap), Chromium's external-intent heuristic on some versions can hold a non-gesture cross-origin navigation inside the Custom Tab instead of dispatching the verified App Link intent automatically. **Behavior on Moto G Play (API 34) and API 36 emulator is unverified** until the first build PR runs on device. Handling:

1. **Fail-closed fallback page on `<app>.krotri.app`:** Each app server mounts a static `GET /auth/android/callback` handler (hosted mode only, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, strict CSP `default-src 'none'; script-src 'sha256-…'`). It never reads `code` server-side, never mints a session, and never builds an `intent://` URI (avoiding Intent-URI parameter injection and broken `#Intent;` fragment syntax). Because `#kh=` is in the URL fragment, it is never sent over HTTP. If this page ever renders in a browser (App Link unverified or disabled), its minimal CSP-hashed script immediately clears the fragment via `history.replaceState(null, '', location.pathname)` and shows instructions to enable supported links in Android App Info and retry from the app.
2. **Contingency if device testing shows Chrome holds non-gesture `window.location.replace`:** Add a one-tap cross-origin **"Continue to \<App\>"** confirmation button on KyIdentity's `/keyring-handoff` page for native App Link `redirect_uri` values so the cross-origin navigation to `https://<app>.krotri.app/auth/android/callback?code=…&state=…#kh=…` executes inside a fresh user gesture.

### 2.3 Exact Flow, Fragment Reading, and Memory Stripping

1. **Pre-flight App Link check (API 31+):** Before generating keys or calling the server, the app queries `DomainVerificationManager.getDomainVerificationUserState(packageName)` (`hostToStateMap["<app>.krotri.app"]`). If the state is neither `DOMAIN_STATE_VERIFIED` nor `DOMAIN_STATE_SELECTED`, the app **refuses to start the `#kh=` flow** and shows an explicit prompt with a button to `Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS` so the user can verify/enable links.
2. **Generate ephemeral credentials in memory:**
   - `seed = SecureRandom(32 bytes)` → X-Wing public key `keyring_pk` (1216 raw bytes → 1622-char canonical unpadded base64url).
   - `code_verifier = base64url(SecureRandom(32 bytes))` → `code_challenge = base64url(SHA-256(ASCII(code_verifier)))`.
   - Keep `seed` and `code_verifier` strictly in memory while the start POST is in flight; if the start POST fails, zero `seed` immediately and write nothing to disk.
3. **POST start (never GET):** Android calls `POST <native-start-route>` with `{keyring_pk, code_challenge, code_challenge_method: "S256"}`. The server validates `keyring_pk` with `ky-primitives/keyringhandoff.ValidatePublicKey` (X-Wing only), generates random `state` (256-bit) and `nonce` (256-bit), stores `{state, nonce, code_challenge, keyring_pk, redirect_uri, expires_at = now + 10 min}` in a single-use server table, and returns `{authorize_url, state}`.
4. **Validate authorize URL and arm transient handoff state:** Android parses `authorize_url` with OkHttp `HttpUrl` and aborts (`invalid_authorize_url`, zeroing `seed`) unless:
   - scheme is `https`, exact origin equals the compiled-in KyIdentity issuer (`https://id.krotri.app`, or staging issuer in staging builds);
   - `keyring_pk` appears once and equals the device's own `keyring_pk`;
   - `code_challenge` appears once and equals the device's own `code_challenge`, with `code_challenge_method == "S256"`;
   - `redirect_uri` appears once and equals exact `https://<app>.krotri.app/auth/android/callback`;
   - `state` appears once and equals the returned `state`; `prompt` is not `none`.
   - Only after validation passes, persist `{state, keyring_pk, seed, code_verifier, expiresAt = now + 600_000}` in the application-scoped `KeyringHandoffCoordinator` (and Keystore-wrapped transient file in `noBackupFilesDir`, AAD-bound to `state` and `keyring_pk`, §3.2) and launch Chrome Custom Tabs.
5. **Receive & immediately strip `#kh=` in `KeyringCallbackActivity`:**
   - Declared **only in `app/src/play/AndroidManifest.xml`** (never `main`, `github`, or `fdroid` manifests) with `android:exported="true"`, `android:launchMode="singleTask"`, `android:excludeFromRecents="true"`, `android:noHistory="true"`, and `<intent-filter android:autoVerify="true">` matching exact `scheme="https"`, `host="<app>.krotri.app"`, `path="/auth/android/callback"`. Added explicitly to `allowedExportedComponents` in `app/build.gradle.kts`.
   - In `onCreate` and `onNewIntent`:
     1. Read `val data = intent?.data`. **Immediately** call `intent?.data = null` and `setIntent(Intent())` before any parsing or branching so Android's `ActivityRecord`, saved instance state, and crash diagnostics do not keep `#kh=`.
     2. Validate `data.scheme == "https"`, `data.host == expectedHost`, `data.path == "/auth/android/callback"`. Extract single-valued query params `code`, `state` (or `error`) and raw `data.encodedFragment`.
     3. Parse `encodedFragment` strictly (identical to `ky-ui/src/keyring.js:108-115`): exact single occurrences of `kh`, `kh_pk`, `kh_kv`, `kh_rv` (or empty fragment for *Continue without encryption key* / non-member). Decode `kh` immediately to `ByteArray` (strict canonical unpadded base64url, exact 1169 bytes, `packet[0] == 0x01`) and verify `kh_pk == "xwing:1"`.
     4. Hand the parsed in-memory struct directly to the application-scoped `KeyringHandoffCoordinator` (never via `Intent` extras, `Bundle`, `SavedStateHandle`, logs, or disk), then `finish()` and bring `MainActivity` to front with a clean `Intent` carrying zero secrets.
6. **Exchange, claim binding, and open `#kh=`:**
   - Android verifies `state` matches the active in-flight handoff, then POSTs `{code, state, code_verifier}` (**never `#kh=`**) to `POST <native-exchange-route>`.
   - Server atomically deletes the pending flow row, checks `S256(code_verifier) == flow.code_challenge`, exchanges `code` + `code_verifier` + `client_secret` + `flow.redirect_uri` at KyIdentity `/oauth/token`, verifies ID token (`iss`, `aud`, `sub`, `nonce`, `org_id == keyring_handoff.org_id`), mints the native credential, and records the 60 s single-use `Binding` + `delivered` flag (§5).
   - Android calls `POST <keyring-binding-route>` with the new native credential (`Cache-Control: no-store`), verifies `binding.{issuer, client_id, redirect_uri, keyring_pk}` against its own expected constants, rebuilds `H = JSON(["ky-keyring/1","handoff-xwing/2",issuer,org_id,user_id,keyring_version,client_id,key_version,code,redirect_uri,recipient_key,nonce])` and `info = "kyidentity/keyring-handoff/2\0" || H`, runs `xwingOpen(seed, info, H, packet)`, caches the 32-byte subkey wrapped under Android Keystore (§4), and wipes `seed` and `subkey` byte arrays in `finally`.

### 2.4 KyIdentity and Cell Config Changes

| Component | Change Required | Details |
|---|---|---|
| **`KyIdentity-server` code** | **None.** | `ValidateRedirectURI` (`internal/oauth/oauth.go:165-196`) already performs exact byte-for-byte matching over the JSON array `oauth_clients.redirect_uris_json`. `KeyringHandoff.tsx:145` already redirects to the exact registered `redirect_uri` with `#kh=`. |
| **KyIdentity OAuth client registration (cell config / DB)** | **Add 1 redirect URI per hosted client.** | Append to `redirect_uris_json` for `kydrive`, `kynotes`, `kymessages`, `kypost`: `https://{drive,notes,chat,mail}.krotri.app/auth/android/callback` (and `*.staging.krotri.app` equivalents in staging). Exact cell provisioning/cluster manifest location outside `ky-cells` is **unverified**. |
| **`/.well-known/assetlinks.json` hosting** | **Serve HTTP 200 JSON on each app origin (no redirects).** | Each app server serves `GET /.well-known/assetlinks.json` from an explicit env/file config (e.g. `KY_ANDROID_ASSETLINKS_JSON`, 404 when unset so self-hosted is unaffected) with `Content-Type: application/json` and `Cache-Control: public, max-age=3600`, listing `delegate_permission/common.handle_all_urls` for `org.kysecurity.{drive,notes,messages,mail}` and the Play App Signing SHA-256 fingerprint. **Never** place debug/test signing cert fingerprints in production `*.krotri.app`; use them only on `*.staging.krotri.app`. |
| **Ingress / proxy request-line limit** | **Verify ≥ 8 KiB.** | Same ~2.4 KB authorize URL budget as Wave 2 (`oauth_handlers.go:72`). |

---

## 3. The X-Wing Key Pair on the Device

### 3.1 Implementation Choice: Vetted Kotlin over BouncyCastle 1.87 (Not gomobile)

**Decision:** Use **BouncyCastle 1.87 (`org.bouncycastle:bcprov-jdk18on:1.87`)** HPKE Base X-Wing (`HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)`) in Kotlin — **not** `gomobile`.

**Justification (verified from `origin/main`):**
- All four Android repos **already ship BouncyCastle 1.87** in `gradle/libs.versions.toml` and `gradle/verification-metadata.xml` (`KyDrive-for-Android`, `KyNotes-for-Android`, `KyMessages-for-Android`, `kypost-android`, where `bcpg-jdk18on:1.87` brings `bcprov-jdk18on:1.87`).
- Three of the four repos **already wrap BC 1.87 X-Wing HPKE Base** matching `ky-primitives/xwing` (`0x01 || enc[1120] || ct`):
  - `KyMessages-for-Android`: `core/crypto/XWing.kt:16-101`
  - `KyNotes-for-Android`: `core/PqCrypto.kt:38-100`
  - `kypost-android`: `pgp/XWingEnvelope.kt:14-37`
- Choosing `gomobile` would introduce a Go + NDK cross-compilation toolchain and ~10–15 MB of multi-ABI `.so` binaries into four APKs solely to duplicate a primitive already vetted and present on the JVM classpath.
- **No invented crypto — mandatory test vectors:** Every app's Kotlin `KeyringCrypto` module must pass:
  1. All vectors in `ky-primitives/xwing/testdata/vectors.json` (`xwing/xwing.go:1-168`);
  2. A new frozen cross-language `keyringhandoff` + `keyring/1` JSON vector file (added to `ky-primitives/keyringhandoff/testdata/` and copied into each Android repo's `app/src/test/resources/`), pinning exact `H`, `info`, 1169-byte X-Wing packet open, HKDF wrap-key derivation, `keyring/1` seal/open, and Chat `deriveSecret` outputs across Go, JS (`ky-ui/src/keyring.js`), and Kotlin.

### 3.2 Ephemeral Seed Lifecycle

- Generated per sign-in with `java.security.SecureRandom` (`32` bytes), valid for at most **10 minutes** (`SEED_TTL_MS = 600_000`, matching `authorization_interactions.go:85`).
- Held in memory in the application-scoped `KeyringHandoffCoordinator`, **and** optionally mirrored as a single-use Keystore-wrapped blob (`noBackupFilesDir/keyring-pending-seed.bin`, AES-256-GCM, StrongBox/TEE, AAD `"keyring-pending-seed/v1|" || state || "|" || keyring_pk`, storing `{seed, code_verifier, state, keyring_pk, expiresAt}`) so low-RAM Android process death while Custom Tabs is foregrounded (e.g. during MFA + `KYR1` entry on Moto G Play 2024) does not abort sign-in.
- Strictly single-use: deleted unconditionally in `finally` on callback completion, any handoff error (`binding_expired`, `decrypt_failed`, `downgrade_refused`, `continued_without_key`), cancellation, TTL expiry, sign-out, or app cold start if older than 10 minutes.
- Zero `seed.fill(0)` and `subkey.fill(0)` in `finally`. (Honesty limit, matching `XWingEnvelope.kt:24-25` and `docs/KEYRING.md:97-98`: JVM GC and BouncyCastle's expanded `XWingPrivateKeyParameters` objects cannot promise zeroing of every heap copy.)

---

## 4. Storage of the Cached App Subkey

- **Wrapping key:** Dedicated Android Keystore AES-256-GCM key (`alias = "org.kysecurity.<product>.keyring_subkey.v1"`, 256-bit, `setRandomizedEncryptionRequired(true)`), requesting **StrongBox (`setIsStrongBoxBacked(true)`)** with automatic platform TEE fallback on `StrongBoxUnavailableException` (the exact pattern already used in `KyNotes-for-Android` `KeystoreCipher.kt:54-78`, `KyMessages-for-Android` `KeystoreCipher.kt:54-78`, and `KyDrive-for-Android` `Session.kt:111-128`).
- **Owner option (`setUserAuthenticationRequired`, D1):**
  - Recommended default: Drive, Notes, and Chat leave `setUserAuthenticationRequired(false)` by default so background sync / push decryption works while each app's App Lock gates the UI, and expose an opt-in Settings toggle (*"Require device lock for encryption key"*) that recreates the alias with `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` (re-wrapping the subkey interactively). Mail keeps its existing per-use `BiometricPrompt` / `DEVICE_CREDENTIAL` gate on `EnrollmentVault` (`EnrollmentVault.kt:160-163`) and wraps the cached subkey under the same authentication requirement so unlocking the cached subkey never bypasses Mail's device-lock guarantee.
- **Stored record:** Atomic write (`*.tmp` → `FileDescriptor.sync()` → atomic rename) in `context.noBackupFilesDir/keyring-subkey.bin`: `version[1] (=0x01) || iv[12] || AES-256-GCM(subkey[32]) || tag[16]`.
  - **AEAD AAD:** UTF-8 compact JSON `["ky-android-keyring-cache/1", packageName, issuer, org_id, user_id, client_id, keyring_version, key_version]`. Plain metadata `{issuer, org_id, user_id, client_id, keyring_version, key_version}` sits beside it only to check scope before decrypt; any scope mismatch deletes both the file and Keystore alias immediately (matching `ky-ui/src/keyring.js:190-198`).
  - **Keystore invalidation handling:** If Keystore throws `KeyPermanentlyInvalidatedException` or key-missing (e.g. lock screen removed), fail closed, delete the dead cache file, and show the locked screen with one-tap *Unlock with Krotri Account* — never silently regenerate an account E2EE key (matching `EnrollmentVault.kt:85-105`).
- **Mandatory clearing events (delete file + delete Keystore alias + wipe in-memory subkey/derived keys and app-local E2EE key caches):**
  1. Explicit sign-out / account unlink;
  2. Back-channel logout or revoked session (`401` / `device_revoked` from server);
  3. Account or scope change;
  4. Local security wipe (`Session.wipe()` in Drive, `EnrollmentTeardown.destroy()` in Mail, `IdentityVault.clear()` in Notes, `AndroidCryptoStorage` wipe in Chat).
- **Backup exclusion:** Verified across all four Android repos on `origin/main`: every app sets `android:allowBackup="false"` in `AndroidManifest.xml` and excludes every `<cloud-backup>` and `<device-transfer>` domain (`root`, `database`, `sharedpref`, `file`, `external`, and all `device_*` domains) in `res/xml/data_extraction_rules.xml`. Storing the wrapped subkey and transient seed in `noBackupFilesDir` adds a second defense layer.

---

## 5. Binding and First-Write Allowance Mapped to Native Routes

The Wave 1–2 safety contract holds verbatim on Android:
- Single-use **60-second `Binding`** (`ky-primitives/keyringhandoff.BindingTTL`), atomically deleted on first claim (`404` on replay or expiry), `Cache-Control: no-store`, rate-limited 10/min per credential.
- **`delivered`-only first-write allowance** (60 s, single-use, insert-only, never covering replace/rotate/delete; Messages excepted because `e2eeFresh` gates on session age, matching Wave 2 §1.3).
- Native sessions use **Bearer or device-signed headers**, not browser cookies (no browser CSRF surface, while existing cookie routes keep full CSRF/same-origin checks untouched).
- **Back-channel logout propagation:** Every server's back-channel logout handler must revoke native sessions/devices linked to the revoked KyIdentity `sid`/`sub` (so owner decision 9 Dec, §5.4 option A — revoking a trusted browser signs out every other session — reaches Android immediately).

| App Server | Native Start & Exchange Routes (Hosted Multi-Tenant Only) | Native Auth Credential | Binding Claim Route | First-Write Route & Guard Mapping | Back-Channel Logout Status |
|---|---|---|---|---|---|
| **`kynotes-server`** (`55e88c24`) | `POST /api/v1/auth/native/oidc/start`<br>`POST /api/v1/auth/native/oidc/exchange` | Native `sessions` row (`is_native=1`, `sso_issuer`, `sso_subject`, `sso_sid`), sent as `Authorization: Bearer <sessionToken>`. `ResolveSession` (`internal/auth/session.go:131-147`) accepts Bearer only for `is_native=1`; CSRF applies to cookie sessions only. | Reuses existing `POST /api/v1/auth/sso/keyring-binding` (`keyring_handoff.go:92-128`) over `RequireSession`: deletes `sso_keyring_bindings` atomically; if `delivered == 1` and `COUNT(user_identities) == 0`, inserts 60 s `sso_key_setup`. | Reuses existing `PUT /api/v1/me/identity` (`identity_routes.go:144-216`, `keyringFirstWrite` + `consumeKeyringSetupTx`, `keyring_handoff.go:130-165`): insert-only (`!replace`, `wrapAlg == "keyring/1"`, exact 3411-byte check), consumed inside the SQL write transaction. Replace/reset keeps full step-up. | Already revokes `sessions` and `devices` (`internal/auth/sso_logout.go:70-78`). |
| **`KyMessages-Native`** (`942004c`) | `POST /api/sso/kyidentity/native/start`<br>`POST /api/sso/kyidentity/native/exchange` | Normal `sessions` row sent as `Authorization: Bearer <sessionToken>` — already accepted everywhere by `AuthenticateRequest` (`internal/auth/session.go:137-146`). | Reuses existing `POST /api/auth/sso/keyring-binding` (`internal/api/sso_keyring.go:46-75`) over `AuthenticateRequest` (skipping CSRF for Bearer auth). | Reuses existing `PUT /api/v1/keys/master` (`e2ee_identity_handlers.go:76-82`): gated by `e2eeFresh` (session age ≤ `stepUpWindow`), exempt from `delivered` check (matching Wave 2 §1.3 & §7 item 8). Reset (`expected_version > 0`) stays colleague-visible. | Revokes `sessions` on back-channel logout; verify `sid`/`sub` clears native Bearer sessions. |
| **`KyDrive-server`** (`59bdb64`) | `POST /api/sso/kysignon/native/start`<br>`POST /api/sso/kysignon/native/exchange` | Exchange mints a short-lived native bootstrap `sessions` row (`Authorization: Bearer <bootstrapToken>`, linked to KyIdentity `sid`), which approves the phone's `DeviceSigningKey` (`platform = "vault-android"`) into a signed `drv_…` device token (`internal/api/devices.go:90-140`, `internal/api/vault.go:111-145`). | Reuses `POST /api/auth/sso/keyring-binding` (`sso_keyring.go:100-127`, accepting native bootstrap Bearer): claims binding; if `delivered == true`, opens 60 s single-use `KeyringApproveWindow`. | `requireStepUpOrKeyring` on `POST /api/devices/approve` (`devices.go:28,57-65`, `sso_keyring.go:130-163`): native bootstrap session may approve **only** `platform == drive.VaultAndroidPlatform` (`"vault-android"`, empty redirect like `VaultBrowserPlatform`, returning the approval code for immediate `POST /api/devices/token` exchange); browser sessions stay restricted to `"vault-browser"`. `vault-android` tokens carry no browser `Origin` header (`vault.go:115`) and work natively as signed `vaultDevice` credentials (`drive/devices.go:225,294` stays browser-exclusive for `"vault-browser"`). `StepUpAt` untouched; every other `requireStepUp` route keeps full step-up. Device-signed `PUT /api/vault-keys` (insert-only) and `POST /api/vault-recovery` follow. | Extend back-channel logout (`internal/api/sso_handlers.go:427-450`) to revoke `vault-android` device tokens for the revoked `sid`/`sub` so the phone receives `device_revoked` and wipes its cache. |
| **`KyPost-Server`** (post-`#870`, `38c04d97`) | `POST /api/auth/native/oidc/start`<br>`POST /api/auth/native/oidc/exchange` | Exchange issues both the existing `kypost://native-pair` device credential (`withMailAuth` for IMAP/push/TLS pinning) and a short-lived (5-minute TTL, `NativeSetupOnly: true`) native SSO setup session Bearer token carrying `KeyringBinding`, `KeyringBindingAt`, `KeyringDelivered`, `InitialKey*` (`server_auth_session.go:106-114`), accepted **only** on the three keyring/PGP setup routes below and never on general webmail routes. | `POST /api/auth/sso/keyring-binding` (`keyring_sso.go:42-77`) accepts native setup Bearer alongside `kypost_session` cookie (cookie keeps `withSameOrigin` + CSRF). Claims atomically; if `delivered && HandoffExpected`, sets 60 s `InitialKeyUntil`. | `POST /api/pgp/identity/client` (stage 0) and `POST /api/pgp/identity/pqc` (stage 1) (`server.go:1009-1010`, `keyring_sso.go:80-118`, `pgp_pqc.go:46-95`) accept the native setup Bearer through the exact same two-stage `initialKeyWrite` + `advanceInitialKey` guard (`expectedRevision`, `source != "imported"`, `keyringEnvelopeOK`, stage 1 bound to stage 0's fingerprint + revision). Any later change keeps full `requirePGPStepUp`. | Extend back-channel logout to revoke paired device secrets + native sessions for the revoked `sid`/`sub` (verify exact native device revocation hook in `sso_handlers.go`). |

---

## 6. Per-App Wrap Format (Web Parity) & Cross-Client Interoperability

**Critical scope rule (verified across all four merged Wave 2 apps):** The `org_id` and `user_id` inputs to HKDF `wrapInfo` are **always KyIdentity's `org_id` and `sub`** (`binding.org_id` and `binding.user_id`, identical to `keyringScope` / `keyring_scope` on web: Drive `auth_handlers.go:189`, Notes `auth_routes.go:331`, Messages `App.tsx:117`, Post `server_auth_session.go:931-935`), **never** an app-local database user ID.

Shared `keyring/1` derivation (`ky-ui/src/keyring.js:245-287`, Wave 2 §1.3):
- `info = UTF8("<app>/keyring-wrap/v1\0" || org_id || "\0" || user_id || "\0" || purpose || "\0" || key_version)`
- `wrapKey = HKDF-SHA-256(ikm = subkey[32], salt = 0x00[32], info = info, L = 32)`
- `keyring/1` envelope: `0x01 || key_version[4, BE] || nonce[12] || AES-256-GCM(wrapKey, nonce, aad = info, plaintext) || tag[16]`

| App | `app` | `purpose` | Wire Format & Server Field / Route | Android-Specific Notes |
|---|---|---|---|---|
| **Notes** | `"kynotes"` | `"identity"` | `keyring/1` over 3378-byte PQ private key (`PQPrivateBytes`) = **3411 bytes**, standard base64 in `wrappedPrivateKey` with `wrapAlg: "keyring/1"` on `GET/PUT /api/v1/me/identity` (`kynotes-server` `appKeyring.ts:11,74`, `identity_routes.go:122,182-186`). | First open silently generates PQ identity (`IdentityCrypto.generatePqIdentity()`), wraps as `keyring/1`, uploads via `PUT /api/v1/me/identity` under the 60 s allowance, and caches unwrapped identity in `IdentityVault` (verified against `publicKey`, matching `appKeyring.ts:144-145`). |
| **Chat** | `"messages"` | `"master"`, `"backup"` (**option b**) | `deriveSecret` (HKDF-SHA-256 above, no `keyring/1` framing) yields two distinct 32-byte raw keys (`master`, `backup`), passed directly to `E2eeId.wrapRecovery(key, "master-key", tenantId, localUserId, masterSeed)` and `E2eeId.wrapRecovery(key, "backup-key", tenantId, localUserId, backupSeed)` (`KyMessages-for-Android` `E2eeId.kt:418-426`, matching `KyMessages-Native` `e2eeid.go:413-428` and `web/src/chat/keyring.ts:16,192-201`). Uploaded to `PUT /api/v1/keys/master`; lengths unchanged. | Drop the *"Set up encryption"* / 56-char recovery key modal and `pendingRecoveryKey` display on Krotri builds (`EncryptionSettingsCard.kt`, `KyMessagesApp.kt:85-108`). Note carefully: HKDF `wrapInfo` uses KyIdentity `(binding.org_id, binding.user_id)` while inner `E2eeId.wrapRecovery` uses Chat's `(tenant_id, user.id)`. Keep colleague-visible master-key reset (`expected_version > 0`) as the only escape hatch if `KYR1` and all browsers/devices are lost. |
| **Drive** | `"kydrive"` | `"recovery"`, `"local"` | `purpose="recovery"`: `keyring/1` over UTF-8 of `AGE-SECRET-KEY-PQ-1…`, standard base64 in `POST/GET /api/vault-recovery` field `keyring_envelope` (`KyDrive-server` `web/src/vault/client.ts:140,206-215`, `internal/drive/vault_recovery.go:48-59`).<br>`purpose="local"`: `keyring/1` over UTF-8 of 32-byte base64url random local secret that seals the device's local vault key (`web/src/vault/client.ts:179-203`), stored Keystore-wrapped on Android. | **Prerequisite:** `KyDrive-for-Android@1c60a47` has no Vault client yet. When Android Vault lands, Krotri builds wire `POST /api/devices/approve` (`platform="vault-android"`) → `PUT /api/vault-keys` → `POST /api/vault-recovery` directly on the keyring with zero passphrase or age-recovery UI. |
| **Mail** (post-`#870`) | `"kypost"` | `"mail-keyring"`, `"mail-recovery"` | String `"keyring/1:"` + standard padded base64 (`Base64.getEncoder().encodeToString`) of `keyring/1` envelope (`KyPost-Server` `#870` `hostedKeyring.ts:31-38,104-114`, `keyring_sso.go:27`). Primary `wrapped` uses `purpose="mail-keyring"`; `recoveryEnvelope` uses `purpose="mail-recovery"`. | First open runs the exact `#870` ordered pair after mailbox address exists (`suggestedUserIDs[0]`): (1) `POST /api/pgp/identity/client` (v4 cert + `keyring/1:` `wrapped` over v4 private key); (2) `POST /api/pgp/identity/pqc` (v6 ML-KEM-768+X25519 + ML-DSA-65+Ed25519 cert + new `keyring/1:` `wrapped` and `recoveryEnvelope` over full `kypost-pgp-keyring-v2` JSON plaintext). On reload/existing account, `GET /api/pgp/bootstrap` returns `wrappedPrivateKey` (`pgp_bootstrap.go:78`), unwrapped directly into `EnrollmentVault` with no 14-char SAS ceremony. **Unverified pre-check:** BouncyCastle `bcpg-jdk18on:1.87` v6 RFC 9580/9980 certificate generation parity with `KyPost-Server`'s `gopenpgp/v3` validator (`pgp_pqc.go:57-82`) must be verified by a unit/interop test before Phase 2 Mail coding starts. |

### 6.1 Mandatory Cross-Client Interoperability Tests

Every app's Phase 2 PR must ship **both** layers:

1. **Deterministic frozen vectors (JVM unit tests, offline CI):**
   - Shared `ky-primitives/keyringhandoff/testdata/vectors.json` (generated by Go, verified by JS `ky-ui` Vitest and Kotlin JUnit) pinning: X-Wing handoff packet open, `keyring/1` seal/open, and Chat `deriveSecret` (`master`, `backup`).
   - Per-app frozen vector generated by the merged web app (`KyDrive-server`, `kynotes-server`, `KyMessages-Native`, `KyPost-Server`) opened by Android JUnit, plus an Android-sealed envelope opened by the web/Go test suite.
2. **End-to-end two-client test (staging / local harness):**
   - **Web → Android:** Web creates the account's E2EE key and content (a note / chat message + backup / vault file / v6 encrypted email); fresh Android install signs in with `#kh=` (empty storage) and reads the content with zero app-specific prompts.
   - **Android → Web:** Fresh Android install is the **first** client to open the app, silently creates the account's E2EE key (including Mail's v4→v6 pair) and content; fresh browser signs in with `#kh=` (empty storage) and reads the content with zero app-specific prompts.

---

## 7. Existing Android Installs

Following Wave 2 §4, **no hosted Krotri production users exist yet** and staging is wiped before validation. One hard invariant holds across all four apps: **never silently overwrite, reset, or discard an existing account E2EE key.**

- **Notes:** If `GET /api/v1/me/identity` returns a non-`keyring/1` `wrapAlg` (`none` or `pbkdf2-aesgcm-v1`), show the locked screen (`legacy_key`) with no password/recovery fallback (matching `kynotes-server` `appKeyring.ts:141`). An existing Krotri paired-device install (`AuthMode.PAIRED_DEVICE`, which has `identity = null` on `origin/main`) prompts for one-tap Krotri Account sign-in (`#kh=`) to unlock its `keyring/1` identity cleanly.
- **Chat:** If a server master key was wrapped under a pre-keyring 56-char recovery key, `restoreKeyring` fails AEAD unwrap; show the locked screen rather than silently resetting `PUT /api/v1/keys/master` (which would break colleague safety-number pins). No automatic adoption exists because Chat has no in-place re-wrap without bumping `master.version`.
- **Drive:** `KyDrive-for-Android@1c60a47` has no pre-keyring vault key on disk, so no `adoptPassphrase` migration is needed on Android at launch. (If a pre-keyring local vault key ever existed on a future build, it would follow `web/src/vault/client.ts:191-196` `adoptPassphrase`: verify the passphrase once, seal it into `purpose="local"` without modifying the server recovery chain.)
- **Mail:** If `GET /api/pgp/bootstrap` returns a `wrappedPrivateKey` without the `"keyring/1:"` prefix, show the locked screen (matching `#870` `hostedKeyring.ts:206-207`) rather than falling back to passphrase or overwriting the key. If the server already holds `"keyring/1:"` and the phone holds an older SAS-enrolled copy in `EnrollmentVault`, the `#kh=` subkey opens the server copy and updates `EnrollmentVault` seamlessly without repeating the SAS ceremony.

---

## 8. Self-Hosted (`Ky` Flavour) Stays As It Is

- **Build-time flavour gate only** (`n1203-android-common.md` rule 1): Krotri (`play` flavour, `BuildConfig.HOSTED_SERVER.isNotEmpty()` / `BuildConfig.DEFAULT_HOSTED == true`) enables the suite keyring handoff; Ky (`github` and `fdroid` flavours) compiles out hosted defaults and **never** enables `#kh=` based on a runtime server flag.
- **Manifest separation:** `<intent-filter android:autoVerify="true">` for `https://<app>.krotri.app/auth/android/callback` lives **only** in `app/src/play/AndroidManifest.xml`, so F-Droid and GitHub APKs never register `krotri.app` App Links and need no `assetlinks.json` entry.
- **Unchanged Ky flows:** Self-hosted server address entry, password/generic-OIDC/QR pairing, Notes' 28-char recovery code, Chat's 56-char recovery key, and Mail's 14-char SAS device enrollment stay untouched on `github`/`fdroid` builds, with existing unit/UI tests green.
- **Server parity:** New native OIDC start/exchange routes and `/.well-known/assetlinks.json` stay off on single-tenant installs (return `404` when not multi-tenant / not configured), keeping all single-tenant golden tests unchanged.

---

## 9. Trust Boundary & Native Risks

### 9.1 Trust Boundary (Plain Words)

- **What app servers and databases cannot do:** At rest and in transit, `drive`, `notes`, `chat`, and `mail.krotri.app` never see the SRK, `KYR1`, the X-Wing seed, `#kh=`, the 32-byte app subkey, or any unwrapped E2EE private key. A database dump or storage breach yields only ciphertext.
- **What `id.krotri.app` can do today (pre-KyVerify):** Because `#kh=` is sealed by JavaScript served from `id.krotri.app` inside Chrome Custom Tabs, a compromised or compelled `id.krotri.app` serving modified JS could steal the SRK during the next unlock or handoff and derive every wired app's subkey (same trade-off as Wave 2 §5.1, mitigated by CSP, SRI, `Integrity-Policy: blocked-destinations=(script)`, and the *"Code not verified"* notice on KyIdentity's `/keyring-handoff` page).
- **What one compromised app server can do:** At most deny E2EE service or, if it redirects to a rogue `keyring_pk`, obtain only *its own* app subkey — never the SRK or another app's subkey.
- **Fixed owner decisions (9 Dec, carried forward unchanged):**
  1. **No keyring reset at launch:** Losing `KYR1` and every trusted browser/device makes Drive, Notes, and Mail data permanently unrecoverable; Chat retains only its colleague-visible master-key reset.
  2. **Revoking a trusted browser signs out every other session (§5.4 option A):** Back-channel logout revokes every Android session/device token, and each Android app wipes its Keystore-wrapped subkey and local E2EE keys on its next `401`/`device_revoked`.

### 9.2 Native-Specific Risks and Mitigations

| Risk | Threat | Mitigation |
|---|---|---|
| **App Link verification failure or hijacking** | Missing/redirecting `assetlinks.json`, wrong Play cert SHA-256, or user disabling "Open supported links" prevents auto-verify; a rogue app could intercept a custom scheme or spoof an unverified link. | Never use custom schemes for `#kh=`. Pre-flight `DomainVerificationManager` check before sending `keyring_pk` (fail closed to Android App Info settings). `autoVerify="true"` only in `play` manifest; production `assetlinks.json` pins Play App Signing cert only (never debug/test keys). |
| **Rooted / unlocked-bootloader device** | Root (`su`/Magisk/Frida) can dump live process memory while unlocked, read Chrome's `/data/data/com.android.chrome` IndexedDB (potentially accessing `id.krotri.app`'s device wrapper), or hook Intent delivery. | Keystore/StrongBox protects secrets at rest against offline flash extraction, not against active root on an unlocked device. Document this boundary plainly; optional `setUserAuthenticationRequired` (D1) raises the bar for an unattended locked phone. |
| **Android Keystore quirks & key invalidation** | StrongBox absent on some phones or slow under repeated calls; lock-screen removal or biometric change throws `KeyPermanentlyInvalidatedException`. | Request StrongBox with TEE fallback; unwrap the 32-byte subkey once into short-lived memory and derive HKDF wrap keys in software (never call StrongBox per file/message). On invalidation, fail closed, delete dead cache, prompt one-tap re-handoff — never regenerate an account E2EE key. |
| **Intent, Recents, clipboard, log & backup leakage** | Raw `#kh=` left in `Activity.intent`, task snapshot, Logcat, or Android Auto Backup / device-to-device transfer. | `KeyringCallbackActivity` sets `excludeFromRecents="true"`, `noHistory="true"`, `FLAG_SECURE`, and wipes `intent.data = null` + `setIntent(Intent())` immediately. Never pass `#kh=` or bindings in `Intent` extras, `Bundle`, or logs. Store wrapped subkey and transient seed in `noBackupFilesDir` with `allowBackup="false"` and full `data_extraction_rules.xml` exclusions. |
| **Untrusted default browser in Custom Tabs** | Custom Tabs runs `id.krotri.app` inside the device's default browser; a malicious default browser could read `#kh=` and `id.krotri.app` JS memory. | Prefer a verified Chrome/system Custom Tabs package when available; warn if no Custom Tabs provider exists. Same trust assumption as web sign-in on that phone. |

---

## 10. Work Items, Build Order, Tests, and Revert Proofs

### 10.1 Recommended Build Order & Size Estimate

Build **one app at a time** (server PR first, then Android PR, tested on the real Moto G Play API 34 + CI API 36 emulator), ordered lowest-risk first to prove Custom Tabs + App Links + Keystore end-to-end before larger apps:

| Order | Repo | Scope | Estimate |
|---|---|---|---|
| **0a** | `ky-primitives` | Add frozen cross-language `keyringhandoff` + `keyring/1` + Chat `deriveSecret` JSON vectors (`keyringhandoff/testdata/vectors.json`) and Go test pinning them. | ~150 LOC, 0.5 day |
| **0b** | Cell / KyIdentity config | Append staging & prod Android App Link redirect URIs to `kydrive`, `kynotes`, `kymessages`, `kypost` in KyIdentity; supply Play App Signing & staging test SHA-256 certs for `assetlinks.json`. (`KyIdentity-server` code: **0 LOC**.) | Config only, 0.5 day |
| **1a** | `KyMessages-Native` | `POST /api/sso/kyidentity/native/{start,exchange}` (10-min `sso_native_flows` table, PKCE `S256` verify), static `GET /auth/android/callback` fallback, `GET /.well-known/assetlinks.json`, Bearer-safe `POST /api/auth/sso/keyring-binding`, verify back-channel logout clears native Bearer sessions. | ~450 LOC, 1 day |
| **1b** | `KyMessages-for-Android` | Add `androidx.browser:browser`, `KeyringCallbackActivity` (`play` manifest only), `DomainVerificationManager` check, `KeyringHandoffCoordinator`, Keystore subkey cache, option (b) HKDF `master`/`backup` secrets over existing `XWing.kt` + `E2eeId.kt`, drop 56-char setup/recovery prompts on Krotri, cross-client vector + E2E tests. | ~1,100 LOC, 2 days |
| **2a** | `kynotes-server` | `POST /api/v1/auth/native/oidc/{start,exchange}`, native `sessions` Bearer auth (`is_native=1`), static `/auth/android/callback`, `/.well-known/assetlinks.json`, tests + revert proofs for `delivered` allowance on native `PUT /api/v1/me/identity`. | ~500 LOC, 1 day |
| **2b** | `KyNotes-for-Android` | Reuse Custom Tabs + App Link + Keystore pattern over existing `PqCrypto.kt`, `keyring/1` seal/open (`app="kynotes"`, `purpose="identity"`, 3411 B), silent first-open identity upload + unlock into `IdentityVault`, replace paired-device `identity = null` gap on Krotri. | ~1,100 LOC, 2 days |
| **3a** | `KyPost-Server` *(after `#870` lands)* | `POST /api/auth/native/oidc/{start,exchange}`, native setup Bearer support on `keyring-binding`, `pgp/identity/client`, `pgp/identity/pqc` (exact two-stage `initialKeyWrite`), back-channel logout revokes paired device secrets, static `/auth/android/callback`, `/.well-known/assetlinks.json`. | ~550 LOC, 1–1.5 days |
| **3b** | `kypost-android` *(after `#870` + BC v6 keygen parity check)* | Custom Tabs + App Link + Keystore subkey cache (honouring `EnrollmentVault` auth gate), `PgpBootstrapDto` `wrappedPrivateKey`/`publicKeyV6`/`pgpRevision`, `"keyring/1:"` unwrap, v4+v6 keygen & ordered pair, suppress SAS enrollment & setup gate on Krotri when unlocked. | ~1,400 LOC, 2.5 days |
| **4a** | `KyDrive-server` | `POST /api/sso/kysignon/native/{start,exchange}`, add `drive.VaultAndroidPlatform` (`"vault-android"`) to `KeyringApproveWindow` for native bootstrap sessions, extend back-channel logout to revoke `vault-android` device tokens, static `/auth/android/callback`, `/.well-known/assetlinks.json`. | ~350 LOC, 1 day |
| **4b** | `KyDrive-for-Android` *(depends on Drive Android E2EE Vault client)* | **Prerequisite:** Native E2EE Vault client (age-PQ, `hybridsig`, `/api/vault/*` sync, witness checks — currently absent on `origin/main`) **plus** Custom Tabs `#kh=` handoff, Keystore subkey cache, `purpose="recovery"` (`POST/GET /api/vault-recovery`) and `purpose="local"` envelopes. | Vault client: ~3,000–4,000 LOC (5–7 days) + Keyring wiring: ~900 LOC (1.5 days) |

### 10.2 Required Tests and Revert Proofs (Per Repo)

Every guard below must have an automated test whose **revert proof** (reverting the single guard check makes the test fail red; restoring it passes green) is recorded in the PR's change brief:

| # | Property / Guard | Applies To | Test | Revert Proof (Removing Guard Fails Test) |
|---|---|---|---|---|
| 1 | **Silent first open & reload** | All 4 Android apps | Sign in via Custom Tabs `#kh=` on a trusted phone: workspace unlocks with zero passphrase, recovery-key, or SAS prompts; cold restart opens from Keystore-wrapped cache with zero KyIdentity calls. | N/A (functional golden) |
| 2 | **App Link pre-flight guard** | All 4 Android apps | Mock `DomainVerificationManager` returning `DOMAIN_STATE_NONE`: start aborts before generating `keyring_pk` or launching Custom Tabs and shows the App Info prompt. | Reverting the `DomainVerificationManager` state check lets Custom Tabs launch with `keyring_pk` and fails the test. |
| 3 | **Custom-scheme `#kh=` refusal** | All 4 Android apps | Deliver `kynotes://` / `kydrive://` / `kymessages://` / `kypost://` URI carrying `#kh=`: rejected, seed untouched/wiped, never unlocks; manifest test verifies no custom scheme routes to `KeyringCallbackActivity`. | Allowing non-`https` scheme in `KeyringCallbackActivity` fails the test. |
| 4 | **Authorize URL validation** | All 4 Android apps | Server returns wrong issuer origin, swapped `keyring_pk`, swapped `code_challenge`, wrong `redirect_uri`, or `prompt=none`: client aborts and wipes seed before launching Custom Tabs. | Removing any of the 5 URL assertions in `assertNativeAuthorizeUrl` fails the test. |
| 5 | **Downgrade & tampered coordinate refusal** | All 4 Android apps | Non-`xwing:1` `kh_pk`, packet version `!= 0x01`, wrong packet length, altered `org_id`/`user_id`/`client_id`/`redirect_uri`/`nonce`/`code`: fails with `downgrade_refused` or `decrypt_failed`, wipes seed, never overwrites cache. | Skipping `kh_pk == "xwing:1"` or packet version byte check fails the test. |
| 6 | **No `#kh=` or subkey leakage** | All 4 Android apps | Inspect `Activity.intent` immediately after `onCreate`/`onNewIntent` (`intent.data == null`), network spy on all app-server requests (zero raw subkey or `#kh=` in URL/headers/body), Logcat/file spy (zero plaintext key bytes on disk or logs). | Removing `intent.data = null` or logging raw fragment fails the test. |
| 7 | **Single-use 60 s binding & replay refusal** | All 4 servers | Second claim of `POST .../keyring-binding` or claim after `> 60 s` returns `404`; PKCE `code_verifier` mismatch or replayed `state` on `/native/oidc/exchange` returns `400`/`404`. | Removing atomic delete or `BindingTTL` check fails the test. |
| 8 | **No first write without proven `delivered`** | Notes, Drive, Mail servers (Chat exempt) | Native exchange with `delivered = false` (*Continue without encryption key* or non-fresh session with no device wrapper) claims binding, calls first write, asserts step-up `403`. | Reverting the `delivered` check in `ClaimKeyringBinding` / allowance grant lets the write succeed and fails the test. |
| 9 | **Per-app server allowance scope** | Drive, Notes, Mail servers | **Drive:** `KeyringApproveWindow` on native session accepts `platform="vault-android"` once within 60 s and refuses `"vault-browser"`, desktop, a second approve, `> 60 s`, or any other `requireStepUp` route. **Notes:** `replace=true` or non-`keyring/1` or wrong byte length (`!= 3411`) refused. **Mail:** stage 0 refuses existing key or `source="imported"`; stage 1 refuses wrong fingerprint/revision or second v6 write. | Reverting the platform check, `replace` check, stage fingerprint/revision pin, or 60 s expiry fails the corresponding test. |
| 10 | **Cross-client interop (Web ↔ Android)** | All 4 apps + `ky-primitives` | Frozen vector suite (`vectors.json`) passes in Go, JS, and Kotlin; Web-created key/content opens on Android and Android-created key/content opens on Web with zero prompts. | Flipping any `wrapInfo` field (e.g. using local user ID instead of `sso_subject`) fails the cross-client vector test. |
| 11 | **Sign-out, back-channel logout & Keystore wipe** | All 4 servers + Android apps | Sign-out or KyIdentity back-channel logout revokes native session/device; next call gets `401`/`device_revoked`, app deletes sealed subkey file, Keystore alias, and local E2EE key store. | Skipping Keystore alias deletion or server native-token revocation fails the test. |
| 12 | **Backup exclusion & Keystore invalidation** | All 4 Android apps | Manifest + `data_extraction_rules.xml` test verifies `allowBackup="false"`, all domains excluded, and key files live in `noBackupFilesDir`; simulated `KeyPermanentlyInvalidatedException` locks cleanly without regenerating an account key. | Writing the subkey into `filesDir` or catching invalidation by regenerating a new identity fails the test. |
| 13 | **`Ky` flavour parity** | All 4 Android apps + servers | Merged `github`/`fdroid` manifest contains zero `krotri.app` App Links and no `KeyringCallbackActivity`; self-hosted setup/recovery/golden tests remain unchanged and green. | Moving the App Link `<intent-filter>` into `app/src/main/AndroidManifest.xml` fails the flavour manifest test. |
| 14 | **Fail closed** | All 4 Android apps | KyIdentity `502`, `continued_without_key`, revoked app slot, or legacy non-`keyring/1` server key shows locked/retry screen and writes zero plaintext — never falls back to passphrase or creates a duplicate key. | Falling back to a passphrase dialog on `continued_without_key` or `legacy_key` fails the test. |
