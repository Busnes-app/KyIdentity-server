# App Keyring Integration Design (Hosted Krotri — Option A)

**Status:** Ready for council review (revised 2026-12-08).  
**Owner decision (7 Dec 2026):** **Option A — Wire apps to KyIdentity.** Hosted Krotri performs **one** encryption setup during KyIdentity Guided Onboarding Step 4 (Suite Root Key + `KYR1` Emergency Kit). Every hosted web app (Drive, Notes, Chat, Mail, and Calendar P2+) receives its own 32-byte subkey silently through KyIdentity's existing OIDC keyring handoff (`keyring_pk` → `/keyring-handoff` → X-Wing HPKE `#kh=` fragment) with **zero per-app passphrase or recovery-key prompts**. KyVault keeps its independent Master Password for now.

**Audited baselines (`origin/<default>`):** `KyIdentity-server@730cc5ee`, `ky-primitives@f9e50bc`, `ky-ui@dab71e2`, `kyverify@ae219b4`, `KyDrive-server@dee4394`, `KyNotes-server@8cfb436`, `KyMessages-Native@8dd850f`, `KyPost-Server@b8b9263e`, `KyCalendar@2283369f`, `KyVault-web@b01017a`, `KyVault-backend@db5e4d92`. Every `file:line` below was re-read against these heads on 2026-12-08; the repo is `KyDrive-server` on GitHub and `kydrive-server` in `~/git`.

**Launch scope (owner, 8 Dec 2026):** Krotri Verify (KyVerify) ships **after launch**. Nothing in the launch design depends on KyVerify enrollment. Launch keeps CSP, SRI and `Integrity-Policy`, and every web page that handles keys shows the existing *"Code not verified: you're trusting Krotri's server for this page"* notice. Enrolling `id.krotri.app` in KyVerify is a clearly marked follow-on (§5.5, PR 4 in §6).

---

## 1. The Contract Every App Implements

KyIdentity already ships the zero-knowledge Suite Keyring and X-Wing HPKE OIDC handoff (`docs/KEYRING.md:129-196`, `internal/api/oauth_handlers.go:150-158,231-241`, `internal/api/authorization_interactions.go:87-128`, `internal/api/keyring_handoff.go:37-276`, `web/src/keyringCrypto.ts:204-312`, `ky-primitives:docs/superpowers/specs/2026-11-25-pqc-stack-plan.md:307` row 20). Today, zero apps consume it; every app runs server-side confidential OIDC without `keyring_pk`.

### 1.1 Authorize request (`keyring_pk`) through a confidential-client RP

All five apps use server-side confidential OIDC callbacks (the Go server holds `client_secret`, mints `state`, PKCE `verifier`, and `nonce`, exchanges `code`, and sets the session cookie):
- Drive: `internal/api/sso_handlers.go:24-121,123-262`
- Notes: `internal/httpapi/sso_routes.go:240-311`
- Messages: `internal/api/sso_handlers.go:102-120`
- Post: `backend/internal/api/sso_handlers.go:460-570`
- Calendar: `internal/api/sso_handlers.go:252,350`

Because the ephemeral X-Wing private seed must never leave the browser (`docs/KEYRING.md:139-143`), apps initiate SSO as follows:

1. **Browser prepares ephemeral X-Wing keypair.** Before navigating to KyIdentity, the SPA calls the shared helper (`@busnes/ky-ui/keyring` `beginKeyringHandoff`), which:
   - Generates an ephemeral X-Wing keypair (`seed` 32 B, `publicKey` 1216 B → 1622-char canonical unpadded base64url `keyring_pk`) via the app's Go WASM (`ky-primitives/xwing`).
   - Persists `{keyring_pk, seed, createdAt, expiresAt}` (10-minute TTL, matching `keyringHandoffTTL` at `internal/api/authorization_interactions.go:85`) in RP-origin IndexedDB (`ky-keyring-handoff`, store `pending`, keyed by `keyring_pk`), sweeping expired rows first.
   - If the user's `returnTo` URL contains a client-side `#hash` (e.g. Drive's `#/settings/devices`, `web/src/pages/HostedSignIn.test.tsx:16`), strips the hash and stashes it in `sessionStorage` under a flow key so the callback redirect never clobbers `#kh=`.
2. **RP backend validates and forwards `keyring_pk`.** The SPA sends `keyring_pk` to the app's SSO start endpoint (`POST` JSON returning `{authorizeUrl}` — Notes `POST /api/v1/auth/oidc/login` and Messages `POST /api/sso/kyidentity/login` already use this shape; Drive, Post, and Calendar add the same POST start alongside existing GET routes so the 1622-char key stays out of app access logs and supports `HostedSignIn` auto-start).
   - The app server validates `keyring_pk` with `ky-primitives/keyringhandoff.ValidatePublicKey` (exact 1622-char canonical base64url + `xwing.ParsePublicKey`; **never accept P-256** from new RPs).
   - Stores `keyring_pk` in the existing signed, `HttpOnly`, `SameSite=Lax`, host-only SSO flow cookie (or server-side transaction table in Notes) bound to `state`, alongside `verifier` and `nonce`.
   - Appends `keyring_pk=<pk>` to the KyIdentity `/oauth/authorize` URL. **Never** send `keyring_pk` with `prompt=none` (KyIdentity rejects with `interaction_required`, `internal/api/oauth_handlers.go:171-174`) or on step-up-only re-auth flows unless the browser explicitly requests a key refresh.
   - **Proxy URL budget:** The authorize URL with a 1622-char `keyring_pk` is ~2000–2400 bytes; all ingress/proxy request-line limits must be ≥ 8 KiB (`docs/KEYRING.md:193-196`; KyIdentity already caps `RawQuery` at 8192 bytes at `internal/api/oauth_handlers.go:72`).

### 1.2 Receiving and opening `#kh=` (server callback + SPA landing)

KyIdentity seals the 32-byte app subkey with HPKE base X-Wing (`0x647A`) and redirects via `window.location.replace` (`web/src/components/KeyringHandoff.tsx:139`) to:
```
<redirect_uri>?code=<code>&state=<state>#kh=<sealed>&kh_pk=xwing%3A1&kh_kv=<key_version>&kh_rv=<keyring_version>
```
The X-Wing handoff AAD (`docs/KEYRING.md:165`, `web/src/keyringCrypto.ts:232-244`) is:
```
H = UTF8(JSON.stringify([
  "ky-keyring/1", "handoff-xwing/2",
  issuer, org_id, user_id, keyring_version,
  client_id, key_version, code, redirect_uri, recipient_key, nonce
]))
info = UTF8("kyidentity/keyring-handoff/2\0") || H
```

Because URL fragments never leave the browser, the confidential-client callback bridges server-verified coordinates to the browser as follows:

1. **Server callback (`GET <redirect_uri>?code=...&state=...`):**
   - Exchanges `code` using `client_secret` + PKCE `verifier`, verifies the ID token (`iss`, `aud`, `sub`, `org_id` from `keyring_handoff.org_id` (§1.3), `nonce`), applies org/cell/lifecycle checks, and mints the app session cookie as today.
   - When the SSO flow state carried a `keyring_pk` records a **single-use, 60-second, session-bound handoff binding** (keyed by session ID in the app's shared database, deleted atomically on read; hosted runs several replicas, so a process-local store would give a spurious `binding_expired` and no cross-pod replay protection):
     ```json
     {
       "handoff_expected": true,
       "issuer": "...", "org_id": "...", "user_id": "<sub from id_token>",
       "client_id": "...", "redirect_uri": "...",
       "code": "<already-spent auth code>", "nonce": "<verified nonce>",
       "keyring_pk": "<pk from state cookie>",
       "initial_provision_eligible": true
     }
     ```
     For `export_only` and admin/staff sessions the binding is `{"handoff_expected": false}` and nothing else, so the SPA gets a deterministic `200` "no key expected" and continues without E2EE. A `404` therefore always means expired or replayed (`binding_expired`), never a bypass.
     *Why returning `code` and `nonce` once to the authenticated browser session is safe:* `code` was already spent during the server-side PKCE + `client_secret` token exchange before the session existed; `nonce` is a single-use public anti-replay token already present in the ID token. Returning them from the server guarantees the browser authenticates the exact server-verified `issuer`, `org_id`, `user_id`, `client_id`, `redirect_uri`, `code`, and `nonce` rather than trusting URL query parameters.
   - Responds `302 Found` to the validated `returnTo` path **strictly without a `#fragment`** in `Location` (e.g. `Location: /` or `Location: /inbox`, never `Location: /#/settings/devices` — `KyDrive-server:internal/api/sso_handlers.go:255-258` today keeps the validated fragment on `Location` on purpose, so it must strip it when `keyring_pk` was sent). Under RFC 9110 §15.4 / Fetch §4.4, Chrome, Firefox, and Safari preserve the `#kh=...` fragment across a fragment-free `302` redirect.
2. **SPA landing (runs before router mounts):**
   - Immediately captures `window.location.hash` and strips it via `history.replaceState(null, '', location.pathname + location.search)` so `#kh=` never persists in browser history, referrer leaks, or copied URLs (`docs/KEYRING.md:183`).
   - Parses `kh`, `kh_pk`, `kh_kv`, `kh_rv` from the captured fragment.
   - Claims the server binding via authenticated `POST /api/auth/sso/keyring-binding` (same-origin + CSRF, `Cache-Control: no-store`; the server deletes the binding atomically on read and returns `404` on any replay or expiry).
   - Looks up the matching ephemeral `seed` in RP IndexedDB by `binding.keyring_pk`, and **deletes the pending IndexedDB row in `finally`** regardless of success or failure.
   - Validates:
     - `kh_pk === "xwing:1"` (**refuse downgrade** to P-256 or any unknown marker, `docs/KEYRING.md:188-190`),
     - `kh_rv` is canonical lowercase UUIDv4, `kh_kv` is an integer in `[1, 2147483647]`,
     - `kh` decodes to exactly 1169 bytes with version byte `0x01` (`web/src/pqCrypto.ts:45`).
   - Reconstructs `H` and `info` from the server-verified `binding` + parsed `kh_rv`/`kh_kv`, calls `xwingOpen(seed, info, H, packet)`, zeroes `seed` (`seed.fill(0)`), and receives the 32-byte plaintext app subkey.
   - Restores any stashed `returnHash` from `sessionStorage` after key initialization completes.
3. **Precise typed failure contract:** Every failure returns a typed `KeyringHandoffError` (never silently falls back to a passphrase or creates an unlinked identity):

| Code | Cause | Required app behaviour |
|---|---|---|
| `continued_without_key` | Valid `binding` claimed with `handoff_expected: true`, but the URL fragment has no `#kh=` (user clicked *Continue without encryption key* on `/keyring-handoff`); admin/staff/export-only sessions get `handoff_expected: false` and never reach this row | Admin/staff/export-only (`handoff_expected: false`): continue normally (no E2EE). Hosted member without cached KEK: show locked screen with one *"Unlock with Krotri Account"* button (re-starts SSO with `keyring_pk`). |
| `downgrade_refused` | `kh_pk !== "xwing:1"` or malformed packet version byte | Hard fail; log non-secret error code; prompt user to restart sign-in. |
| `binding_expired` | `POST /api/auth/sso/keyring-binding` returned 404 (>60 s or replayed) | Wipe pending seed; prompt one-click *"Finish unlocking"* (re-starts SSO with `keyring_pk`). |
| `seed_missing` | IndexedDB has no live `seed` for `binding.keyring_pk` (private-mode storage cleared, tab/origin mismatch, >10 min TTL) | Prompt one-click *"Retry sign-in"* with `keyring_pk`. |
| `decrypt_failed` | `xwingOpen` AEAD authentication failure (wrong `client_id`, tampered `code`/`nonce`/`org_id`/`user_id`/`redirect_uri`/`kh_kv`/`kh_rv`, wrong key) | Hard fail; wipe `seed`; never unlock or overwrite local cache; offer *"Restart sign-in"*. |
| `rate_limited` | Handoff or binding route returned `429` | Honour `Retry-After` with jittered backoff, retry at most 3 times, then show the retryable *"Sign-in service is busy — try again"* banner. Never fall back to a passphrase. |
| `storage_unavailable` | IndexedDB blocked/quota-exceeded | Inform user to allow site storage / close conflicting tabs; never fall back to `localStorage` for raw keys. |

### 1.3 What the 32-byte app subkey is used for

The 32-byte app subkey is strictly a **Key Encryption Key (KEK) root** wrapping the app's existing E2EE key material. **No app changes its content, file, message, mail, or calendar ciphertext format.**

- Apps never use the raw 32-byte subkey directly as a content key, signing seed, or AES key across multiple purposes.
- Every wrapping key is derived via WebCrypto `HKDF-SHA-256` with 32 zero salt bytes and an explicit, versioned, account-bound info/AAD:
  ```
  kek_aes = HKDF-SHA-256(
    ikm  = subkey (non-extractable HKDF CryptoKey),
    salt = 0x00 * 32,
    info = UTF8("<app>/keyring-wrap/v1\0" || org_id || "\0" || user_id || "\0" || purpose || "\0" || key_version)
  ) -> AES-256-GCM (256-bit, non-extractable)
  ```
  Envelope wire format for newly added `"keyring/1"` slots:
  `version[1] (=0x01) || key_version[4 big-endian uint32] || nonce[12 CSPRNG] || AES-256-GCM(kek_aes, plaintext, aad=info) || tag[16]`.
  Including `key_version` in both the envelope header and `info`/AAD binds every server-stored key wrap to its exact KyIdentity app-key generation and enables future key rotation.
- **First-time key write authorization (avoiding a hidden step-up prompt on first open):**
  Today, Drive (`POST /api/devices/approve` via `requireStepUp`, `internal/api/devices.go:28`, `internal/api/step_up.go:27`), Notes (`PUT /api/v1/me/identity` via `RequireUserActionStepUp`, `internal/httpapi/identity_routes.go:143`), and Post (`POST /api/pgp/identity/client` and `PUT /api/pgp/identity/envelope/{slot}` via `withPGPActionDigest`, `backend/internal/api/server.go:1003,1010`, `pgp_stepup.go:25-39`) require step-up even on first-time setup.
  - **Contract:** KyIdentity adds one ID-token claim, `keyring_handoff: {org_id, keyring_version, key_version, delivered}`, **only on authorizations that carried `keyring_pk`** (so single-tenant golden tokens do not change). `delivered` is set **by KyIdentity from evidence it checks itself, never from a flag the browser sends**: `POST /api/user/keyring/handoff/{id}/complete` sets it true only when that call carries `X-Ky-Keyring-Device` (a 32-byte secret checked against the wrapper's `device_hash`, `docs/KEYRING.md:43-47`, not the wrapper ID) for an active device wrapper, or a `KYT2` transfer claim tied to this handoff `{id}`, or a fresh step-up or WebAuthn assertion the server verifies. In every other case, including *Continue without encryption key* and admin/staff/export-only bypasses, it is `false` and the app's normal step-up applies. The evidence arrives on the same `/complete` call that issues the authorization code, and KyIdentity stores `delivered` with the code row; the token endpoint reads it at exchange, so the claim is fixed at issuance from that call's evidence, and a code issued without evidence can never exchange to `delivered: true`. The code is issued before the browser seals anything, so `delivered` means "the caller proved key possession", not "a sealed key arrived". The app server marks a 60-second `initial_key_setup` allowance on the session that covers a **named set of first-open writes**, each usable once (Drive: `POST /api/devices/approve` and the recovery-key upload; Notes: `PUT /api/v1/me/identity`; Post: `POST /api/pgp/identity/client` and `PUT /api/pgp/identity/envelope/keyring`; Messages and Calendar: their identity commit), so the first open needs no prompt. It is set only when **all** hold: the binding was claimed within 60 seconds of the SSO callback; the verified ID token has `keyring_handoff.delivered = true`; the token's `auth_time`/`acr` meets the app's existing step-up policy (otherwise normal step-up applies); and the account has **no existing app encryption identity/key** (`INSERT` when zero identity exists, enforced atomically in the DB write transaction).
  - **Reverses a deliberate KyPost decision:** `backend/internal/api/pgp_stepup.go:25-39` removed the "no identity yet, nothing to lose" carve-out because a hijacked session could install an attacker-held key as the victim's published identity. The allowance is therefore not a carve-out for any session: it exists only after a fresh KyIdentity authorize and handoff, which a stolen session cookie cannot repeat.
  - **Preserved invariant (`pgp_stepup.go:25-39`):** Neither a stolen RP session cookie nor a stolen or left-open KyIdentity session can mint the allowance. The KyIdentity session attacker may complete authorize silently but has no device wrapper, passkey PRF or `KYR1`, so cannot make KyIdentity set `delivered = true`; a client-sent `delivered` flag is ignored; *Continue without encryption key* yields `delivered = false` and no allowance. Every mutation to an *existing* key (replacement, rotation, deletion, legacy export) keeps full step-up unchanged. Test (each app, §7.8): finish SSO through *Continue without encryption key*, and again with a non-fresh KyIdentity session, no device wrapper and a forged client-sent `delivered: true` on `/complete`, claim the binding, then call the first-time write (`POST /api/pgp/identity/client`, `PUT /api/v1/me/identity`, `POST /api/devices/approve`) and assert the step-up error; the test must fail with the `delivered` check removed.

### 1.4 Per-device browser caching (non-extractable)

- Immediately after `xwingOpen` returns the 32-byte `subkey`, the shared helper imports it as a **non-extractable WebCrypto `HKDF` `CryptoKey`** (`extractable: false`, usages `['deriveKey']`, matching `KyIdentity-server:web/src/keyringCrypto.ts:58-65`), immediately zeroes the raw `Uint8Array` (`subkey.fill(0)`), and stores the record in RP-origin IndexedDB (`ky-<app>-keyring`, store `keys`) with `navigator.storage.persist()`:
  ```ts
  type CachedAppKEK = {
    scope: string;           // JSON.stringify([issuer, org_id, user_id, client_id])
    keyring_version: string; // kh_rv (UUIDv4)
    key_version: number;     // kh_kv
    kek: CryptoKey;          // HKDF, extractable: false
    cachedAt: number;        // Unix ms
  };
  ```
- **Never** write the subkey, derived AES key, or unwrapped app private key to `localStorage`, `sessionStorage`, cookies, or IndexedDB as raw bytes.
- On page reload, the app reads `CachedAppKEK` matching the current `/api/auth/me` `{issuer, org_id, user_id, client_id}` directly from RP IndexedDB, derives the non-extractable AES-256-GCM wrapping key via WebCrypto, unwraps the server-stored (or locally encrypted) app key into JS/WASM memory, and opens the app with **zero network round-trips to KyIdentity**.
- Apps whose Go WASM engine needs raw key bytes (Drive `cmd/vault-browser`, Messages `pqc`, Post `pgpwasm`) unwrap the `"keyring/1"` envelope via WebCrypto into a short-lived `Uint8Array`, pass it into WASM memory, and `.fill(0)` the JS buffer immediately.

### 1.5 Lifecycle transitions

| Event | Required behaviour |
|---|---|
| **New device / new browser** | RP IndexedDB has no `CachedAppKEK`. App redirects to KyIdentity with `keyring_pk`. Because `id.krotri.app` has no local `kyidentity-keyring` device wrapper, `/keyring-handoff` shows `stage = 'unlock'` (`KeyringHandoff.tsx:207`). User unlocks the SRK **once** (passkey PRF, `KYT2` approval from an existing trusted browser, or `KYR1` Emergency Kit) with *"Trust this browser for future sign-ins"* checked (`KeyringHandoff.tsx:73,239-253`). KyIdentity registers the new device wrapper, seals `#kh=`, and redirects back. Every subsequent app opened in that browser receives `#kh=` silently with zero clicks. |
| **Sign-out (RP logout or back-channel logout)** | On explicit RP sign-out, back-channel logout (`401` on `/api/auth/me`), or account/org switch (`scope` mismatch), the RP **deletes its `CachedAppKEK` row(s)** from `ky-<app>-keyring` IndexedDB, deletes any app-local wrapped key cache for that user, and wipes in-memory WASM/JS keys. On KyIdentity itself, ordinary session logout (`web/src/api.ts:136-138`) keeps the trusted browser's `kyidentity-keyring` device wrapper intact (unchanged) so re-signing in on a personal trusted browser remains silent; users on shared computers leave *"Trust this browser"* unchecked or revoke the device in Settings. |
| **Revoked device** | 1. **KyIdentity wrapper revocation (`DELETE /api/user/keyring/wrappers/{id}`, `internal/store/keyring.go:260-265`):** On the revoked browser's next `/keyring-handoff`, `GET /wrappers/{id}` returns `404`, `KeyringHandoff.tsx:200-204` calls `forgetKeyringDevice(local.id)`, and silent handoff is blocked (`stage = 'unlock'`).<br>2. **Active RP sessions on the revoked device:** Because revoking a server wrapper cannot remotely recall an already-copied RP `CryptoKey` (`docs/KEYRING.md:15-16`). Revocation runs from another browser and a wrapper carries only a `device_hash`, so KyIdentity cannot target one browser's sessions. The *"Revoke device"* flow therefore offers (checked by default) *"Also sign out everywhere"*: KyIdentity ends all the member's sessions and sends back-channel logout to every RP. Per-browser targeting needs a wrapper-to-session link that this spec does not add. When an RP receives back-channel logout / returns `401`, the browser wipes `CachedAppKEK` and in-memory keys on next request or visibility wake. App-level device tokens (Drive devices, Messages Olm devices, Calendar DPoP devices) remain independently revocable.<br>3. **Revoked or rotated app subkey:** If a server envelope carries a newer `key_version` than `CachedAppKEK.key_version`, the RP purges the stale `CachedAppKEK` and triggers a fresh SSO + `keyring_pk` handoff. |
| **KyIdentity unreachable** | - **Signed-in browser with valid RP session + `CachedAppKEK`:** Works fully offline from KyIdentity (encrypt/decrypt/read/write unaffected).<br>- **Signed-out browser or browser lacking `CachedAppKEK`:** Fails closed with a retryable error banner (*"Sign-in service is temporarily unavailable — try again"*), guarded by `ky-primitives/ssoroute` loop cookie (`ssoroute/loop.go`). Never falls back to a passphrase form, never creates a second E2EE identity, and never enters unencrypted mode. |

---

## 2. KyIdentity Changes

### 2.1 Pre-provisioning app subkeys in Guided Onboarding Step 4 (plus silent v1 fallback)

Today, `GuidedKeyringTx` (`internal/store/guided_onboarding.go:342-362`) writes only `keyrings` plus the `device` and `recovery` wrappers — zero `keyring_app_keys` rows. Consequently, on a brand-new trusted browser right after Guided Onboarding, `KeyringHandoff.tsx:149-169,407-429` enters `stage = 'provision_app'` on the first open of **every** app, displaying a confirmation screen and requiring an interactive step-up prompt (`PUT /api/user/keyring/apps/{client}`) five separate times.

To achieve silent first-open delivery across the suite, make two bounded changes in `KyIdentity-server`:

1. **Pre-provision initial (`key_version = 1`) app subkeys atomically during Guided Onboarding Step 4:**
   - **`GET /api/onboarding/status` (`internal/api/guided_onboarding.go:63-83`):** Include `app_clients: string[]` — the sorted list of enabled keyring-eligible OAuth client IDs the holder will have access to once activated (the org's own entitlement, computed with the same org-aware access rule that builds `effective_app_access`, `appAllowedSQL` at `internal/store/app_access.go:65`, including per-org overrides of an app's `access_mode`, and not `app_registry.access_mode` alone; restricted to a code-level allowlist of suite client IDs `kydrive`, `kynotes`, `kymessages`, `kypost`, `kycalendar`, so there is **no new column and no migration**; capped at `maxKeyringAppKeys = 128`). Note that `effective_app_access` (`internal/store/pg_schema.go:512-519`) is empty while `users.status='pending'`, so this query checks `app_registry` + `oauth_clients` directly for the holder's org.
   - **`GuidedOnboarding.tsx:303-313` (`KitStep.save`):** While the freshly generated 32-byte `root` (SRK) is already in memory (before `root.fill(0)`), call `newWrappedAppKey({ context, client, version: 1 }, root)` (`web/src/keyringCrypto.ts:96-100`) for each `client` in `setup.app_clients`, and include `app_keys: [{ client_id, key_version: 1, sealed }]` in `POST /api/onboarding/keyring`. Zero every generated `subkey` immediately after wrapping.
   - **`internal/api/guided_onboarding.go:383-404` & `internal/store/guided_onboarding.go:342-362` (`GuidedKeyringTx`):**
     - Raise `guidedJSON` max body for `/keyring` from `8192` (`guided_onboarding.go:109`) to `32768` bytes (128 envelopes × ~140 B ≈ 18 KiB).
     - Validate `app_keys`: optional (backward-compatible empty slice), no duplicate `client_id`, `len <= maxKeyringAppKeys`, every `key_version == 1`, every `sealed` canonical 60-byte base64url, and every `client_id` belongs to the org's eligible enabled OAuth clients.
     - Insert all `keyring_app_keys` rows inside `GuidedKeyringTx` atomically alongside `keyrings`, `device`, and `recovery`, then record `preprovisioned_count` in the `keyring.initialized` audit metadata.
2. **Silent `key_version = 1` fallback in `/keyring-handoff` (for newly added apps, invited members, and self-hosted users):**
   - Pre-provisioning covers the guided holder's launch apps, but an app added later (e.g. KyCalendar rolling out after a user signed up), an invited Family/Business member who initialized their keyring in Settings, or a self-hosted user may still hit `/keyring-handoff` with `details.app_key === null`.
   - Add `POST /api/user/keyring/handoff/{id}/provision-app` bound to the active `kyidentity_authorization_browser` cookie, live handoff interaction `{id}`, session, and CSRF token:
     - Accepts `{ keyring_version, key_version: 1, sealed }`.
     - Requires `X-Ky-Keyring-Device`, the 32-byte device secret (not the wrapper ID) checked against the active wrapper's `device_hash` (`docs/KEYRING.md:43-47`), so a session that can list wrapper IDs still cannot forge it, for this account (proving the browser holds a live trusted device capability) OR a `KYT2` transfer claim bound to this handoff `{id}`, OR a fresh step-up token (the server cannot observe passkey-PRF or `KYR1` unlocks, so "unlocked interactively" is not accepted: with only a KyIdentity session an attacker could fill the permanent `v1` slot with unopenable ciphertext). With none of these it returns `403` and the browser falls back to step-up-gated `PUT /api/user/keyring/apps/{client}`; rechecks `ClientAccessAllowed` (`internal/store/keyring.go:280-281`) and `maxKeyringAppKeys`.
     - Executes strictly `INSERT INTO keyring_app_keys(..., key_version=1, sealed=?) ON CONFLICT DO NOTHING` (`RowsAffected == 1`, else `409 keyring_conflict`). Because revoked rows keep their row and `key_version` (`internal/store/keyring.go:335-336`), this endpoint can **never** overwrite, rotate (`key_version > 1`), or un-revoke an existing app key.
     - In `KeyringHandoff.tsx:149-169`, when `current.app_key === null` and the browser has unlocked `root`, automatically generate `v1`, call `/handoff/{id}/provision-app`, and proceed straight to `finishWithSubkey` with zero clicks. If `/provision-app` returns `409` (concurrent tab provisioned `v1` first), reload `GET /handoff/{id}` once and deliver the committed `v1` key.
   - Keep `PUT /api/user/keyring/apps/{client}` (`internal/api/keyring.go:298-315`) strictly step-up-gated for **all** rotations (`key_version > 1`) and revocations (`sealed == ""`).

### 2.2 Amendment to `2026-11-30-hosted-onboarding-recovery-design.md` (Step 4)

`docs/superpowers/specs/2026-11-30-hosted-onboarding-recovery-design.md:40` currently states:
> *"No second keyring, password-derived wrapper, regeneration on retry or app envelope access during setup."*

**Proposed amendment (replace that sentence in line 40):**
> *"No second keyring, password-derived wrapper, regeneration on retry, or app envelope reads, rotations, revocations or handoffs during setup. `POST /api/onboarding/keyring` may atomically write initial `key_version = 1` sealed app envelopes for enabled suite clients alongside the `device` and `recovery` wrappers."*

**Security reasoning:**
- The original ban prevented a `setting_up` (uncompleted, unbilled) account from accessing `/api/user/keyring/apps/*`, rotating keys, or initiating OIDC handoffs before onboarding completes and activates the org (`tryCompleteGuidedTx`, `internal/store/guided_onboarding.go:374-400`). That isolation remains 100% intact: no app envelope can be read, rotated, revoked, or handed off while `pending = TRUE`.
- During Step 4, the browser has already proved the password (OPAQUE), verified an external recovery contact, proved a WebAuthn passkey or KyAuth factor, confirmed `KYR1` locally, and holds the freshly minted SRK in memory (`GuidedOnboarding.tsx:303-312`). Sealing random 32-byte `v1` app subkeys under that SRK before zeroing it sends only 60-byte AES-256-GCM ciphertexts to KyIdentity (zero additional secret exposure), preserves write-once immutability (`keyrings` primary key prevents retry regeneration), and eliminates five interactive step-up prompts on first app open.

### 2.3 Handoff to native and desktop apps (out of web scope — target shape)

Web implementation lands first; native/desktop apps follow in Wave 3 using the same KyIdentity `/oauth/authorize` + `/keyring-handoff` endpoint with zero SRK exposure to native apps:

- **Never give native apps the SRK** and do not use `GET /api/keyring/app` (`docs/KEYRING.md:120-127`, which intentionally returns only SRK-wrapped ciphertext). Native apps receive only their own 32-byte app subkey via `keyring_pk` / `#kh=`.
- **Desktop apps & `kycalendar-bridge` (RFC 8252 loopback `http://127.0.0.1:<port>/callback`):**
  - Native app generates an ephemeral X-Wing keypair in memory (`ky-primitives/xwing` for Go clients), opens the system browser to `/oauth/authorize?...&keyring_pk=<pk>`.
  - Because browsers do not send URL `#fragments` to a loopback HTTP server, the loopback handler at `/callback` receives `?code=...&state=...` and serves a tiny same-origin HTML page (`Cache-Control: no-store`, single-use CSRF nonce embedded in the HTML) whose script immediately reads `window.location.hash`, `POST`s `{kh, kh_pk, kh_kv, kh_rv, state}` to `http://127.0.0.1:<port>/kh`, clears `window.location.hash`, and displays *"Signed in — you may close this tab."*
  - The native app exchanges `code` via PKCE, verifies the ID token, opens `kh` using its in-memory X-Wing seed, zeroes the seed, and persists the 32-byte app subkey in OS secure storage (macOS Keychain, Linux Secret Service / `keyctl`, Windows Credential Manager / DPAPI).
- **Android & iOS (Custom Tabs / `ASWebAuthenticationSession` → App Link / Universal Link / custom scheme):**
  - The OS delivers the complete callback URI **including `#kh=...`** directly to the app's callback handler, so no loopback relay is needed. The app parses `#kh=`, exchanges `code` via PKCE, opens `kh`, and stores the subkey in Android Keystore / iOS Keychain.
- Native apps keep existing recovery-key fallback during transition until each native client ships Wave 3.

### 2.4 Rate limits and audit

**Current limits and required adjustments:**
- `/oauth/authorize`: IP limit `300` burst, `5/s` (`internal/api/oauth_handlers.go:140`) — sufficient.
- `GET /api/user/keyring/handoff/{id}`: IP `60` burst, `2/s` (`internal/api/server.go:348`).
- `POST /api/user/keyring/handoff/{id}/complete` and `DELETE /api/user/keyring/handoff/{id}`: IP `30` burst, `0.5/s` (`internal/api/server.go:349-350`).
- `/api/user/keyring/*`: IP read `60`/`2/s`, IP write `30`/`0.5/s`; per-member read `40`/`1/s`, per-member write `16`/`0.25/s` (`internal/api/keyring.go:35-36,65-71`).
- **Required changes:**
  1. Opening all 5 suite apps in quick succession costs 5× (`GET /handoff/{id}` + `GET /wrappers/{id}` + `POST /handoff/{id}/complete`) = 10 reads + 5 writes per user. A Business office of 30 users behind one NAT IP at 09:00 is 300 reads + 150 writes from one address, which the shared IP buckets (`30` burst on `/complete`) cannot serve and a raised ceiling would have to match to help. **Decision:** Give the handoff routes their own per-member buckets (item 2); do not reuse the `/api/user/keyring/*` keys at `internal/api/keyring.go:65-71`. Move the handoff routes (`internal/api/server.go:348-350`) from `RateLimit` to `RateLimitExemptible` so office networks listed in `RATE_LIMIT_EXEMPT_CIDRS` draw on the shared office budget (`AGENTS.md:135`); per-member limits still apply. Hosted offices will not be on that list, so on hosted (multi-tenant) the handoff IP ceilings are raised to cover the stated office burst (`/complete` and `provision-app` `320` burst, `4/s`, covering the 150 + 150 writes; reads `400` burst, `8/s`), as a config value, with the per-member buckets bounding any one account. Single-tenant ceilings stay as they are (golden tests).
  2. **One bucket per route class, stated:** `/api/user/keyring/*` keeps `keyring_member_read` `40`/`1/s` and `keyring_member_write` `16`/`0.25/s` (`internal/api/keyring.go:65-71`). The handoff routes (`GET /handoff/{id}`, `POST .../complete`, `POST .../provision-app`, `DELETE .../{id}`) draw on their **own** per-member buckets, `keyring_member_handoff_read` `40`/`1/s` and `keyring_member_handoff_write` `20`/`0.5/s`, so opening five apps (5 `/complete` + up to 5 `provision-app` writes) is never throttled by the settings-page bucket. Each route moved to `RateLimitExemptible` gets the reserved bound and the test `AGENTS.md:135` requires.
  3. On each RP, rate-limit `POST /api/auth/sso/keyring-binding` at the existing authenticated session limit (e.g. 20/min per session).

**Audit trail (never log `kh`, `keyring_pk`, `code`, `nonce`, `seed`, or subkeys):**
- `keyring.initialized` (`internal/store/guided_onboarding.go:361`): add `preprovisioned_count` (int).
- `keyring.app_key_provisioned` *(new)*: emitted atomically by `POST /api/user/keyring/handoff/{id}/provision-app` with `actor=user_id`, `target=client_id`, `meta={"source":"handoff_auto","key_version":1}`.
- `oauth.authorize` (`internal/api/keyring_handoff.go:243-247`): keep `keyringHandoff: true`; add `keyringDelivered: bool` (the server-derived `delivered` value above, never a client-sent flag) and `keyringKeyVersion` (int, omitted if none).
- `keyring.handoff_cancelled` *(new)*: emit on `DELETE /api/user/keyring/handoff/{id}` (`internal/api/keyring_handoff.go:259-276`, currently unaudited).

---

## 3. Recovery and Self-Hosted Flavour

### 3.1 Single hosted recovery path

Losing every trusted browser requires recovering **only one secret**: the `KYR1` Suite Emergency Kit saved in Guided Onboarding Step 4 (`GuidedOnboarding.tsx:287-340`).
1. User signs in to KyIdentity on a new browser (using password + MFA / passkey, or after forgotten-password reset via verified external contact — `2026-11-30-hosted-onboarding-recovery-design.md:46-51`).
2. On opening the first hosted app (or Settings → Suite keyring), `/keyring-handoff` asks for `KYR1` once, unwraps the SRK, and trusts the new browser (`device` wrapper).
3. KyIdentity unwraps each app's sealed subkey from `keyring_app_keys` and delivers it silently via `#kh=`.
4. Each app automatically unwraps its server-stored `"keyring/1"` key envelope and restores full access to encrypted files, notes, chat history, email, and calendar events — **zero per-app recovery keys or passphrases**.

### 3.2 What each app drops for hosted users

| App | Dropped for hosted (`TENANCY_MODE=multi` / Krotri) users | Replaced by |
|---|---|---|
| **KyDrive** (`KyDrive-server`) | 1. Manual ≥12-char vault passphrase prompt (`web/src/vault/EncryptedDrive.tsx:280-283`, `web/src/vault/client.ts:105-113`) and `localStorage` key `kydrive-vault-key:<user>` (`client.ts:31,108`).<br>2. Separate Drive age recovery key display & confirmation (`EncryptedDrive.tsx:293-300`, `client.ts:128-136`).<br>3. Interactive `phase='link'` step-up prompt on first open (`EncryptedDrive.tsx:162-165,277-279`). | Generate Drive's `AGE-SECRET-KEY-PQ-1…` recovery identity as today (keeping `/api/vault-recovery`'s one-stanza age copy + `hybridsig` recovery chain at `docs/superpowers/specs/2026-11-22-e2e-vault-design.md:554-576` 100% unchanged), wrap that recovery key under the `#kh=` KEK (`"keyring/1"` envelope stored on the server alongside `/api/vault-recovery`), auto-link on the fresh `#kh=` session, and auto-restore on any new trusted browser. **Amends `2026-11-28-whole-drive-e2e-decisions.md:31,59-68` (D12):** `KYR1` replaces the separate Drive recovery key; the zero-knowledge invariant (no user-password copy on the server) is preserved because the server holds only ciphertext under the 256-bit `#kh=` subkey. |
| **KyNotes** (`KyNotes-server`) | 1. *"Set up your encryption key"* SSO banner (`web/src/main.tsx:3392`).<br>2. 28-char Crockford recovery code generation, display, and type-back confirmation (`web/src/components/RecoveryCode.tsx:108-140`, `web/src/recovery.ts:14-87`).<br>3. Device-only (`wrapAlg: "none"`) limitation for hosted SSO accounts (`web/src/identity.ts:9,117`, `internal/httpapi/identity_routes.go:31,151-158`). | Add `wrapAlg: "keyring/1"` to `PUT/GET /api/v1/me/identity` (`internal/httpapi/identity_routes.go:143-196`); silently generate PQ identity, wrap under `#kh=` KEK, upload on first open using the initial-provisioning allowance; count `wrapAlg === "keyring/1"` as `recoverable(live) === true` (`web/src/identity.ts:148-152`, `web/src/keyService.ts:45-49`). |
| **KyMessages** (`KyMessages-Native`) | 1. *"Set up encryption"* banner (`web/src/components/chat/EncryptionIdentity.tsx:408-414`) and `SetUpEncryption` modal (`EncryptionIdentity.tsx:48-99`).<br>2. 56-char Crockford recovery key display and *"I saved my recovery key"* checkbox (`web/src/crypto/identity.ts:918-959`, `internal/e2eeid/e2eeid.go:280-302`). | **Recommended (a), matching Calendar's EE11:** wrap only the X-Wing **backup decryption key** under `#kh=` (a `keyring/1` recovery wrapper in `PUT /api/v1/keys/master`, `internal/api/e2ee_identity_handlers.go:239-272`). The ML-DSA-65+Ed25519 **master signing key stays behind its existing protection**, and a new Olm device is cross-signed only with approval from an existing verified device (or the master key's own recovery), so the Messages app key alone, and therefore a hostile `id.krotri.app` bundle, cannot add a trusted device. A new browser restores message history silently but shows as unverified until approved. **Open decision for council:** (b) wrap the master key too, which gives silent device verification but lets a compromised `id.krotri.app` sign as the user and add trusted devices without warning, and needs explicit owner acceptance and a rewritten §5.4 row. |
| **KyPost** (`KyPost-Server`) | 1. Hard-gate `/setup/encryption` interactive wizard (`frontend/src/pages/EncryptionSetupPage.tsx:16-90`, `frontend/src/App.tsx:666-671`).<br>2. ≥12-char mail encryption passphrase & per-reload unlock prompts (`frontend/src/pages/security/sections/MailKeys.tsx:60,298-305`, `frontend/src/lib/keyVault.ts:41-75`).<br>3. `kypost-pgp-recovery-v1`/`v2` JSON file download + 16-byte recovery secret (`MailKeys.tsx:938,1077`, `keyVault.ts:82-88`). | Add `"keyring/1"` envelope format in `keyVault.ts` stored in the existing envelope-slot route `PUT/GET /api/pgp/identity/envelope/keyring` (`backend/internal/api/server.go:1010-1012`). On first `#kh=` open, silently generate the OpenPGP key, store the `"keyring"` envelope, and auto-enable incoming encryption under hosted policy (`backend/internal/api/encryption_setup.go:46,74-78`). Treat a stored `"keyring"` envelope as satisfying `HasKey && HasRecovery` (`encryption_setup.go:129-143`), clearing `sess.KeySetupGate` (`server_auth_session.go:586-588`) without visiting `/setup/encryption`. |
| **KyCalendar** (`KyCalendar`) | Its E2EE design (`docs/superpowers/specs/2026-11-29-calendar-client-e2ee-design.md:80-86`) seals the account key to each verified device, the passkey and a recovery code; web sessions open it with the passkey or recovery code. It is not built yet. | Build the P2+ web unlock with a `"keyring/1"` account-key slot in place of the passkey-PRF and recovery-code slots for hosted users; self-hosted keeps them. The identity signing key stays verified-device-only (EE11, `:134`), so web sessions decrypt and write content under the `#kh=`-unwrapped account key and never hold the signing key. |
| **KyVault** (`KyVault-web`, `KyVault-backend`) | **Nothing dropped.** Keeps Bitwarden Master Password and optional Personal Recovery Kit (`KyVault-web:apps/web/src/app/tenancy/personal-recovery-crypto.ts:12-22`). | Stock Bitwarden mobile/desktop/extension clients require a typed Master Password and do not speak `#kh=`. Optional post-launch enhancement: wrap Vault's Personal Recovery Kit under `#kh=` so `KYR1` can recover a forgotten Vault Master Password. |

### 3.3 Self-hosted flavour recommendation

**Recommendation: Keep per-app setup for local-password and generic-OIDC self-hosted deployments; automatically use `#kh=` when a self-hosted install is paired with KyIdentity.**

- **Why keep per-app setup on self-hosted:** Standalone installs (local password auth) and self-hosted installs wired to generic third-party OIDC providers (Keycloak, Authentik, Okta) do not have a KyIdentity keyring. Removing per-app setup would break E2EE for those deployments and violate single-tenant backward compatibility.
- **When self-hosted uses KyIdentity:** Drive, Notes, Messages, Post, and Calendar already distinguish a KyIdentity provider from generic OIDC (or discover `keyring_handoff_supported: true` on KyIdentity's `/.well-known/openid-configuration`, which KyIdentity should advertise in `internal/oauth/oauth.go:79-107`). When the active SSO provider advertises `keyring_handoff_supported: true`, self-hosted SSO sign-in sends `keyring_pk` and uses the same `#kh=` flow silently (giving self-hosted KyIdentity suites the same single-Emergency-Kit UX). Single-tenant ID tokens carry no `org_id` (`internal/oauth/oauth.go:34,63`), but the keyring context does (`docs/KEYRING.md:24`, "including on single-tenant installs"); the RP reads it from the `keyring_handoff.org_id` claim above, which exists only on keyring authorizations. Existing single-tenant tokens are unchanged. If the user holds a local password account, uses generic OIDC, or has an existing legacy key, per-app setup and unlock remain available and unchanged (golden tests stay green).

---

## 4. Migration

- **Current user base (pre-launch):** Hosted Krotri has **zero paying production customers** today — only internal staging/test-cell accounts on `fsn1` (`*.staging.krotri.app`).
- **Test-cell accounts:** Before staging validation of Option A, wipe/re-provision existing test accounts cleanly (simplest and avoids carrying throwaway staging keys).
- **Deterministic behaviour for any user who already set up an app the old way** (staging accounts not wiped, or self-hosted KyIdentity users upgrading):
  1. **Never silently overwrite, reset, or discard an existing E2EE identity.**
  2. When a browser completes `#kh=` and checks the app server's key state:
     - **No existing app key:** Silent auto-init under `#kh=` (normal hosted path).
     - **Existing app key WITH `"keyring/1"` slot:** Silent unwrap under `#kh=` (normal returning/new-device path).
     - **Existing app key WITHOUT `"keyring/1"` slot (legacy account):**
       - If the browser already holds the decrypted/local legacy key (e.g. Notes or Messages IndexedDB), automatically wrap it into the new `"keyring/1"` slot using the `#kh=` KEK (requiring a one-time confirmation if step-up is needed) and delete the legacy prompt state.
       - Otherwise, display a one-time **Legacy Key Migration** modal: *"Your account was set up before Krotri unified encryption. Enter your previous [Drive passphrase / Notes recovery code / Chat recovery key / Mail passphrase] once to link it to your Krotri Account keyring."* On unlock, wrap the existing private key into `"keyring/1"` under the `#kh=` KEK; once stored, legacy prompts never appear again. (Include a secondary *"Reset encryption key"* option for test accounts that forgot throwaway staging secrets, with the standard data-loss warning.)

---

## 5. Threat Model

### 5.1 Core trust trade-off

Moving from independent per-app passphrases/recovery keys to KyIdentity's Suite Keyring concentrates active web-origin trust:

- **Before (per-app keys):** Compromising `id.krotri.app` let an attacker hijack SSO logins and MITM brand-new key enrollments, **but did not expose existing keys** in Drive, Notes, Chat, or Mail because their wrapping secrets were never handled by `id.krotri.app`.
- **After (Option A):** `id.krotri.app` serves `/onboarding` and `/keyring-handoff` JavaScript that unwraps the SRK and seals app subkeys (`docs/KEYRING.md:12-16`). **An attacker or compelled operator who can serve modified JavaScript from `id.krotri.app` can exfiltrate the SRK on the next unlock or handoff and derive every wired app's subkey** — turning an active `id.krotri.app` compromise into a **suite-wide** plaintext compromise for any user who visits an unverified `id.krotri.app` page.
- **Single recovery blast radius:** One `KYR1` Emergency Kit protects all five wired apps; losing `KYR1` and all trusted browsers loses encrypted data across all five (which Guided Onboarding Step 4 already tells the user at `GuidedOnboarding.tsx:318`).

### 5.2 What remains isolated

- **Server at rest (DB, WAL, replicas, backups, KyRecovery capsules, S3):** Zero-knowledge is fully preserved. Neither KyIdentity nor any app server ever receives the SRK, `KYR1`, device secrets, ephemeral X-Wing seeds, or plaintext app subkeys (`docs/KEYRING.md:3-11`).
- **Compromise of a single app origin:** A compromised `notes.krotri.app` receives only `notes`'s 32-byte subkey. It can never obtain the SRK or the subkeys of Drive, Chat, Mail, or Calendar (independent random 32-byte subkeys + client-bound HPKE AAD `H`).
- **KyVault:** Remains completely outside the `#kh=` trust boundary (protected by its independent Master Password).
- **Harvest-now-decrypt-later (HNDL):** `#kh=` uses HPKE base X-Wing (`ML-KEM-768 + X25519`), and legacy P-256 downgrade is refused by all new RPs (`docs/KEYRING.md:188-190`).

### 5.3 Mandatory mitigations

1. **Launch posture without KyVerify:** the web pages that handle keys (KyIdentity `/onboarding`, `/keyring-handoff`, Settings → Suite keyring, and every wired app page) show the existing "trusting our server" notice: `Code not verified: you're trusting <suite>'s server for this page.` (Drive: `web/src/vault/EncryptedDrive.tsx:23-25`; KyIdentity shows none today, so PR 3 adds it). The copy must not claim code verification anywhere until §5.5 ships. The launch design never calls KyVerify and works with the extension absent.
2. **Strict CSP, SRI, and `Integrity-Policy`:**
   - KyIdentity already enforces `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` (`internal/api/middleware.go:301`) with zero third-party scripts and no `unsafe-eval` / `unsafe-inline` scripts.
   - Add build-time Vite SRI (`integrity="sha384-..."`) on script tags plus `Integrity-Policy: blocked-destinations=(script)` on KyIdentity and every RP so Chrome and Edge refuse any script whose hash is not listed. This works without KyVerify: the browser enforces it, and KyVerify later adds the signed manifest that says which hashes are expected (`kyverify:docs/notice-contract.md:12`). KyIdentity serves neither SRI nor `Integrity-Policy` today (no hit in `internal/` or `web/`), so PR 3 adds both.
   - **Zero user-controlled content on `/keyring-handoff`:** Never render arbitrary external favicons, avatars, or unescaped user strings on `/keyring-handoff`; `img-src 'self'` only on handoff routes (tighter than the launcher's `img-src 'self' data: https:`).
3. **Ephemeral, fragment-only, non-extractable transport:**
   - Single-use X-Wing seed deleted immediately in `finally`; `#kh=` stripped via `history.replaceState` before router mount; binding endpoint single-use with 60 s TTL; RP cache stored as non-extractable WebCrypto `CryptoKey`.

### 5.4 Impact on each app's existing guarantees

| App | Existing guarantee | Under Option A |
|---|---|---|
| **KyDrive** (`D12`/`D13`) | Server-blind files/names; signed recovery chain; verified-code notice (`D13`). | Server-blindness and signed recovery chain **preserved**. Active-server trust expands from `drive.krotri.app` to `{drive, id}.krotri.app` (narrowed by SRI and CSP at launch; closed by KyVerify enrollment of `id.krotri.app` after launch, §5.5). Separate Drive passphrase/recovery key replaced by `KYR1`. |
| **KyNotes** (`team-keys`) | Server-blind notebooks & PQ identity; peer key pinning; SSO device-only + 28-char code. | Server-blindness and peer key pinning **preserved**. Server now holds a `"keyring/1"`-wrapped copy (high-entropy 256-bit KEK, zero-knowledge at rest) replacing `wrapAlg:"none"` + 28-char code. |
| **KyMessages** (`E2EE`) | Olm/Megolm E2EE; ML-DSA-65+Ed25519 master key; X-Wing backup; safety numbers. | Olm/Megolm forward secrecy, server-blindness and safety numbers **preserved under option (a)** (§3.2): the master signing key is not in the `#kh=` wrap and new devices need verified-device approval, so a compromised `id.krotri.app` can read backed-up message keys (post-launch KyVerify narrows this, §5.5) but cannot impersonate the user. Under option (b) that claim is dropped: it could sign as the user and add trusted devices without warning. |
| **KyPost** (`E2E_PGP`) | Server-blind OpenPGP private key & encrypted incoming mail (`keyVault.ts:26-31`). | Server-blindness **preserved** (and reload UX vastly improved: non-extractable KEK avoids re-typing a passphrase on every refresh). Active trust already included `mail.krotri.app` JS (`keyVault.ts:26-31`); now `{mail, id}.krotri.app`. |
| **KyCalendar** (`EE1`/`EE11`) | Server-blind event content; verified-device-only identity signing key (`EE11`). | **Both preserved:** `#kh=` unwraps the account content key for web sessions, while the identity signing key remains verified-device-only (so even a compromised `id.krotri.app` cannot forge signed key bundles or impersonate verified devices). |
| **KyVault** | Bitwarden Master Password zero-knowledge vault. | **Unchanged** (independent of `id.krotri.app` keyring). |

### 5.5 Follow-on after launch: KyVerify enrollment of `id.krotri.app`

Not a launch gate. When KyVerify ships, amend `kyverify:docs/specs/2026-11-29-kyverify-design.md:458-459` (it says KyIdentity's sign-in pages are out of scope) to enroll the onboarding, keyring-handoff and Settings keyring bundles in the Sigsum-logged release manifests. Until then, no product copy claims end-to-end verified code across the handoff boundary. Launch exposure: a hostile `id.krotri.app` bundle is the suite-wide risk in §5.1, limited by CSP, SRI, `Integrity-Policy` and the notice, but not detected by a verifier.

---

## 6. Per-App Work List, Shared Helper Placement, and PR Order

### 6.1 Shared helper repo decision (`ky-primitives` + `ky-ui`)

Split cleanly along the existing language/distribution boundary (zero new repos, zero duplicated WASM binaries):

1. **`ky-primitives` (Go — new package `keyringhandoff`, next to `ssoroute` and `oidcverify`):**
   - `ky-primitives` already owns `xwing` (`xwing/xwing.go`) and `cmd/pqwasm` (`cmd/pqwasm/xwing.go`), and has no npm/JS package.
   - Add `keyringhandoff`: `ValidatePublicKey(pk string) error` (exact 1622-char canonical base64url + `xwing.ParsePublicKey`, rejecting P-256), `AuthCodeOption(pk string)`, canonical `Binding` JSON struct, and a `Store` interface (60 s TTL, atomic delete-on-read) with a database-backed implementation for replicated deployments; an in-memory implementation is for single-replica and tests only.
2. **`ky-ui` (`@busnes/ky-ui` — new export `./keyring` → `src/keyring.js` + `src/keyring.d.ts`):**
   - `ky-ui` is already synced into all five web apps (`consumers.json` lists `KyIdentity-server`, `KyDrive-server`, `KyNotes-server`, `KyMessages-Native`, `KyPost-Server`, `KyCalendar`).
   - Implements the complete RP browser protocol in pure ESM with zero third-party deps: `beginKeyringHandoff`, `consumeKeyringHandoff`, `loadCachedAppKEK`, `clearCachedAppKEK`, `deriveAppWrapKey`, `sealAppKey`, `openAppKey`, `KeyringHandoffError`, IndexedDB pending-seed & non-extractable `CryptoKey` cache, immediate `history.replaceState` hash stripping, and canonical `H`/`info` transcript construction.
   - Takes an injected `XWingAdapter` (`{ generate(): Promise<{seed, publicKey}>; open(seed, info, aad, packet): Promise<Uint8Array> }`) so each app plugs in its **existing** Go WASM binary (Notes & Messages already build `cmd/pqwasm`; Post `backend/cmd/pgpwasm/main.go:13` already imports `ky-primitives/xwing`; Drive `cmd/vault-browser` already ships Go WASM; Calendar P2+ builds Go WASM under EE5) — **avoiding a second ~4.2 MB WASM download per app**. Tested in Node against `ky-primitives/xwing/testdata/vectors.json` and real KyIdentity handoff packets.

### 6.2 Work items, `file:line` touch points, and sizes

| # | Repo | Touch points (`file:line`) | Changes | Size |
|---|---|---|---|---|
| 1 | `ky-primitives` | New `keyringhandoff/{handoff.go,store.go,handoff_test.go}`; reuse `xwing/xwing.go:1` | Go `keyring_pk` validator (X-Wing only), authorize option, `Binding` struct, 60 s single-use binding store. | **S** (1–2 d) |
| 2 | `ky-ui` | `package.json:7-20`; new `src/keyring.js`, `src/keyring.d.ts`, `test/keyring.test.js`; `scripts/sync-consumers.mjs` | Shared `#kh=` protocol, IndexedDB seed + non-extractable `CryptoKey` cache, HKDF/AES-GCM `"keyring/1"` envelope helpers, typed errors. | **M** (2–3 d) |
| 3 | `KyIdentity-server` | `docs/superpowers/specs/2026-11-30-hosted-onboarding-recovery-design.md:40`; `internal/api/guided_onboarding.go:63-83,109,383-404`; `internal/store/guided_onboarding.go:342-362`; `web/src/components/GuidedOnboarding.tsx:303-313`; `internal/api/keyring_handoff.go:243-276`; `internal/api/server.go:348-350`; `web/src/components/KeyringHandoff.tsx:149-169,407-429`; `internal/oauth/oauth.go:63-67,79-100` and `internal/api/keyring_handoff.go:198-254` (the `keyring_handoff` ID-token claim set at code issuance; discovery flag); `internal/api/middleware.go:301` (`img-src` on handoff routes), Vite SRI and `Integrity-Policy`, trusting-our-server notice on onboarding and handoff pages | **Critical path for Wave 2:** server-derived `keyring_handoff` ID-token claim (`org_id`, `keyring_version`, `key_version`, `delivered`), with `delivered` set by `/complete` only on `X-Ky-Keyring-Device`, a `KYT2` claim for this `{id}`, or a verified step-up; device-secret check on `provision-app`; Step 4 pre-provisioning of `v1` app envelopes; spec amendment; silent `v1`-only `/handoff/{id}/provision-app`; dedicated per-member handoff buckets, raised hosted-only IP ceilings and `RateLimitExemptible` for listed office networks (§2.4); `keyring.app_key_provisioned` & `keyring.handoff_cancelled` audit; `keyring_handoff_supported` discovery claim; default-on *Also sign out everywhere* option in Settings → Suite keyring device revocation (§1.5). | **M** (4–5 d) |
| 4 | `kyverify` (**after launch**) | `docs/specs/2026-11-29-kyverify-design.md:458-459`; release manifest pipeline | Follow-on, not in the launch plan: enroll `id.krotri.app` onboarding/keyring/handoff bundle in KyVerify Sigsum verification (§5.5). The launch-side SRI, `Integrity-Policy`, notice and tighter `img-src 'self'` on `/keyring-handoff` (`internal/api/middleware.go:301`) are part of row 3. | **S–M** (2–3 d) |
| 5 | `KyDrive-server` | `internal/sso/oauth.go:130-136`; `internal/api/sso_handlers.go:24-121,123-262`; `internal/api/step_up.go:12,30`; `internal/api/vault.go:46-48`; `cmd/vault-browser/` (expose `xwingGenerate`/`xwingOpen`); `web/src/pages/HostedSignIn.tsx:19`; `web/src/vault/EncryptedDrive.tsx:137-165,277-300`; `web/src/vault/client.ts:31,86-145`; `docs/superpowers/specs/2026-11-28-whole-drive-e2e-decisions.md:31,59-68` | Add POST SSO start with `keyring_pk`, strip `#fragment` from callback `Location`, add `POST /api/auth/sso/keyring-binding` + initial-setup allowance; wrap Drive's `AGE-SECRET-KEY-PQ-1…` recovery key under `#kh=` KEK; auto-link & auto-init/restore without passphrase or recovery prompt; wipe `CachedAppKEK` on logout. | **M–L** (4–6 d) |
| 6 | `KyNotes-server` | `internal/httpapi/sso_routes.go:240-315`; `internal/httpapi/identity_routes.go:129-210`; `web/src/pq.ts`; `web/src/identity.ts:9,104-152`; `web/src/keyService.ts:45-49`; `web/src/main.tsx:1006-1015,3392,3814`; `web/src/components/RecoveryCode.tsx:108-140` | Pass `keyring_pk` in `POST /api/v1/auth/oidc/login`; add `POST /api/v1/auth/sso/keyring-binding` + initial-setup allowance; support `wrapAlg: "keyring/1"` on `PUT/GET /api/v1/me/identity`; auto-init & auto-unwrap PQ identity silently on hosted SSO; suppress banner + 28-char recovery code modal; wipe cache on logout. | **M** (3–4 d) |
| 7 | `KyMessages-Native` | `internal/sso/oauth.go:139-146`; `internal/api/sso_handlers.go:102-120` + callback; `internal/api/e2ee_identity_handlers.go:239-272`; `web/src/pqc/index.ts`; `web/src/chat/e2ee.ts:679-688`; `web/src/crypto/identity.ts:918-965`; `web/src/components/chat/EncryptionIdentity.tsx:48-99,408-425` | Pass `keyring_pk` in `POST /api/sso/kyidentity/login`; add `POST /api/auth/sso/keyring-binding`; wrap only the X-Wing backup key under `#kh=` KEK (§3.2 option (a)); keep the master signing key out of the wrap; silently commit on first open and auto-restore history on new browsers, with device verification still approved by an existing verified device; suppress banner/modal & 56-char key; wipe cache on logout. | **M** (3–5 d) |
| 8 | `KyPost-Server` | `backend/internal/sso/sso.go:684-697`; `backend/internal/api/sso_handlers.go:460-570`; `backend/internal/api/encryption_setup.go:46,74-78,99-110`; `backend/internal/api/server_auth_session.go:586-588`; `backend/internal/api/server.go:1003,1010-1012`; `backend/cmd/pgpwasm/main.go:13` (expose `xwingGenerate`/`xwingOpen`); `frontend/src/lib/keyVault.ts:41-95`; `frontend/src/pages/EncryptionSetupPage.tsx:16-90`; `frontend/src/pages/security/sections/MailKeys.tsx:60,163-170,938,1077`; `frontend/src/App.tsx:666-671` | Add POST SSO start with `keyring_pk` + `POST /api/auth/sso/keyring-binding` + initial-setup allowance; add `"keyring/1"` envelope in `keyVault.ts` saved to existing `/api/pgp/identity/envelope/keyring` slot; silently create key + enable incoming encryption on first open; satisfy `HasKey && HasRecovery` to clear `KeySetupGate`; wipe cache on logout. | **M** (3–5 d) |
| 9 | `KyCalendar` | `internal/sso/oauth.go:162-171`; `internal/api/sso_handlers.go:252,350`; `docs/superpowers/specs/2026-11-29-calendar-client-e2ee-design.md:80-86,134`; P2+ web E2EE build | Wire `keyring_pk` + `keyring-binding` into SSO handlers; add a `"keyring/1"` account-key slot in the P2+ web E2EE build, replacing the hosted recovery-code and passkey-PRF web slots (no recovery-code UI for hosted users); keep identity signing key verified-device-only. Touch points: `internal/sso/oauth.go:162-171`, `internal/api/sso_handlers.go:206,252,350`. | **S** (1–2 d delta) |
| 10 | `KyVault` (`KyVault-web`, `KyVault-backend`) | `KyVault-backend:src/sso_client.rs:242-260` (untouched) | **Unchanged for now.** Keeps Bitwarden Master Password (stock client compatibility). | **None** |

### 6.3 PR order and parallelization

```mermaid
flowchart LR
  subgraph W1["Wave 1: Foundations (all 3 in parallel)"]
    P["1. ky-primitives\nkeyringhandoff (S)"]
    U["2. ky-ui\n@busnes/ky-ui/keyring (M)"]
    I["3. KyIdentity-server\nhandoff claim + pre-provision (M)"]
  end
  subgraph W2["Wave 2: Web apps (all 5 in parallel)"]
    D["5. KyDrive (M-L)"]
    N["6. KyNotes (M)"]
    M["7. KyMessages (M)"]
    K["8. KyPost (M)"]
    C["9. KyCalendar P2+ (S)"]
  end
  subgraph W3["Wave 3: Post-web follow-up"]
    Nat["Native / desktop apps\nRFC 8252 loopback & App Links (L)"]
  end
  P --> D & N & M & K & C
  U --> D & N & M & K & C
  I --> D & N & M & K & C
  W2 --> Nat
```

- **Wave 1** (`ky-primitives`, `ky-ui`, `KyIdentity-server`) has zero mutual blocking dependencies and runs **3-way in parallel**.
- **Wave 2** (`KyDrive`, `KyNotes`, `KyMessages`, `KyPost`, `KyCalendar`) starts as soon as PRs #1–#3 merge and runs **5-way in parallel** (one worker per app repo, each syncing `ky-ui` and bumping `ky-primitives` in `go.mod`). Calendar folds #9 directly into its P2+ PRs.
- **Staging gate before launch:** Drive, Notes, Messages and Post verified end-to-end on `fsn1` staging (Calendar is excluded from this gate and from the §7 tests until its P2+ web E2EE lands; its row-9 size is the keyring delta only, on top of that unbuilt E2EE work), with the notice, SRI and `Integrity-Policy` present. KyVerify (#4) is not in the gate; it follows after launch as its own PR.
- **Wave 3** (native desktop/mobile clients) follows independently without blocking hosted web launch.
- **After launch:** `kyverify` enrollment (#4, §5.5).

---

## 7. Tests Every App Must Have

Every Wave 2 app PR (plus `KyIdentity-server` #3) must ship automated unit + integration/Playwright tests proving all eight properties below (item 8 is required; KyCalendar's land with its P2+ web E2EE work, not before) — and for each safety property, prove during verification that the test **fails without the guard** (mutation or revert) and passes with it:

1. **No prompt on first open on a trusted browser:**
   - End-to-end browser test: user completes KyIdentity onboarding (holding `kyidentity-keyring` device wrapper and pre-provisioned `v1` app key) → opens app → SSO runs with `keyring_pk` → `/keyring-handoff` auto-unlocks with zero clicks → callback strips `#kh=` → app initializes E2EE silently and renders the unlocked workspace/inbox/chat/notes/calendar with **zero** passphrase inputs, recovery-key modals, or setup banners.
   - Reload test: reloading the app tab opens encrypted data from RP IndexedDB (`CachedAppKEK`) with **zero** requests to KyIdentity and zero prompts.
   - Hash-return preservation test: starting SSO from a URL with a client fragment (e.g. `/#/settings/devices`) preserves `#kh=` across the server `302` callback and restores the original fragment afterwards.
2. **Subkey is never sent to an app server:**
   - Network/HTTP spy across every request from SSO start through key enrollment, recovery upload, and first encrypted write: assert zero occurrences of the raw 32-byte subkey (base64, base64url, or hex) and zero occurrences of `#kh=` in request URLs, headers, cookies, bodies, or server logs.
   - Server-side test confirming the persisted `"keyring/1"` envelope is opaque ciphertext that fails AES-GCM verification under any wrong key, `org_id`, `user_id`, or `key_version`.
   - Assert `CachedAppKEK.kek.extractable === false` and zero subkey/private-key material in `localStorage` or `sessionStorage`.
3. **Wrong client (and tampered coordinates / downgrade) is refused:**
   - **KyIdentity-side:** `GET/POST /api/user/keyring/handoff/{id}` and `POST .../provision-app` refuse a `client_id` the user lacks `effective_app_access` for (`403`) or a mismatched interaction (`404`); `provision-app` refuses `key_version > 1` or any existing/revoked client slot (`409`).
   - **RP-side:** Sealing a valid `#kh=` packet with any altered coordinate (`client_id` of another app, different `issuer`, `org_id`, `user_id`, `redirect_uri`, `code`, `nonce`, `kh_kv`, `kh_rv`), replaying a spent `keyring-binding` (`404`), or sending a downgraded `kh_pk` (P-256 point instead of `"xwing:1"`) fails with `decrypt_failed` / `binding_expired` / `downgrade_refused`, wipes the pending X-Wing seed, and never unlocks the app.
4. **Revoked device is refused:**
   - Revoking the browser's `device` wrapper in KyIdentity causes the next `/keyring-handoff` to receive `404`, call `forgetKeyringDevice`, and block silent handoff (`stage = 'unlock'`).
   - Ending the RP session (explicit logout or KyIdentity back-channel logout → `401`) wipes `CachedAppKEK` from RP IndexedDB and in-memory WASM/JS keys, refusing subsequent decryption until a fresh `#kh=` handoff succeeds.
5. **Recovery through the Emergency Kit:**
   - Browser A creates encrypted content (Drive file, Notes note, Chat message, Post email, Calendar event).
   - Browser B starts with completely empty IndexedDB/storage, signs in to KyIdentity, unlocks `/keyring-handoff` once with the `KYR1` Emergency Kit, opens the app, and decrypts Browser A's content automatically with **zero** app-specific recovery codes or passphrases.
6. **Fail-closed when KyIdentity is unreachable or key omitted:**
   - KyIdentity 502/network error during SSO shows the retryable error screen (bounded by `ssoroute` loop cookie) and never falls back to a passphrase or creates a duplicate key.
   - *Continue without encryption key* (`continued_without_key`) leaves a hosted user on the locked gate with *"Unlock with Krotri Account"*, never creating a new unlinked identity; admin/staff/export-only sessions bypass cleanly.
7. **Single-tenant / self-hosted golden parity:**
   - Existing local-password and generic-OIDC self-hosted encryption setup and unlock tests remain unchanged and green.
8. **No first-time key write without proven delivery (security review of #411):**
   - Per app: SSO through *Continue without encryption key*, and through a non-fresh KyIdentity session with no device wrapper, then claim the binding and attempt the first-time write; assert the step-up error, not 2xx. Revert the `delivered` check and confirm the test fails.
   - KyIdentity: `POST /api/user/keyring/handoff/{id}/provision-app` with a valid session and CSRF token but no `X-Ky-Keyring-Device`, `KYT2` claim or step-up token returns `403` and creates no `keyring_app_keys` row.
   - KyIdentity: `POST /api/user/keyring/handoff/{id}/complete` with a valid session and CSRF token, a client-set `delivered: true` and no device capability, `KYT2` claim or step-up; exchange the code and assert the ID token has `keyring_handoff.delivered == false`. Remove the server-side check and confirm the test fails.
