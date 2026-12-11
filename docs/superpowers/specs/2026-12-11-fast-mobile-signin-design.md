# Fast Mobile Re-Sign-In for Krotri's Android Apps

**Status:** Revision 2 for council review (2026-12-11). Docs-only design specification; no production code changes in this PR.  
**Request (owner, 11 Dec 2026):** With hosted native device sessions capped at **14 d idle / 30 d max** (owner decision, post #17017), *"if we are going to force regular logins to the mobile apps, it needs to be fast."*  
**Owner choices (all four adopted):**
1. **Passkey-first re-auth (launch):** Custom Tab at `id.krotri.app` goes straight to the platform passkey prompt for the hinted account; password + second factor stays as fallback; offer passkey enrolment after first successful mobile sign-in; UV passkey satisfies both factors under KyIdentity #425.
2. **Pre-expiry warning banner (launch):** Quiet inline banner a few days before the 30-day `hard_expires_at` cap so the cap never interrupts mid-task.
3. **One re-sign-in renews all Krotri apps on the phone (launch):** Align native expiry across Chat, Notes, Mail, and Drive on one device; re-auth in any app renews the others cleanly without weakening the 30-day cap or merging app keys/sessions.
4. **Krotri Auth as a sign-in broker (after launch):** Design sketch only, marked *"After launch: separate spec and council"*; no build plan.

**Builds on (and must fit without loosening):**
- [Keyring Wave 3: Android Apps on the Suite Keyring](2026-12-10-keyring-wave3-native-design.md) (`Tier 1/2/3`, Custom Tabs allow-list, verified `https://` App Links, `tap-js` / `writeNativeCallbackPage`, `setUnlockedDeviceRequired(true)`).
- Hosted session ceiling (owner decision 11 Dec 2026, audit `2026-12-11-session-lifetimes.md`, post #17017): web **8 h idle / 24 h max**, native devices **14 d idle / 30 d max**, access tokens **15 min**, OIDC refresh **8 h idle / 24 h max**, remember-me **off**, export-only **1 h**. **This spec fits those caps and never loosens any of them.**
- KyIdentity #425 (`923d6fea`, `internal/store/hosted_two_step.go`, schema v43): mandatory second factor on every hosted customer org with `grace_seconds = 0`.

**Audited baselines (`origin/<default>`, verified 2026-12-11):**

| Component | Repo | Ref | Commit |
|---|---|---|---|
| Krotri Account / IdP | `Busnes-app/KyIdentity-server` | `origin/master` | `31ea6ca3` |
| Chat server | `Busnes-app/KyMessages-Native` | `origin/main` | `9b2166f` |
| Notes server | `Busnes-app/KyNotes-server` | `origin/master` | `9f4a245` |
| Mail server | `Busnes-app/KyPost-Server` | `origin/main` | `c3e6671c` |
| Drive server | `Busnes-app/kydrive-server` | `origin/master` | `8255a3f` |
| Notes Android | `Busnes-app/KyNotes-for-Android` | `origin/feat/keyring-w3-native` (PR #15; `origin/main` @ `2476265`) | `bc1fdaf` |
| Chat Android | `Busnes-app/KyMessages-for-Android` | `origin/main` (post #17/#18/#20) | `29a37a1` |
| Mail Android | `Busnes-app/KyPost-for-Android` | `origin/main` | `975bc0fb` |
| Drive Android | `Busnes-app/KyDrive-for-Android` | `origin/main` | `4149cf1` |
| Krotri Auth Android | `Busnes-app/KyAuth-android` | `origin/main` | `30f10f1` |

Anything not directly verified in these checkouts or on real Android hardware is explicitly marked **unverified**.

---

## Scope & Out of Scope

- **In scope (launch — Pillars 1–3):**
  - Hosted multi-tenant Krotri mode only (`KYIDENTITY_TENANCY=multi` / `multi` tenancy mode across servers; hosted Krotri Android origins `{chat,notes,mail,drive}.krotri.app` and `*.staging.krotri.app`).
  - `KyIdentity-server` + `KyMessages-Native`, `KyNotes-server`, `KyPost-Server`, `kydrive-server` + the four Android apps (`KyMessages-for-Android`, `KyNotes-for-Android`, `KyPost-for-Android`, `KyDrive-for-Android`).
  - **Self-hosted / single-tenant invariant:** Self-hosted installs stay byte-identical. Every new endpoint returns `404` outside hosted multi-tenant mode, and single-tenant golden tests remain unchanged.
- **In scope as sketch only (after launch — Pillar 4):**
  - Design sketch for Krotri Auth (`KyAuth-android`) as an optional sign-in broker (§8). Explicitly no build plan, no schema commitment, and no sizing.
- **Out of scope:**
  - Changing any hosted session ceiling (`8 h / 24 h` web, `14 d / 30 d` native, `15 min` access, `1 h` export-only, remember-me off).
  - Desktop apps (Electron, `KyPost-for-Linux`, `KyPost-for-Mac`, `kydrive-desktop`), iOS apps, Vault Android, Calendar Android, and the Drive Android E2EE Vault client (separate spec).
  - Allowing Krotri Auth or any app to hold the Suite Root Key (SRK).

---

## 1. Architecture Summary

Wave 3 (`2026-12-10-keyring-wave3-native-design.md` §4) established a three-tier fail-closed lifecycle on Android:
- **Tier 1 (Confirmed revocation / sign-out / account change):** wipe cached subkey, Keystore alias, device credentials, and local E2EE/decrypted stores.
- **Tier 2 (Other verified-origin `401`):** wipe cached subkey, Keystore alias, and dead token; keep unsynced local stores until re-auth confirms the account.
- **Tier 3 (Explicit `401 session_expired` / `device_expired`):** keep the scope-bound Keystore-wrapped subkey and local stores intact; re-authenticate only.

With native sessions capped at **14 d idle / 30 d max**, Tier 3 becomes a routine monthly event. This spec turns that monthly event from four password+2FA logins across four staggered dates into **one 3–5 second passkey tap per phone per 30 days**:

1. **Passkey-first re-auth (§2):** The expiring app passes its stored account address as `login_hint` and uses a session-only re-auth mode (omitting `keyring_pk` while its Keystore-wrapped subkey is healthy) so Custom Tabs opens `id.krotri.app` straight into the platform passkey prompt, skips `/keyring-handoff` (never demanding `KYR1` if browser site data was cleared), and returns via the existing `writeNativeCallbackPage` tap-to-continue App Link.
2. **Pre-expiry warning banner (§3):** Every app server returns `hard_expires_at`, `idle_expires_at`, and `server_now` on native exchange and on a foreground session-status read. At `≤ 5 days` before `hard_expires_at` (after checking whether another app on the phone already renewed), each app displays a quiet, non-modal banner with plain one-sentence-per-line copy.
3. **Shared per-device sign-in anchor with rotating one-shot renewal (§4):** KyIdentity binds one opaque `mobile_sign_in_anchors` row (`anchor_id`, `generation`, `auth_at`, `hard_cap_at = auth_at + 30d`, `warm_until = auth_at + 8h`) to an HttpOnly non-credential browser cookie (`kyidentity_device_anchor`) scoped to `(org_id, user_id)`. Re-signing in on any one app advances `generation` and `hard_cap_at`; the other three apps on that phone silently rotate their own separate credentials against the server-verified anchor on next foreground open—with **zero extra prompts, zero Custom Tab flashes, mandatory secret rotation with reuse revocation, and zero loosening of the 30-day hard cap or 14-day idle cap**.
4. **Krotri Auth broker sketch (§8):** Deferred until after launch as a separate spec and council.

---

## 2. Pillar 1: Passkey-First Re-Auth & Post-Sign-In Enrolment (Launch)

### 2.1 Reusing and Extending `/api/auth/hosted-passkey/login/*`

`KyIdentity-server@31ea6ca3` already implements hosted passwordless passkey login in `internal/api/hosted_passkey.go:86-170` (`POST /api/auth/hosted-passkey/login/begin` and `POST /api/auth/hosted-passkey/login/finish`, mounted only in multi-tenant mode at `internal/api/server.go:278-286`) and client wrapper `web/src/hostedPasskey.ts:5-13`.

**Current gap verified in code:**
- `internal/store/hosted_passkey.go:117` defines:
  ```sql
  hosted_passkey AND status='active' AND NOT pending AND NOT password_change_required AND password_hash='' AND role='user'
  ```
  Both `Store.HostedPasskeyUser(address)` (`:120-122`) and the atomic session-creation guard `sess.ProvenHostedPasskey` (`internal/store/store.go:1274-1278`) require `hosted_passkey = TRUE AND password_hash = ''`. Today, a hosted member who signed up with an OPAQUE password and later enrolled a passkey cannot use `/api/auth/hosted-passkey/login/*`.
- `WebAuthnHandler.BeginRegistration` (`internal/api/webauthn_handlers.go:119`) sets `SignIn: noPassword`, so `web/src/webauthn.ts:62-64` requests `{ userVerification: 'preferred', residentKey: 'preferred' }` for password accounts instead of `{ userVerification: 'required', residentKey: 'required' }`, and `FinishRegistration` (`:212`) enforces `reg.UserVerified()` only when `noPassword` is true.

**Surgical changes in hosted multi-tenant mode (single-tenant unchanged):**
1. **Eligibility predicate (`hostedPasskeySignInUser`):** In hosted multi-tenant mode, `/api/auth/hosted-passkey/login/*` and `sess.ProvenHostedPasskey` admit any account matching:
   - `status = 'active'`
   - `NOT pending`
   - `NOT password_change_required` (a forced password reset can never be bypassed with a passkey)
   - `role = 'user'` (dedicated staff/org `admin` accounts keep password + 2FA)
   - belongs to a live customer org (`orgs.kind = 'customer'`, with active or export-only org status still enforced atomically by `CreateSessionForInteraction` at `internal/store/store.go:1267-1268`)
   - has at least one row in `webauthn_credentials`
   - org/group enrollment policy permits WebAuthn (`(enrollment_requirements.allowed_mask & 4) <> 0`)
   - Note: `IsHostedPasskeyOnly` (`internal/store/hosted_passkey.go:124-128`, used by `hostedStepUp` in `internal/api/stepup_handlers.go:65-70`) stays restricted to passwordless-only accounts so password-holding accounts keep existing step-up rules unless explicitly widened.
2. **Anti-enumeration (durable timing parity) & explicit address-less branch on `/begin`:** `POST /api/auth/hosted-passkey/login/begin` always returns `{ challenge, rpId, allowCredentials: [] }` (`hosted_passkey.go:100-109`). To eliminate the database-write timing oracle between eligible and unknown/ineligible addresses (where an eligible address performs a durable SQL `INSERT` while an in-memory dummy does zero DB I/O) AND avoid `webauthn_challenges.user_id`'s `NOT NULL FOREIGN KEY(user_id) REFERENCES users(id)` (`store.go:403-409`, `pg_schema.go:278-284`), add one dedicated v44 table **`webauthn_hosted_challenges`** (SQLite + PostgreSQL, cleared on backup restore in `restore.go` `restoredCleared`):
   ```sql
   CREATE TABLE webauthn_hosted_challenges (
       id         TEXT PRIMARY KEY,
       challenge  TEXT NOT NULL UNIQUE,
       kind       TEXT NOT NULL CHECK (kind IN ('addressed', 'discoverable', 'dummy')),
       user_id    TEXT NOT NULL DEFAULT '', -- non-empty ONLY when kind = 'addressed'
       expires_at TIMESTAMP NOT NULL,       -- now + 3m
       used_at    TIMESTAMP,
       created_at TIMESTAMP NOT NULL
   );
   CREATE INDEX idx_webauthn_hosted_challenges_exp ON webauthn_hosted_challenges(expires_at);
   ```
   Under the existing per-IP rate limit (`server.go:282`), **every** `/begin` call generates a fresh UUID and 32 random bytes and executes the **exact same single durable `INSERT INTO webauthn_hosted_challenges`** before responding:
   - **Non-empty `address` (eligible user):** Looks up `HostedPasskeyUser(address)` and inserts `(id, challenge, kind='addressed', user_id=u.ID, expires_at=now+3m, created_at=now)`.
   - **Non-empty `address` (unknown or ineligible user):** After the same `HostedPasskeyUser(address)` query returns `nil`, inserts `(id, challenge, kind='dummy', user_id='', expires_at=now+3m, created_at=now)`. Dummy rows execute the exact same durable table write, primary-key + unique-index maintenance, and transaction/WAL commit as eligible rows, and can **never** be spent by any `/finish` path.
   - **Empty `address == ""` (explicit address-less discoverable login, e.g., after *"Switch account"*):** Inserts `(id, challenge, kind='discoverable', user_id='', expires_at=now+3m, created_at=now)`.
   - **Uniform request-path sweep discipline:** Expired rows in `webauthn_hosted_challenges` are swept exclusively by the background cleanup ticker (`DELETE FROM webauthn_hosted_challenges WHERE expires_at <= ?` in bounded batches) and never conditionally on one `/begin` branch, keeping `/begin` request-path work uniform across all branches. Existing registration and 2FA step-up ceremonies remain untouched in `webauthn_challenges`.
3. **Verification & account binding on `/finish`:** `POST /api/auth/hosted-passkey/login/finish` enforces strict branch separation against `webauthn_hosted_challenges` and requires:
   - **When `address != ""`:** atomically consumes a single-use challenge via `UPDATE webauthn_hosted_challenges SET used_at = ? WHERE challenge = ? AND kind = 'addressed' AND user_id = ? AND used_at IS NULL AND expires_at > ?` **before** verifying the assertion, and requires exact `req.UserHandle == base64url(u.ID)` (`:127`) (pinning the assertion to the hinted/entered account!). Neither `kind = 'dummy'` nor `kind = 'discoverable'` rows can ever match.
   - **When `address == ""` (address-less *"Switch account"* ceremony):** atomically consumes a single-use challenge via `UPDATE webauthn_hosted_challenges SET used_at = ? WHERE challenge = ? AND kind = 'discoverable' AND user_id = '' AND used_at IS NULL AND expires_at > ?` **before** verifying the assertion (never accepting `kind = 'addressed'` or `kind = 'dummy'`), decodes `req.UserHandle` to `userID`, resolves `u` through the exact same `hostedPasskeySignInUser` predicate (`status='active'`, `!pending`, `!password_change_required`, `role='user'`, customer org, `allowed_mask & 4 != 0`), and verifies the credential belongs to `u`.
   - cryptographic assertion verification (`webauthn.VerifyAssertion`) **AND mandatory `assertion.UserVerified() == true`** (`:154`).
   - account lockout check (`IsAccountLocked` for `(u.ID, rateLimitIP)`): refuses locked accounts with the same generic `invalid_credential` / `account_locked` handling, and respects user disable/credential-version checks atomically in `CreateSessionForInteraction`.
   - calls `auth.respondWithSession(w, r, u, store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "webauthn"}, interactionHash, cred.ID)` (`:167-169`).
4. **Discoverable + UV registration default in hosted mode:** In multi-tenant hosted mode, `BeginRegistration` (`webauthn_handlers.go:119`) sets `SignIn: true` for all `role='user'` accounts so `web/src/webauthn.ts:62-63` requests `{ userVerification: 'required', residentKey: 'required' }`. `FinishRegistration` (`:212`) enforces `reg.UserVerified() == true` for hosted sign-in passkeys (returning `401 invalid_credential` with *"Use a passkey with device verification"* if an authenticator clears `UV`). Touch-only non-UV FIDO2 keys remain usable as a second factor *after* OPAQUE password verification if self-hosted or enrolled under a non-hosted flow, never for passwordless sign-in.

### 2.2 How a User-Verifying Passkey Meets KyIdentity #425 ("Second Factor Required")

KyIdentity #425 (`923d6fea`, `internal/store/hosted_two_step.go`, schema v43) enforces that every hosted customer org requires a second factor with `grace_seconds = 0`: an account with only a password receives a restricted enrollment-only session (`restricted: true`) that cannot access apps, OAuth, or the keyring (`TestHostedEveryPlanRequiresSecondFactorAtSignIn`, `internal/api/hosted_two_step_test.go:61-104`).

A user-verifying FIDO2/WebAuthn passkey meets #425 on both cryptographic and code-enforcement grounds:

1. **Two distinct factors proven in one phishing-resistant ceremony (NIST SP 800-63B AAL2 multi-factor cryptographic authenticator):**
   - **Factor 1 — Possession:** Proof of private-key possession bound to `rpId = "id.krotri.app"` and `origin = "https://id.krotri.app"` over a single-use 256-bit server challenge. Resistant to credential stuffing, server DB leaks, and adversary-in-the-middle phishing.
   - **Factor 2 — Inherence or Knowledge:** Local user verification on the authenticator (Android Class 3 biometric fingerprint/face, device PIN/passcode via Keyguard, or FIDO2 key PIN), attested by the `UV` bit (`0x04`) inside the signed `authenticatorData` (`assertion.UserVerified() == true`).
   - **Strict fail-closed rule:** An assertion with `UV = 0` (`!assertion.UserVerified()`) is **always refused** by `finishHostedPasskeyLogin` (`internal/api/hosted_passkey.go:154`). A possession-only tap never creates a session.
2. **Exact enforcement inside KyIdentity #425's existing SQL and OIDC machinery:**
   - **Enrolled factor view (`enrolled_factors`):** Inserting a `webauthn_credentials` row registers factor bit `4` (`webauthn`), counted as an enrolled second factor by `/api/auth/me` (PR #418, `e4d34300`, `internal/store/signin_reads.go`) and `enrollment_requirements`.
   - **Session evidence:** `finishHostedPasskeyLogin` sets `PrimaryAuthenticatedAt = &now`, `FactorAuthenticatedAt = &now`, `FactorMethod = "webauthn"`.
   - **SQL admission gate (`mfa_session_access`, `internal/store/enrollment_policy.go:319-325`):** Evaluates `primary_authenticated_at IS NOT NULL AND factor_authenticated_at IS NOT NULL AND (4 & r.allowed_mask) <> 0 AND EXISTS(SELECT 1 FROM enrolled_factors WHERE user_id = sess.user_id AND bit = 4)`. A UV passkey login satisfies every clause and clears `enrollment_only`—and automatically fails closed if an org/group admin excluded WebAuthn from `allowed_mask`!
   - **OIDC claims (`internal/oauth/authentication.go:18-42`):** Because `PrimaryAuthenticatedAt.Equal(*FactorAuthenticatedAt)`, `passkeyOnly(e)` is `true`: KyIdentity emits **`acr = "urn:kysignon:acr:mfa"`** and **`amr = ["urn:kysignon:amr:webauthn", "mfa"]`**, explicitly **omitting `"pwd"`**. Any client with `RequiresPassword` (e.g., macOS XCreds workstation login, `internal/oauth/oauth.go:488-490`) therefore never accepts a passkey-only session as password proof, while every Krotri app requiring `MFAACR` or `Factor: "mfa"` / `"passkey"` (`internal/store/app_authentication.go:51-75`) accepts it natively.

### 2.3 `login_hint` and Passkey-First Custom Tab UX

Today `KyIdentity-server/internal/api/oauth_handlers.go` does not read `login_hint`, and `InteractionDetails` (`internal/api/authorization_interactions.go:161-180`) only populates `username` when `i.UserID != ""` (an active browser session). Because a mobile Tier 3 re-auth happens after `kyidentity_session` (8 h idle / 24 h max) has already expired, `i.UserID` is always empty.

**End-to-end `login_hint` contract:**
1. **Android → App server (`POST <native-start-route>`):** On proactive pre-expiry renewal or Tier 3 re-auth (when the app holds a known account address from its stored profile), Android includes optional `"login_hint": "<address>"` in the JSON body. Omitted on fresh sign-in or after Tier 1 wipe.
2. **App server validation & forwarding:** App server validates `login_hint` syntactically only (trimmed, length `1..254`, printable ASCII `0x21..0x7E`, no whitespace or control characters; reject malformed values with `400 invalid_request`; **never query the user database on unauthenticated `/native/start`** so `login_hint` cannot become a user-existence oracle). App server appends `login_hint=<encoded>` to the returned `authorize_url`.
3. **Android authorize-URL pin (`assertNativeAuthorizeUrl`):** If Android sent `login_hint`, `KeyringProtocol.assertNativeAuthorizeUrl` verifies that `authorize_url` contains the exact matching single `login_hint` query parameter (aborting with `invalid_authorize_url` on mismatch or tampering).
4. **KyIdentity `/oauth/authorize` & `InteractionDetails`:**
   - `Authorize` (`oauth_handlers.go`) validates optional single-valued `login_hint` with the same strict ASCII syntax rule (`≤ 254` chars, printable non-whitespace; malformed → `redirectError(..., "invalid_request", ...)`).
   - `beginInteraction` already saves `q.Encode()` in `authorization_interactions.request`.
   - `GET /api/auth/authorization/{id}` (`InteractionDetails`, `authorization_interactions.go:145-181`) adds two fields:
     - `loginHint`: sanitized `q.Get("login_hint")` when `i.UserID == ""` (never DB-queried; purely echoed from the interaction's own request).
     - `nativeCallback`: `isNativeAppLinkRedirectURI(q.Get("redirect_uri"))`.
   - **Safety distinction:** Authenticated `username` (from live `i.UserID`) stays `readOnly` in `LoginView.tsx:443`. Untrusted `loginHint` is **editable** via an explicit *"Switch account"* link and is never trusted for authorization.
5. **Passkey-first rendering in `LoginView.tsx`:**
   - When `nativeCallback == true && hostedPasskey && isPasskeySupported() && (loginHint || username)` (and `!interactionDetails.requiresPassword` — i.e., normal Krotri apps):
     - Render the **passkey-first card** showing the app name (`interactionDetails.appName`) and hinted address (`loginHint`), with primary button **"Continue with passkey"** and secondary links **"Use password instead"** and **"Switch account"**.
     - On mount, automatically fire `hostedPasskeyLogin({ address: loginHint, interaction })` (`POST /api/auth/hosted-passkey/login/begin` → `navigator.credentials.get({ publicKey: { challenge, rpId, allowCredentials: [], userVerification: 'required' } })`) so Android Credential Manager presents the biometric sheet immediately with zero extra taps.
     - **Browser auto-trigger caveat (unverified on device):** W3C WebAuthn permits `navigator.credentials.get()` on page load without user activation in top-level documents, and Chromium Custom Tabs typically open Credential Manager directly; however, **auto-trigger behavior across Chrome 158, Firefox 147, and the remaining 7 Wave 3 allow-listed Custom Tabs browsers is unverified on hardware** and is a mandatory device-test item (§10.2). If a browser rejects with `NotAllowedError` / `AbortError` (no user gesture or user dismissed the sheet), `LoginView` stays quietly on the passkey-first card (no scary red error banner on dismissal) so a single tap on **"Continue with passkey"** retries with transient user activation, or **"Use password instead"** switches immediately to the OPAQUE password form (already pre-filled with `loginHint`, followed by existing KyAuth push approval / TOTP / security key 2FA!).
   - **Wrong-account passkey guard:** Because `hostedPasskeyLogin` sends `address: loginHint`, `finishHostedPasskeyLogin` checks `req.UserHandle == base64url(u.ID)`. If the user accidentally selects a different Krotri account's passkey in the Android sheet while re-authenticating `alice@krotri.app`, KyIdentity refuses with `401 invalid_credential` and the UI displays *"That passkey belongs to a different account. Try again, or tap Switch account."*—preventing accidental Tier 1 wipes of Alice's local encrypted data.

### 2.4 Session-Only Tier 3 Re-Auth (Avoiding Unnecessary `KYR1` Prompts)

A critical interaction with Wave 3 emerges when a user clears Chrome site data or switches their default browser between Day 1 and Day 30:
- On Day 1, the Android app received `#kh=` and cached its 32-byte E2EE app subkey inside Android Keystore (`noBackupFilesDir/keyring-subkey.bin`, `setUnlockedDeviceRequired(true)`).
- On Day 30 (or during proactive banner renewal on Day 27), **Tier 3 keeps that cached Keystore subkey intact**.
- If the app always sent `keyring_pk` on Tier 3 re-auth, KyIdentity would route through `/keyring-handoff`. If the browser's IndexedDB device wrapper was cleared (or the user switched from Chrome to Firefox), `/keyring-handoff` would demand the user's 28-character `KYR1` Emergency Kit—even though the Android app **already has the valid subkey in Keystore**.

**Solution — Optional `mode: "reauth"` (session-only, always fresh) on `POST <native-start-route>`:**
- When Android has a **healthy, scope-verified cached subkey in Keystore** AND is performing a Tier 3 re-auth or proactive pre-expiry renewal:
  - Android sends `POST <native-start-route>` with `{ code_challenge, code_challenge_method: "S256", mode: "reauth", login_hint }` (**omitting `keyring_pk`**; no X-Wing seed generated).
  - App server stores `sso_native_flows` with `keyring_pk_hash = ''` (mode `reauth`), omits `keyring_pk` from `authorize_url`, **unconditionally sets `prompt=login&max_age=0` on `authorize_url`**, and returns `{ authorize_url, state }`.
  - **Why `prompt=login&max_age=0` is mandatory for `mode: "reauth"`:** If the Custom Tabs browser still holds a live `kyidentity_session` cookie (e.g., the user signed into web mail 2 hours earlier), omitting `prompt=login&max_age=0` would silently reuse that warm session without showing the passkey card and—under §4.3—would leave `anchor.generation` and `hard_cap_at` unchanged! Requiring `prompt=login&max_age=0` guarantees KyIdentity (`requirements.Fresh = true`, `internal/api/oauth_handlers.go:232-239`) ALWAYS demands a fresh interactive passkey/MFA ceremony and ALWAYS advances `anchor.generation` and `hard_cap_at = now + 30d`. Android's `KeyringProtocol.assertNativeAuthorizeUrl` asserts both `prompt == "login"` and `max_age == "0"` whenever `mode == "reauth"`.
  - KyIdentity `/oauth/authorize` forces fresh interactive passkey/MFA login, sees `keyring_pk == ""`, skips `/keyring-handoff` completely after verification, mints the 60 s authorization code, and renders its existing strict-CSP `writeNativeCallbackPage` (`internal/api/oauth_handlers.go:285-288`, `internal/api/native_callback.go:43-67`: **"Continue to \<App\>"** synchronous `<a href>` link — zero JS needed!).
  - Android receives `code` + `state` in `KeyringCallbackActivity` (same verified App Link + constant-time `state` check, expecting no `#kh=` fragment) and calls `POST <native-exchange-route>` with `{ code, state, code_verifier, mode: "reauth", ... }`.
  - **Per-app exchange safety invariant:**
    - **Chat, Notes, Mail:** Exchange verifies PKCE `S256`, exchanges `code` at KyIdentity, verifies `iss`, `aud`, `sub`, `nonce`, `org_id`, SSO logout fences, and `amr`/`acr` MFA claims, and mints a fresh native credential (or rotates the existing Notes/Mail device secret) with the new `anchor_id`, `anchor_gen`, `hard_expires_at`, and `idle_expires_at`. On **Notes and Mail** (persistent device rows rotated in place), `mode: "reauth"` **preserves the existing uniquely-aliased `device_pop` key**, proves possession by signing the exchange with `ky-device-proof-v1`, and reuses the device row's recorded `(device_pop_pub, device_pop_backing)` without re-attesting (optional attestation upgrade for legacy `unattested` installs stages a separate uniquely-aliased replacement key authorized inside the old-key-signed exchange body; see §4.4). On **Chat** (which mints a new `sessions` row because expired rows may already be deleted), Android generates a fresh uniquely-aliased `org.kysecurity.messages.device_pop.v1.<new-uuid>` key attested to `attestation_challenge` and deletes the old alias only after `200 OK`. No `keyring_binding` or first-write allowance (`sso_device_key_setup` / `InitialKeyUntil`) is granted when `keyring_pk` was omitted!
    - **Drive (`kydrive-server`):** Preserves Wave 3's `delivered`-only first-mint invariant (`MintNativeDevice` requires `claims.Keyring.Delivered == true`). For `mode: "reauth"`, Drive **preserves the existing uniquely-aliased `DeviceSigningKey`** (`kydrive-device-signing-v1-<uuid>`), requires the existing non-revoked `vault-android` `device_id` plus a valid **`KyDrive-Signature`** (`kydrive-request-v1`) proving possession of that enrolled key (and matching `user_id` + `org_id` from the fresh ID token), and rotates that existing device row's `kyd_` secret and expiry while carrying forward its already-verified `device_pop_backing` without overwriting the alias or minting a brand-new unverified device! *(If upgrading a legacy `unattested` Drive device, Android stages a separate uniquely-aliased replacement key attested to `attestation_challenge`, sends it in the exchange body signed by the old `DeviceSigningKey`, and deletes the old alias only after `200 OK`; if the enrolled `DeviceSigningKey` is missing from Keystore, Android falls back to full Wave 3 `#kh=` sign-in.)*
  - **Account-switch fail-closed safety net on Android:** Before accepting a `mode: "reauth"` exchange response, `KeyringLifecycle` compares `(issuer, org_id, user_id)` against the cached subkey's AAD scope (`sameAccount`). If they differ, Android **immediately triggers Tier 1 wipe** (destroying the old subkey, Keystore alias, credentials, and local E2EE stores) and starts a full Wave 3 `#kh=` sign-in flow for the new account.
  - **Keystore invalidation / Tier 2 fallback:** Whenever the cached subkey is missing, corrupted, or invalidated (`KeyPermanentlyInvalidatedException`, or after Tier 2 `401`), Android **never** uses `mode: "reauth"`—it always runs the full Wave 3 `#kh=` flow with `keyring_pk`.

### 2.5 Offering Passkey Enrolment After First Successful Mobile Sign-In

Users who sign in for the first time on mobile with OPAQUE password + TOTP/KyAuth push should be offered one-tap passkey setup immediately—while they are already authenticated inside `id.krotri.app` Custom Tabs—so their next 30-day renewal takes 3 seconds instead of 20.

**Trigger conditions (all must hold):**
1. Native Android OIDC interaction (`isNativeAppLinkRedirectURI(redirectURI) == true`).
2. User just completed a **fresh interactive password + real second factor** (`totp` or `push`; **never** `recovery`, **never** password-only, **never** a reused warm session, **never** a passkey sign-in).
3. Account is active, `!enrollment.Restricted`, `!passwordChangeRequired`, `!exportOnly`, and `(enrollment_requirements.allowed_mask & 4) != 0` (org/group policy permits WebAuthn).
4. `len(user.WebAuthnCredentials) < maxPasskeysPerUser` (`10`, `webauthn_handlers.go:25`).
5. Browser supports WebAuthn (`isPasskeySupported()`) and has not stored a local dismissal flag (`localStorage` key `krotri:passkey-offer-dismissed:<sha256(userId)>` within the last 30 days).

**Preserving KyIdentity's operation-bound step-up invariant (zero step-up bypass):**
- `BeginRegistration` (`webauthn_handlers.go:78`) and `FinishRegistration` (`:155`) MUST continue requiring a valid operation-bound `X-KyIdentity-StepUp` grant (`POST /api/user/passkeys/register/finish`, verified at `internal/api/server.go:341-342` and `internal/api/stepup_handlers.go:24-25`).
- Inside `CreateSessionForInteraction` (`internal/store/store.go:1255-1326`), when the trigger conditions (1)–(4) hold for that exact fresh `totp`/`push` sign-in, KyIdentity atomically inserts **one** standard `step_up_tokens` row with:
  - `user_id = sess.UserID`, `session_id = sess.ID`
  - `operation = "POST /api/user/passkeys/register/finish"` (cannot authorize TOTP changes, passkey deletion, password change, or keyring writes!)
  - `factor_method = evidence.FactorMethod` (`"totp"` or `"push"`)
  - `expires_at = now + StepUpTTL` (`5 minutes`, `internal/api/stepup.go:14`)
- `respondWithSession` returns the raw single-use `enrollStepUpToken` inside the `Cache-Control: no-store` HTTPS `LoginResponse` JSON (omitted whenever trigger conditions do not hold). `LoginView` holds it in React component memory only (never `localStorage`, `sessionStorage`, cookie, or URL).
- Before redirecting to `/oauth/authorize?interaction=...`, `LoginView` renders the optional `PasskeyOffer` card:
  - **Save passkey:** calls `POST /api/user/passkeys/register/begin` + `navigator.credentials.create` (`residentKey: 'required'`, `userVerification: 'required'`, `excludeCredentials` populated so an already-synced passkey on that phone reports cleanly instead of creating a duplicate!) + `POST /api/user/passkeys/register/finish` with `X-KyIdentity-StepUp: <enrollStepUpToken>`, wipes `enrollStepUpToken` from memory in `finally`, and redirects to `/oauth/authorize?interaction=...` (continuing seamlessly into `/keyring-handoff` → `"Continue to Krotri <App>"`).
  - **Not now:** wipes `enrollStepUpToken` from memory, records the 30-day per-user-hash dismissal in `localStorage`, and redirects immediately to `/oauth/authorize?interaction=...`.
  - **Enrolling later:** Each Android app's Settings screen includes a quiet row (*"Passkey sign-in — Sign in faster with fingerprint or face"*) that opens `https://id.krotri.app/#/settings/account` (verified hash route in `web/src/route.ts:3-28` where the Account tab holds passkey enrolment) in the allow-listed Custom Tabs browser, using the standard `StepUpPrompt` flow.

---

## 3. Pillar 2: Pre-Expiry Warning Banner (Launch)

### 3.1 Server Source of Truth (`hard_expires_at`, `idle_expires_at`, `server_now`)

Android device clocks can be skewed manually or by timezone/NTP drift. The app server is always the sole authority on expiry:

1. **Fields returned on every hosted multi-tenant native session (UTC RFC 3339, `Cache-Control: no-store`; omitted in single-tenant mode):**
   ```json
   {
     "hard_expires_at": "2027-01-10T14:00:00Z",
     "idle_expires_at": "2026-12-25T14:00:00Z",
     "server_now": "2026-12-11T14:00:00Z",
     "login_hint": "alice@krotri.app",
     "anchor_bound": true
   }
   ```
   - `hard_expires_at`: absolute expiry of this native credential (`≤ anchor.auth_at + 30d`). Never moves forward on normal API traffic; moves forward only on interactive re-auth or verified anchor-backed rotation (§4).
   - `idle_expires_at`: sliding 14-day idle deadline (`min(last_active + 14d, hard_expires_at)`).
   - `server_now`: server UTC clock when the response was generated.
   - `login_hint`: user's Krotri sign-in address from the verified ID token (stored encrypted alongside the session metadata so Tier 3 re-auth can pass it back to `/native/start`).
   - `anchor_bound`: `true` when this native credential is bound to a KyIdentity `mobile_anchor`.

2. **Two delivery points per app server:**
   - **At sign-in / rotation:** returned directly in `POST <native-exchange-route>` AND `POST <anchor-renew-route>` so the app immediately knows its exact cap even offline.
   - **On foreground status sync (throttled to at most once per hour, or immediately on foreground resume when `remaining <= 5 days`):**
     - **Chat (`KyMessages-Native`):** existing `GET /api/auth/me` (`internal/api/server.go:499`, already accepts native `Bearer kyn_`) — add nested `"native_session": { hard_expires_at, idle_expires_at, server_now, anchor_bound }` for hosted native Bearer sessions.
     - **Notes (`KyNotes-server`):** add lightweight read-only `GET /api/v1/devices/self/session` (`RequireDevice`, `Cache-Control: no-store`; verified in `NotesKeyringAdapters.kt:88` that `KyNotes-server` has no device-authenticated `/me` route today).
     - **Mail (`KyPost-Server`):** add lightweight read-only `GET /api/auth/native/session` (`withMailAuth`, `Cache-Control: no-store`; keeps `GET /api/auth/me` cookie-only under `withSelfAuth`).
     - **Drive (`kydrive-server`):** existing `GET /api/vault/account` (`internal/api/vault.go:22,172-179`, already authenticated by `vaultDevice`: `Bearer kyd_` + `KyDrive-Signature`) — add `hard_expires_at`, `idle_expires_at`, `server_now`, `anchor_bound`.

3. **Clock-skew-safe local countdown on Android:**
   - Whenever the app receives `{ hard_expires_at, server_now }`, it persists `(hardExpiresAtMs, serverNowMs)` alongside `syncedElapsedMs = SystemClock.elapsedRealtime()` (and `syncedWallMs = System.currentTimeMillis()` as fallback across reboots, refreshed on the next foreground network call).
   - Remaining time while online/same boot:
     `remainingMs = (hardExpiresAtMs - serverNowMs) - max(0, SystemClock.elapsedRealtime() - syncedElapsedMs)`.
   - After a device reboot before network is reachable, fall back conservatively to `hardExpiresAtMs - System.currentTimeMillis()` until the first foreground status read re-anchors `elapsedRealtime()`.

### 3.2 Banner Trigger, Anchor Pre-Check, and Snooze Behaviour

- **Warning window:** `0 < remaining <= 5 days` (recommended default; see Owner Question Q3).
- **Pre-banner silent anchor check:** When `remaining <= 5 days` on foreground open and `anchor_bound == true`, the app first calls its foreground session-status check (which triggers `anchor-renew` if another Krotri app on the phone already re-signed in, §4.4). Only if `remaining` is **still** `≤ 5 days` after that check does the banner appear. Result: apps 2–4 never flicker a stale warning banner after App 1 renews.
- **Non-blocking placement:** Quiet inline surface banner at the top of the app's main screen (above the conversation list / note list / inbox / drive root). Never a modal dialog, never steals focus from a compose/edit screen, never interrupts an active call or upload.
- **Snooze rule:**
  - `remaining > 24 h` (Days 25–29): includes a secondary **"Later"** action that hides the banner for **24 hours** (stored locally per `(origin, hard_expires_at)`).
  - `remaining <= 24 h` (final day): **"Later"** is hidden so the quiet inline banner remains visible until the user taps **"Sign in again now"** or the cap arrives.

### 3.3 Copy (Plain, One Sentence Per Line)

All user-facing copy follows Krotri's plain-language and one-sentence-per-line rule (zero jargon: never say *"OIDC"*, *"hard cap"*, *"token"*, *"Tier 3"*, or *"anchor"*):

| Surface / State | Heading | Body (one sentence per line) | Actions |
|---|---|---|---|
| **Pre-expiry banner (`2–5 days` left)** | *(inline, no heading)* | `Your sign-in expires in {N} days.`<br>`Sign in again now so you are not interrupted later.` | Primary: `Sign in again now`<br>Secondary: `Later` |
| **Pre-expiry banner (`1–23 hours` left)** | *(inline, no heading)* | `Your sign-in expires in {H} hours.`<br>`Sign in again now so you are not interrupted.` | Primary: `Sign in again now` |
| **Pre-expiry banner (`< 1 hour` left)** | *(inline, no heading)* | `Your sign-in expires in less than an hour.`<br>`Sign in again now so you are not interrupted.` | Primary: `Sign in again now` |
| **Tier 3 expired screen (keys kept)** | `Sign in again` | `Your sign-in expired for your security.`<br>`Your encrypted data is still on this phone.` | Primary: `Sign in again` |
| **Custom Tab passkey-first screen** | `Sign in to {AppName}` | `Confirm with your fingerprint, face, or screen lock.`<br>`{loginHint}` | Primary: `Continue with passkey`<br>Links: `Use password instead` · `Switch account` |
| **Custom Tab post-first-signin passkey offer** | `Sign in faster next time` | `Save a passkey on this phone.`<br>`Next time you will only need your fingerprint or face.` | Primary: `Save passkey`<br>Secondary: `Not now` |
| **Settings row (optional later enrolment)** | `Passkey sign-in` | `Sign in faster with your fingerprint, face, or screen lock.` | Action: `Set up passkey` |

---

## 4. Pillar 3: One Re-Sign-In Renews All Krotri Apps on the Phone (Launch)

### 4.1 Design Comparison (Why Shared Anchor + Rotating Renewal Wins)

| Option | UX on Apps 2, 3, 4 | Aligned Expiry Date? | Keeps Keys & Sessions Separate? | Preserves 14 d Idle & 30 d Cap? | Verdict |
|---|---|---|---|---|---|
| **Option A (Selected): Shared per-device sign-in anchor at KyIdentity + rotating one-shot renewal** | **0 taps, 0 prompts, 0 Custom Tab flashes.** Foreground open silently rotates credential in ~150–300 ms. | **Yes** — all 4 apps align to `anchor.hard_cap_at` (`auth_at + 30d`). | **Yes** — zero shared tokens, zero shared keys, zero Android cross-app IPC. | **Yes** — `hard_expires_at <= auth_at + 30d`, mandatory rotation + reuse revocation, expired/idle apps renew only inside `≤ 8 h` warm window. | **Selected** |
| **Option B (Rejected): Warm Custom Tab on next open of each app** | **Bad UX:** Wave 3 spike proved Chrome 158 and Firefox 147 block non-gesture App Link redirects (`2026-12-10-keyring-wave3-native-design.md` §2.2), so opening Apps 2, 3, 4 would still flash a full-screen Custom Tab and require a manual *"Continue to Krotri \<App\>"* tap on each app. Apps opened > 8 h later would miss the warm cookie and re-prompt for full login. | No (staggered by install date unless anchor also added). | Yes | Yes | Rejected |
| **Option C (Rejected): Shared Android `AccountManager` / `ContentProvider` / `sharedUserId`** | Zero taps, but `sharedUserId` is deprecated (API 29+) and breaks per-app isolation; an Android broker belongs in Krotri Auth (optional, post-launch, §8). | Requires local sync | Weakens app isolation | Needs server enforcement anyway | Rejected |

### 4.2 KyIdentity Data Model & Cookie (`mobile_sign_in_anchors`)

Add one org-scoped table in `KyIdentity-server` (next schema migration, v44 at `31ea6ca3`, SQLite + PostgreSQL):

```sql
CREATE TABLE mobile_sign_in_anchors (
    id                   TEXT PRIMARY KEY,          -- random UUID (anchor_id)
    org_id               TEXT NOT NULL,             -- owning org (orgsql-scoped)
    user_id              TEXT NOT NULL,             -- owning user
    token_hash           TEXT NOT NULL UNIQUE,      -- SHA-256(raw cookie token)
    generation           INTEGER NOT NULL DEFAULT 1,-- monotonically increments ONLY on fresh interactive MFA/passkey login
    factor_method        TEXT NOT NULL,             -- verified factor ('webauthn', 'totp', or 'push'); never 'recovery' or ''
    factor_credential_id TEXT NOT NULL,             -- exact backing factor row ID: webauthn_credentials.id, native_devices.id, or mfa_methods.id
    credential_version   BIGINT NOT NULL,           -- users.credential_version at interactive login (pins primary credential state)
    auth_at              BIGINT NOT NULL,           -- UTC unix seconds of last interactive MFA/passkey login on this anchor
    hard_cap_at          BIGINT NOT NULL,           -- auth_at + 30d (strictly <= auth_at + 30*86400)
    warm_until           BIGINT NOT NULL,           -- auth_at + 8h (matches hosted web idle ceiling)
    latest_session_id    TEXT NOT NULL,             -- KyIdentity sessions.id of that interactive login (for sid while < 24h)
    revoked_at           BIGINT,                    -- NULL while live; set atomically on factor removal/logout/revoke/password-change/disable
    created_at           BIGINT NOT NULL,
    updated_at           BIGINT NOT NULL
);
CREATE INDEX idx_mobile_anchors_user   ON mobile_sign_in_anchors(org_id, user_id, revoked_at);
CREATE INDEX idx_mobile_anchors_factor ON mobile_sign_in_anchors(org_id, user_id, factor_method, factor_credential_id);

-- Durable per-anchor client-session mappings outliving the 24-hour browser sessions row
-- so single-factor removal (passkey/push/TOTP) emits anchor-scoped OIDC back-channel logout
-- for the full 30-day native lifetime + 7-day expired_anchor_renewals window.
CREATE TABLE mobile_anchor_client_sessions (
    sid        TEXT PRIMARY KEY,              -- opaque 64-hex client-scoped OIDC sid (distinct per (anchor_id, client_id))
    org_id     TEXT NOT NULL,
    anchor_id  TEXT NOT NULL REFERENCES mobile_sign_in_anchors(id) ON DELETE CASCADE,
    client_id  TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL,
    expires_at BIGINT NOT NULL,               -- anchor.hard_cap_at + 7*86400 (covers 30d native cap + 7d expired_anchor_renewals)
    created_at BIGINT NOT NULL,
    UNIQUE(anchor_id, client_id)
);
CREATE INDEX idx_mobile_anchor_client_sessions_anchor ON mobile_anchor_client_sessions(anchor_id);
CREATE INDEX idx_mobile_anchor_client_sessions_exp    ON mobile_anchor_client_sessions(expires_at);
```

**Factor-record provenance columns (v44 supporting changes):**
- **`webauthn`:** `finishHostedPasskeyLogin` (`internal/api/hosted_passkey.go:167-169`) and second-factor WebAuthn login already hold the verified `webauthn_credentials.id` (`cred.ID`) and pass it into session/anchor creation as `factor_credential_id`.
- **`push`:** Add nullable `approved_device_id TEXT` to `mfa_challenges` (v44 migration), written atomically inside `RespondPushChallenge` when a paired `native_devices` row approves a login challenge; `PushPoll` reads `challenge.ApprovedDeviceID` and passes that exact `native_devices.id` as `factor_credential_id`.
- **`totp`:** `VerifyTOTP` reads the verified `mfa_methods.id` (`method_type = 'totp'`) as `factor_credential_id`. Update `Store.SetMFAMethod` (`internal/store/store.go:2260-2269`) so `ON CONFLICT(user_id, method_type) DO UPDATE` also sets `id = excluded.id` and `created_at = excluded.created_at` (ensuring rotating/replacing a TOTP secret mints a new `mfa_methods.id` and invalidates prior TOTP-bound anchors).

**Browser correlation cookie (`kyidentity_device_anchor`):**
- Set by `KyIdentity-server` only in hosted multi-tenant mode during a **native Android callback** (`isNativeAppLinkRedirectURI(redirectURI)`) login.
- Value: 32 random bytes hex (`64` chars), stored hashed (`SHA-256`) in `mobile_sign_in_anchors.token_hash`.
- Attributes: `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000` (1 year; rotated whenever a new anchor is created).
- **Non-credential invariant:** `kyidentity_device_anchor` **NEVER authenticates any request**, never mints a session, and never bypasses login or MFA. It is purely an opaque correlation key identifying *"this phone's Custom Tabs browser"* for the authenticated `(org_id, user_id)`.
- **Per-user cap:** At most **20 live anchors per user** (evicting oldest `updated_at` beyond 20) to bound table growth if a user clears cookies repeatedly.

### 4.3 Anchor Lifecycle & ID Token Claim

1. **On fresh interactive MFA / UV-passkey login for a native Android OIDC interaction:**
   - Inside the login transaction (`CreateSessionForInteraction`), KyIdentity reads `kyidentity_device_anchor` from the request cookie (if present) and looks up `mobile_sign_in_anchors` matching `(token_hash, org_id = user.Org(), user_id = user.ID, revoked_at IS NULL)`.
   - **If a live matching anchor exists:** atomically update it:
     - `generation = generation + 1`
     - `factor_method = evidence.FactorMethod` (`"webauthn"`, `"totp"`, or `"push"`; recovery-code sign-ins never create or advance an anchor)
     - `factor_credential_id = evidence.FactorCredentialID` (exact `webauthn_credentials.id`, `native_devices.id`, or `mfa_methods.id`; never empty)
     - `credential_version = user.CredentialVersion` (`users.credential_version` snapshot from the same write transaction)
     - `auth_at = now`
     - `hard_cap_at = now + 30d`
     - `warm_until = now + 8h`
     - `latest_session_id = sess.ID`
     - `updated_at = now`
   - **If no cookie, expired/revoked anchor, or cookie belongs to a different `(org_id, user_id)` (shared phone!):** ignore any foreign anchor completely, insert a brand-new `mobile_sign_in_anchors` row (`id = uuid.NewString()`, `generation = 1`, `factor_method`, `factor_credential_id`, `credential_version = user.CredentialVersion`, `auth_at = now`, `hard_cap_at = now + 30d`, `warm_until = now + 8h`, `latest_session_id = sess.ID`), and overwrite `kyidentity_device_anchor` with the new random token.
   - **Browser correlation loss / anchor discontinuity (explicit non-goal of server auto-rebinding):** If the user clears browser site data or switches to a different Custom Tabs browser, the browser no longer sends the old `kyidentity_device_anchor` cookie, so the next interactive re-auth creates a brand-new anchor `A2` while the remaining apps on the phone stay bound to `A1` (whose `generation` no longer advances). Those remaining apps will see `409 anchor_not_advanced` / `401 session_expired` on `A1` and will each perform **one** interactive 3–5 s passkey-first `mode: "reauth"` (still zero `KYR1` prompt!) on their next expiry or banner tap, which binds each of them onto `A2` and re-aligns the entire phone from then on. **Why KyIdentity MUST NOT auto-rebind old `A1` apps onto `A2` server-side:** KyIdentity cannot distinguish *"Alice cleared cookies on Phone 1"* from *"Alice signed in on a second device Phone 2"*. Auto-extending `A1` from `A2` would allow a routine login on Phone 2 to keep a lost or stolen Phone 1 alive indefinitely.
   - Store `anchor_id` and `anchor_generation` on the `authorization_codes` row minted for this native flow.
2. **On warm-session OIDC authorization (browser already had a live `kyidentity_session`, no new interactive login):**
   - Look up the live `mobile_sign_in_anchors` row matching `(cookie token_hash, org_id, user_id, revoked_at IS NULL, hard_cap_at > now)`.
   - **Do NOT increment `generation` and do NOT extend `hard_cap_at` or `warm_until`!** Simply attach the existing `(anchor_id, generation)` to the `authorization_codes` row. (If the browser had no live anchor yet—e.g., user signed in on web first, then opened a native app within 8 h—create a new anchor only when `sess` carries a non-empty `factor_credential_id` for `webauthn`/`totp`/`push` persisted on `sessions` at login, with `auth_at = sess.PrimaryAuthenticatedAt`, `hard_cap_at = sess.PrimaryAuthenticatedAt + 30d`, `warm_until = sess.PrimaryAuthenticatedAt + 8h`, and `credential_version = user.CredentialVersion` so the cap still counts strictly from the actual interactive sign-in time and stays bound to the exact credential!)
3. **ID Token claim (`mobile_anchor` + durable anchor-scoped `sid`, native Android callbacks in hosted multi-tenant mode only):**
   When `ExchangeAuthorizationCode` mints an ID token (`internal/oauth/oauth.go:718-749`) for a code carrying an `anchor_id`, KyIdentity calls `EnsureMobileAnchorClientSession(anchor.id, client_id, user.ID, anchor.hard_cap_at + 7d)` to mint/reuse a durable opaque client-scoped `sid` in `mobile_anchor_client_sessions` (updating `expires_at = max(expires_at, anchor.hard_cap_at + 7d)` when the anchor advances) and emits THAT durable `sid` as the ID token's standard `sid` claim alongside:
   ```json
   "mobile_anchor": {
     "id": "550e8400-e29b-41d4-a716-446655440000",
     "generation": 2,
     "auth_at": 1799395200,
     "hard_cap_at": 1801987200
   }
   ```
   Every app server reads `claims.MobileAnchor` and `claims.SID` at `/native/exchange`, stores `anchor_id`, `anchor_gen`, and `sso_sid = claims.SID` on its native session/device row, and sets:
   - `hard_expires_at = min(now + 30d, claims.MobileAnchor.HardCapAt)`
   - `idle_expires_at = min(now + 14d, hard_expires_at)`
   Result: every Krotri app on the same phone aligns to the exact same `hard_expires_at` and remains durably addressable by standard `sid`-scoped OIDC back-channel logout for the full 30-day native lifetime (even after the 24-hour browser `sessions` row has been swept).

### 4.4 Server-to-Server Anchor Verification & Rotating One-Shot Renewal

**KyIdentity endpoint (hosted multi-tenant only; `404` in single-tenant):**
- `POST /api/suite/mobile-anchor/verify` (`Cache-Control: no-store`, confidential OAuth client Basic Auth `client_id:client_secret` verified via existing constant-time client auth, rate-limited per client).
- Request body: `{ "anchor_id": "<uuid>", "sub": "<user_id>", "min_generation": 2 }`.
- KyIdentity checks atomically in one read (+ `EnsureMobileAnchorClientSession` write if valid):
  1. Caller is an enabled confidential client with `ClientAccessAllowed(sub, client_id)`.
  2. User is `status = 'active'`, `!password_change_required`, org is `status = 'active'` (never `export_only` or `suspended`).
  3. `mobile_sign_in_anchors` row exists for `(id = anchor_id, org_id = user.org_id, user_id = sub)` with `revoked_at IS NULL`.
  4. Both live policy AND exact backing-credential integrity still hold:
     - `users.credential_version == anchor.credential_version` (primary credential has not changed).
     - `anchor.factor_method` (`'webauthn'`, `'totp'`, or `'push'`) still satisfies live `enrollment_requirements` and `enrolled_factors` (mirroring `forwardEnrollment.permits` in `internal/store/forward_auth.go:301-328`, which explicitly handles evidence that outlives its 24 h `sessions` row!).
     - The **exact backing credential record** (`anchor.factor_credential_id`) still exists and is active for `sub`:
       - `factor_method = 'webauthn'`: `EXISTS(SELECT 1 FROM webauthn_credentials WHERE id = anchor.factor_credential_id AND user_id = sub)`
       - `factor_method = 'push'`: `EXISTS(SELECT 1 FROM native_devices WHERE id = anchor.factor_credential_id AND user_id = sub AND is_mfa_approver = TRUE)`
       - `factor_method = 'totp'`: `EXISTS(SELECT 1 FROM mfa_methods WHERE id = anchor.factor_credential_id AND user_id = sub AND method_type = 'totp')`
     If an admin narrowed `allowed_mask`, or the specific passkey / push device / TOTP secret that minted the anchor was deleted, disabled as approver, or rotated—even when another passkey or factor remains enrolled—`verify` fails closed (`active: false, revoked: true` when `revoked_at IS NOT NULL` or the backing credential is gone).
  5. `anchor.generation >= min_generation`, `anchor.hard_cap_at > now`, and `anchor.hard_cap_at <= anchor.auth_at + 30d`.
  6. Call `EnsureMobileAnchorClientSession(anchor.id, client_id, sub, anchor.hard_cap_at + 7d)` to obtain/extend the durable per-`(anchor_id, client_id)` `sid` (extending `expires_at = max(expires_at, anchor.hard_cap_at + 7d)`) and ALWAYS return that non-empty durable `sid`—even when `anchor.latest_session_id` has already expired and been swept past 24 hours—so anchor-scoped back-channel logout covers every renewed native session for its entire 30-day lifetime. (Subject-scoped back-channel logout continues to cover user-wide revocations.)
- Response (`200 OK`):
  - If active and advanced: `{ "active": true, "generation": 2, "auth_at": 1799395200, "hard_cap_at": 1801987200, "warm_until": 1799424000, "sid": "<client-sid>" }`.
  - If unchanged (`generation < min_generation`): `{ "active": true, "unchanged": true }` (never leaks timestamps of another user).
  - If revoked, missing, expired, or access denied: `{ "active": false, "revoked": <bool> }` (never returns `404` vs `403` for cross-org probing; `revoked: true` when the row belonged to `(org_id, sub)` and either `revoked_at IS NOT NULL` or its backing `factor_credential_id` was removed/rotated).

**Per-install device-proof protocol (`ky-device-proof-v1` / `kydrive-request-v1`), proof of hardware backing, and shared atomic nonces:**
A copied bearer/device secret alone MUST NEVER authorize staging or activating a successor credential. All four elements of the device-proof protocol are fixed below:

1. **Versioned wire encoding & canonical transcript:**
   - **Drive (`kydrive-server`)** reuses its existing versioned protocol **`kydrive-request-v1`** (`kydrive-server/internal/api/devicesig.go:25-105`: `KyDrive-Date`, `KyDrive-Nonce`, `KyDrive-Content-SHA256`, `KyDrive-Signature`, pipe-joined `"kydrive-request-v1"` transcript with canonical `KY_APP_URL` origin, method, request URI, headers digest, and body SHA-256) on `POST /api/sso/kysignon/native/anchor-renew`, `/ack`, and `mode: "reauth"` exchange.
   - **Chat, Notes, and Mail** use one shared, explicitly versioned wire protocol **`ky-device-proof-v1`** (shared helper across all three servers, with cross-language Go + Kotlin golden test vectors). Every request to **both** Phase 1 (`POST <anchor-renew-route>`) **and** Phase 2 (`POST <anchor-renew-route>/ack`) MUST carry exactly one occurrence of each of four HTTP headers (any duplicate header line → `401`):
     - `X-Ky-Device-Proof-Version`: literal ASCII `"1"` (any other value → `401`).
     - `X-Ky-Device-Proof-Timestamp`: canonical base-10 ASCII Unix UTC seconds (`strconv.FormatInt(ts, 10) == raw`, no leading zeros/sign/whitespace), strictly within **`±300 s`** of server UTC time.
     - `X-Ky-Device-Proof-Nonce`: exactly **16 cryptographically random bytes**, encoded as **unpadded base64url (RFC 4648 §5, exact length 22 ASCII chars)**, decoded and length-checked (`len == 16`).
     - `X-Ky-Device-Proof`: canonical signature bytes encoded as **unpadded base64url (RFC 4648 §5, exact length 86 ASCII chars)** (see item 2).
   - **Canonical transcript (`ky-device-proof-v1`):** Join the following 7 UTF-8 fields with ASCII LF (`0x0A`, `"\n"`), with no trailing newline:
     1. `"ky-device-proof-v1"` (domain + version separator)
     2. Canonical server origin `scheme://host[:port]` derived strictly from the server's configured `KY_APP_URL` (lowercased scheme and host, default `:443` stripped; **never** from the untrusted `Host` header, preventing cross-service replay)
     3. Uppercase HTTP method (`"POST"`)
     4. Exact `r.URL.EscapedPath()` (mounted route path only; endpoints enforce `r.URL.RawQuery == ""` to eliminate query-smuggling ambiguity)
     5. `X-Ky-Device-Proof-Timestamp` (validated canonical decimal string)
     6. `X-Ky-Device-Proof-Nonce` (validated 22-char unpadded base64url string)
     7. Lowercase hex SHA-256 of the exact raw HTTP request body bytes (64 lowercase hex chars; server caps request body at `8 KiB` via `http.MaxBytesReader`, reads it once in full, verifies the signature over those exact bytes, and passes the identical verified byte slice to JSON decoding).
     - **Delimiter-injection guard:** If any field is empty or contains `\n`, `\r`, or `\x00`, reject with `401` immediately before hashing or signature verification.

2. **Public key format, signature encoding, and low-`s` canonicalization:**
   - **Key algorithm & enrollment format:** ECDSA over NIST P-256 (`secp256r1`) with SHA-256 (`SHA256withECDSA`). On `POST <native-exchange-route>`, Android sends `device_pop_public_key` as unpadded base64url-encoded ASN.1 DER **SubjectPublicKeyInfo (SPKI)** (RFC 5280). The server parses it with `x509.ParsePKIXPublicKey`, enforces `*ecdsa.PublicKey` on `elliptic.P256()`, validates the point via `ecdh.P256().NewPublicKey` (on-curve, non-identity), and stores canonical SPKI bytes (`device_pop_pub`).
   - **Canonical signature format (`ky-device-proof-v1`):** Fixed-width **64-byte IEEE P1363 raw `r || s`** (32-byte big-endian `r` concatenated with 32-byte big-endian `s`) **normalized to low-`s`** (`1 <= r < N`, `1 <= s <= N/2`, where `N` is the P-256 group order), encoded as unpadded base64url (exact 86 ASCII chars). Android converts Android Keystore's ASN.1 DER `SHA256withECDSA` output into 64-byte `r || s` and replaces `s = N - s` whenever `s > N/2`. The server decodes exact 64 bytes and **strictly rejects** `r == 0`, `r >= N`, `s == 0`, or **`s > N/2`** before calling `ecdsa.Verify(pub, sha256(transcript), r, s)`—eliminating both ASN.1 BER/DER malleability and ECDSA `s`-malleability.
   - *(Drive `kydrive-request-v1` keeps its existing standard-base64 DER encoding in `devicesig.go:83` for wire compatibility with shipped `KyDrive-for-Android` clients.)*

3. **Proof of hardware backing (Android Key Attestation) & unattested-device behavior:**
   - **Honest backing terminology:** A device-proof key is called **hardware-backed** ONLY when the server cryptographically verifies Android Key Attestation proving `TrustedEnvironment` or `StrongBox` backing (or, on client diagnostics, verified Android `KeyInfo.getSecurityLevel() ∈ {SECURITY_LEVEL_TRUSTED_ENVIRONMENT, SECURITY_LEVEL_STRONGBOX}` paired with server attestation). An unattested key is NEVER labelled hardware-backed.
   - **Attestation enrollment & `mode: "reauth"` key-preservation flow (all four apps, including Drive's `DeviceSigningKey.kt` updated in `F5b`):**
     - **Unique per-enrollment Keystore aliases (never overwrite an active alias in place):** Every app uses a unique per-enrollment Keystore alias (`alias = "org.kysecurity.<product>.device_pop.v1.<uuid>"` on Chat/Notes/Mail; existing `"kydrive-device-signing-v1-<uuid>"` on Drive, `DeviceSigningKey.kt:33-36`), persisted alongside the session/device metadata. Generating a new key never destroys a live key before exchange commits; any superseded alias is deleted strictly after the server returns `200 OK` (and deleted on failure/cancel without touching the existing alias).
     - **Fresh link / full Wave 3 `#kh=` sign-in (and Chat `mode: "reauth"`, which mints a new `sessions` row):**
       - `POST <native-start-route>` generates a fresh 32-byte random **`attestation_challenge`** (unpadded base64url), stores it on the `sso_native_flows` row (18-min TTL), and returns it alongside `authorize_url` and `state`.
       - Android generates a new uniquely-aliased non-exportable P-256 key in `AndroidKeyStore` (`PURPOSE_SIGN`, `DIGEST_SHA256`, `allowBackup="false"`, requesting `setIsStrongBoxBacked(true)` with fallback to TEE `setIsStrongBoxBacked(false)` on `StrongBoxUnavailableException`) with `.setAttestationChallenge(attestationChallenge)` (falling back to non-attested key generation only if the OEM Keymaster throws `ProviderException` on attestation).
       - On `POST <native-exchange-route>`, Android submits `device_pop_public_key` and optional `device_pop_attestation_chain` (X.509 DER certificate chain, base64 list, capped at `<= 8` certificates and `<= 16 KiB` total).
     - **Device-preserving `mode: "reauth"` on Notes, Mail, and Drive (persistent device rows rotated in place):**
       - Android **preserves its existing enrolled Keystore alias** and signs `POST <native-exchange-route>` (`mode: "reauth"`) with that existing key (`ky-device-proof-v1` on Notes/Mail; `kydrive-request-v1` on Drive). The server verifies the signature against the stored `device_pop_pub` / `pubkey` and **reuses the device row's already-verified `(device_pop_pub, device_pop_backing)`** without re-attesting against a new challenge.
       - *Optional attestation upgrade for legacy `unattested` installs:* When a previously linked Notes/Mail/Drive device has `device_pop_backing = 'unattested'`, Android may stage a **separate** uniquely-aliased replacement key attested to `sso_native_flows.attestation_challenge` and include `{ replacement_device_pop_public_key, replacement_device_pop_attestation_chain }` inside the exchange body **signed by the old enrolled key**—explicitly authorizing an atomic key swap on commit, deleting the old alias only after `200 OK` (and leaving the old key intact on any error). If the enrolled key is missing from Keystore, Android falls back to full Wave 3 `#kh=` sign-in.
     - **Server attestation verification:** Whenever an attestation chain is submitted (fresh link, Chat `mode: "reauth"`, or explicit legacy upgrade), the server verifies: (a) leaf certificate public key byte-equals the submitted public key; (b) certificate chain signatures and validity chain up to a pinned **Google Hardware Attestation Root CA** (checking Google's published attestation revocation list when configured); (c) Android Key Attestation X.509 extension OID `1.3.6.1.4.1.11129.2.1.17` has `attestationChallenge == sso_native_flows.attestation_challenge`, **both** `attestationSecurityLevel` and `keymasterSecurityLevel` in `{TrustedEnvironment (1), StrongBox (2)}` (never `Software (0)`), `softwareEnforced.attestationApplicationId` matching the pinned Krotri Android APK package name and signing-certificate SHA-256 digest, and `teeEnforced` fields confirming `origin == GENERATED`, `algorithm == EC`, `ecCurve == P-256`, and `purpose` containing `SIGN`.
     - Only when all checks pass (or are carried forward from an already-verified device row on `mode: "reauth"`) does the server persist `device_pop_backing = 'strongbox'` or `'tee'` and set `anchor_bound = true`.
   - **What happens on devices without verified hardware attestation (explicit fail-closed fallback, zero user lockout):**
     - On devices where attestation is absent, fails verification, reports `Software (0)`, or comes from an unverified root (e.g., software-only Keystore, broken OEM Keymaster provisioning, or emulators; note that privacy ROMs such as GrapheneOS on Pixel preserve factory hardware attestation chains and pass verification):
       - The server records `device_pop_backing = 'unattested'` (audited explicitly; never mislabelled hardware-backed) and sets **`anchor_bound = false`** on the native credential.
       - **`POST <anchor-renew-route>` and `/ack` refuse any credential whose `device_pop_backing NOT IN ('strongbox', 'tee')`** (`401 device_attestation_required` with zero state mutation).
       - The app continues working completely on that device: it keeps its Tier 3 session, receives the pre-expiry warning banner (§3), and renews cleanly via the **3–5 second interactive passkey-first `mode: "reauth"`** flow (§2.4, zero `KYR1` prompt, Keystore subkey preserved)—just without silent cross-app `anchor-renew`.

4. **Shared atomic nonce storage across replicas (no in-memory-only replay cache in replicated mode):**
   - Hosted Krotri runs multiple replicas of every app server behind a load balancer on PostgreSQL; an in-memory replay map would allow replaying a signed request to a second replica within `±300 s`.
   - **Drive (`kydrive-server`)** reuses its existing PostgreSQL-backed `sharedReplay` (`kydrive-server/internal/api/server.go:247-265`, `internal/store/shared.go:97-104`, `shared_spent` table, `kind = "device:" + deviceID`, TTL `2 * deviceSkew = 10m`), failing closed (`503`) if shared state is unavailable.
   - **Chat (`KyMessages-Native`), Notes (`KyNotes-server`), and Mail (`KyPost-Server`)** each add a shared DB table **`device_proof_nonces`** (SQLite + PostgreSQL, cleared on backup restore in `restore.go`):
     ```sql
     CREATE TABLE device_proof_nonces (
         scope      TEXT NOT NULL,     -- device_id / session_id (or expired credential_hash)
         nonce_hash TEXT NOT NULL,     -- SHA-256(decoded 16-byte nonce)
         expires_at BIGINT NOT NULL,   -- UTC unix seconds: now + 600 (2 * 300s skew window)
         PRIMARY KEY (scope, nonce_hash)
     );
     CREATE INDEX idx_device_proof_nonces_exp ON device_proof_nonces(expires_at);
     ```
   - **Atomic single-use claim across replicas:**
     ```sql
     INSERT INTO device_proof_nonces (scope, nonce_hash, expires_at)
     VALUES (?, ?, ?)
     ON CONFLICT (scope, nonce_hash) DO UPDATE
         SET expires_at = EXCLUDED.expires_at
         WHERE device_proof_nonces.expires_at <= ?
     ```
     `RowsAffected() == 1` claims the nonce atomically; `RowsAffected() == 0` rejects the replay immediately with `401` and zero state mutation.
   - **Ordering & fail-closed guarantees:** The server verifies the timestamp window (`±300 s`), credential secret hash, `device_pop_backing IN ('strongbox', 'tee')`, AND P-256 low-`s` signature **before** writing to `device_proof_nonces` (preventing unauthenticated nonce-table spam), claims the nonce **before** mutating Phase 1 or Phase 2 state, and **fails closed (`503`)** if the database write fails (never falling back to a process-local memory map in multi-tenant/replicated mode). Expired rows are swept periodically (`DELETE FROM device_proof_nonces WHERE expires_at <= ?`) and bounded by the `5/min` per-device rate limit (`≤ 50` rows per device per 10-minute window).

**Per-app rotating renewal endpoints (Phase 1 stage & Phase 2 activate — both require verified hardware-attested device proof):**
- **Chat:** `POST /api/sso/kyidentity/native/anchor-renew` and `/ack` (`Authorization: Bearer kyn_...` + **`ky-device-proof-v1`** headers)
- **Notes:** `POST /api/v1/auth/native/oidc/anchor-renew` and `/ack` (`X-Kynotes-Device-Id` + `X-Kynotes-Device-Secret` + **`ky-device-proof-v1`** headers)
- **Mail:** `POST /api/auth/native/oidc/anchor-renew` and `/ack` (`X-Kypost-Device-Id` + `X-Kypost-Device-Secret` + **`ky-device-proof-v1`** headers)
- **Drive:** `POST /api/sso/kysignon/native/anchor-renew` and `/ack` (`Authorization: Bearer kyd_...` + **`kydrive-request-v1`** headers from hardware-attested `DeviceSigningKey`, restricted to `platform == "vault-android"`)

**Bounded, sender-constrained expired-renewal record (`expired_anchor_renewals`) — uniform across ALL four apps:**
Because ordinary API routes strictly reject expired credentials (and **Chat (`KyMessages-Native`)** deletes expired `sessions` rows on first sight in `GetSession` and in `CleanExpiredSessions`, `internal/store/sqlstore.go:933-947`, leaving only a bare `session_revocations` hash tombstone with no `device_pop_pub` or anchor metadata), silent renewal of a recently expired app within the 8-hour `warm_until` window requires an explicit, short-lived, sender-constrained record that is completely separate from live session auth.

**Decision (all four apps — Chat, Notes, Mail, Drive):** Every app keeps a dedicated, bounded **`expired_anchor_renewals`** record (`drive_expired_anchor_renewals` on Drive; `ExpiredAnchorRenewals` store table/collection on Mail) with its own short, fixed, non-extendable lifetime of **7 days past expiry** (`renewal_expires_at = expired_at + 7d`). Any app expired longer than **7 days** (or whose phone anchor is older than **`warm_until` = 8 hours**) cannot use `anchor-renew` and **must** complete interactive passkey-first `mode: "reauth"` (§2.4).

```sql
CREATE TABLE expired_anchor_renewals (
    credential_hash          TEXT PRIMARY KEY,  -- SHA-256(expired bearer/device secret)
    org_id                   TEXT NOT NULL,
    user_id                  TEXT NOT NULL,
    sso_subject              TEXT NOT NULL,     -- KyIdentity sub
    device_or_session_id     TEXT NOT NULL,     -- existing device_id (Notes/Mail/Drive) or prior session_id (Chat)
    device_pop_pub           TEXT NOT NULL,     -- canonical P-256 SPKI (mandatory, never empty)
    device_pop_backing       TEXT NOT NULL CHECK (device_pop_backing IN ('strongbox', 'tee')),
    anchor_id                TEXT NOT NULL,     -- KyIdentity mobile_sign_in_anchors.id
    anchor_gen               INTEGER NOT NULL,  -- generation at expiry
    expired_at               BIGINT NOT NULL,   -- min(idle_expires_at, hard_expires_at)
    renewal_expires_at       BIGINT NOT NULL,   -- expired_at + 7*86400 (short, fixed, non-extendable!)
    pending_secret_hash      TEXT,              -- Phase 1 staged successor hash (NULL until Phase 1)
    pending_rotation_id      TEXT,
    pending_stage_seq        INTEGER,
    pending_expires_at       BIGINT,            -- now + 5m
    pending_anchor_gen       INTEGER,
    pending_hard_expires_at  BIGINT,
    pending_idle_expires_at  BIGINT,
    pending_sso_issued_at    BIGINT,
    pending_sso_sid          TEXT,
    created_at               BIGINT NOT NULL
);
CREATE INDEX idx_expired_anchor_renewals_user ON expired_anchor_renewals(org_id, user_id);
CREATE INDEX idx_expired_anchor_renewals_exp  ON expired_anchor_renewals(renewal_expires_at);
```

**Per-app expired-renewal contract:**

| App Server | How `expired_anchor_renewals` is populated | How Phase 2 `/ack` commits & cleans up | Deletion on revocation & sweep |
|---|---|---|---|
| **Chat (`KyMessages-Native`)** | In the **same transaction** as deleting an expired hosted native row from `sessions` (both first-sight expiry in `GetSession` and batch `CleanExpiredSessions`, `sqlstore.go:933-947`, preserving call-seat delete triggers!), if `anchor_id != ''` and `device_pop_backing IN ('strongbox','tee')` and `now < expired_at + 7d`, insert into `expired_anchor_renewals` alongside the existing `expired = 1` `session_revocations` tombstone. If `anchor-renew` arrives before the sweep deleted an already-expired `sessions` row, atomically retire the `sessions` row into `expired_anchor_renewals` + `session_revocations(expired=1)` first. | Atomically inserts the new live `sessions` row (with `last_committed_rotation_id`, `last_committed_stage_seq`, `auth_time = anchor.auth_at`, `device_pop_pub`, `device_pop_backing`), deletes the `expired_anchor_renewals` row, and upgrades the old `credential_hash` in `session_revocations` to a 100-day `rotated` tombstone (`rotated_at = now`, `successor_session_id`). | `DELETE FROM expired_anchor_renewals` atomically inside `RevokeSessionToken`, `DeleteUserSessions`, `ApplySSOLogout`, `EraseUser`, `PurgeTenantRows`, and `restore.go`. Periodic sweep deletes `renewal_expires_at <= now`. |
| **Notes (`KyNotes-server`)** | `devices` rows are NOT deleted on expiry (they own `ON DELETE CASCADE` E2EE `user_identities`, `key_envelopes`, and `device_containers`, `0002_devices.sql`). On first-sight expiry in `RequireDevice` (or lazily inside `anchor-renew` for an unswept expired `devices` row with `anchor_id != ''` and `device_pop_backing IN ('strongbox','tee')` and `now < expired_at + 7d`), upsert the bounded `expired_anchor_renewals` row (`device_or_session_id = devices.id`, `renewal_expires_at = expired_at + 7d`). | Atomically rotates `devices.secret_hash`, `anchor_gen`, `expires_at`, `hard_expires_at`, `last_committed_rotation_id`, `last_committed_stage_seq` in place (preserving E2EE identity/envelopes), deletes the `expired_anchor_renewals` row, and inserts old `secret_hash` into `rotated_device_secrets` (100 d). | `DELETE FROM expired_anchor_renewals` atomically inside device revocation, `ApplySSOLogout`, user disable/erasure, org purge, and `restore.go`. Periodic sweep deletes `renewal_expires_at <= now`. |
| **Mail (`KyPost-Server`)** | `NativeDevice` rows are NOT deleted on expiry (they hold push tokens and PGP enrollment state; `upsertNativeDeviceTx` carries fields forward). On first-sight expiry or lazily inside `anchor-renew` (within `now < expired_at + 7d` and `device_pop_backing IN ('strongbox','tee')`), record a bounded `ExpiredAnchorRenewals` entry referencing `DeviceID` with `renewal_expires_at = expired_at + 7d`. | Atomically updates `NativeDevice` secret hash, `AnchorGen`, `ExpiresAt`, `HardExpiresAt`, `LastCommittedRotationID`, `LastCommittedStageSeq` in place, deletes the `ExpiredAnchorRenewals` entry, and appends old hash to `RotatedNativeSecrets` (100 d). | Delete matching `ExpiredAnchorRenewals` atomically on device/user revocation, back-channel logout, account disable/erasure, and restore. Periodic sweep deletes `renewal_expires_at <= now`. |
| **Drive (`kydrive-server`)** | `drive_devices` rows stay until `PruneDevices` (`devices.go:393`) for `device_expired`/`device_revoked` distinction. On first-sight expiry or lazily inside `anchor-renew` for an expired `vault-android` row (`anchor_id != ''`, `device_pop_backing IN ('strongbox','tee')`, `now < expired_at + 7d`), upsert `drive_expired_anchor_renewals` (`renewal_expires_at = expired_at + 7d`, FK `ON DELETE CASCADE` on `drive_devices(id)`). | Atomically updates `drive_devices.hash`, `anchor_gen`, `expires_at`, `hard_expires_at`, `last_committed_rotation_id`, `last_committed_stage_seq` in place, deletes the `drive_expired_anchor_renewals` row, and inserts old hash into `drive_rotated_tokens` (100 d). | `DELETE FROM drive_expired_anchor_renewals` atomically on device revocation, back-channel logout, user disable/erasure, `PruneDevices` (`renewal_expires_at <= now`), and restore. |

**How this keeps the 30-day absolute cap and 14-day idle cap real:**
1. **Zero live-API access after expiry:** Ordinary API middleware (`currentUser`, `RequireDevice`, `withMailAuth`, `vaultDevice`) NEVER queries `expired_anchor_renewals` and strictly refuses every request once `now >= min(idle_expires_at, hard_expires_at)` with `401 session_expired` / `device_expired` (Chat deletes the live `sessions` row and retires call seats immediately).
2. **An expired record cannot self-renew or stretch an old 30-day window:** Redeeming an `expired_anchor_renewals` row requires **all five** conditions simultaneously: (a) a fresh interactive UV-passkey or password+2FA login at KyIdentity on this exact phone advancing `anchor.generation`; (b) `now <= anchor.warm_until` (**≤ 8 hours** since that interactive login); (c) `now < expired_anchor_renewals.renewal_expires_at` (**≤ 7 days** since the app expired, fixed and non-extendable); (d) live possession of the hardware-attested (`strongbox`/`tee`) `device_pop_pub` private key verified via `ky-device-proof-v1` / `kydrive-request-v1` + atomic DB nonce on BOTH Phase 1 and Phase 2 `/ack`; and (e) neither the local credential nor the KyIdentity anchor/user/org/factor has been revoked.
3. **Hard ceiling anchored to real interactive auth:** The newly minted/rotated credential's `hard_expires_at` is strictly `min(now + 30d, anchor.hard_cap_at) <= anchor.auth_at + 30d`. No app can ever live past 30 days from a genuine interactive MFA/passkey sign-in on that phone, and any app left unused past `warm_until` (> 8 h) or past `expired_at + 7d` MUST perform interactive re-auth.

**Exact server admission & recoverable two-phase rotation rules (identical across all four app servers):**
1. **Client prepares idempotent `(rotation_id, stage_seq)` and keeps dual-slot storage:** Before calling `POST <anchor-renew-route>`, Android generates a random 128-bit UUID `rotation_id` (or reuses an already-persisted `rotation_id` from an interrupted attempt), increments a persisted monotonic integer `stage_seq` (`1, 2, …`), and atomically persists `(rotation_id, stage_seq)` alongside `current_secret` in `noBackupFilesDir`. **Android runs at most one Phase 1 request in flight under `CredentialLease` (discarding any late response whose `stage_seq` is older than the latest persisted `stage_seq`), never overwrites `current_secret` until Phase 2 `/ack` confirms `200 OK`, and never clears `rotation_id` on an ambiguous transport/timeout/`5xx` error** (only on Phase 2 `200 OK` or a definitive HTTP response confirming no rotation was staged: `409 anchor_not_advanced`, `401 session_expired`, `401 device_attestation_required`, `401 session_revoked`/`device_revoked`, or `401 session_rotated`/`device_rotated`). Android signs the request body `{ "rotation_id": "<uuid>", "stage_seq": 1 }` with its attested Android Keystore P-256 key (`ky-device-proof-v1` / `kydrive-request-v1`).
2. **Read-only credential & tombstone lookup, attested device proof verification, and shared atomic nonce claim (ZERO mutation before proof + nonce pass!):**
   - Look up the presented secret hash **read-only** across: (a) 100-day revocation tombstones (`revoked_at != NULL` / `session_revocations` / `RevokedNativeDevices`, step 4), (b) 100-day `rotated` tombstones (carrying `rotated_at`, `successor_session_id` / `device_id`, `device_pop_pub`, and `device_pop_backing`, step 3), (c) live native credentials, and (d) bounded `expired_anchor_renewals` (or lazily identify an unswept expired live row if `now < expired_at + 7d` and `device_pop_backing IN ('strongbox', 'tee')`). **No state is mutated during lookup.**
   - If revoked (step 4): return `401 session_revoked` / `device_revoked` (Tier 1) immediately (an anchor never resurrects a revoked device).
   - For live rows, `expired_anchor_renewals`, AND `rotated` tombstones on `POST <anchor-renew-route>` / `/ack`: require `device_pop_pub != ""` AND **`device_pop_backing IN ('strongbox', 'tee')`** (refuse unattested installs with `401 device_attestation_required`), verify the versioned `ky-device-proof-v1` (canonical 7-field transcript + 64-byte low-`s` P-256 signature) or `kydrive-request-v1` signature and `±300 s` timestamp window against stored `device_pop_pub`, and **atomically claim `nonce_hash` in shared DB `device_proof_nonces` / `shared_spent`** (failing closed `503` if shared storage is unavailable). Unknown ID, wrong secret, missing attestation, invalid/high-`s` signature, stale timestamp, or replayed nonce → `401` immediately with **zero state mutation** (specifically, a copied obsolete secret or replayed signed request can NEVER trigger reuse revocation or disrupt the live successor!).
3. **Post-activation reuse detection check (BEFORE expiry check, authenticated-only revocation, with 30 s ordinary-request reorder grace):** If the presented credential hash matched a **`rotated`** tombstone (resolved read-only in step 2; carrying `rotated_at`, `device_pop_pub`, `device_pop_backing`, and successor ID):
   - **On `POST <anchor-renew-route>` or `/ack` (at any time) — ONLY AFTER step 2 validated a fresh attested device proof AND atomically claimed an unused nonce:** **immediately revoke the active successor session/device family**, emit a high-severity audit event (`auth.native_anchor_reuse_detected`), and return distinct **`401 session_rotated` / `401 device_rotated`** (NOT `session_revoked`/`device_revoked`). Android maps `session_rotated`/`device_rotated` to **Wave 3 Tier 2** (wipes dead token + Keystore alias + cached subkey fail-closed and prompts for a fresh `#kh=` passkey re-auth, while **preserving unsynced local E2EE stores/drafts** until re-auth confirms the account or confirms Tier 1 revocation/mismatch). Invalid, missing, stale, or replayed proofs were already rejected at step 2 with `401` and **zero** mutation.
   - **On an ordinary non-rotation API request within `30 seconds` of activation (`now - rotated_at <= 30s`):** return non-destructive **`401 credential_rotated_retry`** *without* revoking the live successor family, so a TCP-reordered or in-flight background worker request from the legitimate phone simply reloads the already-persisted `current_secret` and retries cleanly.
   - **On an ordinary API request past `30 seconds` (`now - rotated_at > 30s`):**
     - **Drive (`kydrive-server`, where every API request carries `kydrive-request-v1`):** validate the fresh `KyDrive-Signature` + `±300 s` timestamp and atomically claim its nonce in `shared_spent` **first**; if invalid/stale/replayed → `401` with **zero** mutation; ONLY if a fresh valid signature + unclaimed nonce verify → revoke the live successor family, audit `auth.native_anchor_reuse_detected`, and return `401 device_rotated` (Tier 2).
     - **Chat, Notes, and Mail (where ordinary API requests do not carry `ky-device-proof-v1`):** refuse with `401 session_rotated` / `401 device_rotated` (Android Tier 2) and emit audit `auth.native_rotated_secret_presented` **without** revoking the live attested successor family—so an off-device attacker holding only a copied obsolete bearer/device secret can neither access any API nor DoS the legitimate phone's active successor session into repeated Tier 2 recovery!
4. **Revocation non-resurrection check:** If the credential is revoked (`revoked_at != NULL` / in `session_revocations` / `RevokedNativeDevices`), immediately return `401 session_revoked` / `401 device_revoked` (Tier 1) and ensure any matching `expired_anchor_renewals` row is absent. An anchor NEVER resurrects a revoked device!
5. **Anchor eligibility check:** Must have non-empty `anchor_id`, `anchor_gen >= 1`, `device_pop_backing IN ('strongbox', 'tee')`, and valid UUID `rotation_id`. Rate-limit per device (`5/min`) and per IP prefix.
6. **Call KyIdentity `POST /api/suite/mobile-anchor/verify`** with `{ anchor_id, sub: sso_subject, min_generation: anchor_gen + 1 }`.
   - If `revoked == true`: revoke this local credential AND delete any matching `expired_anchor_renewals` row (Tier 1) and return `401 session_revoked` / `device_revoked`.
   - If `!active` or `unchanged`: return `409 anchor_not_advanced` (if credential is still live) or `401 session_expired` (if credential is expired), telling Android to stay on banner / fall back to passkey-first Custom Tab.
7. **Window enforcement (preserving BOTH 14 d idle AND 30 d hard cap):**
   - Let `isExpired = (matched expired_anchor_renewals || now >= idle_expires_at || now >= hard_expires_at)`.
   - If `isExpired`: **REQUIRE BOTH `now < renewal_expires_at` (`expired_at + 7d`) AND `now <= anchor.warm_until` (≤ 8 h after the interactive sign-in on this phone)**. If either bound has passed, refuse with `401 session_expired` so idle-expired or cap-expired apps cannot silently revive past 8 hours from interactive login or past 7 days from expiry!
   - If `!isExpired` (app is still live and active within 14 d idle, e.g. Days 26–30): admit whenever `anchor.generation > device.anchor_gen` (see Owner Question Q2 for the stricter `now <= warm_until`-only alternative).
8. **Two-phase idempotent rotation (zero data loss on dropped response or crash):**
   - **Phase 1 — Versioned staging of `pending` secret (at `POST <anchor-renew-route>`):**
     - Target row is the live session/device row (when `!isExpired`) or the `expired_anchor_renewals` row (when `isExpired`).
     - If a live `pending` rotation (`pending_expires_at > now`) ALREADY exists on this credential with a **different** `rotation_id`, treat this as a concurrent-holder theft conflict: revoke the credential family (and delete any `expired_anchor_renewals` row) immediately, audit `auth.native_anchor_concurrent_rotation`, and return `401 session_rotated` / `401 device_rotated` (Tier 2).
     - If a live `pending` rotation exists with the **same `rotation_id`** and `req.stage_seq <= pending_stage_seq` (a delayed, reordered duplicate of an earlier timed-out attempt), **refuse with `409 stale_rotation_attempt` without modifying `pending_secret_hash`**.
     - Otherwise (no pending rotation, expired pending rotation, OR retry with the **same `rotation_id` and strictly higher `stage_seq > pending_stage_seq`**): mint a fresh random `new_secret` (never storing plaintext secrets server-side) and atomically stage `{ pending_secret_hash, pending_rotation_id = rotation_id, pending_stage_seq = stage_seq, pending_expires_at = now + 5m, pending_anchor_gen = anchor.generation, pending_hard_expires_at = min(now + 30d, anchor.hard_cap_at), pending_idle_expires_at = min(now + 14d, pending_hard_expires_at), pending_sso_issued_at = anchor.auth_at, pending_sso_sid = anchor.sid }` **without yet invalidating `current_secret_hash` or deleting `expired_anchor_renewals`**!
     - Return `200 OK` (`Cache-Control: no-store`) with the new credential secret/token plus `{ stage_seq, hard_expires_at, idle_expires_at, server_now, anchor_bound: true }`. Android verifies `resp.stage_seq == currentPersistedStageSeq` before writing `pending_secret`.
   - **Phase 2 — Dual-slot persist, in-process drain, & idempotent attested `/ack` activation (commit point):**
     - Android routes all foreground API calls and in-process background workers (`UnreadPollJobService`, `PullWorker`, `DeviceContactSyncWorker`, sync) through a single shared read-write credential gate (`CredentialLease`). Before Phase 2 activates `pending_secret`, Android acquires the write lock—draining any in-flight `current_secret` requests and pausing new ones—atomically persists `pending_secret` **alongside** `current_secret`, `rotation_id`, and `stage_seq` in Keystore-backed storage (temp file → `fsync` → rename; **`current_secret` is NOT overwritten yet**), and calls **`POST <anchor-renew-route>/ack`** with JSON body `{ "rotation_id": "<uuid>", "stage_seq": <int> }`, authenticating with **`pending_secret` + a fresh attested `ky-device-proof-v1` / `kydrive-request-v1` proof** (ordinary unsigned API calls NEVER activate `pending_secret`!).
     - **`/ack` commit & idempotent retry handling:**
       - *First commit:* When `pending_secret_hash` matches the presented secret (on either the live row or `expired_anchor_renewals`) AND `pending_rotation_id == req.rotation_id` AND `pending_stage_seq == req.stage_seq` AND the `ky-device-proof-v1` / `kydrive-request-v1` signature verifies against stored `device_pop_pub` (`device_pop_backing IN ('strongbox','tee')`) and claims a fresh shared atomic nonce (while `pending_expires_at > now` and not revoked), the server atomically promotes `pending_* → current_*` (inserting the new live `sessions` row on Chat or rotating the existing device row in place on Notes/Mail/Drive, deleting any `expired_anchor_renewals` row), records `last_committed_rotation_id = req.rotation_id` and `last_committed_stage_seq = req.stage_seq` on the live row, clears all `pending_*` fields, moves the old `current_secret_hash` into the 100-day **`rotated` tombstone** with `rotated_at = now` pointing to this session/device ID (arming step 3 reuse detection with the 30 s ordinary-request reorder grace!), preserves **Chat's `auth_time = anchor.auth_at`** (never `now`, so `anchor-renew` never spoofs `e2eeFresh` on `PUT /api/v1/keys/master`), and returns `200 OK` (`Cache-Control: no-store`) `{ committed: true, hard_expires_at, idle_expires_at, server_now }`.
       - *Idempotent retry after lost `/ack` response:* If the server already committed `/ack` (from either a live or expired renewal!) but the `200 OK` response was lost before Android persisted promotion, Android restarts with both secrets and retries `POST <anchor-renew-route>/ack` carrying `pending_secret` (= the now-live `current_secret`), `{ rotation_id, stage_seq }`, and a fresh attested device proof + fresh nonce. Because the live row's `current_secret_hash` matches AND `last_committed_rotation_id == req.rotation_id` AND `last_committed_stage_seq == req.stage_seq` AND the signature + atomic nonce verify (and the row is not revoked), the server recognizes the already-committed rotation and returns **`200 OK` `{ committed: true, hard_expires_at, idle_expires_at, server_now }`** idempotently—so Android promotes `current_secret = pending_secret` cleanly with **zero fallback to `old_secret`, zero false reuse revocation, and zero Tier 2 / `KYR1` interruption**!
     - **Only after `POST <anchor-renew-route>/ack` returns `200 OK`** does Android atomically promote `current_secret = pending_secret`, clear `pending_secret`, `rotation_id`, and `stage_seq`, wipe the old secret from memory, and release the `CredentialLease` write lock so queued foreground/background requests resume using `current_secret`. Any TCP-reordered straggler that receives `401 credential_rotated_retry` within 30 s re-reads `current_secret` under `CredentialLease` and retries once without triggering revocation.
     - **Failure & arbitrary-offline-duration safety (zero dependence on server expired/superseded pending retention):**
       - *Dropped Phase 1 response / overlapping retries / crash before persisting `pending_secret`:* `rotation_id` remains persisted on disk (never cleared on ambiguous transport/timeout/`5xx` errors). Each retry increments `stage_seq` under single-flight `CredentialLease`, discarding any late response with a lower `stage_seq`, while the server rejects out-of-order arrivals with `409 stale_rotation_attempt` without overwriting the newer `pending_secret_hash`.
       - *Lost `/ack` response after server commit:* Handled idempotently by `/ack` above (`current_secret_hash` + `last_committed_rotation_id` + `last_committed_stage_seq` + fresh attested proof + fresh nonce → `200 OK`); Android never falls back to `old_secret` and never triggers reuse revocation or Tier 2 recovery.
       - *Crash, superseded `stage_seq`, or arbitrarily long offline period (6 minutes, 6 hours, or 6 days — past `pending_expires_at` and past any server cleanup of pending rows) after persisting `pending_secret` and before `/ack` ever committed:* On restart, Android tries attested `POST <anchor-renew-route>/ack` with `pending_secret` + `{ rotation_id, stage_seq }`. Because `/ack` never committed and the pending row expired/was purged, `/ack` returns a non-revocation `401`. Android does **NOT** wipe credentials or escalate to Tier 2—because it still holds `current_secret` + its attested Keystore P-256 key in dual-slot storage! Android drops the dead `pending_secret`, increments `stage_seq`, and runs a **signed Phase 1 recovery call (`POST <anchor-renew-route>`) authenticated with the retained `current_secret` + `rotation_id` + `stage_seq` + fresh attested device proof**:
         - If `current_secret` was never promoted on the server (expired or superseded `pending_secret`), Phase 1 stages a fresh `pending_secret` cleanly (or answers `401 session_expired` if past `warm_until` or `expired_at + 7d`, entering lossless 3-second Tier 3 passkey re-auth).
         - If a later rotation already superseded `current_secret`, the server finds `current_secret` in the 100-day `rotated` tombstone and answers `401 session_rotated`/`device_rotated` (Android Tier 2: wipes dead credential + subkey fail-closed while **preserving all unsynced local E2EE stores**!).
         - If the device was revoked while offline, the server finds the 100-day revocation tombstone and answers `401 session_revoked`/`device_revoked` (Tier 1 wipe).
       - *True off-device clone or replay:* A cloned bearer/device secret (live OR rotated) without a fresh attested Keystore P-256 proof—or any replayed signed request sent to the same or another replica—is rejected at step 2 with `401` and **zero state mutation** (leaving the live successor active); presenting a `rotated` secret with a fresh valid attested proof + unclaimed nonce on `POST <anchor-renew-route>` / `/ack` (or on Drive ordinary API past 30 s) revokes the live successor family + returns `401 session_rotated`/`device_rotated` (Tier 2).

### 4.5 Revocation Cascade (Per-Credential & Account-Wide, Durable Past 24 Hours)

1. **Per-credential atomic revocation & durable anchor-scoped back-channel logout (deleting or rotating a single sign-in factor, even > 24 hours later after the browser session is swept, and even when another factor remains enrolled):**
   - **Helper (`revokeAnchorsForFactorTx`):** Inside the user write transaction that removes, disables, or rotates a sign-in factor, KyIdentity atomically:
     1. Stamps `revoked_at = now` on every matching live row in `mobile_sign_in_anchors` (`WHERE user_id = ? AND factor_method = ? AND factor_credential_id = ? AND revoked_at IS NULL`, or all `factor_method = 'totp'` rows on TOTP rotation).
     2. Enqueues durable `sid`-scoped OIDC back-channel logout deliveries into `logout_deliveries` (`internal/store/logout_deliveries.go:53-60`) for **every row in `mobile_anchor_client_sessions`** belonging to those revoked `anchor_id`s (`JOIN oauth_clients c ON c.id = macs.client_id WHERE c.enabled AND c.backchannel_logout_uri <> ''`)—working identically on Day 1 OR Day 29, long after the 24-hour browser `sessions` row and `oidc_client_sessions` have been swept!
     3. Also revokes `latest_session_id` (if still live within 24 h) so any active browser session and browser client sessions are ended immediately too.
     4. **Fail-safe fallback:** If targeted anchor-scoped delivery cannot be constructed for an enabled client with a `backchannel_logout_uri` that the user has access to (e.g., an anchor predating `mobile_anchor_client_sessions` or missing mapping), conservatively enqueue a **subject-scoped** (`sid = ""`) back-channel logout delivery for that user/client so no live native credential can outlive a deleted factor.
   - **Wired into every single-factor removal / rotation path:**
     - **Passkey deleted (`Store.DeleteWebAuthnCredential`, `internal/store/store.go:2615`):** Calls `revokeAnchorsForFactorTx(tx, userID, "webauthn", id, now)`. Anchors backed by a *different* passkey (e.g., the user's other phone) remain unaffected; every live native session on Chat, Notes, Mail, and Drive bound to the deleted passkey's anchor is immediately revoked via back-channel logout (writing 100-day revocation tombstones and deleting `expired_anchor_renewals`), AND `POST /api/suite/mobile-anchor/verify` immediately returns `{ active: false, revoked: true }`!
     - **Push authenticator unpaired or MFA approver disabled (`Store.DeleteNativeDevice`, `SetDeviceMFAApprover(false)`):** Calls `revokeAnchorsForFactorTx(tx, userID, "push", deviceID, now)` inside `changeEnrollmentDeviceTx`.
     - **TOTP rotated / replaced (`Store.SetMFAMethod` with `method_type = 'totp'`):** Rotates `mfa_methods.id = excluded.id` and calls `revokeAnchorsForFactorTx` for all prior `factor_method = 'totp'` anchors of `userID`.
2. **Client-access removal, policy change, and client disablement (durable past 24 hours, scoped to affected app(s)):**
   Define one shared atomic helper `enqueueAndDeleteMobileAnchorSessionsTx(tx, now, where, args...)` over `mobile_anchor_client_sessions AS cs` (joining `oauth_clients c ON c.id = cs.client_id WHERE c.backchannel_logout_uri <> ''`, intentionally NOT filtering out a just-disabled client whose app server still holds live native credentials!) that inserts `logout_deliveries` rows (`sid = cs.sid`) and deletes the matching `mobile_anchor_client_sessions` rows in the **same transaction**. Wire it into **every** client-access removal path:
   - **Assignment / group loss, grant expiry, `app_registry` / `org_apps` disablement (`revokeUsersLostAppAccessTx` / `revokeLostAppAccessTx`, `internal/store/app_access.go:101-109`):** Immediately alongside `oidc_client_sessions`, call `enqueueAndDeleteMobileAnchorSessionsTx(tx, now, lostSession, args...)` so removing a direct or group assignment, expiring a time-limited grant, switching `access_mode`, or disabling an app immediately enqueues back-channel logout and retires the affected mapping—even after the 24-hour browser session and `oidc_client_sessions` row are gone.
   - **Direct single-app access revocation (`OrgStore.RevokeUserClientAccess`, `internal/store/sessions.go:118-137`):** Call `enqueueAndDeleteMobileAnchorSessionsTx(tx, now, "cs.user_id=? AND cs.client_id=?", userID, clientID)` (leaving browser sessions, the user's anchor, and other assigned apps intact).
   - **Client-wide policy change or client disablement (`internal/store/workstation.go:312-316`, app authentication policy edits, `UpdateOAuthClient` disablement):** Call `enqueueAndDeleteMobileAnchorSessionsTx(tx, now, "cs.client_id=?", clientID)` before/with disabling the client so every live mobile native credential for that client is revoked immediately.
   - **Enrollment / MFA policy narrowing (`invalidateUserEnrollmentTx`, `internal/store/enrollment_policy.go`):** Whenever a policy or group-membership change makes a live anchor's `factor_method` non-compliant with `enrollment_requirements.allowed_mask`, atomically stamp `mobile_sign_in_anchors.revoked_at = now` and call `enqueueAndDeleteMobileAnchorSessionsTx` for those revoked anchors.
3. **Account-wide atomic revocation (`UPDATE mobile_sign_in_anchors SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL` + durable back-channel logout):**
   Executed inside the same database transaction as:
   - Sign out everywhere (`RevokeAllSessions`)
   - Revoking a trusted keyring browser (owner 9 Dec rule: ends every session)
   - Password change / reset (`ChangePassword`, `RedeemAccountToken` — also bumps `users.credential_version`, which `verify` checks independently)
   - Account disable / deletion / org suspension
   - Admin MFA reset (`ResetUserMFA`) or removal of last compliant factor
   - Backup restore (`internal/store/restore.go` `restoredCleared` list clears `mobile_sign_in_anchors`, `mobile_anchor_client_sessions`, and `webauthn_hosted_challenges` alongside `sessions` and `forward_sessions`, so a restored backup never revives old mobile anchors)

Combined with durable anchor-scoped and subject-scoped back-channel logout (revoking every affected native credential by `sso_sid` or `sso_subject` with 100-day tombstones AND atomically deleting matching `expired_anchor_renewals` rows), neither a revoked user, a revoked phone, a deleted single passkey/push/TOTP factor, nor a removed/disabled app assignment can keep live native credentials usable or renew any app via an anchor—whether 1 hour or 29 days after sign-in.

---

## 5. User Flows Per Case, With Timings

Timings assume normal mobile LTE/5G RTT (~60–100 ms per HTTPS call to `*.krotri.app`) and on-device biometric confirmation (~1–2 s). Browser auto-trigger timings are estimates pending real-device verification (§10.2).

| Case | Scenario | Taps | User Typing | Estimated Time | Keyring `#kh=` Needed? |
|---|---|---|---|---|---|
| **Case 1** | Proactive pre-expiry banner (Day 26–30), passkey enrolled, App 1 | **2 taps** (banner + "Continue to App") + fingerprint *(3 taps if browser requires tap for passkey)* | **0** | **~3–5 s** | No (`mode: "reauth"`, subkey kept) |
| **Case 2** | Tier 3 expired (past 14 d idle or 30 d max), passkey enrolled, App 1 | **2 taps** ("Sign in again" + "Continue to App") + fingerprint | **0** | **~3–5 s** | No (`mode: "reauth"`, subkey kept) |
| **Case 3** | Apps 2, 3, 4 opened after App 1 re-signed in (active, OR expired ≤ 7 d & anchor warm ≤ 8 h, hardware-attested install) | **0 taps** | **0** | **~150–300 ms** (background on open) | No (rotating `anchor-renew`, subkey kept) |
| **Case 4** | Fallback: no passkey, passkey dismissed, or org disallows WebAuthn (OPAQUE password + KyAuth push or TOTP) | 3–4 taps | Password + 2-digit push match or 6-digit TOTP | **~12–20 s** | No on Tier 3 (`mode: "reauth"`); Yes on first sign-in |
| **Case 5** | First-ever mobile sign-in (password + 2FA) + passkey enrolment offer | 4–5 taps + biometric enrolment | Address + Password + 2FA | **~20–30 s** (one-time) | Yes (full Wave 3 `#kh=`) |
| **Case 6** | Tier 3 re-auth after user cleared Chrome site data or switched Custom Tabs browser | **2–3 taps** + fingerprint per app once | **0** | **~4–6 s** per app | No (`mode: "reauth"` skips `/keyring-handoff`, **zero `KYR1` prompt**; creates new anchor `A2`, so remaining apps still on `A1` each do one 3–5 s passkey re-auth to re-bind onto `A2`, §4.3) |
| **Case 7** | User switches accounts during Tier 3 re-auth OR credential was revoked (Tier 1) | 3–4 taps | 0 (passkey) or password+2FA | **~5–10 s** | Yes (Tier 1 wipes old account, restarts full Wave 3 `#kh=` for new account) |

### Detailed Step-by-Step Walkthroughs

- **Cases 1 & 2 (Passkey-First Tier 3 / Banner Re-Auth on App 1 — ~3–5 s):**
  1. `t = 0.0 s`: User taps **"Sign in again now"** (banner) or **"Sign in again"** (Tier 3 screen). App verifies `DomainVerificationManager` (`DOMAIN_STATE_VERIFIED` + `isLinkHandlingAllowed`) and calls `POST <native-start-route>` with `{ code_challenge, code_challenge_method: "S256", mode: "reauth", login_hint: "alice@krotri.app" }` (~100 ms). Server appends `prompt=login&max_age=0` to `authorize_url` so any warm browser session is bypassed.
  2. `t = 0.2 s`: App validates `authorize_url` (including exact `login_hint`, `prompt=login`, and `max_age=0` match) and opens the allow-listed Custom Tab (`id.krotri.app/oauth/authorize?...` → `302 /login?interaction=...`, ~200 ms).
  3. `t = 0.5 s`: `LoginView` loads `InteractionDetails` (`nativeCallback: true, loginHint: "alice@krotri.app"`), calls `POST /api/auth/hosted-passkey/login/begin`, and triggers `navigator.credentials.get({ userVerification: "required" })` (~150 ms).
  4. `t = 0.7–2.5 s`: Android Credential Manager prompts fingerprint/face. User confirms.
  5. `t = 2.6 s`: `POST /api/auth/hosted-passkey/login/finish` verifies signature + `UV=1` + `userHandle == alice`, advances `mobile_sign_in_anchors` (`gen += 1, hard_cap_at = now + 30d, warm_until = now + 8h`), sets `kyidentity_session` (8 h / 24 h), redirects to `/oauth/authorize?interaction=...`.
  6. `t = 2.8 s`: Because `keyring_pk` was omitted (`mode: "reauth"`), KyIdentity skips `/keyring-handoff`, mints the 60 s code carrying `mobile_anchor`, and renders `writeNativeCallbackPage` (**"Continue to Krotri \<App\>"**).
  7. `t = 3.5 s`: User taps **"Continue to Krotri \<App\>"** → verified App Link returns `code` + `state` to `KeyringCallbackActivity` → `POST <native-exchange-route>` (~150 ms) verifies `sameAccount`, stores fresh credential + `hard_expires_at = Day + 30`, dismisses banner/lock screen. App is live with existing Keystore subkey intact.

- **Case 3 (Apps 2, 3, 4 Silent Renewal on Same Phone — ~150–300 ms, 0 Taps):**
  1. `t = 0.0 s`: User opens Notes (or Mail, or Drive) later that day (or on Days 26–30 while still live; or within 7 days of expiry and within 8 hours of App 1's interactive sign-in).
  2. `t = 0.05 s`: On foreground open, app sees either `remaining <= 5 d` (live) or receives `401 session_expired` (Tier 3 expired). Because `anchor_bound == true` (hardware-attested install), app persists `(rotation_id, stage_seq)` and calls `POST <anchor-renew-route>` with its existing (or expired Tier 3) credential + attested `ky-device-proof-v1` headers (or `kydrive-request-v1` on Drive).
  3. `t = 0.15 s`: App server verifies credential (live row or bounded `expired_anchor_renewals`), verifies `device_pop_backing IN ('strongbox','tee')` + canonical low-`s` P-256 signature + shared atomic DB nonce, calls KyIdentity `POST /api/suite/mobile-anchor/verify` (~60 ms internal cluster RTT), confirms `generation` advanced (and `now <= warm_until` AND `now < renewal_expires_at` if expired), stages a fresh `pending` credential secret bound to `(rotation_id, stage_seq)` with `hard_expires_at = anchor.hard_cap_at` and `sso_sid = anchor.sid`, and returns `200 OK`.
  4. `t = 0.25 s`: Under `CredentialLease` write lock, app atomically persists `pending_secret` alongside `current_secret` and activates it via attested `POST <anchor-renew-route>/ack` (fresh nonce), committing promotion (deleting any `expired_anchor_renewals` row), arming the 100-day `rotated` tombstone, and promoting `current_secret = pending_secret`. User lands straight in their notes/inbox/files with **zero banners, zero prompts, zero Custom Tabs**. *(On unattested installs where `anchor_bound == false`, apps skip `anchor-renew` and renew via Case 1/2 passkey-first `mode: "reauth"` in ~3–5 s.)*

- **Case 4 (Password + KyAuth Push / TOTP Fallback — ~12–20 s):**
  1. User dismisses the passkey sheet or taps **"Use password instead"** on `LoginView` (or has no passkey enrolled / org policy disallows WebAuthn).
  2. `LoginView` shows the standard OPAQUE password form with `loginHint` pre-filled. User enters password (or autofills from Krotri Vault / password manager), completes existing KyAuth 2-digit push approval (`POST /api/auth/mfa/push/poll` → `/finish`) or 6-digit TOTP (`POST /api/auth/mfa/totp/verify`).
  3. Same anchor advancement (`gen += 1`) and `writeNativeCallbackPage` return as Case 1/2. If eligible (§2.5), `PasskeyOffer` invites one-tap passkey creation before returning to the app.

---

## 6. Server Changes (KyIdentity and Each App)

All server changes below are gated to **hosted multi-tenant mode**; single-tenant/self-hosted routes, schemas, and golden responses stay unchanged.

### 6.1 `KyIdentity-server`

| Area | File(s) | Exact Change |
|---|---|---|
| **Schema (v44)** | `internal/store/migrations.go`, `pg_schema.go`, `restore.go`, new `internal/store/mobile_anchors.go` | Add `mobile_sign_in_anchors` (with `factor_credential_id` and `credential_version`), `mobile_anchor_client_sessions` (durable per-`(anchor_id, client_id)` `sid` mappings with `expires_at = hard_cap_at + 7d`), and `webauthn_hosted_challenges` (`kind IN ('addressed','discoverable','dummy')`) tables (SQLite + PG, all cleared on backup restore in `restore.go` `restoredCleared`), nullable `anchor_id`/`anchor_generation` on `authorization_codes`, nullable `factor_credential_id` on `sessions`, and nullable `approved_device_id` on `mfa_challenges`. Update `SetMFAMethod` to rotate `id = excluded.id` on conflict. Update `shipped_migrations_test.go` when merged. |
| **Passkey eligibility & UV** | `internal/store/hosted_passkey.go`, `internal/store/store.go:1274`, `internal/api/hosted_passkey.go`, `internal/api/webauthn_handlers.go:119,212` | Extend `HostedPasskeyUser` & `ProvenHostedPasskey` to all active non-pending non-`password_change_required` `role='user'` members in customer orgs whose `enrollment_requirements.allowed_mask & 4 != 0` and who hold a `webauthn_credentials` row. Execute equivalent durable `INSERT INTO webauthn_hosted_challenges` on every `/begin` branch (`addressed`, `dummy`, `discoverable`) with background-only sweeping for timing parity. Enforce strict `kind` isolation on `/finish`. Set `SignIn: true` and require `reg.UserVerified()` on hosted passkey registration. Enforce `IsAccountLocked` on `/finish`. |
| **`login_hint` & `nativeCallback`** | `internal/api/oauth_handlers.go`, `internal/api/authorization_interactions.go:145-181` | Validate optional single-valued `login_hint` (printable non-whitespace ASCII, `≤ 254` chars) at `/oauth/authorize`; return editable `loginHint` (never DB-queried) and `nativeCallback` from `GET /api/auth/authorization/{id}`. Allow `mode: "reauth"` flows without `keyring_pk` to use existing `writeNativeCallbackPage` (`oauth_handlers.go:285-288`). |
| **Post-first-signin passkey grant** | `internal/api/auth_handlers.go:463-561`, `internal/store/store.go:1255-1326` | On fresh native-callback `totp`/`push` sign-in meeting §2.5 rules, atomically insert one normal 5-min `step_up_tokens` row scoped strictly to `POST /api/user/passkeys/register/finish` and return `enrollStepUpToken` in `LoginResponse` (`Cache-Control: no-store`). |
| **Anchor issuance, verify & revocation** | `internal/store/mobile_anchors.go`, `internal/api/mobile_anchor_handlers.go`, `internal/oauth/oauth.go:718-749`, `internal/api/server.go`, `internal/store/store.go`, `internal/store/logout_deliveries.go`, `internal/store/app_access.go`, `internal/store/sessions.go`, `internal/store/workstation.go`, `internal/store/enrollment_policy.go` | Manage `kyidentity_device_anchor` HttpOnly cookie on native callbacks; bind `(factor_method, factor_credential_id, credential_version)` on every anchor; mint durable anchor-scoped `sid` in `mobile_anchor_client_sessions` (`expires_at = hard_cap_at + 7d`) for both ID tokens and `POST /api/suite/mobile-anchor/verify`; mount `POST /api/suite/mobile-anchor/verify` (confidential client Basic Auth, multi-tenant only, verifies exact backing factor record & `users.credential_version`); atomically revoke matching anchors and enqueue durable anchor-scoped back-channel logout deliveries (with subject-scoped fallback when targeted delivery is unavailable) on `DeleteWebAuthnCredential`, `DeleteNativeDevice`, `SetDeviceMFAApprover(false)`, and `SetMFAMethod` (TOTP rotation); atomically enqueue durable logout and retire affected `mobile_anchor_client_sessions` on EVERY client-access removal path (`revokeLostAppAccessTx`, `RevokeUserClientAccess`, grant expiry, app/enrollment policy change, client disablement)—working past the 24 h browser session sweep—plus all anchors on `RevokeAllSessions` / disable / password change / MFA reset / restore. |
| **Web UI (`id.krotri.app`)** | `web/src/components/LoginView.tsx`, new `web/src/components/PasskeyOffer.tsx`, `web/src/hostedPasskey.ts`, `web/src/webauthn.ts` | Passkey-first card when `nativeCallback && hostedPasskey && isPasskeySupported()`, auto-trigger on mount with silent dismissal handling, *"Continue with passkey"* / *"Use password instead"* / *"Switch account"* controls, post-signin `PasskeyOffer` card using `enrollStepUpToken`, rebuild committed `web/dist` with CI's pinned Node version. |

### 6.2 App Servers (Chat, Notes, Mail, Drive)

Every app server builds cleanly on top of its Wave 3 native OIDC PR and its hosted session-ceiling PR (`14 d idle / 30 d max`), adding five uniform capabilities:

1. Accept optional `login_hint` (syntactically validated, no DB lookup) and `mode: "reauth"` (omitting `keyring_pk` and unconditionally adding `prompt=login&max_age=0` to `authorize_url`) on `POST <native-start-route>`, and issue a fresh 32-byte `attestation_challenge` stored on `sso_native_flows`.
2. Parse `claims.MobileAnchor` and handle device-proof keys cleanly on `POST <native-exchange-route>`: on fresh links (and Chat `mode: "reauth"`), validate `device_pop_public_key` (P-256 SPKI; Drive uses `device_public_key`) and verify `device_pop_attestation_chain` (Google Hardware Attestation Root CA + OID `1.3.6.1.4.1.11129.2.1.17` `attestationChallenge`, `TrustedEnvironment`/`StrongBox` security levels, pinned Krotri APK `attestationApplicationId`, `origin == GENERATED`); on Notes/Mail/Drive `mode: "reauth"`, verify the existing enrolled key's `ky-device-proof-v1`/`kydrive-request-v1` signature and carry forward its recorded `(device_pop_pub, device_pop_backing)` (or atomically accept an old-key-signed `replacement_device_pop_*` attestation upgrade). Record `device_pop_backing` (`strongbox`, `tee`, or `unattested`), set `anchor_bound = (device_pop_backing IN ('strongbox','tee') && claims.MobileAnchor != nil)`, clamp `hard_expires_at = min(now + 30d, anchor.hard_cap_at)` and `idle_expires_at = min(now + 14d, hard_expires_at)`, persist `(anchor_id, anchor_gen, device_pop_pub, device_pop_backing)`, and return `{ hard_expires_at, idle_expires_at, server_now, login_hint, anchor_bound }` (suppressing `keyring_binding` / first-write allowances when `mode == "reauth"`).
3. Expose `{ hard_expires_at, idle_expires_at, server_now, anchor_bound }` on the foreground device-authenticated status route.
4. Add `POST <anchor-renew-route>` and `POST <anchor-renew-route>/ack`, BOTH requiring `device_pop_backing IN ('strongbox','tee')`, versioned `ky-device-proof-v1` (7-field LF canonical transcript + 64-byte low-`s` P-256 signature; `kydrive-request-v1` on Drive) with `±300 s` skew, and **shared atomic DB nonce storage across replicas** (`device_proof_nonces` on Chat/Notes/Mail; `shared_spent` on Drive, failing closed `503` on DB failure); keep the bounded 7-day `expired_anchor_renewals` record (deleted atomically on every revocation/logout/erasure/restore); call KyIdentity `POST /api/suite/mobile-anchor/verify`; enforce non-revocation, `now < renewal_expires_at` (≤ 7 d) AND `now <= warm_until` (≤ 8 h) on expired credentials, two-phase versioned `(rotation_id, stage_seq)` staging/activation, and 100-day `rotated` tombstones (resolved read-only with fresh attested device proof + atomic nonce verified BEFORE any reuse-triggered successor family revocation; 30 s ordinary-request reorder grace `401 credential_rotated_retry`; returning `401 session_rotated`/`device_rotated` Tier 2).
5. Keep self-hosted / single-tenant mode returning `404` on all new routes with zero changes to single-tenant behavior.

| App Server | Migration / State Addition | Foreground Status Route | Anchor-Renew Route | App-Specific Safety Constraint |
|---|---|---|---|---|
| **`KyMessages-Native`** | Next migration: `sessions.anchor_id`, `anchor_gen`, `device_pop_pub`, `device_pop_backing`, `last_committed_rotation_id`, `last_committed_stage_seq`; `session_revocations.kind` (`revoked` vs `rotated`, `successor_session_id`); `expired_anchor_renewals` (7 d TTL, captured atomically in `GetSession` & `CleanExpiredSessions`); `device_proof_nonces` (shared atomic nonce table, cleared on restore). | Existing `GET /api/auth/me` (add `native_session` object for hosted `kyn_` Bearer) | `POST /api/sso/kyidentity/native/anchor-renew` + `/ack` (`Bearer kyn_` + `ky-device-proof-v1`) | Set `auth_time = anchor.auth_at` (never `now`) so `anchor-renew` never spoofs `e2eeFresh` on `PUT /api/v1/keys/master`. Preserve `sessions` delete triggers for call seats by keeping expired renewal solely in `expired_anchor_renewals`. |
| **`KyNotes-server`** | Next SQLite+PG migration: `devices.anchor_id`, `anchor_gen`, `device_pop_pub`, `device_pop_backing`, `last_committed_rotation_id`, `last_committed_stage_seq`; `rotated_device_secrets` (100 d); `expired_anchor_renewals` (7 d TTL, `ON DELETE CASCADE`); `device_proof_nonces` (shared atomic nonce table, cleared on restore). | New `GET /api/v1/devices/self/session` (`RequireDevice`, `no-store`) | `POST /api/v1/auth/native/oidc/anchor-renew` + `/ack` (`X-Kynotes-Device-Id/Secret` + `ky-device-proof-v1`) | `mode: "reauth"` never grants `sso_device_key_setup` (insert-only `PUT /api/v1/me/identity` still requires `#kh=` + `delivered`). Never delete `devices` on expiry (preserves E2EE `user_identities`/`key_envelopes`). `resolveSession` stays strictly cookie-only. |
| **`KyPost-Server`** | Extend `state.NativeDevice` (`AnchorID`, `AnchorGen`, `DevicePopPub`, `DevicePopBacking`, `LastCommittedRotationID`, `LastCommittedStageSeq`, carried forward in `upsertNativeDeviceTx`) + `RotatedNativeSecrets` (100 d) + bounded `ExpiredAnchorRenewals` (7 d TTL) + `device_proof_nonces` (shared atomic PG/SQLite nonce table, cleared on restore). | New `GET /api/auth/native/session` (`withMailAuth`, `no-store`) | `POST /api/auth/native/oidc/anchor-renew` + `/ack` (`X-Kypost-Device-Id/Secret` + `ky-device-proof-v1`) | `mode: "reauth"` mints no `kyp_setup_…` token and grants no `InitialKeyUntil`. `GET /api/auth/me` stays cookie-only (`withSelfAuth`). |
| **`kydrive-server`** | Drive schema (`schema.go` + `schema_postgres.go`): `drive_devices.anchor_id`, `anchor_gen`, `device_pop_backing`, `last_committed_rotation_id`, `last_committed_stage_seq`; `drive_rotated_tokens` (100 d); `drive_expired_anchor_renewals` (7 d TTL, `ON DELETE CASCADE`). Reuses existing `sharedReplay` (`shared_spent`, 10 m TTL). | Existing `GET /api/vault/account` (`vaultDevice`, `internal/api/vault.go:172`) | `POST /api/sso/kysignon/native/anchor-renew` + `/ack` (`Bearer kyd_` + `kydrive-request-v1`) | Both `mode: "reauth"` exchange and `anchor-renew`/`/ack` require valid **`kydrive-request-v1`** signature from the existing non-revoked `vault-android` `DeviceSigningKey` (with hardware attestation required for `anchor_bound = true`), preserving `delivered`-only first mint (`MintNativeDevice`). |

---

## 7. Android Changes Per App

All four Android apps follow the exact Wave 3 `KeyringLifecycle` + `KeyringProtocol` architecture established in `KyNotes-for-Android` (`bc1fdaf`) and `KyMessages-for-Android` (`29a37a1`).

### 7.1 Shared Pattern Across All Four Apps

1. **Session expiry metadata store (encrypted alongside session credentials in `noBackupFilesDir`):**
   - Store `hardExpiresAtMs`, `idleExpiresAtMs`, `serverNowMs`, `syncedElapsedMs`, `syncedWallMs`, `loginHint`, `anchorBound`, and `bannerSnoozedUntilMs` (keyed by `(origin, hardExpiresAtMs)`).
   - Wipe completely on Tier 1 revocation or explicit sign-out; keep `loginHint` and cached subkey on Tier 3 `session_expired`.
2. **Foreground pre-expiry sync & silent anchor renewal (`KeyringLifecycle`):**
   - On foreground resume (throttled to 1/hour normally; immediate when `remainingMs <= 5 days`), coordinated through the app-wide `CredentialLease` read-write lock shared by foreground UI calls and background workers (`UnreadPollJobService`, `PullWorker`, `DeviceContactSyncWorker`, sync):
     - If a `pending_secret` is already persisted from an interrupted rotation, acquire the write lock (draining in-flight `current_secret` calls) and attempt attested `POST <anchor-renew-route>/ack` (`{ rotation_id, stage_seq }`, `ky-device-proof-v1` / `kydrive-request-v1`) first. If `/ack` returns `200 OK` (including idempotent recognition of an already-committed rotation whose earlier `200 OK` response was lost!), promote `current_secret = pending_secret` and clear `pending_secret` + `rotation_id` + `stage_seq` cleanly. If `/ack` returns **any** `401` other than explicit `session_revoked`/`device_revoked` (including generic `401` after an arbitrarily long offline period when an uncommitted expired/superseded pending row has already been purged on the server), drop `pending_secret` while keeping `current_secret` + `rotation_id`, increment `stage_seq`, and run an attested Phase 1 recovery call using `current_secret`.
     - Otherwise, if `remainingMs <= 5 days && anchorBound`, reuse any persisted `rotation_id` (or persist a fresh one), increment `stage_seq`, and call attested `POST <anchor-renew-route>` once (single-flight).
     - On `200 OK`: verify `resp.stage_seq == currentPersistedStageSeq`; under the `CredentialLease` write lock (draining in-flight `current_secret` calls), atomically persist `pending_secret` alongside `current_secret` (`fsync` + rename), activate it via attested `POST <anchor-renew-route>/ack`, and **only after `/ack` returns `200 OK`** atomically promote `current_secret = pending_secret`, clear `pending_secret` + `rotation_id` + `stage_seq`, update `hardExpiresAtMs`, release the write lock, and dismiss any banner state. Any straggling request that receives `401 credential_rotated_retry` reloads `current_secret` and retries once.
     - On ambiguous transport / timeout / `5xx` error: **preserve the persisted `(rotation_id, stage_seq)`** (never clear it) so the next retry sends the exact same `rotation_id` with an incremented `stage_seq` and never triggers a false concurrent-holder conflict.
     - On `401 session_rotated` / `device_rotated`: clear `pending_secret` + `rotation_id` + `stage_seq` and map to **Wave 3 Tier 2** (wipe dead credential, Keystore alias, and cached subkey fail-closed; preserve unsynced local stores; prompt for full `#kh=` passkey re-auth).
     - On `401 session_revoked` / `device_revoked`: immediately escalate to **Tier 1 wipe**.
     - On definitive `409 anchor_not_advanced`, `401 session_expired`, or `401 device_attestation_required`: clear `rotation_id` + `stage_seq` (server confirmed no rotation was staged; on `device_attestation_required`, also clear `anchorBound = false`), keep current credential (or surface Tier 3 screen), and evaluate banner visibility.
3. **Tier 3 auto-recovery before Custom Tabs:**
   - When any API call returns explicit `401 session_expired` / `device_expired` (Tier 3) and `anchorBound == true`, `KeyringLifecycle` attempts **one** automatic `POST <anchor-renew-route>` before surfacing the Tier 3 re-auth screen.
   - If App 1 re-signed in within the last 8 hours (`warm_until`) AND this app expired `<= 7 days` ago (`renewal_expires_at`), `anchor-renew` succeeds in ~150–300 ms and transparently retries the failed foreground load—the user never sees an expiry screen!
   - If `anchor-renew` returns `401 session_expired` (anchor not warm / expired > 7 d / not advanced) or `401 device_attestation_required`, show the Tier 3 **"Sign in again"** screen with keys and local data intact.
4. **Session-only `mode: "reauth"` Custom Tab flow:**
   - When the user taps **"Sign in again now"** (banner) or **"Sign in again"** (Tier 3 screen) AND `vault.hasValidSubkey()` is true:
     - Call `POST <native-start-route>` with `{ code_challenge, code_challenge_method: "S256", mode: "reauth", login_hint }` (no X-Wing seed generated).
     - Validate `authorize_url` in `KeyringProtocol.assertNativeAuthorizeUrl` (verifying `login_hint` matches sent value, `keyring_pk` absent, `prompt == "login"`, `max_age == "0"`, exact issuer origin, exact App Link `redirect_uri`, `S256`, no `prompt=none`).
     - Open the same cert-pinned allow-listed Custom Tabs browser (`androidx.browser:browser`).
     - On verified App Link callback: verify `sameAccount` on `/native/exchange` response; if same account, persist rotated credential + new `hardExpiresAtMs` and keep Keystore subkey; if different account, execute **Tier 1 wipe** and start full Wave 3 `#kh=` flow.
5. **Pre-expiry banner & Settings shortcut:**
   - Non-blocking inline banner on the main screen with exact copy from §3.3 (24 h snooze on Days 25–29; persistent on final 24 h).
   - Settings row (*"Passkey sign-in"*) launching `https://id.krotri.app/#/settings/account` (`web/src/route.ts:3-28`) in the allow-listed Custom Tabs browser.

### 7.2 Per-App Touchpoints

| Android Repo | Key Touchpoints | App-Specific Notes |
|---|---|---|
| **`KyMessages-for-Android`** (`29a37a1`) | `core/keyring/KeyringProtocol.kt`, `core/keyring/lifecycle/KeyringLifecycle.kt`, `core/AuthApi.kt`, main chat list UI, `SettingsScreen` | Keep `UnreadPollJobService.kt` non-unlocked-required credential cleanly rotated atomically on `anchor-renew`; preserve `fresh: true` (`prompt=login&max_age=0`) on `403 reauthentication_required` for master-key reset. |
| **`KyNotes-for-Android`** (`bc1fdaf`) | `core/keyring/KeyringProtocol.kt`, `core/keyring/lifecycle/KeyringLifecycle.kt`, `keyring/NotesKeyringAdapters.kt`, `ui/AppShell.kt`, Settings | `NotesKeyringAdapters.kt` wires `GET /api/v1/devices/self/session` and `POST /api/v1/auth/native/oidc/anchor-renew`; never invoke `/api/v1/sync/pending` before `Ready`. |
| **`KyPost-for-Android`** (`975bc0fb`, post-Wave-3 `3b`) | Wave 3 keyring coordinator, `SecurePairingStore`, inbox top banner, Settings | Keep Custom Tabs launched with `FLAG_ACTIVITY_NEW_TASK` (outside KyPost's `FLAG_SECURE` mail task, per Wave 3 §9.2 & `SECURITY.md:194-200`). `EnrollmentVault` biometric/credential gate on the PGP key remains untouched on `mode: "reauth"` / `anchor-renew`. |
| **`KyDrive-for-Android`** (`4149cf1`, post-Wave-3 `4b`) | Wave 3 keyring coordinator, `DeviceSigningKey.kt`, `Session.kt`, `core/Api.kt`, root drive banner, Settings | Extend `DeviceSigningKey.create(attestationChallenge)` to pass `.setAttestationChallenge(...)` and submit the certificate chain at exchange; sign both `mode: "reauth"` exchange and `POST /api/sso/kysignon/native/anchor-renew` + `/ack` with `kydrive-request-v1` (`KyDrive-Signature`). |

---

## 8. Pillar 4: Krotri Auth as a Sign-In Broker

> **After launch: separate spec and council. No build plan.**  
> This section is a directional design sketch only. Nothing below is scheduled for launch, no code or schema changes are authorized by this document, and Krotri Auth (`KyAuth-android`) remains strictly optional (owner decision, 4 Dec 2026) so Custom Tabs + passkey remains the universal path.

### 8.1 Existing Foundation & Why It Cannot Be Used As-Is

`KyAuth-android@30f10f1` (`org.kysecurity.authenticator`) already ships:
- `signon/TrustedConsumers.kt` (signing-cert-pinned allow-list checked via `AccountManager.KEY_CALLER_UID` / `Binder.getCallingUid()`)
- `signon/KyIdentityAuthenticator.kt` (`AbstractAccountAuthenticator` with `customTokens = true`, `ORIGIN_OPTION`, `CNF_OPTION` key-thumbprint binding)
- `signon/DeviceAssertion.kt` + `signon/TokenClient.kt` signing RFC 7523 `jwt-bearer` assertions exchanged at KyIdentity `POST /oauth/token` (`internal/api/oauth_handlers.go:293-325`, `internal/oauth/device_assertion.go:251-375`).

Two launch invariants prevent reusing `device_assertion.go` directly today:
1. `device_assertion.go` emits single-factor `acr = "urn:kysignon:acr:device"` (`internal/oauth/authentication_request.go:17`), which does **not** satisfy hosted Krotri's mandatory two-factor rule (#425) unless gated by a live hardware-backed biometric/credential UV check on the device key.
2. Krotri Auth **never holds the SRK or any app E2EE subkey** (`docs/KEYRING.md:9-10`, Wave 3 §Scope). A future Krotri Auth broker therefore handles **Tier 3 session renewal only** (when the calling app already holds its Keystore-wrapped subkey); initial `#kh=` SRK unwrap remains in `id.krotri.app` Custom Tabs.

### 8.2 Sketch: Verified App-to-App Intents

- A calling Krotri app detects installed Krotri Auth by pinned `(packageName = "org.kysecurity.authenticator", signingCertSha256)` and invokes a dedicated explicit Activity / bound `AccountManager.getAuthToken` (`customTokens = true`) request carrying `{ origin, cnf_jkt (calling app's ephemeral or TEE key thumbprint), nonce, mode: "tier3_reauth" }`.
- Krotri Auth resolves the caller UID via `Binder.getCallingUid()` / `KEY_CALLER_UID` and verifies `(packageName, signingCertSha256)` against `TrustedConsumers.kt` (failing closed if `hasMultipleSigners()` unless every signer is pinned).
- **1:1 caller-to-client binding:** Krotri Auth derives `target_client_id` strictly from its pinned `packageName → client_id` map (`org.kysecurity.notes → kynotes`, `org.kysecurity.messages → kymessages`, `org.kysecurity.mail → kypost`, `org.kysecurity.drive → kydrive`)—never trusting a caller-supplied `client_id`.

### 8.3 Sketch: Per-App Token Issuance

- Krotri Auth prompts Android `BiometricPrompt` (`BIOMETRIC_STRONG or DEVICE_CREDENTIAL`) unlocking a dedicated auth-bound StrongBox/TEE signing key (`setUserAuthenticationRequired(true)`, per-use auth `timeout = 0`), proving live user verification + hardware device possession in one tap.
- Krotri Auth signs an RFC 7523 assertion containing `{ sub, device_id, uv_at, target_client_id, cnf_jkt, nonce }` and posts it to a new KyIdentity broker endpoint (to be designed in the separate spec).
- KyIdentity verifies the paired `native_devices` key, `uv_at` freshness, active org/user status, and `ClientAccessAllowed(sub, target_client_id)`, and returns a **single-use, 60-second, `aud = target_client_id`, `cnf_jkt`-bound authorization grant** (never a shared token across apps, never an SRK).
- Krotri Auth returns that grant via `ActivityResult` / `AccountAuthenticatorResponse` strictly to the verified caller UID. The calling app presents the grant + proof of `cnf` key possession to its own app server's confidential exchange endpoint to mint that app's own native session (still strictly capped at **14 d idle / 30 d max**).
- Optionally, one UV approval in Krotri Auth could also advance the phone's `mobile_sign_in_anchors` generation so apps 2–4 renew cleanly via §4.

### 8.4 Sketch: Revocation

- Unpairing Krotri Auth in `id.krotri.app` (or sign-out everywhere, password change, MFA reset, user disable) revokes `native_devices` and triggers back-channel logout for every app session minted under that broker device (`sso_sid` / `broker_device_id`), causing Tier 1 wipe across all four apps.
- Revoking a single app's native device/session stays isolated to that app and never revokes Krotri Auth or the other three apps.

### 8.5 Sketch: Threat Model

- **Rogue app impersonating another Krotri app:** Blocked by `Binder.getCallingUid()` + signing-cert pinning + 1:1 `packageName → target_client_id` mapping; a compromised Chat binary cannot request a Mail grant.
- **Cross-app grant replay:** Blocked by `aud = target_client_id`, single-use 60 s lifetime, and `cnf_jkt` proof-of-possession checked by the target app server.
- **Stolen unlocked phone:** `setUserAuthenticationRequired(true)` + `BiometricPrompt` prevents silent background minting; an attacker who knows the device PIN faces the same OS-level boundary as Android passkeys (§9.1).
- **Compromised Krotri Auth:** Holds zero SRK and zero app E2EE keys; unpairing kills broker authority and cascades back-channel logout.

---

## 9. Threat Model

### 9.1 Stolen Unlocked Phone

Honest boundary analysis (no security theatre):
- **While the phone is unlocked and in the thief's hand (within active session):** All four apps whose `setUserAuthenticationRequired` is `false` (Chat, Notes, Drive by default per Wave 3 D1) already hold unlocked session credentials and Keystore-wrapped subkeys (`setUnlockedDeviceRequired(true)` protects against offline/locked extraction, not an already-unlocked screen). Mail's `EnrollmentVault` (`setUserAuthenticationRequired(true)`) and users who enable the Wave 3 D1 Settings toggle (*"Require device lock for encryption key"*) still gate E2EE key unwrap on biometric/PIN.
- **When a session expires (or hits the 30-day cap) on a stolen unlocked phone:**
  - **Thief does NOT know the device PIN/passcode:** Passkey `userVerification: 'required'` triggers Android BiometricPrompt / Keyguard. Without the owner's fingerprint/face or device PIN, the thief **cannot** complete passkey re-auth, cannot advance `mobile_sign_in_anchors`, and cannot renew any app once its session expires (or once the owner revokes remotely).
  - **Thief DOES know the device PIN (e.g., shoulder-surfed before theft):** Android Credential Manager permits device PIN fallback for platform passkeys (`UV=1`). **Passkey re-auth does NOT stop an attacker who holds both the physical phone AND its device PIN**—they can pass `UV=1` on the phone's synced/platform passkey until the owner revokes the passkey/sessions from another device. Mitigations: (1) users who want password+TOTP protection against a PIN-knowing thief can decline passkey enrolment or use a hardware security key with a separate FIDO2 PIN; (2) **deleting that specific passkey** at `id.krotri.app` from another device immediately sets `mobile_sign_in_anchors.revoked_at` on every anchor backed by that `factor_credential_id` (even when another passkey remains enrolled!), revokes its active browser session if still live, AND enqueues **durable anchor-scoped back-channel logout** via `mobile_anchor_client_sessions` (outliving the 24 h browser session for the full 30-day native lifetime + 7-day grace, with subject-scoped fallback if unavailable), immediately revoking every live native credential bound to that passkey across all four apps and deleting `expired_anchor_renewals`; (3) **signing out everywhere** at `id.krotri.app` immediately revokes ALL of the user's anchors and emits subject-scoped back-channel logout across all four apps on every device, triggering Tier 1 wipe on next network contact.

### 9.2 Passkey Sync (`backup_eligible` / Cloud-Synced Passkeys)

Android Credential Manager syncs platform passkeys by default to the user's chosen credential provider (Google Password Manager, Bitwarden, Proton Pass, 1Password, or Krotri Vault).
- **Risk:** If an attacker compromises the user's third-party cloud password manager (e.g., Google account) AND obtains the recovery PIN/key for that cloud keychain, the attacker gains a synced passkey for `id.krotri.app` with `UV=1` on their own device.
- **Blast radius & separation from E2EE data:**
  - A stolen synced passkey lets the attacker sign in to `id.krotri.app` and obtain OIDC sessions (same as stealing both password and cloud-synced TOTP seed).
  - **It does NOT automatically yield E2EE data on a new device** unless the user also enabled WebAuthn PRF keyring wrapping on that same synced passkey: without the trusted browser's IndexedDB device wrapper or the user's 28-character `KYR1` Emergency Kit, `/keyring-handoff` cannot unwrap the SRK (`docs/KEYRING.md`).
  - Existing `KyIdentity-server` code already records `backup_eligible` and `backup_state` on `webauthn_credentials` (`internal/api/webauthn_handlers.go:229,237-238`) and updates `backup_state` on every assertion (`hosted_passkey.go:159`), providing full audit visibility.
- **Launch posture:** Allow synced passkeys at launch (blocking them would break Android's default passkey UX for consumers and cause lockout on phone loss), while explicitly documenting the trade-off and tracking an optional Business-org policy (`require_device_bound_passkeys`) as post-launch work (Owner Question Q4).

### 9.3 Shared Per-Device Sign-In Anchor (`mobile_sign_in_anchors`)

| Threat | Attack Vector | Mitigation |
|---|---|---|
| **Off-device leak / cloning of one app's bearer/device secret (`S1`)** | Malware/dump leaks Chat's `kyn_` or Notes/Mail device secret `S1` off-device, and the attacker polls `anchor-renew` (or replays an intercepted signed request or obsolete rotated secret to DoS the live successor). | **Attested hardware-backed device proof (`ky-device-proof-v1` / `kydrive-request-v1`) + shared atomic DB nonces + authenticated-only reuse revocation (§4.4):** Every app eligible for `anchor-renew` proves StrongBox/TEE generation via Android Key Attestation at exchange (`device_pop_backing IN ('strongbox','tee')`; unattested installs set `anchor_bound = false` and fall back to interactive `mode: "reauth"`), signs BOTH `POST <anchor-renew-route>` and `/ack` with canonical 64-byte low-`s` P-256 signatures over the versioned 7-field origin-bound transcript (`±300 s` skew), and claims single-use nonces atomically in shared DB storage (`device_proof_nonces` / `shared_spent`, failing closed `503` if unavailable). **A copied live or rotated secret alone, a high-`s`/malleated signature, or a cross-replica replay NEVER stages a successor, activates `/ack`, or revokes the live successor (`401`, zero state mutation).** Reuse-triggered successor family revocation fires ONLY after resolving the `rotated` tombstone read-only and authenticating a fresh attested device proof + unclaimed atomic nonce (on `anchor-renew`/`/ack`, or on Drive ordinary API past 30 s). Expired credentials can only renew from bounded `expired_anchor_renewals` while BOTH `now <= warm_until` (≤ 8 h) AND `now < expired_at + 7d`. |
| **Dropped response / crash / arbitrarily long offline pause mid-rotation** | LTE packet loss, app crash, or offline period outliving `pending_expires_at` (5 min) and any server pending-row cleanup between Phase 1 and Phase 2 could otherwise cause false-positive revocation, lost credentials, or wiped unsynced data. | **Two-phase versioned `(rotation_id, stage_seq)` + dual-slot client persistence with zero reliance on server pending-row retention (§4.4 step 8):** Android keeps `current_secret` alongside `pending_secret` until attested `/ack` returns `200 OK` and **never clears `rotation_id` on ambiguous transport/timeout/`5xx` errors**. Dropped responses retry with incremented `stage_seq` under the same `rotation_id`; if `/ack` returns any non-revocation `401` after an arbitrarily long offline period (even after all pending records have been purged server-side), Android drops the stale `pending_secret` and recovers via attested Phase 1 using its retained `current_secret`. Even on a post-commit crash or true replay conflict, `401 session_rotated`/`device_rotated` maps to **Tier 2** (preserving unsynced local stores), never Tier 1. |
| **Browser site data cleared / browser switched** | Clearing cookies or changing browsers drops `kyidentity_device_anchor`, leaving Apps 2–4 bound to old `A1` while App 1 creates `A2`. | **Intentionally fails closed (§4.3):** KyIdentity never auto-rebinds `A1` apps to `A2` server-side because it cannot distinguish cookie deletion on Phone 1 from a login on Phone 2. Apps 2–4 fall back to one 3–5 s passkey-first `mode: "reauth"` (zero `KYR1` prompt) each, re-aligning all four apps onto `A2`. |
| **In-flight foreground / background worker request racing with Phase 2 activation** | An in-flight `UnreadPollJobService`, `PullWorker`, or sync request carrying `current_secret` could arrive after Phase 2 activates `pending_secret`, causing a false reuse revocation. | **App-wide `CredentialLease` write-lock drain + 30 s ordinary-request reorder grace (§4.4 step 3 & step 8):** Android drains in-flight `current_secret` requests before Phase 2 `/ack` runs; any TCP-reordered ordinary request arriving within `≤ 30 s` of `rotated_at` gets non-destructive `401 credential_rotated_retry` (reloads `current_secret` and retries once), whereas `POST <anchor-renew-route>` at any time or any request past `30 s` triggers immediate family revocation + `401 session_rotated`/`device_rotated`. |
| **Stolen `kyidentity_device_anchor` cookie** | Attacker copies the HttpOnly cookie off a device or backup. | Cookie is **never an auth credential** and grants zero access. Binding an app or advancing `generation` requires a full verified interactive UV-passkey or password+2FA login for the exact `(org_id, user_id)` owning that anchor. |
| **Shared phone (Alice → Bob)** | Bob signs in on the same phone browser that holds Alice's `kyidentity_device_anchor` cookie. | KyIdentity scopes every anchor lookup to `(token_hash, org_id, user_id)`. Bob's login ignores Alice's anchor, creates a new anchor for Bob, and overwrites the cookie. Zero cross-user or cross-org leakage. |
| **Deleting one compromised passkey while another remains (including > 24 h later)** | Alice deletes stolen Phone 1's passkey on Day 10 (long after the 24 h browser session was swept) while keeping Phone 2's passkey enrolled; Phone 1 tries ordinary API calls or `anchor-renew`. | Anchors bind `(factor_method, factor_credential_id, credential_version)` and durable `mobile_anchor_client_sessions` (`expires_at = hard_cap_at + 7d`, §4.2, §4.5). `DeleteWebAuthnCredential` atomically stamps `revoked_at` on every anchor bound to that deleted `webauthn_credentials.id` AND enqueues durable `sid`-scoped back-channel logout deliveries (with subject-scoped fallback if targeted delivery is unavailable), immediately revoking every live native credential on Phone 1 across all four apps and deleting `expired_anchor_renewals`—even past 24 hours—while `verify` returns `{active: false, revoked: true}` and Phone 2's anchor/credentials remain active. Same per-credential durable logout covers push devices (`DeleteNativeDevice`/`SetDeviceMFAApprover(false)`) and TOTP rotation (`SetMFAMethod`). |
| **App-access removal, policy change, or client disablement past 24 hours** | Admin removes Alice's Drive assignment (directly, via group removal, grant expiry, policy change, or client disablement) on Day 10 after the 24 h browser `sessions` / `oidc_client_sessions` rows were swept; Drive tries ordinary API calls. | Every client-access removal path (`revokeUsersLostAppAccessTx` / `revokeLostAppAccessTx`, `RevokeUserClientAccess`, client policy/disablement in `workstation.go` / `UpdateOAuthClient`, and `invalidateUserEnrollmentTx`) atomically calls `enqueueAndDeleteMobileAnchorSessionsTx` (§4.5), queueing durable `sid`-scoped `logout_deliveries` from `mobile_anchor_client_sessions` (even for a just-disabled client) and deleting the retired mapping. The affected app server immediately revokes its live native credential (`401 session_revoked`/`device_revoked`) and deletes `expired_anchor_renewals`, while unaffected apps stay live. |
| **Resurrecting a single revoked app (live or expired)** | Alice revokes Drive or Chat on her stolen/old phone, then re-signs into another app on the same anchor. | Every app server checks its own local `revoked_at` / revocation tombstone **before** calling KyIdentity, AND every revocation path (`RevokeSessionToken`, `DeleteUserSessions`, `RevokeDevice`, `ApplySSOLogout`, disable, erasure, org purge, restore) atomically deletes matching `expired_anchor_renewals` rows. A Tier 1 revoked credential can **never** call `anchor-renew` (`401 device_revoked`/`session_revoked`). |
| **Stale anchor after sign-out everywhere / disable / MFA reset** | User revokes sessions at `id.krotri.app`, then an app calls `anchor-renew` before back-channel logout lands. | KyIdentity sets `mobile_sign_in_anchors.revoked_at = now` inside the same revocation transaction, AND `POST /api/suite/mobile-anchor/verify` re-checks user active status, org active status, `ClientAccessAllowed`, `users.credential_version`, exact `factor_credential_id` existence, and `revoked_at IS NULL`, returning `revoked: true` so the app immediately performs Tier 1 wipe. |
| **Spoofing `e2eeFresh` on Chat** | Using `anchor-renew` to bypass Chat's `auth_time` freshness check on `PUT /api/v1/keys/master`. | `KyMessages-Native` sets `auth_time = anchor.auth_at` (never `now`) on `anchor-renew`; destructive master-key reset still requires `fresh: true` (`prompt=login&max_age=0`). |
| **Amplification / DoS against `/api/suite/mobile-anchor/verify`** | Compromised phone spamming `anchor-renew`. | Requires authenticated (or Tier-3 verified) app credential, rate-limited `5/min` per device + per IP prefix on app server, confidential client Basic Auth + per-client rate limit on KyIdentity, and app clients only probe on foreground resume when `remaining <= 5d` or on `401 session_expired`. |

### 9.4 Other Protocol Threats

| Threat | Mitigation |
|---|---|
| **Account-existence oracle via `login_hint` or `/hosted-passkey/login/begin`** | App server `/native/start` and KyIdentity `InteractionDetails` never query the DB for `login_hint` (syntax validation + echo only). `/hosted-passkey/login/begin` always returns `{ challenge, rpId, allowCredentials: [] }` AND executes an identical durable `INSERT INTO webauthn_hosted_challenges` (`kind = 'addressed'` vs `'dummy'`) with background-only sweeping so eligible and unknown/ineligible requests have indistinguishable timing distributions (verified by `TestPasskeyBeginTimingIndistinguishable`). |
| **`UV=0` touch-only security key bypassing #425** | `finishHostedPasskeyLogin` (`hosted_passkey.go:154`) and hosted `FinishRegistration` (`webauthn_handlers.go:212`) fail closed whenever `!UserVerified()`. |
| **Misuse of `enrollStepUpToken`** | Single-use, 5-min `step_up_tokens` row strictly bound to `(user_id, session_id, operation = "POST /api/user/passkeys/register/finish")`, minted only after fresh `totp`/`push` native sign-in, never persisted to disk/cookie, consumed atomically by `consumeFactorStepUp`. Cannot authorize any other mutation. |
| **Session-only `mode: "reauth"` skipping `#kh=` on account switch or Drive first mint** | Android checks `sameAccount` (`issuer`, `org_id`, `user_id`) against cached subkey AAD before accepting a `mode: "reauth"` response; any mismatch triggers immediate Tier 1 wipe + full Wave 3 `#kh=` flow. `mode: "reauth"` never grants Notes/Mail first-write allowances and requires existing `KyDrive-Signature` on Drive. |

---

## 10. Test Plan & Mandatory Revert Proofs

### 10.1 Test Layers

1. **KyIdentity Go tests (SQLite + PostgreSQL 17, `-race`):**
   - Passkey eligibility for OPAQUE-password hosted users (`role='user'`, customer org), refusal for `role='admin'`, `password_change_required`, suspended org, disallowed `allowed_mask`, `UV=0` assertion, `userHandle` mismatch, and single-tenant `404`.
   - Complete *"Switch account"* address-less discoverable passkey ceremony: `POST /api/auth/hosted-passkey/login/begin` with `address: ""` persists `kind = 'discoverable'` into `webauthn_hosted_challenges` → `POST /finish` with `address: ""` + `userHandle` consumes the challenge once and succeeds; replay fails; cross-branch challenge misuse (`discoverable` vs `addressed` vs `dummy`) is refused; expired (> 3 min) challenge is refused.
   - Anti-enumeration **shape AND timing-distribution** parity on `/api/auth/hosted-passkey/login/begin` (`TestPasskeyBeginTimingIndistinguishable`, SQLite + PostgreSQL): run `N = 200` interleaved randomized trials (after 20 warm-up calls) across `(eligible, ineligible_no_passkey, unknown_address)` against the real HTTP handler and real durable DB; verify (a) every cohort inserts exactly 1 row into `webauthn_hosted_challenges` (`kind = 'addressed'` vs `'dummy'`) and `'dummy'` rows can never be spent by `/finish`, and (b) non-parametric timing-distribution parity: median ratio `0.75 <= median(unknown)/median(eligible) <= 1.35` (and same for `ineligible_no_passkey`) AND Hodges-Lehmann shift `|Δ| < max(2 ms, 0.25 * median(eligible))`.
   - `login_hint` validation & `InteractionDetails` echo (no DB query), `enrollStepUpToken` strict operation (`POST /api/user/passkeys/register/finish`) / session / factor scoping.
   - `mobile_sign_in_anchors` lifecycle: creation with `(factor_method, factor_credential_id, credential_version)`, generation increment ONLY on fresh interactive login (not warm session), cross-user cookie isolation, 20-anchor cap, `POST /api/suite/mobile-anchor/verify` (active, unchanged, revoked, access-denied, export-only refused, single-tenant `404`), **per-credential atomic revocation** when deleting one passkey while a second passkey stays enrolled (`DeleteWebAuthnCredential`), unpairing/disabling one push approver while another remains (`DeleteNativeDevice` / `SetDeviceMFAApprover(false)`), rotating TOTP (`SetMFAMethod`), and account-wide revocation on sign-out-everywhere / disable / password change / MFA reset / restore.
2. **KyIdentity Vitest tests (`web/src/`):**
   - `LoginView`: passkey-first mount with `loginHint`, silent dismissal fallback to button + password form, *"Switch account"* clearing hint, `PasskeyOffer` shown only when `enrollStepUpToken` present and not dismissed, `enrollStepUpToken` cleared in `finally`.
3. **App server Go tests (SQLite + PostgreSQL 17 across Chat, Notes, Mail, Drive):**
   - `mode: "reauth"` (`prompt=login&max_age=0` enforced even when a live warm `kyidentity_session` cookie exists) + `login_hint` validation, `hard_expires_at` / `idle_expires_at` / `server_now` responses on exchange and foreground status routes, `ky-device-proof-v1` golden vectors (7-field LF canonical transcript, duplicate header rejection, query-string rejection, wrong-origin rejection, 64-byte low-`s` canonicalization rejecting high-`s` and DER-malleated signatures), Android Key Attestation verification (`strongbox`/`tee` admitted; `Software (0)` / mismatched challenge / wrong APK / unverified root / absent chain recorded `unattested` with `anchor_bound = false` and refused `401 device_attestation_required` on `anchor-renew`), **cross-replica atomic nonce replay test** (Replica A accepts a signed request → Replica B sharing the same DB rejects the replay with `401`; concurrent identical requests yield at most one `200`; DB unavailable fails closed `503`), **bounded `expired_anchor_renewals` lifecycle** (including Chat after `CleanExpiredSessions` deletes the live `sessions` row: succeeds within `now <= warm_until` AND `now < expired_at + 7d`, ordinary API routes still return `401 session_expired`, refused past `7d` and past `warm_until`, immediately deleted on revocation/logout/erasure/restore), two-phase `anchor-renew` (`rotation_id` idempotent crash recovery + post-activation `rotated` reuse-detection family revocation returning `401 session_rotated`/`device_rotated` + concurrent mismatched `rotation_id` refusal), non-resurrection of Tier 1 revoked credentials, Chat `auth_time = anchor.auth_at`, Drive `kydrive-request-v1` check, single-tenant golden tests unchanged.
4. **Android JVM unit tests (all 4 repos):**
   - `KeyringProtocol.assertNativeAuthorizeUrl` with `login_hint` & `mode: "reauth"` (`prompt=login&max_age=0`), shared `ky-device-proof-v1` golden test vectors (DER → 64-byte low-`s` P1363 normalization), attestation chain submission + graceful fallback to `mode: "reauth"` when `anchor_bound == false` (unattested device), clock-skew monotonic countdown (`elapsedRealtime` + reboot fallback), banner trigger/snooze state machine, pre-banner anchor sync, interrupted-rotation crash/dropped-response recovery (verifying `rotation_id` is preserved across ambiguous transport/timeout/`5xx` errors and never causes a false conflict) AND post-`pending_expires_at` (> 5 min offline) dual-slot recovery from retained `current_secret` with unsynced local drafts intact, `401 session_rotated`/`device_rotated` mapped to Tier 2 (preserving unsynced local stores) while `session_revoked`/`device_revoked` stays Tier 1, Tier 3 auto-try `anchor-renew` → transparent recovery vs fallback to passkey-first Custom Tab, account-switch mismatch → Tier 1 wipe + full `#kh=`.
5. **Real-device verification matrix (Moto G Play 2024 API 34 + CI emulator API 37 — currently UNVERIFIED, required before production rollout):**
   - Auto-trigger `navigator.credentials.get()` vs 1-tap button on page load across Chrome 158, Firefox 147, and all other Wave 3 allow-listed Custom Tabs browsers.
   - Passkey creation (`navigator.credentials.create` with `residentKey: 'required'`, `userVerification: 'required'`) inside Custom Tabs across Android Credential Manager providers (Google Password Manager, Bitwarden/KeePassDX).
   - End-to-end 2-app staging flow (Chat + Notes on same Moto device): Tier 3 expiry on both → passkey re-sign-in in Chat (~3–5 s) → open Notes → silent `anchor-renew` with 0 taps and 0 banners.

### 10.2 Mandatory RED → GREEN Revert Proofs

Every implementation PR must record a RED → GREEN revert proof (reverting the single guard fails the test; restoring passes) for each property it owns:

| # | Safety Property / Guard | Repo(s) | Automated Proof |
|---|---|---|---|
| 1 | **`UV=0` passkey refusal (#425)** | `KyIdentity-server` | `TestHostedPasskeyRequiresUV`: assertion with `UV=0` (and hosted registration with `UV=0`) returns `401 invalid_credential` and mints no session. |
| 2 | **Org policy `allowed_mask` & `password_change_required` gate** | `KyIdentity-server` | `TestHostedPasskeyRespectsPolicyAndForcedReset`: passkey login refused when WebAuthn bit `4` is cleared in `allowed_mask`, when `password_change_required=true`, or for `role='admin'`. |
| 3 | **`/begin` durable timing parity, `login_hint` anti-enumeration, & discoverable ceremony isolation** | `KyIdentity-server`, all 4 app servers | `TestPasskeyBeginAndLoginHintNoOracle` (unknown address, user without passkey, and eligible user yield identical HTTP 200 `{allowCredentials: []}` shape; `/native/start` makes zero user-table reads), `TestPasskeyBeginTimingIndistinguishable` (`N = 200` interleaved trials on real SQLite & PostgreSQL verify every branch performs the identical durable `INSERT INTO webauthn_hosted_challenges`, `'dummy'` rows are unspendable, and unknown/ineligible vs eligible latency medians satisfy `0.75 <= ratio <= 1.35` and Hodges-Lehmann `|Δ| < max(2 ms, 0.25 * median(eligible))`; reverting the dummy DB write fails both checks), AND `TestDiscoverablePasskeySwitchAccountCeremony` (`address: ""` `/begin` → `webauthn_hosted_challenges(kind='discoverable')` → `/finish` with `userHandle` succeeds once, replay fails, and cross-branch `addressed`/`discoverable`/`dummy` swapping is refused). |
| 4 | **`enrollStepUpToken` strict scoping** | `KyIdentity-server` | `TestEnrollStepUpTokenScopedOnlyToPasskeyRegister`: token minted on fresh `totp`/`push` native login works once on `POST /api/user/passkeys/register/finish`, is rejected (`403`) on `DELETE /api/user/passkeys/{id}`, TOTP enable, keyring write, and password change, and is never minted on `recovery` or warm-session reuse. |
| 5 | **Anchor never advances without fresh interactive login** | `KyIdentity-server` | `TestMobileAnchorNotExtendedByWarmSession`: warm-session OIDC authorize reuses existing `generation` and `hard_cap_at` unchanged; `hard_cap_at` never exceeds `auth_at + 30d`. |
| 6 | **Cross-user phone anchor isolation** | `KyIdentity-server` | `TestMobileAnchorCrossUserIsolated`: User B signing in with User A's `kyidentity_device_anchor` cookie gets a new anchor and never sees or extends User A's anchor. |
| 7 | **Per-credential, client-access, & account-wide anchor revocation cascade (durable past 24 h)** | `KyIdentity-server` + all 4 app servers | `TestMobileAnchorRevokedWhenSinglePasskeyDeletedWhileAnotherRemains`, `TestFactorDeletionRevokesLiveNativeCredentialsPast24Hours` (advance clock **past 24 hours** so browser `sessions` and `oidc_client_sessions` are swept; `DeleteWebAuthnCredential(A)` while Passkey B remains—plus `DeleteNativeDevice`/`SetDeviceMFAApprover(false)` and TOTP `SetMFAMethod`—atomically revokes Anchor 1, enqueues durable `logout_deliveries` via `mobile_anchor_client_sessions.sid` or subject-wide fallback, causes Chat/Notes/Mail/Drive to immediately reject Anchor 1's live native credentials and delete `expired_anchor_renewals`, and makes `/api/suite/mobile-anchor/verify` answer `{active: false, revoked: true}`, while Anchor 2 stays active), `TestMobileAnchorClientAccessRevokedPast24Hours` (sweep browser `sessions` and `oidc_client_sessions` past 24 h, then remove app access via direct `RevokeUserClientAccess`, assignment/group loss or grant expiry via `revokeLostAppAccessTx`, client/app policy narrowing via `workstation.go`/`invalidateUserEnrollmentTx`, and client disablement; assert KyIdentity atomically enqueues durable `logout_deliveries` from `mobile_anchor_client_sessions` and deletes the retired mapping, and the affected app server immediately rejects the live native credential while unaffected apps remain active), AND `TestMobileAnchorRevokedOnLogoutDisableReset` (sign-out everywhere, password change / `credential_version` bump, disable, and MFA reset revoke all anchors and answer `{active: false, revoked: true}`). |
| 8 | **Versioned device-proof wire/low-`s`/attestation/cross-replica nonce, two-phase versioned rotation, idempotent `/ack`, arbitrary-offline recovery, & authenticated reuse family revocation** | All 4 app servers + Android apps | `TestDeviceProofWireCanonicalizationAttestationAndCrossReplicaNonce` (golden Go + Kotlin vectors for `ky-device-proof-v1` 7-field LF transcript; rejects wrong version, duplicate headers, query strings, wrong origin, high-`s` / non-64-byte signatures, stale `> ±300 s` timestamps; verifies Android Key Attestation admitting `strongbox`/`tee` and setting `device_pop_backing='unattested'` + `anchor_bound=false` + `401 device_attestation_required` on `Software (0)` / wrong challenge / wrong APK / absent chain; two replicas sharing PostgreSQL reject a replayed nonce across Replica A → Replica B with `401`, concurrent identical requests admit at most one, and unavailable DB fails closed `503`), `TestAnchorRenewRejectsClonedCredentialWithoutDeviceProof` (copied `current_secret` without attested P-256 signature stages nothing and returns `401`, and unsigned `pending_secret` cannot activate `/ack`), `TestAnchorRenewInterruptedResponseNoDataLoss` (dropped Phase 1 response preserves `rotation_id` and retries with incremented `stage_seq`; lower `stage_seq` gets `409 stale_rotation_attempt`; lost post-commit `/ack` retries idempotently → `200 OK`; offline past `pending_expires_at` + server pending purge recovers cleanly via attested Phase 1 from dual-slot `current_secret` with unsynced edits intact), `TestAnchorRenewInFlightRequestOrderingNoFalseRevocation` (`CredentialLease` drain + 30 s `401 credential_rotated_retry`), AND `TestAnchorRenewReuseKillsFamilyAndMapsToTier2` (presenting a `rotated` secret with missing, invalid, stale, or replayed proof—or unsigned on Chat/Notes/Mail ordinary API—returns `401` with **ZERO mutation**, leaving the live successor active; presenting a `rotated` secret with a **fresh valid attested proof + unclaimed atomic nonce** on `anchor-renew`/`/ack` or Drive ordinary API past 30 s, or mismatched `rotation_id` with valid proof + nonce, immediately revokes the live successor family and returns `401 session_rotated`/`device_rotated` → Android Tier 2 preserving local stores). |
| 9 | **Bounded `expired_anchor_renewals` record (`≤ 7 d` lifetime, `≤ 8 h` warm anchor, zero live-API access, & atomic deletion on revocation)** | All 4 app servers | `TestAnchorRenewExpiredRecordAndRevocationDeletion`: after expiry (including **Chat** after `CleanExpiredSessions` / first-sight deletion removes the live `sessions` row!), ordinary API routes strictly return `401 session_expired`/`device_expired`; `anchor-renew` + `/ack` succeeds from `expired_anchor_renewals` with attested device proof when BOTH `now <= warm_until` (≤ 8 h) AND `now < expired_at + 7d` (anchoring new `hard_expires_at <= anchor.auth_at + 30d` and deleting `expired_anchor_renewals`); fails with `401 session_expired` when `now > warm_until` OR `now >= expired_at + 7d`; and any revocation (`RevokeSessionToken`, `DeleteUserSessions`, `RevokeDevice`, `ApplySSOLogout`, disable, erasure, restore) atomically deletes `expired_anchor_renewals` so subsequent `anchor-renew` returns `401 session_revoked`/`device_revoked`. |
| 10 | **Tier 1 revoked credential never resurrected by anchor** | All 4 app servers | `TestAnchorRenewRefusesRevokedDevice`: a locally revoked credential returns `401 device_revoked`/`session_revoked` even when the anchor advanced. |
| 11 | **No first-write / Drive mint bypass on `mode: "reauth"`, Chat `auth_time` preserved** | Notes, Mail, Drive, Chat servers | `TestReauthModeGrantsNoFirstWriteOrUnsignedDrive`: `mode: "reauth"` grants no Notes/Mail setup allowance, refuses unsigned Drive reauth, and Chat `anchor-renew` preserves `auth_time = anchor.auth_at`. |
| 12 | **Proactive `mode: "reauth"` forces fresh login even with warm browser session** | All 4 app servers + Android apps + `KyIdentity-server` | `TestReauthModeForcesFreshLoginAndAdvancesAnchor`: with a live warm `kyidentity_session` cookie already present, `mode: "reauth"` sends and validates `prompt=login&max_age=0`, forces interactive passkey/MFA login, and advances `anchor.generation` and `hard_cap_at = now + 30d`. |
| 13 | **Android account-switch fail-closed & single-tenant parity** | All 4 Android apps + all 5 servers | Android: `mode: "reauth"` returning a different `(org_id, user_id)` executes Tier 1 wipe + full `#kh=` restart. Servers: all new routes return `404` in single-tenant mode and golden tests stay green. |

---

## 11. Work Items & Size Estimates (Launch Only)

Pillar 4 (Krotri Auth broker) is intentionally excluded from this build plan (§8). Each repo's PR branches directly from its default branch (after Wave 3 and session-ceiling PRs land in that repo; zero deep cross-PR stacks).

| # | Repo | Scope | Estimate | Dependencies |
|---|---|---|---|---|
| **F1** | `KyIdentity-server` | Migration v44 (`mobile_sign_in_anchors` with `factor_credential_id`+`credential_version`, `mobile_anchor_client_sessions` durable per-anchor `sid` mappings, `webauthn_hosted_challenges`, `authorization_codes.anchor_*`, `sessions.factor_credential_id`, `mfa_challenges.approved_device_id`), generalized hosted UV passkey login + uniform durable `/begin` writes + `UV=1` registration default, `login_hint` + `nativeCallback` on authorize/interaction, `enrollStepUpToken`, `kyidentity_device_anchor` cookie + `mobile_anchor` ID token claim + durable anchor `sid` + `POST /api/suite/mobile-anchor/verify` + per-credential durable >24 h & account-wide revocation cascade (`DeleteWebAuthnCredential`, `DeleteNativeDevice`, `SetDeviceMFAApprover`, `SetMFAMethod`), `LoginView` passkey-first UI + `PasskeyOffer` + Node dist rebuild, full SQLite/PG/Vitest tests (incl. timing distribution & >24 h logout) & revert proofs 1–7, 12. | **~1,500 LOC, 2.5–3 days** | Hosted session-ceiling PR (`sedge-three`) |
| **F2a** | `KyMessages-Native` | `login_hint` + `mode: "reauth"` (`prompt=login&max_age=0`) + `attestation_challenge` on `/native/start`, Android Key Attestation verification on `/native/exchange`, `hard_expires_at`/`idle_expires_at`/`server_now` on exchange & `GET /api/auth/me`, migration (`anchor_*`, `device_pop_pub`/`backing`, `expired_anchor_renewals` 7 d, `device_proof_nonces` shared atomic table), `POST /api/sso/kyidentity/native/anchor-renew` + `/ack` (`ky-device-proof-v1` low-`s` + cross-replica nonces + two-phase versioned rotation + reuse detection + `auth_time = anchor.auth_at`), revert proofs 3, 8–13. | **~750 LOC, 1.5–2 days** | Chat session-ceiling PR (`bryony-two`), F1 wire contract |
| **F2b** | `KyMessages-for-Android` | Attested StrongBox/TEE P-256 `device_pop` key + `ky-device-proof-v1` low-`s` signer (+ golden vectors, `unattested` fallback), `CredentialLease` write-lock drain, dual-slot `(rotation_id, stage_seq)` foreground & Tier-3 `anchor-renew`/`/ack`, expiry metadata + monotonic countdown, quiet pre-expiry banner (copy §3.3 + 24 h snooze), `mode: "reauth"` + `login_hint` flow, account-switch Tier 1 guard, Settings passkey link (`#/settings/account`), JUnit + Moto device verification. | **~850 LOC, 1.5–2 days** | F2a + F1 on staging |
| **F3a** | `KyNotes-server` | `login_hint` + `mode: "reauth"` (`prompt=login&max_age=0`) + `attestation_challenge` on `/native/oidc/start`, Android Key Attestation on `exchange`, `hard_expires_at`/`idle_expires_at`/`server_now` on exchange & new `GET /api/v1/devices/self/session`, SQLite+PG migration (`anchor_*`, `device_pop_pub`/`backing`, `rotated_device_secrets`, `expired_anchor_renewals` 7 d, `device_proof_nonces`), `POST /api/v1/auth/native/oidc/anchor-renew` + `/ack` (`ky-device-proof-v1`), revert proofs 3, 8–13. | **~750 LOC, 1.5–2 days** | Notes session-ceiling PR (`yarrow-three`), F1 wire contract |
| **F3b** | `KyNotes-for-Android` | Same shared Android pattern (attested `device_pop` key + `ky-device-proof-v1` low-`s` signer + `CredentialLease` + dual-slot rotation) wired into `NotesKeyringAdapters.kt`, `KeyringLifecycle.kt`, `AppShell.kt` banner, Settings passkey link (`#/settings/account`), JUnit + Moto 2-app (Chat + Notes) anchor verification. | **~800 LOC, 1.5 days** | Wave 3 Notes #15 + F3a |
| **F4a** | `KyPost-Server` | `login_hint` + `mode: "reauth"` (`prompt=login&max_age=0`) + `attestation_challenge` on `/api/auth/native/oidc/start`, Android Key Attestation on `exchange`, `hard_expires_at`/`idle_expires_at`/`server_now` on exchange & new `GET /api/auth/native/session` (`withMailAuth`), `NativeDevice` anchor + `DevicePopPub`/`Backing` fields + `RotatedNativeSecrets` (100 d) + `ExpiredAnchorRenewals` (7 d) + `device_proof_nonces`, `POST /api/auth/native/oidc/anchor-renew` + `/ack` (`ky-device-proof-v1`), revert proofs 3, 8–13. | **~750 LOC, 1.5–2 days** | Wave 3 Mail `3a` + Mail session-ceiling PR (`teasel-three`) |
| **F4b** | `KyPost-for-Android` | Same shared Android pattern (attested `device_pop` key + `ky-device-proof-v1` low-`s` signer + `CredentialLease` + dual-slot rotation) preserving `FLAG_ACTIVITY_NEW_TASK` + `EnrollmentVault` biometric gate, inbox banner, Settings passkey link (`#/settings/account`), JUnit + Moto check. | **~800 LOC, 1.5 days** | Wave 3 Mail `3b` + F4a |
| **F5a** | `kydrive-server` | `login_hint` + `mode: "reauth"` (`prompt=login&max_age=0`, requiring existing `kydrive-request-v1` `KyDrive-Signature`) + `attestation_challenge` on `/api/sso/kysignon/native/start`, Android Key Attestation on `exchange`, `hard_expires_at`/`idle_expires_at`/`server_now` on exchange & `GET /api/vault/account`, drive schema anchor + `device_pop_backing` fields + `drive_rotated_tokens` (100 d) + `drive_expired_anchor_renewals` (7 d), `POST /api/sso/kysignon/native/anchor-renew` + `/ack` (`Bearer kyd_` + `kydrive-request-v1` + existing `sharedReplay`), revert proofs 3, 8–13. | **~700 LOC, 1–1.5 days** | Wave 3 Drive `4a` + Drive session-ceiling PR (`vetch-two`) |
| **F5b** | `KyDrive-for-Android` | Same shared Android pattern (`CredentialLease` + dual-slot rotation), extending `DeviceSigningKey.create(attestationChallenge)` with Key Attestation and signing `reauth` and `anchor-renew`/`/ack` via `kydrive-request-v1`, root banner, Settings passkey link (`#/settings/account`), JUnit tests. | **~650 LOC, 1 day** | Wave 3 Drive `4b` + F5a |
| **Total** | **9 PRs (5 server + 4 Android)** | **Launch Pillars 1–3 (Pillar 4 excluded)** | **~7,550 LOC, 13–16.5 worker-days** | — |

---

## 12. Open Owner Questions

1. **Q1 — Generalize hosted UV passkey login to all hosted `role='user'` accounts (not just passwordless-signup accounts) and require `UV=1` + `residentKey='required'` on newly enrolled hosted passkeys?**
   - **Recommendation: Yes.** Without this, existing OPAQUE-password Krotri accounts cannot use passkey-first mobile re-auth even after enrolling a passkey. Dedicated `role='admin'` accounts remain on password + 2FA, `password_change_required` is still enforced, and `UV=0` assertions remain strictly refused.
2. **Q2 — For still-live, non-idle-expired apps (e.g., Days 26–30), should `anchor-renew` run whenever `anchor.generation` advanced, or strictly only within the `≤ 8 h` `warm_until` window?**
   - **Recommendation: Allow still-live apps to rotate whenever `anchor.generation` advanced, while strictly requiring BOTH `now <= warm_until` (≤ 8 h since interactive login) AND `now < expired_at + 7d` (bounded `expired_anchor_renewals` lifetime) for any idle-expired or cap-expired credential.** This guarantees a user who re-signs into Chat on Day 28 and opens Drive on Day 30 still signs in truly once per month, while keeping every credential strictly rotated with reuse revocation and never reviving expired apps past 8 hours from interactive login or past 7 days from expiry. *(Stricter alternative: require `now <= warm_until` for live apps too, trading an occasional 3-second passkey tap on apps not opened that day for a hard 8-hour ceiling on all anchor rotations.)*
3. **Q3 — Pre-expiry warning banner lead time and snooze rule?**
   - **Recommendation: Show starting at `≤ 5 days` before `hard_expires_at`, with a 24-hour "Later" snooze on Days 25–29 and a persistent non-blocking inline banner on the final 24 hours.** Five days gives weekday/weekend flexibility without feeling naggy; 24-hour snooze keeps it quiet while ensuring it never interrupts mid-task.
4. **Q4 — Accept cloud-synced passkeys (`backup_eligible = true`, e.g., Google Password Manager / Bitwarden / Krotri Vault) for hosted passkey-first sign-in at launch?**
   - **Recommendation: Yes at launch** (recording `backup_eligible`/`backup_state` in audit logs), and add an optional Business-org policy (`require_device_bound_passkeys`) post-launch. Blocking synced passkeys at launch would break Android's default passkey flow and risk account lockout on lost phones; E2EE SRK custody (`KYR1`) stays separate from passkey sync.
5. **Q5 — Use session-only `mode: "reauth"` (omitting `keyring_pk`) when the Android app already holds a healthy Keystore-wrapped subkey?**
   - **Recommendation: Yes.** It eliminates surprise `KYR1` Emergency Kit prompts if the user cleared Chrome site data or switched Custom Tabs browsers while keeping `sameAccount` fail-closed (account mismatch triggers Tier 1 wipe + full `#kh=`) and requiring existing `KyDrive-Signature` on Drive.

---

## Trust boundary

*Written by the spec agent as a design-time boundary statement; no human review has occurred yet.*

- **What this design trusts:**
  1. `KyIdentity-server` (`https://id.krotri.app`) and its TLS-pinned allow-listed Custom Tabs browser session for WebAuthn verification (`UV=1`, origin/RPID binding), `#425` policy enforcement (`mfa_session_access`, `enrolled_factors`), credential-bound `mobile_sign_in_anchors` state (`factor_credential_id`, `credential_version`), uniform durable `webauthn_hosted_challenges` persistence, and confidential-client verification on `POST /api/suite/mobile-anchor/verify`.
  2. Verified `https://` Android App Links (`DOMAIN_STATE_VERIFIED` + `isLinkHandlingAllowed()` against cert-pinned `/.well-known/assetlinks.json`) and PKCE `S256` for returning OIDC `code`s to the exact signed Krotri APK.
  3. Android Keystore (StrongBox/TEE, **verified via Android Key Attestation** chaining to a pinned Google Hardware Attestation Root CA + OID `1.3.6.1.4.1.11129.2.1.17` for `anchor_bound = true`) for holding each app's cached 32-byte subkey (`setUnlockedDeviceRequired(true)`) and non-exportable per-install P-256 device-proof key (`device_pop_pub` / Drive's `DeviceSigningKey`), and Android Credential Manager / Keyguard for enforcing local biometric/PIN user verification (`UV=1`). Devices without verifiable hardware attestation are never trusted as hardware-backed (`anchor_bound = false`, interactive `mode: "reauth"` only).
  4. Each confidential app server for authenticating its own native credentials in constant time, verifying versioned `ky-device-proof-v1` (7-field LF canonical transcript + 64-byte low-`s` P-256 signature) or `kydrive-request-v1` proofs with `±300 s` skew and **shared atomic DB-backed single-use nonces across replicas** (`device_proof_nonces` / `shared_spent`, failing closed `503` if unavailable) on every anchor-renewal Phase 1 and Phase 2 `/ack`, maintaining bounded 7-day `expired_anchor_renewals` records deleted atomically on revocation, enforcing 100-day revocation and rotation tombstones, and honouring KyIdentity's `hard_cap_at` and `warm_until` ceilings.
- **What this design must never allow:**
  1. Creating a hosted session from a `UV=0` passkey assertion, a `password_change_required` account, a `role='admin'` account via hosted passkey login, or an org/group whose `allowed_mask` excludes WebAuthn (`bit 4`).
  2. Treating `kyidentity_device_anchor` or `login_hint` as an authentication credential or an unauthenticated account-existence oracle, or skipping equivalent durable DB writes on unknown/ineligible `/hosted-passkey/login/begin` requests.
  3. Leaving a deleted passkey's, unpaired/disabled push approver's, or rotated TOTP secret's anchor OR live native credentials valid—or leaving a user's live native credential active after direct revocation, assignment/group loss, grant expiry, policy narrowing, or client disablement—whether before or past the 24-hour browser session sweep, or leaving `expired_anchor_renewals` rows alive after any credential/user revocation, logout, erasure, or restore.
  4. Extending any native session's `hard_expires_at` past `anchor.auth_at + 30d`, extending an anchor without a fresh interactive MFA/UV-passkey login, admitting expired credentials on ordinary API routes, reviving a Tier 1 revoked device/session via `anchor-renew`, or reviving an expired credential past `warm_until` (8 h) OR past `expired_anchor_renewals.renewal_expires_at` (7 d).
  5. Allowing an unattested install (`device_pop_backing = 'unattested'`), a copied live or rotated bearer/device secret without a fresh attested P-256 device proof, a high-`s` / malleated signature, a stale timestamp, or a cross-replica replayed nonce to stage Phase 1, activate Phase 2 `/ack`, or revoke an active successor session; keeping an old credential secret valid past the 30 s ordinary-request reorder window (or on any `anchor-renew` call at any time) after a rotated secret has activated; failing to revoke the successor session family upon authenticated `rotated` reuse (fresh valid attested proof + unclaimed atomic nonce) or concurrent `rotation_id` mismatch; or wiping unsynced local stores on a dropped rotation response, arbitrary-duration offline pending expiry, in-flight reorder, or `session_rotated` error.
  6. Allowing `mode: "reauth"` to reuse a warm browser session (must enforce `prompt=login&max_age=0`), grant Notes/Mail first-write key-setup allowances, mint a new Drive device without `delivered` / `KyDrive-Signature`, spoof Chat `e2eeFresh` (`auth_time`), or retain a previous account's Keystore subkey when `(org_id, user_id)` changes.
  7. Spending `enrollStepUpToken` on any route other than `POST /api/user/passkeys/register/finish`, or minting it from a recovery-code or warm-session login.
  8. Sharing E2EE subkeys, session secrets, or SRK custody across apps, auto-rebinding an anchor across unrelated browsers/devices, or altering single-tenant / self-hosted behaviour.
- **Tests that must fail if any boundary above breaks:**
  - Every boundary above is pinned to a mandatory RED → GREEN revert proof in §10.2 (tests #1–#13: `TestHostedPasskeyRequiresUV`, `TestHostedPasskeyRespectsPolicyAndForcedReset`, `TestPasskeyBeginAndLoginHintNoOracle`, `TestPasskeyBeginTimingIndistinguishable`, `TestDiscoverablePasskeySwitchAccountCeremony`, `TestEnrollStepUpTokenScopedOnlyToPasskeyRegister`, `TestMobileAnchorNotExtendedByWarmSession`, `TestMobileAnchorCrossUserIsolated`, `TestMobileAnchorRevokedWhenSinglePasskeyDeletedWhileAnotherRemains`, `TestFactorDeletionRevokesLiveNativeCredentialsPast24Hours`, `TestMobileAnchorClientAccessRevokedPast24Hours`, `TestMobileAnchorRevokedOnLogoutDisableReset`, `TestDeviceProofWireCanonicalizationAttestationAndCrossReplicaNonce`, `TestAnchorRenewRejectsClonedCredentialWithoutDeviceProof`, `TestAnchorRenewInterruptedResponseNoDataLoss`, `TestAnchorRenewInFlightRequestOrderingNoFalseRevocation`, `TestAnchorRenewReuseKillsFamilyAndMapsToTier2`, `TestAnchorRenewExpiredRecordAndRevocationDeletion`, `TestAnchorRenewRefusesRevokedDevice`, `TestReauthModeGrantsNoFirstWriteOrUnsignedDrive`, `TestReauthModeForcesFreshLoginAndAdvancesAnchor`, plus Android account-switch Tier 1 and single-tenant `404` parity tests).
