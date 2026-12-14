# KyIdentity Server

KyIdentity Server is the single-organization SSO provider and central identity authority for the Busnes.app Ky products.

## Core Capabilities & Responsibilities

1. **Central User Directory & Replication**: KyIdentity is the source of truth for accounts. When an admin creates, updates, or disables an account, it automatically replicates to paired KySecurity products via bare SCIM 2.0 user bodies signed with `ky-primitives/syncauth`; event type and event ID are part of the signature, and the sync secret is never sent in `Authorization`.
2. **Outbound SCIM 2.0**: Generic `scim` connectors use the target-issued Bearer token encrypted at rest and `ky-primitives/scim` resource writes; known suite types and explicit `suite_webhook` retain signed webhooks. Legacy custom/unknown types pause delivery until an administrator selects a protocol; paused/disabled connectors are excluded from event claims so they cannot starve active targets. Remote IDs and uncertain-create markers persist per connector/local user, surviving local user deletion. Strict bounded externalId lookup recovers lost create responses; unresolved outcomes never trigger another create. Generic deletion uses `active=false` PATCH, preserving downstream data. Writes through stored remote mappings recheck externalId ownership, including each member a group write adds (`ownedMembers`: eight reads at once, a budget that grows with the count, and the write keeps its own 20 s; members the remote group already holds are not re-read; one whose remote ID is gone or reassigned is left out of the write and logged, never blocking the rest). Configuration review/token replacement requires step-up and atomic success audit; rejected changes record a separate failure audit. Connection tests only prove Users lookup, not write permissions. Setup and limitations: README.md, Outbound provisioning.
3. **OpenID Connect & OAuth 2.0**: Standard authorization-code flow with S256 PKCE required for every client (confidential too; checked at authorize, code creation and exchange), RS256 ID tokens, and JWKS discovery.
4. **Native Device Pairing & Push MFA**: Natively hosts device pairing (`/api/notifications/native/register`) using 90s PIN/QR codes, push challenge dispatch through FCM/APNs relay Workers or direct FCM HTTP v1 (`FCMSender`, `KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE`), direct UnifiedPush, or the UBports push service (Linux) with 2-digit number matching, and TOTP/recovery code support.
5. **Dashboard & Application Launcher**: Suite sidebar layout in Space Grotesk and IBM Plex Mono, themed with Busnes light/dark defaults and the ky-ui suite catalog (`web/src/theme.ts` over `web/src/ky-ui/themes.js`). Appearance shows Match system and every catalog theme as the shared native radio cards (`ky-appearance`), applied at once and kept in this browser under `kyidentity-theme`; names saved by earlier versions still select their theme and new choices are saved by name. Another tab's choice re-checks the matching card (a `storage` listener, as KyCalendar does); Match system reads "Follows device" like the other products. On phones Appearance sits 16px from the screen edge so two shared cards fit at 390px. Accent is a fill colour only; as text it fails contrast on the light palettes. The brand is the 28px mark and the name, with no descriptor, and navigation shows only the shared ky-ui current rail. Users puts each account's actions in a native auto popover (`UserRowActions`): one open, Escape/outside dismissal, and no table resizing; delete stays separate and nothing renders where the viewer may act on nothing (a delegate on an administrator row; `AdminUsers.test.tsx`). On phones its rows stack as labelled blocks. The server serves `./css` and `./fonts` from its working directory, as the image's `WORKDIR /` does, so capture drivers must provide both or the fonts fall back. `css/styles.css` serves the fonts and the pre-bundle fallback page.
   The client table exposes each app's copyable OIDC connection details from the configured issuer, including its client ID, human-readable `username` claim, and compatible credential style; it never displays stored secret hashes. The logout URL it shows is the implemented RP-initiated `end_session_endpoint`.
   Administrators can add non-KySecurity launcher applications and select a built-in icon or an HTTPS site favicon; favicon loading stays in the browser rather than creating a server-side fetch path.
6. **Disaster Recovery & KyBackup (Feature 0)**: `kycap/3` capsules sealed to the suite recovery public key (received at KyRecovery pairing or pinned by hand from the ceremony page), scheduled and on-demand delivery to a local backup directory and to KyRecovery, a schedule set in the admin UI, automated sandboxed live restore drills, and a `restore` command that takes custodian shares from the KyRecovery ceremony (operator runbook: `docs/RESTORE.md`). The recovery public key is not secret, so a capsule that opens proves nothing about its origin: `restore` requires `-expect-digest` (the SHA-256 KyRecovery recorded at deposit, printed by `export-capsule`, or shown on the Backup page after a download from the `X-Capsule-Digest` header), checks it before reading shares and opens a private copy of the checked bytes. `-accept-unauthenticated-capsule` is the only bypass; it warns and the marker/`system.restored` audit records `authenticated: false`. Back up now (`POST /api/admin/backup/deposit`) is `permAdmin` without step-up, matching the other Ky products: it only seals to the already pinned key. Export-capsule, pair-remote, unpair, pin-key and schedule keep step-up; `TestDepositNeedsAdminButNotStepUp` covers both sides. The wire contract is `kyrecovery-server/zero_code_pairing_handoff_spec.md`.

## Security Invariants

Read [security invariants](docs/agents/security-invariants.md) before changing security-sensitive server, store, API, or web behavior.

## Track 3 organisation completion

Read [Track 3 organisation completion](docs/agents/track-3-organisation-completion.md) before changing organisation completion work.

## Database backends

Read [internal/store/AGENTS.md](internal/store/AGENTS.md) before changing database backends or persistence.

## WebAuthn

Read [WebAuthn guidance](docs/agents/webauthn.md) before changing WebAuthn.

## Verification

Verification commands and coverage requirements are in [docs/agents/verification.md](docs/agents/verification.md).

## Core Contract

- AGENTS.md files are binding contracts for their subtree.
- Read from root to nearest AGENTS.md before editing.
- The nearest AGENTS.md controls local details; parent docs keep global rules.

## Update After Editing

- Run a DOX pass for every meaningful change.
- Update nearest owning AGENTS.md when behavior, responsibilities, or verification changes.
- Keep Child DOX Index entries current and delete stale rules.

- Keep this root file under 16 KB; put new detail in the child doc that owns it.
## User Preferences

- Web themes default to the Busnes.app cream/light and charcoal/dark palettes with orange accents, following the OS until a browser-local choice is saved. Preserve existing named themes and saved choices.

- Best-effort 90-second keyword refresh policy (foreground cadence; background catch-up on resume).
- DOX hierarchy scope is app-only.

## Shared browser UI

- The staff organisation picker keeps its search form and results available after a failed initial lookup. Selecting a result scopes the admin pages to that organisation without a reload. A 404 during the initial lookup still hides the picker. `OrgPicker.test.ts` covers recovery and the hidden state.

- The authenticated shell is the ky-ui app frame (`.ky-app`, `.ky-sidebar`, `.ky-brand`, one Primary `.ky-nav`, `.ky-sidebar-foot`, `.ky-content`; `.ky-content-foot` repeats the licence line at a phone page's end). Your account is a plain `.ky-nav-section` label over Applications (the launcher, the main page) and Settings. Settings (`web/src/components/Settings.tsx`) is the ky-ui Settings page: the page head, `.ky-settings-tabs` with Account (passkeys, codes, password, sessions), Phones & apps (paired KyAuth phones) and Appearance, then the open tab. KyIdentity has no Settings gear in the account footer (owner decision 2026-10-31). Every view has a hash (`#/admin-users`, `#/settings/devices`; `web/src/route.ts`), so links and Back work; the old `#/devices` and `#/appearance` land on their tab, and an unknown hash opens Applications. Administration has labelled Directory, Integrations, Security and System sections; all sixteen rows with plain labels do not fit 1440x900, so on desktop those four labels are fold buttons (`.ky-nav-fold`, `aria-expanded`), one open at a time (the current item's), and folded rows carry `data-folded`. The account footer is the name over the role, then an icon-only Sign out `.ky-icon-button` (`aria-label` and `title`); never the written words. Phones show every row in the ky-ui tab row under the brand and the same Sign out in `.ky-mobile-actions`; no name or role there. Exactly one item is current; launcher management keeps App connections current. Every screen before the dashboard (sign-in, MFA, reset and activation links, forced password change) renders in the ky-ui `ky-auth` frame through `web/src/components/AuthFrame.tsx`. Security sections stay flat, and shared controls are at least40px. Groups retains complete MFA membership rules in native disclosure; empty directory views omit empty table headers/pagers.

- Server errors the screens must not misread: only a 401 signs the browser out (`isSignedOut`); `nextSession` is the shared session-state reducer, so a confirmed logout or 401 replaces any earlier unavailable state; any other failed session check keeps the signed-in user, and with none shows `SessionUnavailable` with a retry. The backup page shows a status it has not read (loading, or a 503) as Unknown and withholds pairing, pinning and the schedule (`BackupFacts`; a failed refresh keeps the last status read). `AdminBackupStatus.test.tsx`, `session.test.ts` and `api.test.ts` cover it.
- Hosted Krotri sign-in shows the 64px bird, the branded app name and “Checking your session” in that order while the session or automatic SSO is pending. Keep the static image for reduced motion and show prompts, errors and ready views immediately.
- Brand flavours (ky-ui README "Brand", ky-launch#11): `npm run build` makes the Ky web app (`web/dist`, KyIdentity, Busnes, "Built on Ky Technologies.") and, with `KY_BRAND=krotri`, the Krotri one (`web/hosted/dist`, Krotri Account, Heather, "Krotri, built on Ky Technologies."). Both are committed; `web/embed_public.go` embeds `dist` and only a `-tags kyhosted` binary embeds `hosted/dist` (`web/embed_hosted.go`). Display names come from `web/src/brand.ts` (`names`, `suite`, `brandLine`) and the picker offers only the build's own brand pair (`pairsForBrand(profile)`; a saved or suite theme of the other brand counts as none). CI runs ky-ui `check-brand` on source and on each build; `brand-allow.txt` keeps only protocol identifiers and the profile selector. The guided onboarding e2e screenshots both builds. Krotri web icons are not in this repo yet.
- `web/src/ky-ui/` is generated from Busnes-app/ky-ui, pinned by `VERSION` file hashes. Change shared colors, navigation states and storage helpers upstream, then run its consumer sync with an explicit worktree map; do not hand-edit vendored files.
- State badges use the ky-ui `.ky-status` pill: `data-ky-status` is `success`, `warning` or `danger`, and absent for a chosen off state (Disabled, Paused). Each has a word. Attribute tags that are not a state (SCIM, Groups, This session, system type) use the outlined `.badge-type`. No local pill colours.
- Admin tables with long values (OAuth clients, Suite sync) use fixed desktop columns, so Status and actions never leave the card. URLs go in `UrlCell`, one truncated line with every value in its title. Long monospace IDs use `.cell-id`. All of a row's actions sit in one ⋯ `.row-actions` menu, as on Users and Groups. An inline create form in a card is `.settings-section.inline-form`: label above, field and button on one row.
- Products own layout, routes, saved choice keys and named palettes. Busnes aliases consume shared tokens; mark primary navigation with `ky-nav-item` while preserving current-page semantics.
- `web/src/main.tsx` starts ky-ui's `watchForUpdate` (the update notice); the `GET /` handler sends `index.html` and the SPA fallback with `Cache-Control: no-cache` so the notice and Reload see the current build.
- Verify vendored files with `node web/src/ky-ui/check-vendor.mjs` from this document's directory. Builds/CI run that check.

## Child DOX Index

- `docs/agents/AGENTS.md` - detailed agent contracts; read before changing topic guidance.

- `docs/agents/security-invariants.md` - security invariants; read before changing security-sensitive code.
- `docs/agents/track-3-organisation-completion.md` - Track 3 organisation completion; read before changing that work.
- `internal/store/AGENTS.md` - database backend contracts; read before changing persistence.
- `docs/agents/webauthn.md` - WebAuthn contracts; read before changing WebAuthn.
- `docs/agents/verification.md` - repository verification commands and coverage; read before running or changing checks.

- `docs/AGENTS.md` — mdBook manual, chapter ownership and documentation checks.

- `docs/STRONG-CRYPTO.md`, `docker-compose.strong-crypto.yml` and `docs/check-strong-crypto-compose.py` — key-strength configuration, preservation proof and platform limits.

- [internal/backup/AGENTS.md](internal/backup/AGENTS.md): adapter over ky-primitives/recoveryclient: what KyIdentity seals, its drill checks, store/key/config glue.

## Operator documentation

`INSTALL.md` is the root-owned standalone entry point. When installation prerequisites, bootstrap, persistence or verification change, update it together with `README.md` and the linked operator guides.


## README and topic guides

Keep `README.md` as the concise product overview and navigation. Detailed procedures live in `docs/ARCHITECTURE.md`, `docs/RUNNING.md`, `docs/ACCOUNTS-AND-ACCESS.md`, `docs/APPLICATIONS.md`, `docs/AUDIT-AND-ALERTS.md`, `docs/UPGRADES-AND-RECOVERY.md`, `docs/INTEGRATIONS.md`, `docs/PROVISIONING.md`, `docs/ACTIVE-DIRECTORY.md`. Update the owning topic guide and preserve README links when a procedure changes. Commands in these guides run from the repository root.

## Key strength and TLS profile

- `docs/STRONG-CRYPTO.md` owns key floors, migration and explicit Worker/HTTPS-edge
  limits. Read it before changing cryptographic inputs or the optional process profile.
- TOTP uses the pinned shared primitive’s 16-decoded-byte floor for enrollment
  and verification. Retain rejected/legacy records and all other factors; never
  regenerate keys or weaken replay consumption to make an old factor work.
- `crypto.CheckCertificateKeys` checks complete verified attestation chains,
  including selected trust anchors outside the supplied chain. App Attest needs
  one valid strong chain. This is separate from Go TLS and preserves grade semantics.
- Bundled FCM signing measures the exported JWK public modulus before use; workerd's
  `algorithm.modulusLength` is byte-rounded. Return a non-extractable signing key;
  APNs stays P-256. Preserve provider cache expiry/revocation and device records.
- `docker-compose.strong-crypto.yml` changes only GODEBUG; the synthetic checker
  `docs/check-strong-crypto-compose.py` verifies base/build/LAN-DNS combinations.
  Run the full ordinary `-race` suite, the strong-key (`GODEBUG=fips140=on`) suite, and existing web/Worker/Docker/backup
  checks. Local Go/Node results do not prove a hosted Worker’s TLS key policy.
