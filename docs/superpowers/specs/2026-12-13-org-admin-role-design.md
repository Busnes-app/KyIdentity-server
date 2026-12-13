# Krotri Org Admin role

Date: 2026-12-13. Author: **orgadmin-spec-sol**. Revision: **orgadmin-spec-sol-4**.
Status: **design only; Q2–Q6 decided; new Q7 recovery decision and final revision review pending**.
No product behavior ships in this PR.

## 1. Decisions

| ID | Contract | Authority |
|---|---|---|
| OA1 | Couple, Family and Business get a narrow Org Admin permission on the member's **normal account**. They keep their own mail, calendar and drive. | Owner, 13 Dec |
| OA2 | Org Admin manages plan members, billing, Calendar org trust/signing, custom domains and custom-domain email. Ordinary members cannot access billing. | Owner, 13 Dec |
| OA3 | **Any applicable org may have multiple Org Admins**, including Couple and Family. Seat limits still apply; there is no plan-specific admin-count limit. | Owner follow-up, 13 Dec; supersedes the coordinator's single-admin consumer default |
| OA4 | The last remaining Org Admin cannot be removed while the plan exists. | Owner follow-up, 13 Dec |
| OA5 | Org Admin is neither staff nor global/instance admin. D8 stays: customer orgs contain no `users.role='admin'` accounts or `admin_delegations`. | Owner, 13 Dec |
| P1 / Q2 | The verified purchaser becomes the first Org Admin; existing shared plans backfill their verified account holder. Recipients must accept. Unowned or all-admin-lost orgs resolve through support with customer verification; no staff self-appointment or recovery bypass. | Owner confirmation, 13 Dec |
| P2 / Q3 | Each mutation or signing batch requires fresh TOTP, push or WebAuthn second-factor step-up, including cross-origin proof binding. Billing reads require MFA login, without a single-use proof per page load. Staff never sign customer Calendar records. | Owner confirmation, 13 Dec |
| Q4 | Restricted Identity billing-only MFA access replaces standalone email-link authority for shared plans; the additional Identity work must land before cutover. | Owner confirmation, 13 Dec |
| Q5 | Normal-account signing and narrow hosted web admin-set changes are approved. Broad policy, re-root, all-admin-loss and verified-client reset remain separate work; this does not approve the new §5 recovery-key protocol. | Owner confirmation, 13 Dec |
| Q6 | Any-admin demotion and billing changes are unilateral, audited and notified, without purchaser veto or quorum. | Owner confirmation, 13 Dec |

This normal-account exception applies to customer Org Admin only; dedicated instance
administrator and installer rules remain. No credential-reset, content-escrow, instance
configuration or staff console authority is implied. Personal retains its existing
sole-holder rights, separately from Org Admin. The role's exhaustive plan allowlist is
Couple, Family and Business; Personal, unknown and future plans are denied unless a
separate owner decision changes this contract. Seat count bounds membership.

## 2. Checked current contracts

Read fetched remote default branches, not local checkout branches; pinned sources below.

| Service | Current contract / conflict |
|---|---|
| KyIdentity K1b (#441) | `internal/store/keyring.go:calendarAdminSQL` requires `u.role='admin'`, hosted enrollment, actual MFA, `effective_app_access` and exact `kycalendar.admin`. Its positive API fixture uses a **default** org, so it misses the customer-org contradiction. |
| KyIdentity D8 | Migration 9 (`staff_org`), `staffOrgTriggers` / `notStaffAdmin` in `internal/store/tenancy.go`, permits global admins/delegations only in `default`/`staff`, not `customer`. |
| Identity apps/console | `app_roles` maps users/live groups into audience-specific `roles`; `effective_app_access` independently gates use. `adminRoutes` / `permissions.go` implement global/delegated and staff-selected org administration. |
| Calendar | #313 CW3/§1.3a and EE22 expect dedicated admins who hold no calendars. CW5 restricts web admin-set changes. `docs/CLAIMS-REGISTER.md` qualifies hosted readiness separately. |
| Billing | `internal/web/account.go:checkHolder` fetches `/oauth/userinfo`, then compares `account_holder_user_id`. `billingViewer` also admits emailed link sessions without that check; `portalHolder` requires holder sign-in for members/plan changes. `portal.go` supports link-based invoices, payment, cancel/restart during suspension. |
| Identity domains | `holderOrgTx` in `custom_domains.go` gates `/api/user/org-domains` on the active holder. Add/remove have step-up; manual verify currently does not. Hosted-domain readiness is a separate feature gate. |
| KyPost | Native domain routes use `withPlatformAdmin`; the existing `withOrgAdmin` address wrapper means **staff selecting `X-Ky-Org`**, not a customer role. Do not reinterpret it globally. |

## 3. Representation, claims and migration

### Store

- Add `org_member_roles(org_id, user_id, role)`, primary key all three; initially only
  `role='org_admin'`. Each row represents a grant with immutable `grant_id`, `grantor_id`,
  `org_id`, target `user_id` and role; `state` is `pending`, `accepted`, `cancelled`,
  `expired` or `revoked`. Store monotonic `grant_revision`, `issued_admin_revision`,
  `accepted_admin_revision`, `expires_at` (pending acceptance deadline) and `accepted_at`
  (NULL until acceptance). Keep terminal grant IDs/revisions in bounded replay history;
  a later grant uses a new ID and never revives an old one. Constrain state values and
  require acceptance time/revision for accepted grants; never set them on an unaccepted
  grant. Enforce same-org membership with a composite foreign key against
  `(users.org_id, users.id)`, customer kind and `users.role='user'` on SQLite/PostgreSQL.
  It is separate from `users.role`, `admin_delegations`, app roles and billing contact.
- Only the authenticated target may accept a pending grant, using a target/session/org/
  grant-ID/revision-bound, single-use second-factor proof before `expires_at`. The
  acceptance transaction rechecks the grantor's live authority (P1's verified bootstrap
  provenance is the sole exception), target eligibility, current plan and expected
  admin revision; it atomically records acceptance, bumps revisions and audits. A changed
  revision requires a fresh confirmation. Cancellation, expiry or revocation wins over
  any later replay; concurrent accept/revoke serializes under the org write scope. If
  acceptance commits first, revocation then demotes under the last-admin invariant;
  if revocation commits first, acceptance is refused. Pending grants confer no authority.
  Cancellation applies only to pending grants; removing an accepted grant is a demotion
  and must pass the permanent-admin check. `expires_at` ends the acceptance opportunity,
  not an accepted appointment; appointment end dates use the invariant below.
- One store predicate defines a live admin: **accepted** role grant + active, activated,
  non-ended same-org member + current plan in the exact Couple/Family/Business allowlist.
  Enforce that allowlist on every role write and live authorization, including platform
  writes, bootstrap/backfill and billing-only access; a stale accepted row cannot bypass it.
  Actions additionally require active org, non-export browser session,
  satisfied enrollment and no forced password change. Billing suspension is §6's exception.
- Add monotonic `orgs.admin_revision`. Role/eligibility changes bump it, invalidate
  affected interactions/codes/tokens and queue existing back-channel logout atomically.
  Token creation/refresh checks the revision under the write transaction, as app-role
  bindings do. Regrant never revives old authorization artifacts.
- New customer routes under `/api/user/org-admin/` derive org from the authenticated
  subject. Reject alternate-org headers/body/query values and foreign targets. Reuse
  lifecycle functions, not `permAdmin` or `/api/admin/*`. Profile, SCIM, HR, groups and
  app-role writes cannot grant this capability. D8 remains unchanged.
- **Permanent-admin invariant:** every nonterminal plan on the allowlist retains at
  least one accepted, active, activated same-org Org Admin with `users.ends_at IS NULL`.
  An unexpired future end date does not count. Enforce the invariant inside every org
  write transaction that changes roles, acceptance, end dates, enablement, deletion,
  membership or plan/lifecycle state, including raw-store, staff/platform, SCIM/HR,
  offboarding and due-expiry paths on both databases. The org-wide count is a real shared
  invariant: use the existing org write scope, never a principal-only lock or worker-only
  check. Reject setting the last permanent admin's end date even if others expire later.
  Pending bootstrap is a provisioning reservation, not admission of a nonterminal shared
  plan: first acceptance/activation and plan admission must satisfy this invariant together
  through the durable pre-admission transaction/saga below (§7).
  Legacy orgs that cannot satisfy it require customer resolution before rollout, not an
  automatic grant or a relaxed invariant. Suspension, cancellation and scheduled deletion
  are nonterminal; only explicit terminal deletion or the qualified §7 Personal transition
  retires the shared-plan obligation.

### App boundary

Proposed additive ID-token and UserInfo shape for participating hosted audiences:

```json
{"sub":"member-id","org_id":"org-id","org_roles":["org_admin"],"org_admin_revision":7}
```

- Ordinary members and pending/unaccepted grantees get `org_roles: []`; absent means no
  privilege, malformed is refused,
  unknown names grant nothing. Validate issuer/signature/audience/expiry/sub/org.
  Discovery lists the new claims in multi mode. One org per account; no org switcher.
  Single-tenant claims/goldens stay unchanged. Existing app `roles` retains its meaning;
  `kycalendar.admin`, generic `admin` and legacy global-role claims cannot mint Org Admin.
- Claims classify UI/login, not durable authority. Add a service-authenticated live
  authorization operation in Identity for Calendar, billing and Post. It verifies the
  caller's audience-bound end-user token and current subject/org/role/session/revision;
  a suite credential alone cannot assert an arbitrary customer actor. Fail closed on
  unavailable authority; no positive cache for privileged requests.
- Calendar clients obtain the nonce-bound signed current-authority snapshot directly
  from the configured Identity origin (§5); Calendar cannot proxy a positive answer.
  Token claims, Calendar JSON and historical receipts never substitute for this check.
- Sensitive actions consume a single-use step-up authorization bound to actor, session,
  org, destination service, method/path, target and canonical request digest, expiring
  within five minutes. Reuse Identity's factor verifier and grant consumption; cross-app
  validation is new work, not trusting browser-supplied `amr`. Password/recovery-only,
  workstation, export and staff sessions cannot authorize customer admin actions.
- Check live authority immediately before acceptance. Identity-local writes consume
  the proof with mutation/audit. Consumers check again at async dispatch. An external
  payment already dispatched may complete after demotion; retain its action ID/outcome,
  never promise revocation undoes it. Do not claim cross-service transaction atomicity.

### Migration / rollout

1. Next numbered SQLite/PostgreSQL migration adds constraints/revisions and registers
   the org-owned table for backup, restore and erasure. Retain migration 9/D8. Repeated
   upgrade must match fresh schema; restore invalidates authorization state as today.
2. Under P1, reserve a pending grant for the verified same-org account holder, never all
   members, global/app admins or first row by creation order. Activation/MFA and explicit
   target-authenticated acceptance are required; backfill never fabricates `accepted_at`.
   Missing/foreign/disabled holders block feature enablement and
   require customer resolution, not an invented admin. Audit backfill atomically.
3. Deploy claims/live-authority readers first; reconcile existing Calendar roots
   explicitly (§5). Preserve every personal keyring and content key; synthesize no root
   signatures. Cut member/billing/domain gates over together per ready org and revoke
   old unbound billing links/sessions. Unready orgs remain visibly pending.
4. Rollback disables customer admin mutations; it never maps Org Admin to global admin,
   erases personal keys/history or returns to unsigned root management. Implementation
   updates tenancy, KEYRING, domain contracts and manuals alongside behavior.

## 4. Authority matrix

Customer orgs only. **Yes** requires own-org live authority and mutation step-up. Staff
and global admins retain separate operational powers; they cannot impersonate customers.

| Capability | Org Admin | Ordinary member | Staff | Global/instance admin | Service enforcing |
|---|---|---|---|---|---|
| Add/invite, enable, remove/disable plan members | Yes; seats/last-admin rules | No; own leave/erasure separate | Existing audited provisioning only | Existing installation/staff scope only | Billing portal actor gate; Identity checks actor evidence, org, seats and lifecycle on delegated platform writes |
| View/control billing, invoices, payment, plan, refund/cancel/restart | Yes, any admin | No | Separate support tooling only, no customer portal privilege | No customer portal privilege | Krotri-billing: every route, link/provider-session issuance and queued operation |
| Calendar genesis, roster/member/device approvals, org grants | Yes; pinned-root/device authority too | No org authority; personal sharing remains | Never signs | Never signs for customers; self-hosted separate | Identity live check; Calendar server; contentkey/client chain verification |
| Add, verify, remove custom domains | Yes | No | Existing scoped abuse override/suspension only | No customer privilege; self-hosted separate | Identity handler/store/DNS binding; Post mail readiness |
| Create, assign, retire custom-domain addresses | Yes, same-org targets | Use assigned addresses; personal masked-address rights remain | Existing scoped operational routes only | No customer privilege | Post customer handler/store; Identity authoritative domain binding/feed |

## 5. Calendar: amend CW3, §1.3a, CW5 and EE22

### Signer and personal keys

- Hosted customer signer becomes **Org Admin of this org**, not `role='admin'` or an
  assignable `kycalendar.admin` role. Signing requires live Identity authority **and**
  an authorized device of that member in the pinned org root; neither alone suffices.
- Replace “holds no calendars”: the Org Admin enrolls as an ordinary member, with
  personal calendars/task lists and self-wraps. Their `web-keyring` signing device/key
  sits alongside personal keys in their own keyring-held bundle. No second login,
  suite root or Emergency Kit. Signing/encryption purposes remain separate.
- Org signatures cover genesis, admin-set records, approved rosters/member/device
  approvals, verified domain lists and eligible org grants. They cannot replace another
  member's identity/device chain or approve their personal key slots. **Amend CW5 narrowly
  for hosted web `add-admin` / `remove-admin` root records**, so multi-admin lifecycle
  does not wait for a future verified client. Web-keyring `add-admin` requires the target
  to be absent from the prior root, no cutoffs, and the exact bundle authenticated by the
  Identity receipt below. An existing target is refused even when the payload is called
  `add-admin`: it cannot replace a bundle or rotate keys. Web `remove-admin` requires a
  correlated committed Identity demotion and the removed target's prior bundle hash;
  it cannot remove a still-authorized admin. Replacement and rotation remain verified-client
  only. Audit the existing replacement branch in `internal/contentkey/v2authz.go`
  (approximately lines 664–678 of the cited source) when implementing this distinction.
  Keep its other device/slot/previous-key,
  policy, re-root, reset and completion restrictions; do not open them incidentally.
- Retain #313's real `delivered` evidence, handoff-key-bound enrollment capability,
  exact bootstrap topology, signed bundles, pinning, cutoffs and identity-key erasure.
  `delivered: false` locks signing and encrypted personal workflows. Staff/export never
  sign. Signing does not itself prove key delivery or bypass second-factor step-up.
- Org Admin reads their own or explicitly shared calendars. **No automatic content
  role, key wrap, group membership, list/read/export power or self-grant on colleagues'
  calendars follows from signing.** Org approval cannot invent a content-owner/grantor
  signature or seed. Amend personal role resolution for `org_admin` without bypassing
  the existing dedicated-global-admin “no calendar role” branch for instance/staff admins.
- **K1b query amendment:** remove the customer dependency on `calendarAdminSQL`'s
  `u.role='admin'` and assignable app-role join. These `role='user'` accounts already
  qualify for personal browser keyrings; introduce a distinct live org-signer predicate
  retaining enrollment/session, real factor, non-export, enabled `kycalendar` and
  `effective_app_access` checks. Inspect all delivery/handoff/provisioning/OAuth/API/UI
  callers. Preserve default-org compatibility separately and all staff exclusions.
- Demotion ends signing, **not** personal keyring access, other app slots or ordinary
  Calendar use. No new bearer-key exemption: existing member bearer policy applies.

### Client-verifiable current authority

- Add `POST /api/user/org-admin/calendar-authority` at the **configured HTTPS Identity
  issuer origin**. A client calls it directly with its authenticated same-org member
  evidence under the transport rules below, a fresh random 32-byte nonce and its
  independently verified/pinned
  `{root_sequence, root_head}` (zero/empty only for legitimate genesis). Ordinary
  members with **current effective Calendar access** may read their org's signer
  metadata; the endpoint grants no mutation right. This member-visible contract exposes
  only the identifiers needed to intersect the pinned root, never names, addresses,
  grant IDs/revisions, grantors, acceptance times or other apps' access.
  Calendar uses the service-authenticated equivalent. No redirects, Calendar proxy,
  positive cache or caller-selected issuer/audience. Identity reads committed state in
  one consistent transaction and returns a signed `ky-org-authority/1` snapshot:
  `{iss, aud, org_id, root_sequence, root_head, admin_revision, admins, nonce, iat, exp}`.
  `aud` is the deployment-configured Calendar OAuth client ID. `admins` is the **complete**
  effective signer set, sorted by opaque `signer_binding_id`, as
  `{signer_binding_id, bundle_hash}` entries over exact signed member/device bundle
  bytes. Identity assigns a random 32-byte binding ID to each accepted grant/bundle
  pair; the receipt and signed root bind it to the target. Regrant or bundle change
  uses a new ID. Eligibility includes §5's MFA/enrollment/app-access
  predicate; any change to this set or bundle binding bumps `admin_revision`. The echoed
  head binds the request; Identity does not attest Calendar's chain or replace pin checks.
- **HTTP authentication for snapshots and receipts:** cross-origin browser calls use
  `Authorization: Bearer` with the Calendar-audience **end-user access token**, validated
  against the live session/subject/org/access/revision. Use `credentials: omit`; Identity
  never authenticates a cross-origin request with ambient cookies and refuses a request
  mixing bearer and session credentials. The Calendar browser obtains this access token
  through Calendar's new same-origin `POST /api/sso/authority-token`: its authenticated,
  CSRF-protected browser session retrieves that session's code/PKCE-exchanged Calendar
  access token with `no-store`, retaining it only in memory until expiry. No refresh token
  or suite service secret is exposed; an ID token is never accepted here.
  CORS permits only exact HTTPS origins in the deployment's explicit Calendar-origin
  allowlist, each also registered to that Calendar client; no suffix matching, reflected
  arbitrary origins, `null` origin, wildcard or credentialed CORS. Preflight permits only
  POST, JSON and the named Authorization/step-up headers. Same-origin Identity session
  calls require the existing session-bound CSRF token, `Content-Type: application/json`,
  exact Identity `Origin` and `Sec-Fetch-Site: same-origin`; absent/mismatched browser
  metadata fails closed. All browser requests are JSON-only, bounded to 64 KiB and
  `no-store`. Native/service calls use explicit bearer/service authentication without
  cookie fallback. After authentication, shared replica limits are 60 snapshots/minute/
  subject and 600/minute/org, 10 receipts/minute/subject and 100/minute/org (fixed-minute
  windows, no extra burst); excess is 429 with Retry-After. Access is checked before
  returning any signer metadata, including to an accepted admin.
- Snapshot lifetime is at most 30 seconds. Before each new signing/approval, every client
  independently verifies the signature/trust rules below, exact nonce/org/audience/head,
  expiry and complete set; it persists the highest admin revision and pinned root
  sequence/hash per issuer/org. Reject lower revisions, rollback/forks, omitted/duplicate
  entries and nonce reuse. Same sequence with a different hash uses existing fork rules.
  Restart discards outstanding nonces, never those pins. A new device uses existing
  authenticated pin handoff, not Calendar's claimed latest head. Fetch a new snapshot for
  each operation; after delay, replan and reconfirm. A malicious Calendar replaying an
  authentic pre-demotion snapshot cannot answer the fresh nonce or direct Identity read.
- **Effective signers = pinned signed-root admins intersect the fresh snapshot set**,
  matching signer-binding ID and bundle. Extra root entries cannot sign; missing current
  admins show **Signing approval pending**. Unavailable Identity, unknown keys, uncertain
  time or failed verification pauses new privileged operations on server **and clients**;
  history and personal content remain. Freshness is authority at the direct read, not a
  distributed lock: admission rechecks Identity, and later consumers independently check
  current authority before new approvals. A previously signed record cannot grant a
  demoted signer continuing authority, even when Calendar lies about admission.

### Receipt wire format, trust and admission

- The cited `v2records.go` has no receipt field. Add a versioned hosted record type
  `org-root-authority`: the existing root fields in their existing order, followed by
  signer-binding ID, recovery public-key commitment, recovery public-bundle digest and recovery
  epoch (the existing `bind` string/unsigned-integer encodings), then `identity receipts`
  (`kStrings`: count-prefixed, byte-sorted, duplicate-free compact JWS
  strings using the existing `bind` encoding). Existing customer HybridSig signatures
  and record hashes cover **all** these bytes, under the distinct
  `kycalendar/e2ee/v2/org-root-authority` signature label. Genesis/add/remove require one
  receipt per affected target (current genesis has one); verified-client-only
  `enroll-recovery` uses an accepted-active receipt for an existing target, changes only
  its previously absent recovery commitment and requires the target's recovery-key
  possession proof plus a current effective signer's signature. `recover-admin` carries its
  distinct recovery receipt below. Other root actions carry an empty receipt list and
  retain their existing restrictions. Genesis/add-admin records commit the target's
  recovery key/bundle digest, keyed by their signer-binding ID; removal retires that
  target's recovery commitment. Other records cannot replace commitments. The org's
  recovery epoch starts at zero and advances only through verified-client recovery.
  Update Go and every client
  decoder/chain rule, including predecessor continuity from pinned legacy roots. Old
  records remain historical; unsigned extension fields/sidecars and new receipt-less
  hosted admin transitions are refused. Deploy readers before enabling new writes;
  incompatible clients stay signing-locked, never fall back to legacy admission.
- Each receipt is an Identity-signed JWS payload
  `{iss, aud, org_id, actor, actor_grant_id, actor_bundle_hash, target,
  grant_id, grant_revision, role_state, signer_binding_id, bundle_hash,
  admin_revision, operation, expected_root_sequence, expected_root_head, intent_hash,
  demotion_id, jti, iat, exp}`. Operation is `genesis`, `add-admin`, `remove-admin` or
  verified-client `enroll-recovery`; state is `accepted_active` except
  `committed_demoted` for removal. Recovery uses the distinct receipt type below.
  The target's opaque `signer_binding_id` is an authenticated field of the new root
  record (empty for operations without a target). Actor fields bind the authenticated
  live requester and exact signing bundle; the
  customer signature must match that actor/device. Genesis actor equals target.
  `demotion_id` is empty except removal's immutable committed event ID; removal binds the
  target's prior root bundle. `intent_hash` is SHA-256 of
  `bind("kycalendar/org-root-intent/1", org_id, all original root fields in order,
  signer_binding_id, recovery_public_key, recovery_bundle_digest, recovery_epoch)`;
  excluding receipts/signatures avoids a hash cycle while covering operation, parents,
  sequence, target, bundle and cutoffs. Bundle hashes cover exact signed bundle/device
  bytes. `jti` is a random 32-byte single-use ID; lifetime is at most 60 seconds. Genesis
  uses expected sequence zero and empty head. Identity attests role facts, never a root
  signature or possession of customer keys.
- Both artifact types use RFC 7515 compact JWS, **PS256 only**, RSA at least 3072 bits,
  SHA-256 and 32-byte PSS salt; these are separate Identity authority keys, not customer
  HybridSig keys. Header has exactly `alg`, `typ`, `kid`; receipt `typ` is
  `ky-org-admin-receipt/1`, snapshot `typ` is `ky-org-authority/1`. Payload/header are RFC
  8785 canonical JSON; IDs retain their canonical service strings, hashes/nonces/JWS
  segments use unpadded base64url, timestamps/revisions are nonnegative safe integers; duplicate/unknown fields and noncanonical encodings fail.
  Issuer and Calendar audience must equal configured values byte for byte. Reject `none`,
  algorithm substitution, `jku`, `jwk`, `x5u`, `x5c`, `crit` and embedded/attacker-chosen keys.
- Installer/client trusted configuration pins the HTTPS issuer and a separate offline
  RSA-3072+ authority **root public key**, plus a separate operator configuration HTTPS
  origin and its TLS SPKI pin. Calendar/records cannot supply these. At the
  fixed Identity path `/api/org-admin/authority-keys`, fetch a root-signed PS256 manifest
  directly over HTTPS (same canonical encoding, fixed type `ky-org-authority-keys/1`,
  root `kid` fixed by configuration). It lists monotonic manifest sequence, `iat/exp`
  (maximum 30 days), and unique immutable `kid` → base64url DER-SPKI RSA public key,
  issuance window `sign_from/sign_until` and status `active`, `verify_only` or `revoked`.
  Artifact `iat` must be inside that key's issuance window; admission needs `active`.
  Persist both highest sequence and SHA-256 of the exact compact manifest; refuse lower
  sequences and same-sequence/different-digest forks. Refresh directly for each authority
  operation; unknown `kid` fails closed
  after one refresh, never triggers an arbitrary URL fetch. Archive manifests/public keys
  alongside root history. Root trust changes require authenticated configuration rollout,
  never TOFU from Calendar or automatic acceptance of an artifact's embedded key.
- **Manifest checkpoint bootstrap/recovery:** authenticated install configuration,
  existing device-to-device pin handoff and sealed recovery state carry
  `{issuer, root_key_id, min_manifest_sequence, manifest_digest}` with the root/head
  pins. Bind these bytes into the authenticated handoff transcript; never initialize
  them from Calendar or the first manifest returned. Before accepting any authority
  artifact, independently query the pinned configuration origin's fixed
  `/org-authority/checkpoint` path over pinned TLS with a fresh 32-byte nonce. Its
  no-store response echoes nonce/issuer/root ID and the **current** manifest sequence/
  digest, with `iat/exp` at most 30 seconds apart. Apply the same clock bounds; no
  redirects or authority-key authentication substitute for this separate channel.
  Require its sequence at least the saved minimum and verify the exact manifest digest
  before advancing the checkpoint. This applies on every authority operation, including
  first install, cleared profiles and replacement devices: an unexpired manifest alone
  is insufficient. Unavailable independent checkpoint means signing pauses.
  Keep high-water state in rollback-resistant storage: servers use an append-only
  configuration ledger outside restored application databases; clients bind their local
  checkpoint to that ledger through the fresh independent read, because IndexedDB and
  a restored device backup alone are rollbackable. Missing/deleted pins enter explicit
  recovery, with authenticated install/device recovery and a current independent read;
  never silently return to first contact or reset the minimum to zero.
- Clock skew allowance is **5 seconds for future `iat` only**; require
  `iat <= now + 5`, `iat < exp`, lifetime within the bound and `now < exp`, with no expiry
  grace. Unreliable/backward clock requires trusted time resynchronization before signing.
  Rotate by publishing the new key at least 24 hours before first issuance; old key
  remains verifiable for at least 65 seconds after its last issuance, then `verify_only`
  indefinitely for history. Do not reuse a `kid` or destroy historical verification keys.
- **Offline-root custody and renewal:** three named operator custodians (primary,
  backup and recovery), any **two of three**, unlock the encrypted RSA root on an
  offline signing workstation using separately held shares of its wrapping key. No
  custodian or online service alone holds a usable root; reconstructed material is
  discarded after the ceremony. Keep encrypted root backups at two geographically
  separate sites, with shares stored separately. Quarterly, two custodians restore a
  backup offline, sign/verify a test challenge and record only the result/fingerprint.
  Renew the 30-day manifest weekly; independent monitoring alerts all three custodians
  at 14, 7, 3 and 1 days before expiry and pages at 24 hours. Expiry never gets grace.
- **Root replacement ceremony:** two custodians (1) restore/test the old anchor,
  (2) generate the replacement offline and back it up under the same two-of-three
  custody, (3) sign a transition binding old/new fingerprints, next configuration epoch,
  current manifest sequence/digest and activation time with both roots, and
  (4) publish through the independently authenticated configuration channel above.
  Deploy server/client readers first; maintain a 30-day migration overlap with manifests
  signed under each anchor and a common current configuration epoch with per-anchor
  sequence/digest checkpoints. Each consumer persists
  the authenticated new anchor/epoch before admitting its artifacts; retain the old
  anchor until that succeeds, then keep it verify-only for history. Offline clients
  migrate through authenticated configuration recovery before signing; no expiration
  bypass or Calendar-supplied anchor. If the old key is lost, restore a tested backup;
  if all copies are lost or compromised, two custodians approve an explicit replacement
  fingerprint via the independently pinned configuration channel and clients require
  that recovery rollout plus historical revalidation. A root signature alone cannot
  authorize that exceptional replacement. Document and drill both server and client
  migration before rollout; losing one workstation or custodian must not start a
  system-wide expiry countdown.
- Issue receipts through `POST /api/user/org-admin/calendar-receipts` directly at Identity:
  authenticated actor supplies the canonical unsigned intent, target bundle and demotion
  ID. Recheck actor/target/current revision and stored bundle provenance; ordinary members
  cannot request privileged receipts. Service callers also supply the audience-bound
  end-user evidence (§3). Issuance does not consume the final mutation proof: after the
  receipt fixes the bytes, the customer confirms/signs and step-up binds that exact record.
- Server admission verifies customer chain/signature plus receipt, expected current head,
  current Identity revision, target state/bundle, bound signing actor and effective authority from a **new** live
  read. The head CAS, append, audit and unique `(issuer, jti)` consumption are one Calendar
  transaction. Exact-byte retry returns the prior result; another record using the ID is
  refused. Expired receipt or changed revision/head requires replanning, a newly issued
  receipt and fresh confirmation/step-up over the new signed bytes. Client consumers
  verify the same authenticated fields and fetch their own snapshot for new authority.
- Separate historical chain verification from admission: archived signatures/keys prove
  transition authenticity even after receipt expiry or later role/key retirement; they
  never count as current permission. Historical replay does not re-consume receipt IDs
  or require the old admin revision to be current. A `revoked`/compromised authority key
  immediately blocks new admissions and signing. Mark **all** history dependent on that
  key suspect (backdating prevents trusting `iat` as a compromise cutoff), preserve it,
  alert and pause dependent org approvals until independent trusted checkpoints/customer
  review revalidate it. No silent acceptance, key deletion, staff signing or automatic
  re-root. A compromised root anchor requires explicit trusted config replacement and
  the same review; ordinary retirement alone does not invalidate authentic history.

### Reconciliation and races

- Only legitimate first genesis has no prior-root intersection: its accepted live target
  signs with their snapshot-bound authenticated device/bundle after the existing no-root/
  bootstrap checks. This exception never applies once a root is pinned. Other promotions
  need an effective signer's receipt-bound `add-admin`. Billing may be available before
  Calendar approval.
  EE22's member approval of late genesis after pinned “no root” stays mandatory. Root-only
  removal of a live Identity admin is refused and alerted, not treated as demotion.
- Identity commits each demotion, immutable demotion event, revision bump and outbox intent
  atomically, including a new cleanup-barrier epoch. The outbox carries **facts/IDs,
  not a pre-issued expiring receipt**. Calendar
  keeps one durable reconciliation marker per org and an event-deduplication ledger;
  duplicates/restarts only advance the desired revision. Derive the entire desired
  signer set from current Identity, compare with the verified **current** root and coalesce
  obsolete tasks. Never replay a stored target list or let an old task regrant authority.
- Remove extra signers before additions. For each missing cutoff, recheck the committed
  demotion event, current target grant/eligibility and prior root bundle with Identity;
  only then issue a fresh receipt at the current revision/head. A regranted live target
  cancels the obsolete removal; it does not restore old grants/tokens. A remaining
  effective signer reviews the current diff and confirms/steps up over its exact bytes.
  CAS failure or expiry discards the receipt/proof, reloads both states and replans;
  completed event/record IDs make retries idempotent. Persist desired revision, pending
  event IDs, attempt/result and committed head so restart resumes without lost cutoffs.
  Eligibility loss/expiry creates the same immutable demotion event, even if the role row
  remains accepted; receipt issuance never relies on an expired positive role snapshot.
- **Keep a signer or enter recovery:** for an org with a pinned root, a non-emergency
  demotion or planned eligibility/device change must leave another reachable effective
  signer whose bound device has confirmed readiness within five minutes. Otherwise
  refuse it until the replacement has accepted and joined the root. This strengthens,
  never replaces, §3's permanent-admin invariant. Emergency session/factor/device
  revocation may freeze immediately, preserving the appointment and entering durable
  `customer_recovery_required`; it never waits for a signer or queue capacity.
- Prevent cleanup starvation with a durable per-org **cleanup barrier** in Identity and
  Calendar: while extra-root removals are outstanding, queue nonrestrictive authority
  changes (including grants/bundle changes) and noncleanup root writes (including domain
  records), and give removal CAS admission priority. Calendar derives the barrier from
  root/snapshot drift before each write, without waiting for outbox delivery.
  Restrictive demotions/expiry/security
  revocations still commit immediately, update the desired set and coalesce; process a
  notified change within 5 seconds without an unbounded debounce reset. Restart restores
  the barrier; release it only after a fresh Identity read and root comparison show no
  extra signers. Clear Identity's barrier by expected-revision/epoch CAS with the verified
  customer-signed root evidence; a delayed acknowledgment cannot clear a newer demotion.
  Then resume queued actions with fresh authorization. Queue limits are 100 intents/
  1 MiB per org, 16 KiB per intent, and 10,000 intents/64 MiB installation-wide; TTL is
  one hour from first enqueue, never extended by retry. Deduplicate by org, actor,
  operation, target and canonical-intent digest; store no live proofs or receipts.
  At count/byte limits, reject new nonrestrictive work with 429 and Retry-After, without
  reserving payment or performing side effects. Expiry reports cancellation, not success.
  Restrictive facts never enter this queue: retain one fixed-size desired-revision/barrier
  marker per org, at most 64 KiB of pending event IDs, and on overflow discard that ID
  cache and rescan durable demotion history/current root. Never discard the removal
  obligation. Bound dedup history to 24 hours; older repeats rederive desired state and
  cannot execute an old command. Dedup history itself is capped at 10,000 entries/4 MiB
  per org and 1,000,000 entries/64 MiB globally; at capacity, expire eligible history or
  backpressure new nonrestrictive intents, never evict live dedup evidence to admit work.
  After recovery, reauthorize every queued intent with
  current access/revisions and fresh customer confirmation/step-up. Revision churn cannot
  keep injecting additions/head writes ahead of cleanup. Progress requires a remaining
  reachable signer completing confirmation; with none, signing visibly pauses in
  `customer_recovery_required` under the protocol below. Never auto-sign or weaken last-admin
  protection to claim progress.
- One org-root chain is a shared invariant: expected-head/revision CAS admits one of two
  concurrent signatures, never overwrites. A loser verifies/replans/reconfirms; do not
  reuse step-up over changed bytes. Keep independent roster/grant chains independent and
  malicious-server fork/re-anchor rules. Race A-demotes-B / B-demotes-A under Identity's
  org count transaction; Calendar refuses removal leaving no eligible authority. Pending
  cutoffs preserve EE22's alert; unsigned flags never rewrite cryptographic history.
- Supersede hosted EE22's last-admin removal → `confirm` fallback while a plan exists:
  refuse removal. Lost signing devices pause signing, never downgrade policy. Staff cannot
  manufacture member-approved re-root recovery. Terminal deletion retires the root without
  a fake signature; qualified Personal conversion retires shared signing as specified in §7.

### Customer-controlled signing recovery (rollout prerequisite)

This narrow **new proposed** verified-client recovery protocol requires Q7 approval and
implementation before any org is enabled; it is not a staff override or a web rotation
exception. Q5 approved normal signing/web add-remove only; all-admin-loss and
verified-client reset remain separate work. This section specifies that separately
gated recovery prerequisite, not permission to implement it. Broad policy changes and
re-root/reset remain outside this protocol. Under decided Q2, support verifies the
customer and coordinates existing account recovery; support cannot sign, mint a role,
release customer keys or bypass the cryptographic/appointment checks below.

1. At genesis and for each added admin, that customer uses their existing Suite Emergency
   Kit on the verified recovery client to generate a separate HybridSig recovery key, seal its private bundle
   under a key derived from that kit with label `kycalendar/org-admin-recovery/1` and
   issuer/org AAD, and commit its public key and canonical **public** bundle digest in the signed
   root, bound to their accepted grant's signer-binding ID. The target proves recovery-key
   possession and kit backup unlock before genesis/addition is admitted; the receipt-bound
   intent covers this commitment. Each admin retains their own kit/recovery bundle, never
   another member's kit. Back up the ciphertext and root/checkpoint pins; test kit unlock
   and signing offline. No second kit or suite root is created. Legacy roots need a
   current customer signer to append `enroll-recovery` for each appointed admin before
   cutover; staff cannot seed it. Kit rotation rewraps the same recovery bundle with
   customer proof; the public commitment stays unchanged. Opening a backup verifies
   its key against that root commitment, independent of the ciphertext's source.
2. With no effective signer, keep all new org approvals frozen. A still-appointed
   permanent admin restores **their own** account through existing customer-controlled
   recovery, enrolls a real second factor and signs in fresh. Neither contact recovery
   nor the kit alone grants a role; absent a qualifying existing appointment, remain
   locked. Load the authenticated backup/pins, verify the independent current manifest
   checkpoint, and unlock their own still-appointed grant's committed recovery key
   locally with the kit; a demoted/regranted admin cannot reuse an old commitment.
3. A verified client requests a fresh Identity recovery receipt binding that admin's
   current accepted grant, new device/bundle/binding ID, current admin revision, recovery
   epoch, exact current root head, all required demotion cutoffs, nonce and intent digest.
   Use the receipt encoding/lifetime/one-use rules above with distinct type
   `ky-org-admin-recovery/1` and operation `recover-admin`: the normal receipt fields
   plus `recovery_epoch` and `nonce`, actor=target, state=`accepted_active`, empty demotion
   ID, and actor bundle bound to the proposed replacement. The signed intent covers
   every cutoff and the prior/new recovery epoch. Identity verifies fresh real
   factor evidence and recovery state, but never receives the recovery key or kit.
   It verifies possession of the previously root-committed recovery key over the intent
   and reserves the new binding as recovery-only; no ordinary snapshot promotes it yet.
   The customer explicitly confirms and signs a distinct `recover-admin` root record
   with the **previously committed recovery key**; normal web add/remove cannot use it.
4. Go and client consumers require that recovery signature, fresh independently checked
   Identity authority and the pinned predecessor. Atomically CAS root/recovery epoch,
   consume the receipt, remove all ineligible signers and bind exactly the recovering
   appointed admin's replacement device. Rebind their existing recovery commitment to
   the new signer-binding ID without changing its key; preserve other eligible admins.
   This is the sole recovery exception to the
   prior effective-signer intersection, never genesis, re-root or content access. Notify
   all admins. Identity verifies the committed recovery record and activates the reserved
   bundle/binding in an org-transaction revision/epoch CAS; retries use the same recovery
   ID. Crash between services leaves the barrier held, never a second recovery or ordinary
   signing permission. Release it only after normal reconciliation/readiness checks.
   Re-authorize queued work from scratch. Replayed epochs/receipts fail. If the customer
   also loses the kit/committed backup, administrative signing stays locked; no support
   signature, fabricated root, account-holder shortcut or automatic `confirm` fallback.

## 6. Billing, domains and email

### Billing

- Replace holder authorization in `checkHolder` / `portalHolder` for shared plans with
  validated `org_roles` plus live Identity authorization. `account_holder_user_id`, payer
  email, billing contact and provider IDs are not permission. Any live admin may act.
- Gate reads and writes: invoices/contact/payment data, checkout/preview/plan/seat
  changes, refunds/cancel/restart, emailed links and provider-portal sessions. Old/unbound
  email-link sessions cannot bypass the role or step-up. New links bind a current admin
  subject and still require authentication/live authorization before administration.
- Preserve payment access during suspension/ending with an explicit **billing-only**
  Identity login and factor authorization for still-appointed admins. It permits only
  billing recovery/payment operations, no normal suite tokens, keyring, member/domain
  changes or direct resume API privilege. Deleted/erased orgs remain refused. This
  changes suspension rules and must land before billing cutover; no email-only bypass.
- Reuse org seat locks/revisions; bind each billing intent/preview to a subscription
  version. Two admins cannot apply conflicting changes from the same version: one wins,
  one gets stale-preview conflict. Unique provider idempotency keys, ordered webhooks
  and per-intent actor audit prevent double execution. Recheck queued work at dispatch.
- Provider sessions must be short-lived and meet role revocation/MFA requirements;
  if the provider cannot, proxy the supported operation rather than expose a bypass.
  Keep contact/notification preferences separate; notify all admins of material changes.

### Domains and custom-domain email

- Identity list/add/verify/remove uses live Org Admin instead of `holderOrgTx` for shared
  plans. Add step-up to manual verify; recheck authority in the commit transaction after
  DNS I/O. Automated health re-verification stays a separate system operation.
- Retain approved domain contracts: per-binding TXT ownership proof, exclusive org
  binding, paid-plan caps, CNAME DKIM delegation, DMARC quarantine/reject, abuse gates,
  payment/send readiness and receive grace/reclaim. No hosted DNS or domain sales.
  Org Admin cannot override abuse controls or prove ownership through their role.
- Add narrow customer address routes in Post; leave its staff `withOrgAdmin` selector
  and platform-domain wrappers intact. At commit/use, enforce verified domain binding,
  actor and target member's same org, uniqueness/tombstones, quota and mail readiness.
  Ordinary members use assigned addresses, retaining existing masked-address controls.
- Persist immutable `{binding_id, org_id, generation}` from Identity on **every domain,
  address and routing record**, including generated route files, send-as/alias projections
  and queued mail routing references. `generation` is Identity's authoritative binding
  generation, not Post's arrival order. Never infer ownership from the domain string or
  reparent an existing row when a domain is reclaimed. Allocation, send (including queue
  dispatch) require a fresh exact active match with the current Identity binding plus
  the existing mail-readiness checks. Receive (including local-delivery commit) requires
  that match through a live read or the generation-bound signed inbound lease below.
  Delayed feeds
  and stale files cannot establish current authority: authenticate freshness with Identity
  at use or the unexpired inbound lease; known-stale tuples are rejected, uncertain
  authority uses the bounded handling below.
- **Inbound authority lease:** Identity issues a canonical signed `ky-mail-binding-lease/1`
  over `{iss, aud, binding_id, org_id, generation, routing_digest, readiness_revision,
  iat, exp, lease_id}` to the configured Post service only; `aud` is its fixed service
  ID. Use a separate pinned Identity lease-signing key, fixed PS256/RSA-3072+ and the
  same strict encoding/time rules as authority receipts. Post renews every 60 seconds
  and persists the lease with the exact route/readiness projection whose digest it
  authenticates. Validity is **15 minutes maximum**, with no expiry grace. Local receive
  stays safely acceptable during Identity outage while that lease, tuple, digest and
  local readiness all remain valid; check again at delivery commit. Allocation and
  outbound send remain live-authorized; this is no cached admin permission.
  Under the org/domain write scope, Identity records every issued lease's maximum
  expiry before returning it. Removal/reassignment first stops renewal and enters
  `retiring`; its routing authority change is **not effective until all outstanding
  leases expire plus the 5-second clock-skew bound**. Reclaim cannot activate a new
  tuple earlier. Announce the effective time to the admin (at most 15 minutes plus
  5 seconds); acknowledgments never shorten that fence.
  Persist expiry high-water outside restored database snapshots; restore refuses new
  binding authority until the fence is recovered or 15 minutes plus 5 seconds of trusted time have
  elapsed with all issuance stopped. Known retirements remain acceptable only until
  their effective time; already-effective removals are known stale and never leased.
  A healthy renewal at least once/minute gives 14 minutes of outage tolerance, at most
  15 minutes from last issuance. After expiry, use 451 before DATA; already-accepted
  mail uses the bounded 24-hour spool below. There is no guaranteed remote SMTP retry
  lifetime: once the lease ends a sender can reach its bounce deadline; after 24 hours
  our already-accepted uncertain mail must follow delivery-failure policy. Do not claim
  indefinite outage tolerance or extend leases/spool TTL on retries.
- Removal retires the binding's routing/address authority. Reclaim, including by the same
  org, creates a new binding identity/generation and new authorized rows; **never reactivate
  rows from an older binding**. Revision/generation fences reject delayed feed rollback
  and old route files. Retained mailbox data stays bound to its original org/member and
  original binding; quarantine is not reassignment, deletion or access for the new domain
  owner. Cross-service checks do not promise distributed atomicity: a known stale binding
  must stop use and uncertain freshness must defer delivery, never guess an owner.
- **Bound mail uncertainty:** reject known-stale SMTP recipients with `550 5.1.1` and
  refuse allocation/send on stale tuples. For uncertain authority, prefer `451 4.3.0`
  before accepting SMTP DATA; never accept and silently drop. Use quarantine only for
  mail already durably accepted before uncertainty was discovered: isolate it by the
  exact binding tuple in an operator-owned spool, inaccessible to any new owner and
  excluded from their quota. Hard limits: 25 MiB/message, 100 messages or 100 MiB per
  tuple, 10 messages/minute per tuple, 1 GiB across the spool, TTL 24 hours. At any limit,
  apply SMTP `451` backpressure before acceptance and stop queue intake; existing mail
  follows ordinary bounded retry then delivery-failure policy at TTL, without extending
  it on retries. Release requires a fresh exact active-binding/readiness check at local
  delivery; stale/reclaimed tuples never migrate to another tuple. Per-tuple exhaustion
  cannot block the new binding's ordinary delivery/quota; global pressure refuses only
  uncertain intake. No unbounded duplicate spool copies or indefinite retention.
- Additional addresses only: no custom-domain primary/sign-in address or catch-all.
  Retirement/reassignment must respect existing retention, keys and address tombstones;
  never silently redirect stored mail or transfer a prior owner's keys. Domain removal
  stops new routing/sending through its lifecycle and preserves stored mail. Calendar
  trusts a changed domain list only after a signed `domains` reconciliation. Demotion
  alone does not remove anyone's personal mailbox or addresses.

## 7. Lifecycle and audit

### Shared-plan pre-admission and billing saga

- Add durable `org_plan_transitions` with immutable transition/idempotency ID, org,
  verified purchaser, expected source plan/admin/provider revisions, requested plan,
  contingent grant ID, deadline (at most 24 hours, without extending shorter onboarding/
  factor proof lifetimes), provider intent/result and state
  `prepared → provider_ready → admitted` or `compensating → cancelled`. Terminal IDs
  never restart. Identity owns transition admission/cancellation state; Billing owns its
  provider intents/progress and projects Identity outcomes. Preparation may reserve a
  **pending contingent** grant; it is not an allowlist role write and cannot be accepted independently of admission. No Org Admin
  claims, live authority, Calendar receipts, shared seats/apps/domains or shared billing
  administration are exposed. New shared signup keeps the org `provisioning` with no
  active plan and an onboarding-only session; Personal→shared keeps the existing Personal
  plan/sole-holder rights intact. The current `platform_orgs.go:createOrg` active shared
  org + pending holder write must be replaced, including guided and platform callers.
- Create/claim transitions inside Identity's **org write scope**. Both databases enforce
  partial unique indexes for one nonterminal transition per `org_id` and per
  `(provider_account, provider_subscription_id)` when assigned; `prepared`,
  `provider_ready` and `compensating` are nonterminal. A new subscription first owns
  an org-scoped provider reservation, then binds the returned subscription under the
  same constraints before another dispatch. Canonical logical change identity is org,
  provider account/subscription (or creation reservation), expected source subscription
  revision, target plan/seats/billing interval. Persist its digest with immutable request
  bytes and a unique change key; equivalent retries, including different HTTP request
  IDs, coalesce to the same transition/result. Conflicting changes get 409 until the
  existing transition is terminal. An unresolved or uncertain compensation retains
  the slot; neither timeout, restart nor a new request ID releases it. Retain logical
  change/result tombstones for the subscription lifetime so terminal retries cannot
  create a second charge; a new deliberate change requires a fresh source revision.
- Billing is the saga coordinator. Persist intent/outbox before provider I/O; every
  provider call/compensation uses `(logical_change_key, step)` as its provider idempotency
  key with immutable request bytes, never a fresh transport/attempt ID. The transition
  is permanently bound one-to-one to that logical change. If provider idempotency retention
  expires during uncertainty, query/reconcile the recorded subscription/payment; do not
  blindly reissue a charge. Prepare the
  provider subscription/payment but withhold shared entitlements. Verify authoritative
  provider state/version, not webhook arrival order, before recording `provider_ready`.
  Recipient stages verified activation/factor-enrollment evidence and a target/session/
  transition/revision-bound single-use acceptance proof; staging only permits onboarding
  (or existing Personal use), never new shared-plan rights. Expired evidence is renewed.
- Admission is **one Identity org transaction**: recheck unexpired transition/provider
  readiness, exact requested-plan allowlist, expected plan/admin revisions, purchaser/
  member provenance and fresh factor/
  acceptance evidence; activate the member, commit the verified factor enrollment,
  accept the contingent grant with `accepted_at`, set its end date to NULL, bump plan/admin
  revisions, move to the active allowlisted plan and commit audit/outbox/transition state.
  Existing activated/MFA users are revalidated in this same transaction. Check the
  permanent-admin invariant before commit; any failure rolls back all admission effects.
  Billing and app consumers expose the shared entitlement only after reading this committed
  Identity admission/version. Provider payment or an earlier webhook cannot activate it.
- Recovery scans durable incomplete transitions on startup and at least once/minute.
  Crash before provider dispatch retries the outbox; crash after provider success but
  before recording it queries the same provider idempotency ID; crash before Identity
  commit retries the same admission; crash after commit but before acknowledgment reads
  `admitted` and publishes the same result. Never compensate an unknown commit outcome:
  query Identity by transition ID first, retry on uncertainty and withhold entitlements.
  Duplicate/out-of-order webhooks only reconcile that transition against current provider
  state; older provider revisions cannot regress it or revive a cancelled ID.
- Before admission, failure/cancellation or a recipient missing the 24-hour deadline moves
  to `compensating` by CAS in the **Identity org transaction**, serialized with admission:
  revoke contingent grant/onboarding evidence and release reservations before Billing
  performs compensation. An `admitted` transition cannot enter `compensating`. Then
  cancel/revert provider changes and void/refund any captured payment idempotently.
  Provider failure leaves no shared entitlement; failed compensation stays visible and
  retries, never becomes success. Personal upgrades preserve the prior plan/data; new
  signups retain only bounded onboarding records under existing retention policy. After
  admission, provider failure uses the normal invariant-preserving suspension/cancellation
  flow, never deletes the first admin or reverts to an active shared plan with none.

| Transition | Contract |
|---|---|
| Bootstrap/grant | P1 reserves a contingent pending grant in the non-authoritative transition above; first activation/MFA/acceptance and shared-plan admission commit together. Subsequent grants need existing admin step-up and same-org activated recipient acceptance. Store grant ID/state/revisions/expiry/grantor/accepted_at (§3); pending, expired, cancelled and revoked grants expose no role in claims or live checks. No self-promotion, app-role or group shortcut. |
| Transfer | Grant/accept first, add recipient's Calendar authority if a root exists, then demote predecessor. Transfer no personal keys/content; several admins may remain indefinitely. |
| Remove admin/member | Any live admin may demote another, including the purchaser, subject to last-admin protection. Demotion retains membership/content. Actual member removal requires separate confirmation/offboarding; signed root cutoffs remain tracked to completion. |
| Last admin | Every nonterminal eligible plan keeps an accepted active admin with no end date (§3). Reject demotion, leave, deletion, disablement or end-date scheduling that removes the last such member, even while another admin has time remaining. Enforce platform/staff/SCIM/HR/expiry and plan transitions in the org transaction. Emergency session/factor revocation may immediately freeze access without deleting the appointment; account disablement still needs a qualified replacement. Never auto-promote staff. |
| Legacy holder/erasure | Holder remains a contact/lifecycle pointer, not a second privilege source. Explicitly adjust holder triggers and `Erase`: a demoted former holder cannot delete the plan; admin self-erasure is not implicit whole-org erasure. |
| Downgrade/closure | Retain accepted permanent admins among retained members across Couple/Family/Business; no one-admin consumer limit. Before shared-to-Personal commits, explicitly confirm the sole retained member/holder and resolve other members' offboarding/export, pending grants, domains and Calendar signing retirement. In the same Identity org transaction, recheck the plan/admin revision, revoke all Org Admin grants and authorization artifacts, queue correlated reconciliation and audit, and commit Personal's separate sole-holder rights. Consumers immediately deny on the live plan check; the old root cannot authorize signatures while reconciliation waits. If these preconditions fail, refuse the plan change; unknown plan transitions are refused. No automatic holder/admin choice, retained-content transfer or later revival on upgrade. Last-admin protection lasts through suspension/cancellation/deletion scheduling; only qualified Personal transition or explicit terminal deletion retires the obligation. Preserve export/retention windows. |
| All factors/devices lost | Another effective admin can continue. Otherwise enter `customer_recovery_required`; support verifies the customer under Q2, without signing or bypass. §5's proposed customer-kit/committed-key verified-client path needs separate Q7 approval/implementation before rollout; Q5 does not authorize all-admin-loss/reset work. Appointment and permanent-admin invariant remain; no support keyring reset, staff signer or automatic `confirm` policy. |

Audit grants/acceptance/transfers/removals, member/billing/domain/address actions, rejected
last-admin attempts and signing. Fields: stable org/actor/target IDs, action/correlation
ID, before/after revision, result/reason, factor method/time; Calendar adds record hash,
device and root head. Mutation/outbox intent and success audit commit together; provider
completion is a separate correlated outcome. Refuse unauditable security changes.
No names, emails, raw IP, user agent, tokens, keys, payment data or factor secrets in
these persistent logs. Respect erasure cleanup. Expose only the org's bounded admin
history; notify all remaining admins of role/billing changes.

## Trust boundary

| Escalation / risk | Refusal or limit | Required test |
|---|---|---|
| Member → Org Admin | Only authorized membership-role writes; typed claims, live checks, target-bound step-up | Self-grant via profile/SCIM/group/app role and forged/legacy claims produces no privilege |
| Org Admin → global/other org | D8/staff gates unchanged; subject-derived org, same-org object/FK checks | Real customer admin cannot call `/api/admin/*`, select `X-Ky-Org` or change foreign members/domains/addresses/roots |
| Org Admin → others' content | Org approval is not a content grant/wrap; retain holder/grantor checks | Admin signs roster, still cannot list/read/export colleague's personal calendar/mail/drive or self-grant it |
| Staff/global → customer signing | No customer capability rows or server private key; pinned root/device signatures required | Staff with `kycalendar.admin` mapping and selected org cannot get keyring/genesis/add-admin/signed grant |
| Demoted admin / old token / queued action | Revision invalidation, live check at acceptance/dispatch, signed cutoffs; deny on unavailable Identity | Demote during code exchange, DNS lookup or queue delay; subsequent new operations denied, dispatched payment outcome retained |
| Root authority diverges from Identity | Direct nonce-bound Identity snapshots; independently current manifest checkpoint; authenticated receipt field/trust/rotation; prioritized reconciliation | Refuse replay even after profile reset, stale/expired/reused receipts, key injection and signing while authority/checkpoint is unavailable; preserve authentic history |
| Browser origin / metadata disclosure | Calendar-audience user bearer cross-origin, no cookie fallback; exact CORS; same-origin CSRF/JSON/Origin/Fetch checks; effective Calendar access and opaque signer bindings | Reject cookie-only cross-origin, forged/missing CSRF, wrong origins/audiences and no-access members; enforce subject/org limits and exact response field allowlist |
| Offline anchor / no remaining signer | Two-of-three root custody, tested separate backups and authenticated replacement; customer-only committed recovery key, fresh appointment/MFA and bounded queue | Drill anchor loss/migration, reject one custodian and staff recovery; freeze on emergency revocation, recover with customer kit, reauthorize queue; no re-root/content grant |
| Web admin operation replaces keys | Add only an absent target, no cutoffs, exact receipt bundle; remove only a correlated committed demotion | Refuse existing-target replacement, web rotation/cutoffs and removal of a live admin |
| Domain reclaimed / stale mail authority | Immutable tuple; signed 15-minute inbound lease with delayed retirement/reassignment fence; bounded SMTP deferral/isolated spool | Accept only exact leased routes during outage; stop at expiry, fence reclaim through last lease; exhaust spool limits/TTL; never reactivate old addresses or transfer retained data |
| Unaccepted grant / clock expiry / unsupported plan | Accepted state and plan allowlist in claims/live checks; durable permanent admin; qualified downgrade transaction | Signup/upgrade saga crash/compensation and pre-acceptance/replay/revoke races, equal/staggered expiries across replicas, Personal/unknown plan and shared-to-Personal downgrade |
| Two admins conflict | Identity count transaction, Calendar head checks, DB-unique nonterminal org/subscription transition and logical provider idempotency | Race demotions/root signatures and equivalent/conflicting plan transitions across replicas/crashes: no empty set, overwritten record or second charge, including unresolved compensation |
| Malicious issuer/server or admin browser | Issuer role is not cryptographic proof; pinned chains reject unsigned authority/history | Tampered bundles/root and cross-org signatures fail; first-contact TOFU/split-view limits stay explicit |

**Boundary change for review:** one browser/account unlocks personal keys and an org
signer. Compromised admin page code can sign allowed records and act on billing/domains;
step-up cannot protect secrets already unlocked in that page. Malicious Identity page
code already reaches suite keyring subkeys under the accepted single-setup boundary.
Keep CSP, SRI, Integrity-Policy and “Code not verified”; KyVerify/key transparency are
separate work. Do not claim account-name separation, signatures decrypting content or
revocation removing secrets already seen. Signing approvals remain metadata authority.

## 8. Work items and tests

Engineering days include tests, exclude review/owner/deployment waiting. These are
proposed work items, not authorization to build. Dependencies name rows.

| ID | Repository | Change / acceptance evidence | Depends on | Estimate |
|---|---|---|---|---|
| I1 | KyIdentity-server | Grant/pre-admission state/revision migration, atomic first activation/MFA/acceptance/admission, D8/FK/permanent-admin/plan-allowlist/holder-erasure invariants and downgrade, audit; fresh/upgrade/idempotency/rollback and two-handle SQLite/PostgreSQL acceptance/expiry races | P1/P2, Q2–Q4 decided | 3–4 d |
| I2 | KyIdentity-server | Accepted-only code/refresh/device/UserInfo claims, audience-bound live check, direct nonce-bound snapshots, canonical PS256 receipts/key manifests/rotation/revocation and step-up, customer member/role API; stale exchanges/receipts, grant replay, staff/SCIM self-grant, unsupported plan and suspension escape tests | I1 | 4–6 d |
| K1c | KyIdentity-server | Customer signer predicate and KEYRING docs; replace K1b positive fixture with actual **customer** normal account, test full setup/provision/handoff/token flow, MFA/access/export/staff failures and forged `delivered`; demotion keeps personal keyring and other app slots | I2 | 1–2 d |
| C1 | KyCalendar | Amend #313 CW3/CW5/§1.3a, EE22 and claims register; normal enrollment/access, authenticated versioned receipt records, direct client snapshot/intersection gate, separate admission/history verification, restricted web add/remove and cleanup-barrier reconciliation/CAS; Go/client verification, two-admin races, root/Identity drift, unavailable authority, replacement/rotation refusals, personal keys retained, colleague-content denial and last-root refusal | K1c; trust review | 5–7 d |
| B1 | Krotri-billing | Replace holder/link gates, all-admin portal, factor-bound billing-only suspension access, versioned provider intents/audit and pre-admission saga/recovery/compensation; every route against member/admin/demoted/link sessions, concurrent changes/cancel/refund and stale dispatch | I2; Q3/Q4 decided | 4–6 d |
| D1 | KyIdentity-server | Domain admin gates including verify/post-DNS check, audit/notices; preserve switch, DNS/admission/reclaim regression suite | I2 | 1–2 d |
| M1 | KyPost-Server | Customer address authority separate from staff, immutable Identity binding ID/org/generation on domain/address/routing records and files; exact active match at allocation/send/receive, stale rejection and bounded SMTP deferral/quarantine; removal/reclaim, stale feed/file, unavailable authority, retained-mail isolation, allocation races/tombstones | I2, D1; hosted domains | 2–3 d |
| R3 | Identity, Calendar, Billing, Post; operator config | Implement §5 checkpoint handoff/rollback ledger and independent current read, bearer/CSRF/CORS/metadata limits, two-of-three anchor custody/renewal/replacement drills, customer committed-key recovery and queue caps; §7 DB-unique transition/logical provider idempotency; §6 inbound lease/retirement fence. Add all round 3 tests below; provision separate configuration trust/channel before enablement | I1/I2, C1, B1, D1, M1; separate Q7 recovery approval | 5–8 d |
| QG | All four | Cross-service grant/demotion/transfer/downgrade/suspension qualification, single-tenant goldens, full CI/Security/Guide, Daybreak and staging; measured manual/claims updates | C1, B1, D1, M1, R3 | 2–3 d |

Keep Calendar's hosted readiness switch held through its existing web-client, review and
staging gates. A merged spec or docs job is not runtime authorization evidence.

### Required implementation tests from council round 1

These are named acceptance tests to add during implementation, not tests shipped or run
by this docs PR. Identity/store cases run on SQLite and PostgreSQL; concurrency cases
use independent handles/replicas and the repository's race checks. Calendar cases cover
both Go/server verification and client chain consumers, not only HTTP admission.

| Finding | Named tests and required assertions |
|---|---|
| H1 | `OrgRootOrdinaryMemberInsertion`: a valid root signer cannot add an ordinary member using their valid bundle; no active receipt means refusal. `OrgRootOnlyRemoval`: a signer cannot remove a still-live Identity admin; alert drift and show any missing authorized signer as approval pending. `OrgRootStaleRevision`: reject an authentic old receipt after any admin revision change; replay cannot resurrect a demoted signer. `OrgRootIdentityUnavailable`: timeout/error denies genesis/add/remove and all new org approvals; extra root entries never qualify, history and personal data remain intact. |
| H2 | `DomainBindingRemoval`: allocation, queued send and receive stop using a removed tuple. `DomainBindingCrossOrgReclaim`: org B's new binding never inherits org A's addresses/routes/keys. `DomainBindingDelayedFeeds`: out-of-order removal/verification and unavailable Identity hold delivery, never reactivate stale rows. `DomainBindingOldRouteFiles`: load a formerly valid generated route file after reclaim; reject the old tuple at use and local delivery. `DomainBindingRetainedMailboxData`: original data remains with its prior org/member, with no new-owner read or redirection; repeat same-org reclaim to prove old rows remain retired. |
| M3 | `WebAddAdminExistingTargetRefused`: an existing target cannot have its bundle replaced, including a purported exact-bundle refresh. `WebAdminRotationRefused`: web add with cutoffs or any rotation/replacement form fails; verified-client restrictions remain. `WebRemoveAdminWithoutDemotionRefused`: reject absent/uncorrelated demotion receipt or a still-live target. Positive control: absent target, exact active receipt bundle and no cutoffs succeeds; correlated committed demotion removal succeeds. |
| M4 | `OrgAdminPreAcceptanceDenied`: pending grant emits no Org Admin claim/receipt/live authority on any token path. `OrgAdminAcceptanceReplay`: target/session/org/grant/revision binding and expiry are checked; repeat or foreign acceptance cannot grant twice. `OrgAdminGrantCancellation`: cancelled/expired grant stays unusable. `OrgAdminGrantDemotion`: accepted then demoted or regranted never revives the old grant, token or acceptance proof. `OrgAdminConcurrentAcceptRevoke`: both commit orders across replicas yield either refused acceptance or an invariant-checked demotion, never stale authority. |
| M5 | `OrgAdminEqualExpiries` and `OrgAdminStaggeredExpiries`: two admins cannot both receive end dates even while both are active; reject the change removing the last no-end-date admin. Advance a fake clock through every expiry without a worker; an accepted permanent admin still exists. Run both with independent SQLite handles and PostgreSQL replicas, concurrent end-date/demotion/disable/SCIM/HR/deletion/plan writes, worker restart and rollback; no transient zero-permanent-admin commit is allowed. |
| M6 | `OrgAdminPersonalPlanDenied` and `OrgAdminUnknownPlanDenied`: role writes, bootstrap/backfill, claims and live/billing-only authority deny even with a stale accepted row. `OrgAdminSharedToPersonalDowngrade`: unresolved holder/offboarding/signing retirement blocks commit; successful confirmed transition revokes grants/tokens atomically, preserves sole-holder rights/content and denies stale-root signing despite delayed reconciliation. Race acceptance against downgrade on both databases; later shared-plan upgrade requires new grants/acceptance. |

### Required implementation tests from council round 2

Same execution scope as round 1; use fake clocks, durable reopen/crash injection and
independent database handles. These are required future tests, not coverage run here.

| Finding | Named tests and required assertions |
|---|---|
| R2-H1 | `OrgAuthorityMaliciousCalendarReplay`: Calendar replays an authentic pre-demotion snapshot after demotion; fresh client nonce/direct read rejects it even inside its old TTL. `OrgAuthoritySnapshotBindings`: reject wrong issuer/audience/org/head/nonce, incomplete/duplicate sets, revision rollback across restart, expired/future-dated snapshots and unavailable direct Identity. An extra root admin cannot sign or approve; no Calendar-provided key/JSON is trusted. |
| R2-H2 | `OrgReceiptRotation`: publish/activate/retire keys with the specified overlap, verify both Go/client encodings and retain old public keys. `OrgReceiptExpiredAdmission`: expired receipt fails even inside skew; fresh receipt with wrong head/revision or reused ID fails, exact-byte committed retry is idempotent. `OrgReceiptHistoricalVerification`: expired/retired-key authentic transitions still verify as history but never current authority. `OrgReceiptUnknownKeys` and `OrgReceiptHeaderKeyInjection`: unknown/revoked IDs, algorithm changes, embedded keys and jku/x5u/x5c are refused; no arbitrary fetch. `OrgReceiptAuthenticatedField`: strip/swap/duplicate/reorder receipts or alter intent/bundle/actor bytes and fail signatures/validation in every record consumer. `OrgAuthorityKeyCompromise`: revoke kid, mark dependent history suspect despite backdated iat, preserve bytes and block approvals pending independent revalidation. |
| R2-H3 | `OrgPlanSharedSignup`: before first atomic activation/MFA/acceptance/admission, expose only onboarding and no shared rights; afterwards the permanent admin exists. `OrgPlanPersonalToShared`: keep Personal rights until the same atomic commit, then expose only the committed shared revision. `OrgPlanRecipientNeverAccepts`: deadline cancels grant/reservations and compensates provider with no shared entitlement. `OrgPlanProviderFailure`: failure/failed refund is visible and retried, never activates shared rights; post-admission failure suspends without deleting the admin. `OrgPlanWebhookReorder`: duplicates, reversed revisions and late success after cancel cannot admit/revive. `OrgPlanAdmissionCrashPoints`: crash before/after every provider I/O, readiness write, Identity transaction and acknowledgment; reopen both stores and prove exactly one admission or idempotent compensation (including concurrent accept/cancel CAS), no orphan active shared org and no compensation of an unknown/admitted outcome. |
| R2-M1 | `DomainBindingBoundedUncertainty`: known-stale tuple gets 550; uncertain authority gets 451 before DATA, with no spool growth. For already-accepted mail, exhaust every message/byte/rate/global limit and advance through 24-hour TTL; prove backpressure and bounded copies/retries. `DomainBindingQuarantineIsolation`: exhaust an old tuple while its new owner receives ordinary mail within their own quota; revalidation cannot release across tuple/generation or to retained mailbox data. |
| R2-M2 | `OrgRootDemotionConcurrentGrants` and `OrgRootDemotionConcurrentDomains`: cleanup barrier queues additions/head churn, remaining signer can confirm removal first, queued operations later reauthorize. `OrgRootDemotionConcurrentExpiry`: restrictive changes coalesce and preserve last-admin protection. `OrgRootDemotionReceiptExpiration`: discard/reissue expired receipt only after current committed-demotion/head checks and new confirmation. `OrgRootDemotionRestart`: crash at outbox/receipt/CAS/ack boundaries, reopen and preserve barrier/cutoffs without duplicates; delayed acknowledgment cannot clear a newer barrier. `OrgRootDemotionRevisionChurn`: repeated revisions coalesce within the 5-second scheduling bound; old grants never return, regranted target cancels obsolete removal, and removal progresses with a reachable consenting signer before queued grants/domains. No-signer control remains visibly paused. |

### Required implementation tests from council round 3

Same Go/client, two-backend, replica, fake-clock and crash/reopen scope as rounds 1–2.
These named tests are implementation gates, not executable coverage shipped by this PR.

| Finding | Named tests and required assertions |
|---|---|
| R3-M1 | `OrgAuthorityFreshInstallCheckpoint`, `OrgAuthorityClearedProfileCheckpoint` and `OrgAuthorityReplacementDeviceCheckpoint`: replay an unexpired older manifest containing a now-revoked key; authenticated install/handoff/recovery minimum plus independently current sequence/digest rejects it before any artifact. `OrgAuthorityCheckpointRollback`: restore client/server backups, delete local pins, replay a nonce or fork a digest at the same sequence; require recovery/current external ledger, never first contact or lowered minimum. `OrgAuthorityCheckpointUnavailable`: independent read failure locks signing even with a valid manifest/Identity snapshot; authenticated recovery restores pins and advances only to verified bytes. |
| R3-M2 | `OrgPlanConcurrentEquivalentTransitions`: two replicas prepare the same logical change with different HTTP IDs; DB constraints coalesce it and only one provider action occurs. `OrgPlanConcurrentConflictingTransitions`: race distinct plans/seats and duplicate provider-subscription bindings on SQLite/PostgreSQL; one nonterminal org/subscription slot survives, loser gets 409 before provider I/O. `OrgPlanCompensationBlocksTransition`: failed/uncertain refund, restart and deadline never release the slot. `OrgPlanLogicalProviderIdempotency`: crash after capture and before result persistence, retry across request IDs and terminal retries, and expire provider dedup retention; reconcile the original payment without a second charge. |
| R3-M3 | `OrgAuthorityCrossOriginBearer`: exact allowed Calendar origin and live Calendar-audience user access token succeeds; ID token, suite-only credentials, wrong audience, cookie-only and mixed credentials fail. `OrgAuthoritySameOriginCSRF`: require CSRF, JSON, exact Origin and same-origin Sec-Fetch-Site; refuse missing/foreign metadata and simple form requests on both endpoints. `OrgAuthorityCORSAllowlist`: reject wildcard, null, lookalike/suffix origins and credentialed CORS; approved preflight reveals no metadata. `OrgAuthorityIssuanceLimits`: exhaust subject/org snapshot and receipt limits across replicas, verify 429/Retry-After and bounded JSON handling. |
| R3-M4 | `OrgAuthorityRootCustodyDrill`: one share cannot unlock/sign; two custodians restore each geographically separate backup and verify a test signature without exposing keys online. `OrgAuthorityManifestRenewalAlarms`: advance time through weekly renewal failure and each 14/7/3/1-day alarm, including 24-hour paging, with no expiry grace. `OrgAuthorityRootReplacement`: verify old/new signatures, config epoch and common checkpoint through 30-day server/client overlap, offline-client recovery and each crash point; retain the old anchor until new authentication and preserve history afterwards. `OrgAuthorityRootLossRecovery`: lose workstation, one custodian, then simulate all old copies lost; tested backups or explicit independently authenticated two-custodian replacement works, while Calendar/old authority artifacts alone cannot replace trust. |
| R3-M5 | `DomainBindingInboundLeaseOutage`: disconnect Identity just after issuance and at renewal boundaries; valid exact route/readiness leases accept/deliver safely for their remaining window, then 451 before DATA without extending expiry. `DomainBindingLeaseRetirementFence`: race lease issuance, removal and cross/same-org reassignment across replicas; no effective removal/new binding until the highest outstanding expiry, then old routes are stale. `DomainBindingLeaseReplayAndRestore`: wrong issuer/audience/tuple/generation/digest, revoked key, clock rollback and restored expiry state cannot revive authority. `DomainBindingLeaseBounceBound`: exhaust the 15-minute lease then the existing 24-hour accepted-mail TTL; verify bounded failure policy and no promise about remote sender retry deadlines. |
| R3-M6 | `OrgRootDemotionPreservesEffectiveSigner`: ordinary demotion/planned eligibility loss leaving only an unreachable/unapproved admin fails despite a permanent role row; a confirmed replacement permits it. `OrgRootEmergencyRecoveryState`: emergency revocation immediately freezes signing without deleting the last appointment, even at queue capacity. `OrgRootCustomerRecovery`: each admin's own kit/committed key plus fresh appointed-account MFA recovers through verified-client receipt/root/Identity CAS and crash retries; reject staff signatures, wrong kit/key/grant/org, old epoch, demoted/regranted commitments and web rotation; preserve personal content and other admins. Lost kit/backup stays visibly locked. `OrgRootCleanupQueueBounds`: exhaust all per-entry/org/global count/byte limits, dedup repeated intents without TTL extension, expire after one hour, overflow pending-ID cache into durable rescan and restart; restrictive facts remain, backpressure has no side effects. `OrgRootRecoveryReauthorizesQueue`: demoted/expired/stale queued intents never execute after recovery; fresh customer proof is required. |
| R3-L1 | `OrgAuthorityMemberMetadataMinimization`: effective Calendar member sees only the documented envelope and opaque signer-binding/bundle pairs; assert no user/grant IDs, grant revisions, names, contacts or other-app facts in the snapshot. `OrgAuthorityRequiresCalendarAccess`: ordinary/admin members with no effective Calendar access, disabled Calendar, foreign org, export/restricted/revoked session get no metadata; loss of access during issuance fails under the consistent read. Verify opaque binding/root matching still detects omissions, regrants and bundle changes in Go and clients. |

### Council round 3 resolution

Final Daybreak round: no Critical or High findings; all five round 2 findings confirmed
resolved. The seven new findings have the concrete proposed resolutions below. Arrowgrass
reviews this revision directly; no further council round or clean-verdict claim is implied.

| Finding | Concrete protocol | Section |
|---|---|---|
| R3-M1 — fresh/reset client manifest replay | Authenticated install/device/recovery minimum sequence+digest; rollback-resistant external ledger and nonce-bound independently pinned current checkpoint before artifacts | §5 checkpoint bootstrap/recovery; R3; R3-M1 tests |
| R3-M2 — concurrent plan double charge | Org-scope creation, DB-unique nonterminal org/provider-subscription slots, equivalent retry coalescing and logical-change provider idempotency; compensation retains slot | §7 pre-admission saga; B1/R3; R3-M2 tests |
| R3-M3 — cross-origin auth/CSRF undefined | Calendar user bearer with no cross-origin cookies, exact Calendar CORS, same-origin CSRF/JSON/Origin/Fetch checks, per-subject/org limits and effective app access | §5 HTTP authentication; I2/R3; R3-M3 tests |
| R3-M4 — offline-root loss/expiry fuse | Two-of-three custodians, separately located tested backups, weekly renewal/expiry alarms and authenticated replacement ceremony with 30-day migration overlap | §5 root custody/replacement; R3; R3-M4 tests |
| R3-M5 — outage-induced inbound bounce | Signed 15-minute tuple/route/readiness lease, 60-second renewal, removal/reassignment fence through final expiry; explicit 14-minute healthy tolerance and bounded failure after expiry | §6 inbound authority lease; M1/R3; R3-M5 tests |
| R3-M6 — signer lockout/unbounded cleanup queue | Preserve another ready effective signer on normal changes; emergency recovery state, customer-kit committed recovery key and separately approved verified-client path before rollout; fixed queue caps/TTL/dedup/backpressure and fresh authorization | §5 reconciliation/customer recovery; C1/R3; R3-M6 tests; new Q7 |
| R3-L1 — snapshot over-disclosure | Current effective Calendar access required; complete set uses only opaque signer-binding IDs/bundle hashes under an explicit member-visible metadata contract | §5 current authority; I2/R3; R3-L1 tests |

### Council round 2 resolution

| Finding | Concrete protocol | Section |
|---|---|---|
| R2-H1 — untrusted freshness answer | Direct Identity nonce-bound signed complete-set snapshot, pinned issuer/key/head/revision and fail-closed independent client check | §3 App boundary; §5 current authority; C1/I2; R2-H1 tests |
| R2-H2 — receipt trust/wire undefined | Authenticated versioned root field, canonical PS256 envelope, configured offline anchor/key manifest, bounded admission and separate historical/compromise rules | §5 receipt wire/trust/admission; C1/I2; R2-H2 tests |
| R2-H3 — bootstrap/plan deadlock | Durable non-authoritative pre-admission plus atomic activation/MFA/acceptance/plan commit; idempotent billing saga with crash recovery and compensation | §3 invariant; §7 pre-admission; I1/B1; R2-H3 tests |
| R2-M1 — quarantine exhaustion | Reject stale; prefer SMTP 451 for uncertainty; isolate already-accepted mail by binding with fixed caps, backpressure, TTL and exact release check | §6 mail uncertainty; M1; R2-M1 tests |
| R2-M2 — cleanup starvation | Durable desired-state/demotion reconciliation, fresh receipt after recheck, head CAS, coalescing and cleanup barrier ahead of grants/domain churn | §5 reconciliation; C1/I2; R2-M2 tests |

### Council round 1 resolution

| Finding | Change | Section |
|---|---|---|
| H1 — Calendar root/Identity drift | Identity-issued transition receipts, current revision checks and fail-closed intersection of root and Identity authority | §5 reconciliation; Trust boundary; §8 H1 tests |
| H2 — mutable domain/address ownership | Immutable binding ID/org/generation everywhere; active-match checks on allocation/send/receive; retired rows never return | §6 domains/email; M1; §8 H2 tests |
| M3 — web bundle replacement | Absent-target, no-cutoff, exact-receipt-bundle add; committed-demotion-only removal; replacement/rotation stay verified-client only | §5 signer/CW5; C1; §8 M3 tests |
| M4 — acceptance has no state | Pending/accepted grants with IDs, revisions, expiry, grantor and acceptance time; target-authenticated acceptance before authority | §3 Store/App boundary/migration; §7; I1/I2; §8 M4 tests |
| M5 — end dates strand plan | Every nonterminal eligible plan keeps an accepted active admin with no end date; all lifecycle writers enforce in the org transaction | §3 Store; §7 last admin; I1; §8 M5 tests |
| M6 — plan eligibility | Couple/Family/Business allowlist on writes and live checks; Personal rights separate; downgrade preconditions and atomic revocation; Q1 removed | §1; §3; §7 downgrade; §9; §8 M6 tests |

## 9. Remaining owner decision

Q2–Q6 are decided in §1; none remains open.

7. **New R3 recovery authority:** approve §5's specifically bounded, root-committed
   per-admin recovery key and verified-client `enroll-recovery` / `recover-admin`
   protocol, protected by the customer's existing kit and fresh still-appointed-account
   MFA, as the separate recovery work required before rollout. Q5 does not approve it.
   Until decided and implemented/tested, emergency freeze/support verification remain
   available but this Org Admin feature cannot be enabled. No staff signer, re-root,
   content reset, new appointment or general verified-client reset is authorized.

## Sources

- KyIdentity [source](https://github.com/Busnes-app/KyIdentity-server/tree/89ad8c0390e90b3ac8391de29c65c79ca9f5e1dc):
  `internal/store/{keyring,tenancy,app_roles,custom_domains}.go`,
  `internal/api/{permissions,server,keyring_calendar_admin_test}.go`;
  [KEYRING](../../KEYRING.md), [D8 tenancy](2026-11-19-tenancy-design.md),
  [hosted domains](2026-12-02-hosted-custom-domains-design.md),
  [single setup](2026-12-07-app-keyring-integration-design.md).
- KyCalendar [source](https://github.com/Busnes-app/KyCalendar/tree/cbd67906ca5aef8b0ee567c80564c224407da9b1):
  [web #313](https://github.com/Busnes-app/KyCalendar/blob/cbd67906ca5aef8b0ee567c80564c224407da9b1/docs/superpowers/specs/2026-12-11-calendar-web-keyring-client-design.md),
  [EE22](https://github.com/Busnes-app/KyCalendar/blob/cbd67906ca5aef8b0ee567c80564c224407da9b1/docs/superpowers/specs/2026-11-29-calendar-client-e2ee-design.md),
  [claims](https://github.com/Busnes-app/KyCalendar/blob/cbd67906ca5aef8b0ee567c80564c224407da9b1/docs/CLAIMS-REGISTER.md),
  `internal/contentkey/{v2authz,v2records,v2sharing}.go`.
- Krotri-billing [source](https://github.com/Busnes-app/Krotri-billing/tree/15c622e3f0049986c2f0b043e8c7ad8e01b2275a):
  `internal/web/{account,portal,members}.go`; local checkout named `zentri-billing`.
- KyPost [source](https://github.com/Busnes-app/KyPost-Server/tree/d5d80c0f7c5af085534d10e90b5c011a085562e5):
  `backend/internal/api/{server,tenancy_staff,native_domain_handlers,native_address_handlers}.go`.
- Coordinator memory checked: `org-admin-role-decision.md`, `krotri-custom-domains.md`,
  `ky-saas-tenancy-decisions.md`, `keyring-single-setup-decision.md`. The 13 Dec owner
  decision supersedes old “no customer delegations” wording for this narrow permission;
  the follow-up permits multiple admins on Couple/Family as well as Business.

Original design: **orgadmin-spec-sol**. Council round 1 revision signed:
**orgadmin-spec-sol-2**. Council round 2 revision signed: **orgadmin-spec-sol-3**.
Council round 3 revision signed: **orgadmin-spec-sol-4**.
