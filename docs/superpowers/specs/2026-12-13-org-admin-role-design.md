# Krotri Org Admin role

Date: 2026-12-13. Author: **orgadmin-spec-sol**. Status: **design only; owner
confirmations and trust-boundary review pending**. No product behavior ships in this PR.

## 1. Decisions

| ID | Contract | Authority |
|---|---|---|
| OA1 | Couple, Family and Business get a narrow Org Admin permission on the member's **normal account**. They keep their own mail, calendar and drive. | Owner, 13 Dec |
| OA2 | Org Admin manages plan members, billing, Calendar org trust/signing, custom domains and custom-domain email. Ordinary members cannot access billing. | Owner, 13 Dec |
| OA3 | **Any org may have multiple Org Admins**, including Couple and Family. Seat limits still apply; there is no plan-specific admin-count limit. | Owner follow-up, 13 Dec; supersedes the coordinator's single-admin consumer default |
| OA4 | The last remaining Org Admin cannot be removed while the plan exists. | Owner follow-up, 13 Dec |
| OA5 | Org Admin is neither staff nor global/instance admin. D8 stays: customer orgs contain no `users.role='admin'` accounts or `admin_delegations`. | Owner, 13 Dec |
| P1 | The verified purchaser becomes the first Org Admin; existing shared plans backfill their verified account holder. | Proposed coordinator default |
| P2 | Org Admin mutations/signing require TOTP, push or WebAuthn second-factor step-up. Staff never sign customer Calendar records. | Proposed coordinator defaults |

This normal-account exception applies to customer Org Admin only; dedicated instance
administrator and installer rules remain. No credential-reset, content-escrow, instance
configuration or staff console authority is implied. Personal retains its existing
sole-holder rights; Q1 asks whether to name that permission Org Admin too. OA3 applies
wherever the role is offered, including future plans; seat count bounds membership.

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
  `role='org_admin'`. Enforce same-org membership with a composite foreign key against
  `(users.org_id, users.id)`, customer kind and `users.role='user'` on SQLite/PostgreSQL.
  It is separate from `users.role`, `admin_delegations`, app roles and billing contact.
- One store predicate defines a live admin: role row + active, activated, non-ended
  same-org member. Actions additionally require active org, non-export browser session,
  satisfied enrollment and no forced password change. Billing suspension is §6's exception.
- Add monotonic `orgs.admin_revision`. Role/eligibility changes bump it, invalidate
  affected interactions/codes/tokens and queue existing back-channel logout atomically.
  Token creation/refresh checks the revision under the write transaction, as app-role
  bindings do. Regrant never revives old authorization artifacts.
- New customer routes under `/api/user/org-admin/` derive org from the authenticated
  subject. Reject alternate-org headers/body/query values and foreign targets. Reuse
  lifecycle functions, not `permAdmin` or `/api/admin/*`. Profile, SCIM, HR, groups and
  app-role writes cannot grant this capability. D8 remains unchanged.

### App boundary

Proposed additive ID-token and UserInfo shape for participating hosted audiences:

```json
{"sub":"member-id","org_id":"org-id","org_roles":["org_admin"],"org_admin_revision":7}
```

- Ordinary members get `org_roles: []`; absent means no privilege, malformed is refused,
  unknown names grant nothing. Validate issuer/signature/audience/expiry/sub/org.
  Discovery lists the new claims in multi mode. One org per account; no org switcher.
  Single-tenant claims/goldens stay unchanged. Existing app `roles` retains its meaning;
  `kycalendar.admin`, generic `admin` and legacy global-role claims cannot mint Org Admin.
- Claims classify UI/login, not durable authority. Add a service-authenticated live
  authorization operation in Identity for Calendar, billing and Post. It verifies the
  caller's audience-bound end-user token and current subject/org/role/session/revision;
  a suite credential alone cannot assert an arbitrary customer actor. Fail closed on
  unavailable authority; no positive cache for privileged requests.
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
2. Under P1, backfill the same-org account holder, never all members, global/app admins
   or first row by creation order. Pending holders have a reserved role usable only
   after activation/MFA. Missing/foreign/disabled holders block feature enablement and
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
  does not wait for a future verified client. Keep its other device/slot/previous-key,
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

### Multiple admins, signed-root reconciliation and races

- First live admin signs genesis client-side. Others require an existing signer's
  `add-admin` binding their bundle/device. Promotion may manage billing immediately;
  Calendar shows **Signing approval pending** until that record commits. EE22's member
  approval of a late genesis for a previously pinned “no root” remains mandatory.
- Any admin can demote another. Identity revokes immediately; if signed removal cannot
  commit, persist a pending `remove-admin` task. Server live checks block new writes by
  the demoted actor; clients retain EE22's unsigned-removal alert until a remaining
  signer commits cutoffs. An unsigned server flag never rewrites cryptographic history.
- One org-root chain is a real shared invariant. Two admins sign against an expected
  head/revision: atomic compare-and-swap admits one; the other gets `409`, verifies the
  new head and confirms a newly planned record. No overwrite, blind retry or reusing
  step-up over changed bytes. Apply head checks to roster/grant chains; independent
  chains progress independently. Keep malicious-server fork/re-anchor rules.
- Race A-removes-B / B-removes-A under Identity's existing write transaction/count
  check; hosted Calendar also refuses root removal leaving no eligible authority.
  A losing request cannot resurrect its actor or remove the winner. Retried pending
  signed removals never grant new authority and cannot silently discard each other.
- Supersede hosted EE22's last-admin removal → `confirm` fallback while a plan exists:
  refuse removal. Loss of all signing devices pauses new org signing, never downgrades
  policy. Member-approved re-root recovery stays separately gated future work; staff
  cannot manufacture it. Whole-org deletion retires the root without a fake signature.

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
- Additional addresses only: no custom-domain primary/sign-in address or catch-all.
  Retirement/reassignment must respect existing retention, keys and address tombstones;
  never silently redirect stored mail or transfer a prior owner's keys. Domain removal
  stops new routing/sending through its lifecycle and preserves stored mail. Calendar
  trusts a changed domain list only after a signed `domains` reconciliation. Demotion
  alone does not remove anyone's personal mailbox or addresses.

## 7. Lifecycle and audit

| Transition | Contract |
|---|---|
| Bootstrap/grant | P1 reserves first role for verified purchaser; no action before activation/MFA. Subsequent grants need existing admin step-up, same-org activated recipient and recipient acceptance. No self-promotion, app-role or group shortcut. |
| Transfer | Grant/accept first, add recipient's Calendar authority if a root exists, then demote predecessor. Transfer no personal keys/content; several admins may remain indefinitely. |
| Remove admin/member | Any live admin may demote another, including the purchaser, subject to last-admin protection. Demotion retains membership/content. Actual member removal requires separate confirmation/offboarding; signed root cutoffs remain tracked to completion. |
| Last admin | Reject demotion, leave, deletion, disablement or end-date scheduling that would strand a live plan. Enforce platform/staff/SCIM/HR/expiry paths too. Security suspension may block a compromised account immediately and freeze administration; never auto-promote staff. |
| Legacy holder/erasure | Holder remains a contact/lifecycle pointer, not a second privilege source. Explicitly adjust holder triggers and `Erase`: a demoted former holder cannot delete the plan; admin self-erasure is not implicit whole-org erasure. |
| Downgrade/closure | Retain admins among retained members across shared plans; consumer plans have no one-admin rule. Resolve offboarding before seat reduction; never silently choose an admin. Personal retains its sole member's existing rights (Q1). Last-admin protection lasts through suspension/cancellation/deletion scheduling; explicit whole-plan erasure/terminal deletion retires roles. Preserve export/retention windows. |
| All factors/devices lost | Another admin can continue. Otherwise administrative lock and separately approved customer recovery; no support keyring reset, staff signer or automatic `confirm` policy. |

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
| Two admins conflict | Identity count transaction, Calendar expected-head/last-root checks, billing versioned intent | Race two demotions, same-parent root signatures and billing changes across replicas: no empty admin set, overwritten record or double payment action |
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
| I1 | KyIdentity-server | Role/revision migration, D8/FK/last-admin/holder-erasure invariants, audit; fresh/upgrade/idempotency/rollback and two-handle SQLite/PostgreSQL races | P1/P2/Q1–Q4 | 2–3 d |
| I2 | KyIdentity-server | Code/refresh/device/UserInfo claims, audience-bound live check and step-up, customer member/role API; stale exchanges, replay, staff/SCIM self-grant and suspension escape tests | I1 | 3–4 d |
| K1c | KyIdentity-server | Customer signer predicate and KEYRING docs; replace K1b positive fixture with actual **customer** normal account, test full setup/provision/handoff/token flow, MFA/access/export/staff failures and forged `delivered`; demotion keeps personal keyring and other app slots | I2 | 1–2 d |
| C1 | KyCalendar | Amend #313 CW3/CW5/§1.3a, EE22 and claims register; normal enrollment/access, live signer gate, admin-set reconciliation/CAS; Go/client signature verification, two-admin races, personal keys retained, colleague-content denial and last-root refusal | K1c; trust review | 3–5 d |
| B1 | Krotri-billing | Replace holder/link gates, all-admin portal, factor-bound billing-only suspension access, versioned provider intents/audit; every route against member/admin/demoted/link sessions, concurrent changes/cancel/refund and stale dispatch | I2; Q3/Q4 | 3–4 d |
| D1 | KyIdentity-server | Domain admin gates including verify/post-DNS check, audit/notices; preserve switch, DNS/admission/reclaim regression suite | I2 | 1–2 d |
| M1 | KyPost-Server | Customer address authority separate from staff, same-org domain/target enforcement; routing/send-as/content negatives, allocation races/tombstones | I2, D1; hosted domains | 2–3 d |
| QG | All four | Cross-service grant/demotion/transfer/downgrade/suspension qualification, single-tenant goldens, full CI/Security/Guide, Daybreak and staging; measured manual/claims updates | C1, B1, D1, M1 | 2–3 d |

Keep Calendar's hosted readiness switch held through its existing web-client, review and
staging gates. A merged spec or docs job is not runtime authorization evidence.

## 9. Owner confirmations

1. **Personal:** retain its sole holder's current rights (recommended), or also name that
   member Org Admin? No special admin-count limit wherever the role applies.
2. **Bootstrap/recovery:** confirm P1 purchaser/verified-holder backfill, recipient
   acceptance, and customer resolution for unowned/all-admin-lost orgs. No staff
   self-appointment or recovery bypass is selected.
3. **Factors:** confirm P2 actual second-factor step-up per mutation/signing batch,
   including cross-origin proof binding. Recommend MFA login for billing reads, no
   single-use proof per page load.
4. **Suspension/links:** confirm restricted Identity billing-only MFA access replacing
   standalone email-link authority, with provider-session constraints. Additional
   Identity work is required before cutover.
5. **Trust review:** approve normal-account signing and narrow hosted web admin-set
   changes after Daybreak. Broad policy/re-root/all-admin-loss/verified-client reset
   remain separate work.
6. **Quorum:** recommend any-admin demotion/billing changes are unilateral, audited and
   notified, without purchaser veto. Confirm whether particular destructive actions
   need a quorum before implementation.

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

Signed: **orgadmin-spec-sol**.
