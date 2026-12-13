# Org Admin storage foundation

This is work item I1 of the [Org Admin design](superpowers/specs/2026-12-13-org-admin-role-design.md).
It adds storage and lifecycle operations. It does not enable customer Org Admin,
change claims or existing permission gates, or add an acceptance endpoint.

## Upgrade and normal signup

Migrations 45–46 add the same schema and guards on SQLite and PostgreSQL. Existing
shared-plan organizations retain their plan, membership, data and current behavior.
They receive `org_admin_admission='legacy_pending'`. Only the same-org account
holder gets a pending reservation, if eligible; nobody is silently accepted.
Missing or disabled holders do not prevent migration or startup. They need customer
resolution before admission. New shared-plan signups behave the same way by default,
including the existing activation and guided setup paths.

`legacy_pending` never satisfies the appointment predicate. Its pending reservation
does not confer authority. The permanent-admin rule starts at `admitted` and remains
in force through suspension, cancellation and scheduled deletion.

## Disabled admission path

`KYIDENTITY_ORG_ADMIN_ADMISSION` defaults to false and participates in the replica
configuration fingerprint. True is accepted only by the non-production multi-tenant
test build. A hosted build refuses it: I2 must wire explicit target acceptance and
authorization, and B1 must wire authoritative billing readiness, before hosted
enablement can be implemented. The remaining design rollout gates also still apply.

With the switch on, a new shared signup stays `provisioning`, with no active plan
or enabled apps. Guided setup stages credentials, verified recovery, an enrolled
and proved factor, and personal keyring material without activating the member.
Personal upgrades keep their existing Personal plan and rights during preparation.
Legacy activation links and passkey-first activation cannot activate a provisioning
org; their admission transport integration is future work, not a fallback to the
old shared entitlement path.

The store's admission operation checks purchaser/holder membership, exact plan and
admin revisions, provider readiness, an unexpired grant, current enrollment, and
target/session/transition/grant-bound single-use acceptance evidence. Acceptance
of an existing holder also requires `email_verified_at`, or the server's passkey-first
activation marker (`hosted_passkey` and positive `hosted_passkey_activated_at`), or
completed guided onboarding for that holder (`hosted_guided`, positive
`guided_recovery_verified_at`, and the same org's `onboarding_completed_at`). These
are durable facts from verified server flows, never customer-supplied assertions.
The pending guided path verifies every completion fact inside admission. Acceptance
cannot outlive its original factor or setup evidence. Activation, accepted grant,
plan, enabled apps, revisions, invalidation, audit and outbox commit together.
An exact committed preparation retry returns the same transition and result
revisions even after its original deadline, including admitted and cancelled
outcomes. Only a new preparation requires a future deadline. An expired legacy
reservation is retired through the expiry worker's audited lifecycle path before
its replacement is inserted, in the same transaction; preparation does not depend
on housekeeping having run.

Startup persists the switch through `SetOrgAdminAdmission` after replica
configuration agreement and refuses a persistence error. A mismatched replica
cannot overwrite the running admission policy. With admission enabled, database guards reject Personal-to-shared writes
outside admission and reject app insertion/enablement before admission completes,
including platform patches and direct SQL. A refused platform transaction retains
its plan, entitlement and billing revisions. With the switch off, these writers keep
their existing behavior. Staff app configuration is outside customer admission.

Identity serializes cancellation against admission. A missed deadline expires the
contingent grant and moves its transition to `compensating`; the org's transition
slot stays occupied until B1 confirms compensation. Late readiness cannot revive it.
The existing expiry worker performs bounded Identity deadline passes; expiry checks
remain authoritative while cleanup waits for its next batch. B1 owns provider
I/O, reconciliation after uncertain I/O, compensation and the provider crash tests;
R3 owns logical provider-change/subscription deduplication. No provider action runs here.

## Lifecycle contracts

- Only Couple, Family and Business can have appointments. Personal and unknown plans
  cannot acquire them; live checks also deny stale rows on an unsupported plan.
- Grants have immutable IDs and provenance, constrained states and revisions, and
  acceptance timestamps only after acceptance. A cancelled, expired or revoked grant
  never returns. Regrant creates another ID. Up to 4,096 terminal replay tombstones per
  org are retained until org deletion; a full history refuses further history growth.
- Every admitted nonterminal shared plan retains an accepted, active, activated member
  with no end date. Future end dates do not count as permanent. DB guards cover direct
  SQL, staff/platform, SCIM, HR, erasure, deletion and expiry writers under the existing
  org/global writer scopes. D8 and composite same-org foreign keys remain enforced.
- Role and appointment eligibility changes advance `admin_revision` and atomically
  invalidate codes, tokens, interactions and proofs, with back-channel logout queued.
  Disabling and reenabling an account never restores a retired appointment.
- Every grant retirement or account end schedule records `org_admin.lifecycle_removed`
  in the mutation transaction, including cascades, SCIM/HR and expiry. It carries
  opaque grant/target IDs, a fixed cause, grant revision, and before/after admin
  revisions. Store lifecycle writers record `org_admin.lifecycle_refused` after
  rollback when last-admin protection refuses them. Denials retain the transaction's
  starting admin revision as both before/after revisions, captured before its first
  mutation (including bulk writes); `observedAdminRevision` separately records the
  revision under the later audit transaction's writer lock. An intervening successful
  writer cannot overwrite the refusal's starting revision. Missing organisations have
  no revision to retain; capture leaves the operation's existing not-found or holder
  authorization refusal unchanged, with admission off or on.
- The holder is a contact, not an additional authority source after admission.
  Self-erasure erases that member alone, subject to last-admin protection; it does not
  invoke whole-org erasure through the old holder pointer. Demotion preserves personal
  keys and content.
- Shared-to-Personal requires the sole retained member to be explicitly confirmed,
  other members to have completed offboarding, no pending grants or outstanding domain
  bindings, matching revisions and a qualified signing-retirement acknowledgment.
  I1 exposes only an opaque, revision-bound acknowledgment type; I2 owns its verified
  construction. It accepts no customer boolean or receipt string as that acknowledgment.
  Grants retire, authorization ends, and Personal holder rights commit together.

The new tables participate in lossless database copy and org deletion. Restore clears
acceptance proofs along with existing sessions and authorization credentials; it does
not invent acceptance, remove personal keys or recreate an old grant.

## Verification

`TestOrgAdmin*` and `TestOrgPlan*` run in `internal/store` on both backends. They cover
upgrade/backfill/reopen, gate-off signup, gated guided signup, MFA evidence binding,
replay, cancellation, demotion/regrant, permanent-admin expiry and lifecycle races,
Personal transitions, audit rollback and Identity write/acknowledgment crash points.
`TestOrgAdminMissingOrgWriters` and `TestPlatformMissingOrgMutations` preserve
missing-org store errors and HTTP statuses, including bulk connector/platform
writers and termination's holder-first refusal, with admission off and on.
Independent handles exercise SQLite writers and PostgreSQL replicas. Existing copy,
restore, erasure, D8 and single-tenant golden suites remain required.

`TestOrgPlanPatchAdmissionGuard` checks all three shared plans and app insert/update
through platform and direct writers, rollback, admission success and switch-off
compatibility. `TestOrgAdminLifecycleAudit` checks platform/local disable/delete,
SCIM update/connector deletion, HR, end scheduling and erasure success/refusal audits.
`TestOrgAdminDueExpiryAudit` checks the schedule and due grant retirement separately.
`TestOrgAdminBulkRefusalAuditRevision` checks that refused multi-admin connector
deletion and platform writes log retained revisions and leave no rolled-back
success audit.
`TestOrgAdminRefusalAuditAfterConcurrentWrite` separates the starting and observed
revisions when another handle commits between rollback and audit, for single and
bulk writers. `TestOrgPlanPrepareRetryAfterDeadline` retains every transition state
with the original expired deadline. `TestOrgPlanPrepareReplacesExpiredReservationWithoutWorker`
checks fresh grant IDs, terminal history, lifecycle/expiry audits and audit-failure
rollback without a housekeeping pass.

`TestOrgAdminAdmissionGate` covers default-off and hosted refusal in `internal/config`.
