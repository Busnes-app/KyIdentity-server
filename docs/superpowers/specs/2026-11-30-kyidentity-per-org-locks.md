# KyIdentity PostgreSQL writer locks (X4)

30 November 2026. Scope: the KyIdentity half of X4/H2. Discovery and JWKS shedding, a shared dialect dependency, SMTP outbox delivery (M2), and changes to hosted startup or routing are separate work.

## Lock protocol

SQLite still takes its original immediate write transaction. PostgreSQL writers use transaction-level advisory locks on the primary:

1. **Global:** take the existing one-argument writer key exclusively, before any data statement. Keep this the default for `Store.db.Begin`, `BeginTx`, and implicitly wrapped writes through `Store.db`. The migration lease still precedes the writer key when both are needed.
2. **Org:** take that same key in shared mode, then an exclusive advisory key for each affected org. Hash the schema's writer key and the exact stored org ID into the non-negative first half of the two-integer key space. Acquire the **distinct resulting keys in numeric order**, not input order or org text order. A hash collision serializes two orgs rather than bypassing protection or introducing a lock-order cycle. Acquire the barrier and all org keys in one statement, before the first data statement. Keep batch response order separate from lock order.
3. **Principal (sign-in, 1 December 2026):** take the writer key and the principal's org key in shared mode, then an exclusive key for each principal named (`user:<id>`, and `browser:<hash>` for a pending authorization), in numeric order, in one statement. Principal keys use high words `0xC0000000` to `0xDFFFFFFF`. An org writer excludes every principal writer of its org and a global writer excludes all; two principal writers conflict only on a shared principal key. Only a write that touches its own principal's rows, or one row a principal key names, and rechecks eligibility in its transaction may use it.
4. **Narrow global invariants within org writes:** a member write takes a separate lock for `(platform token ID, Idempotency-Key)` after its org lock and before reading a receipt. A storage batch acquires the suite revision allocator key after all of its org locks, only if the over-pool state changes. These are disjoint parts of the two-integer space; no current transaction needs both. Never upgrade the shared writer key, acquire another org lock mid-transaction, or wait for another connection or mail while holding a writer lock.
5. **Atomic:** leave only already-safe statements on `Store.free`, plus authorization-code consumption. A conditional update of one row can use PostgreSQL's row lock and predicate recheck. An insert that depends on *another* row (for example, token issuance checking a live session) is not atomic in this sense and must take the writer protocol. Read-only snapshot transactions on `Store.rdb` take neither writer key.

The first lock preserves mixed-version compatibility: an old replica holding the exclusive key excludes all new writers, and a new shared holder excludes an old writer. No schema or configuration change is required. Read-write transactions use `READ COMMITTED`, so the first data read after acquiring the locks sees the preceding holder's commit. Lock errors fail the transaction; PostgreSQL releases the locks on commit, rollback or disconnection. No `SERIALIZABLE` retry or lock upgrade is needed. A waiting exclusive writer can delay other orgs; this is not full isolation from platform-wide work or from connection-pool pressure.

## Invariants and proof obligations

| Invariant | Lock or database rule | Verification |
|---|---|---|
| A permanent active administrator remains | Creation, edit and deletion in default/staff, CLI guarded disable, connector-driven changes and expiry retain the global key. Customer writes cannot create an administrator or delegation under the schema triggers. | `TestProofLastAdministratorSurvivesConcurrentRemovals`, tenancy tests. |
| Seats and holder pointer | The trigger's count is not a PostgreSQL row lock: same-org adds, enables and activation share the org lock. Global limit, holder and lifecycle writes exclude them. The holder triggers still reject incompatible changes. | `TestPostgresMemberWritesShareSeatAndEmailGuards`, `TestSeatRaceAcrossReplicas`, platform and holder tests. |
| Storage grants, usage, quotas and ordering | All storage writers for an org read existing grants and reserve headroom under its org lock. A whole batch commits or rolls back; revisions on over-pool transitions take the narrower global allocator lock through commit. Plan changes, quota or entitlement updates, suspension and termination take the exclusive barrier. Replay and stale-sequence rules are unchanged. | `TestPostgresStorageWritersByOrg`, `TestStorageReportRaceAcrossReplicas`, `TestPostgresStorageBatchesOrderLocksAndRevisions`, `TestPostgresTerminationFencesStorageGrants`. |
| One org per account | Subject ownership is immutable, and username and email uniqueness across orgs is enforced by PostgreSQL indexes. Concurrent plain member adds set both to the same address. Mailbox changes remain global because the mailbox-vs-sign-in email guard checks **across** columns; a unique index on either column alone would not enforce it. Domain allowlist and shared name-policy writes are global. | `TestPostgresMemberWritesShareSeatAndEmailGuards`, `TestMailboxAddress*`, `TestReserved*`. |
| Grants, sessions and single-use credentials | Session, authorization-code and token issuance, refresh rotation, account-link issue and redemption, MFA/step-up mutations, password change and signed-user logout share the user's org with revocations. Token/code/subject lookups select a lock key only; the actual write still re-reads eligibility. Row-conditional spends remain single use, including code consumption without an advisory lock; issuance still rechecks the spent code, session, app policy and membership. Global lifecycle and access-policy mutations exclude these writers. | `TestProof*`, `TestRedemptionQueuedBehindRevocationFails`, credential, export-only and session tests. |
| Sign-in in one org runs side by side (principal scope) | Single-session revocation (sign-out) touches only that user's session, its grants and its logout deliveries, so it takes the principal scope too: the same user's sign-in writes and every org or global writer still exclude it. Session create, code issue, access-token issue, client sid, refresh family and rotation, interaction password record and authorization-interaction create re-read the user, org, session, code and app-access rows they depend on in the same transaction. Every writer that changes those rows (revocation, password change, disable, group and app policy, lifecycle) is an org or global writer and excludes the principal writer; the per-account interaction cap is serialized by the user key and the per-browser cap by the browser key. The install-wide 10,000 interaction ceiling is a memory bound: concurrent creates can pass it by at most the writer connections, and the next create reclaims the excess. | `TestPostgresSignInsInOneOrgDoNotSerialise`, `TestPostgresSignOutRunsBesideOtherSignIns`, `TestPostgresSignInWriteInventory`, `TestAuthorizationInteraction*`, `TestProof*`. |
| Billing revisions, termination and portal grants | Lifecycle retains exclusive serialization of checks, tombstones, token burn, grant revocation, outbox and audit. Member writes still verify the live holder and its session in their mutation transaction; the shared barrier coordinates with platform policy and termination, and the same org lock coordinates with logout and password change. An org-blocks grant keeps its live check and audit in one org transaction. A replay receipt shares one key across **all** org paths; only one callback can run for the same token/key. | `TestPostgresMemberIdempotencySpansOrgs`, `TestPostgresTerminationFencesStorageGrants`, `TestPlatformMemberWritesNeedTheHolder`, `TestSuspendedTerminationGrantOnlyDeletesOnce`, `TestOrgBlocksGrant`. |
| Suite org, group and erasure feed cursors | All writers of each install-wide cursor are serialized through commit. Storage uses its own allocator lock only on a flip and excludes all ordinary org revision writers with the shared/exclusive barrier. Group changes clear the affected org's marks; global stamping still sees a stable set. Global slug allocation keeps SQLite snapshots exportable. Erasure revision allocation stays global. A bare PostgreSQL sequence is not enough: values can commit out of order. | `TestPostgresStorageBatchesOrderLocksAndRevisions`, `TestSuiteGroupChangesOrderingUnderConcurrentWrites`, `TestPostgresSuiteSlugsAreUniqueAcrossOrgsAndBackup`, erasure tests. |

Org selection is not authorization: authenticated org-bound calls use `OrgStore`; pre-org operations derive the lock key from a persisted user or opaque credential's immutable owner, falling back to the old global lock if absent. Member and storage inputs name their target orgs, but the existing holder, visibility and entitlement predicates inside the transaction decide what can be read or written. Per-org reconciliation now filters users, groups, desired state and failed outbox work by the same org. Control-plane reconciliation still runs globally. No caller treats lock acquisition as proof of identity, tenancy or permission. Row locks and uniqueness suffice for single-row spends and constraint conflicts; multi-row predicates such as seat counts, the last administrator and aggregate storage headroom require the advisory protocol even under `READ COMMITTED`.

## Write-path inventory

The table records the lock at the outer transaction or statement boundary. Helpers that accept a `*sql.Tx` inherit their caller's scope; this includes cascades, triggers, audit inserts, `queuePlatformEventTx`, `endOrgAccessTx`, `reconcileOrgProvisioningTx`, `revokeUserAccessTx`, and all migrations' DDL/DML. The only classified write pool bypass is in the last row. Plain read transactions are listed separately because some intentionally use the write pool to get an existing writer fence.

| Store files / paths | Scope and protected state |
|---|---|
| `storage_pool.go`: `ReportStorage`, `SetOrgLimits` | **Org set:** batch metering/grants. **Global:** `SetOrgLimits`, used-seat and pool acknowledgment, plus the shared feed revision. |
| `platform_orgs.go`, `platform_members.go`, `hosted_passkey.go`, `org_apps.go`, `termination_grants.go`, `org_blocks_grant.go`, `staff_orgs.go` | **Org:** `PlatformMemberWrite` for a plain `AddMember`, `ResendInvite`, `SetMemberEnabled`, `RemoveMember`, `RestoreMember` and `EraseMember`; `IssueOrgBlocksGrant`. **Global:** `PlatformWrite` for create (including hosted passkey), patch, suspend, resume, schedule, expiry, hosted resume, delete, terminate and mailbox mutations; `SettleRestore`, `BlockOrg`, `LiftOrgBlock`, `ResendHolderActivation` (lookup by address, then recheck), `ActivateHostedPasskey`, `IssueTerminationGrant` (staff notifications), `EnsureStaffOrg`, `PinStaffPasskey`, and `DeleteExpiredPlatformRequests`. This protects cross-org billing uniqueness, the `<token,key>` replay table, settings, global revision allocation and credit/revocation ordering. |
| `store.go` account methods, `disable_user.go`, `onboarding.go` | **Customer org:** `createUserWithSyncEvents`, `EditUser`, `DeleteUser`, `RestoreUser`, `EraseDeletedUser`, each batch of `EraseDueUsers`, and their same-org outbox reconciliation. **Org:** `IssueAccountToken*`, `RedeemAccountToken`, `ChangePassword`; **global:** default/staff account mutations, `DisableUserByName` and connector callbacks, and `DeleteExpiredAccountTokens` (find/notify all expired holder invites and remove abandoned users). |
| `sessions.go`, `store.go` session/OAuth methods, `client_sessions.go`, `refresh_tokens.go`, `authorization_interactions.go`, `session_limits.go` | **Principal:** `CreateSessionForInteraction`, `EnsureClientSession`, `CreateAuthorizationCode`, `RecordIssuedToken`, `CreateRefreshFamily`, `rotateRefreshToken`, `RecordInteractionPassword`, `CreateAuthorizationInteraction` (browser key, plus the user's when bound), `RevokeSession` (one session of one user: sign-out and the session list). **Org:** `RevokeUserClientAccess`, `RevokeRefreshFamily`. **Global:** `RevokeOtherSessions`, `DeleteSession`, `CleanupExpiredSessions`, `RevokeToken`, `RevokeUserTokens`, `DeleteExpiredAuthorizationCodes`, `DeleteExpiredIssuedTokens`, `SetSessionLimits`; `ExtendAuthorizationInteraction`, `CancelAuthorizationInteraction` (unbound browser rows or interaction/session predicates). Rechecks protect session and code issuance against account/access revocation. |
| `store.go` MFA/device methods, `stepup.go`, `enrollment_policy.go`, `mfa_reset_approval.go`, `authentication.go`, `group_enrollment.go`, `attestation_settings.go` | **Org:** `MatchDevicePairingPIN`, `SetNativeDeviceCanSignOn`, `SetMFAMethod`, `CreateWebAuthnCredential`, `DeleteWebAuthnCredential`, `ReplaceRecoveryCodes`, `changeEnrollmentDevice`, `CreateStepUpToken`, `CreateStepUpChallenge`, `CompleteStepUpChallenge`, `CancelStepUp`. **Global:** `CreateDevicePairingToken`, `RegisterNativeDeviceWithPairingToken`, `UpdateNativeDevicePushToken`, `ExpireDevicePairingTokens`, `DeleteExpiredDevicePairingTokens`, `ConsumeDevicePairingToken`, `SetNativeDeviceAttestation`, `ClearNativeDevicePushToken`, `TouchNativeDeviceLastSeen`, `CreateMFAChallenge`, `CreateLoginPushChallenge`, `TransitionMFAChallengeStatus`, `DeleteExpiredMFAChallenges`, `CreateMFAToken`, `ReserveMFAAttempt`, `ConsumeMFAToken`, `DeleteExpiredMFATokens`, `ConsumeTOTPCounter`, `ConsumeRecoveryCode`, `CreateWebAuthnChallenge`, `ConsumeWebAuthnChallenge`, `RecordWebAuthnUse`, `DeleteExpiredWebAuthnChallenges`, `ConsumeDeviceSignOnJTI`, `FailStepUpChallenge`, `ConsumeStepUpToken`, `DeleteExpiredStepUpTokens`, `SetEnrollmentPolicy`, settings, reset/approval and `RevokeUserAccess`. Includes row guards still using the default pool and paths with global policies or more than one potential principal. |
| `groups.go`, `suite_groups.go`, `suite_group_revisions.go`, `app_access.go`, `access_requests.go`, `app_roles.go`, `app_registry.go`, `app_authentication.go`, `delegations.go`, `expiry.go` | **Org:** `CreateGroup`. **Global:** group edit/delete/membership, `SetSuiteGroup` (install-wide slug allocation for SQLite snapshots), `stampSuiteGroups`, assignment and access-request writes, app policy, app role/revision and claims changes, linking/unlinking, authentication policy, delegations and expiry. Their follow-ups can revoke access across the entire install or change the global app's role binding; these cannot use an org lock based on their method receiver alone. |
| `mailbox_address.go`, `suite_settings.go`, `reserved_names.go`, `reserved_staff.go`, `home_region.go` | **Global:** mailbox, email domains and theme, shared name admission audits/exceptions/rules, and client region origins. Cross-field uniqueness, common policy revision and cross-org staff authority. |
| `keyring.go`, `keyring_transfer.go`, `launcher_prefs.go` | **Org:** `keyringTx` (create, add/revoke wrappers, rotation, app key). **Global/default pool:** transfer request/approval/claim/cancel/sweep and launcher preference set/delete; transfer updates check both participants, request limits and one-use transitions. |
| `forward_auth.go`, `workstation.go`, `store.go` app/launcher methods, `launcher.go` | **Global:** proxy app setup/edit/rotation and forward issuance, redemption, session end and sweep; workstation app settings and device issuance, approval, poll, redemption, replay and sweep; OAuth client and launcher app/icon create, edit, delete and orphan cleanup. App policies and revocations span orgs, and device grants can start before their user is bound. |
| `ad.go`, `hr.go`, `scim.go`, `scim_inbound*.go`, `provisioning.go`, `reconcile.go`, `sync_delivery.go`, `store.go` paired-system/sync methods | **Global:** connector configure/create/delete and credentials, import/claim/finish and retry/expiry, SCIM links/fences, `ClaimDueSyncEvents`, `UpdateSyncEventStatus`, `ReleaseSyncEventLease`, `DeleteDeliveredSyncEvents`, delivery start/finish/resume, full reconcile/resync/repair. Keeps connector leases, outbox supersession and cross-org desired state consistent. |
| `platform_events.go`, `logout_deliveries.go`, `alerts.go`, `login_spray.go`, `erasure.go` | **Org:** `RetryLogoutDeliveryNow`. **Worker:** alert evaluation (quiet-login resolution, the queue batch, spray, outages) and alert-delivery claim/finish (`alertScope`); logout claim/finish (`logoutScope`). **Global:** platform secret and events claim/finish/retention, logout retention, alert settings/acknowledgment/retention, org erasure/finalization/notice writes, and the erasures of a holder or by the person. An erased list's revisions span orgs: `tombstoneTx` takes the advisory lock `erased_subjects` inside whichever write it runs in. |
| `recovery.go` | **Worker:** `DueRecoveryMessages`, `RecoveryMessageSent`. **Global:** proof/contact/reset writes, send-budget reservations, expiry cleanup. |
| `shared_state.go`, `rate_limit_exempt.go`, `store.go` settings/audit methods | **Global/default pool:** `takeLease`, renew/release, `SetRelayKey`, `RecordSetting`, `SwapSetting`, setting edits, rate-limit exemptions and audit retention. Lease ownership, compare-and-swap and audit delete predicates still apply. |
| `migrations.go`, `postgres.go`, `pgcopy.go`, `store.go` startup/schema methods, `restore*.go`, `sealed.go`, `installer_*.go`, `recovery_evidence.go`, `org_export.go` | **Global:** schema and startup reconciliation, import/cutover, restore state, connector release, sealing and installer receipts/resources, recovery evidence and directory export audits. `exportToSQLite` copies into a private SQLite destination under its own single writer. The snapshot source and `PostgresRowCounts` are read-only. |
| `Store.free` callers | **Atomic:** rate bucket spend/cleanup, login-failure reserve/increment/release/reset/cleanup, session activity touch, standalone audit/staff read/platform audit, platform token's last-used stamp and `ConsumeAuthorizationCode`. Single-row spends and upserts have their own predicates; sweeps delete rows using the statement predicate. No grant-producing read/check/write is moved here. |

Other explicit read transactions are `ListAppAccessUsers`, `ListAppAccessGroups`, `listAppRecords`, `ListAppRoles`, `UserAppClaims`, `PreviewEnrollmentPolicy`, `ExplainAccess`, `ListGroups`, `ListGroupUsers`, `InstallerSetupAdministrator`, `KeyringAppKeyForToken`, `ListProvisioningState`, `nameReadTx`, `GetUpstreamGroup`, `ListUpstreamGroups`, `SuiteGroupChanges` (after stamping), `GetSuiteGroup` and `SuiteGroupsFor`. The choice of snapshot pool versus writer fence is unchanged.

## Bounded storage reporting and repair

`ReportStorage` uses one read and at most one conditional metering upsert across the
whole batch. On a flip, take the existing revision allocator first, then assign one
revision per changed org in request order and insert the corresponding audits in one
statement. Roll back the batch if any write fails. Dropping the shared barrier without
changing the global quota, entitlement, lifecycle and registry writers would let the
batch grant from stale policy. The SQLite path is unchanged.

The PostgreSQL periodic expiry and provisioning repair passes discover candidates on the
read pool, then recheck and apply at most 32 request or resource IDs per exclusive writer
transaction. An empty discovery takes no writer lock; a failed chunk stays repairable on
the next pass. The credential predicates enforce expiry independently of housekeeping.
Explicit policy writes still revoke and reconcile under their existing writer lock.
A slice bounds the resource count, not the cost of a single heavily connected user or
large group.

Both passes run on every replica each minute, so their discovery reads add up at 1,000
organisations (22 December 2026). The batch read takes each org's `org_apps` and
`org_storage` rows once (`storageBatchReadSQL`), not once per figure.
Expiry discovery (`accessRepairSQL`) evaluates effective access once for all five
branches and reads live, unexpired tokens from the partial index
`idx_issued_tokens_live_pairs` (schema version 58, built concurrently). An expired token
grants nothing (token checks and refresh need `expires_at` after now), and the write still
revokes every token of each user it finds. The one difference: a user whose only leftover
for a lost app is an expired, unrevoked token, such as an expired refresh family, is no
longer found; the expired-token sweep deletes it. Provisioning discovery takes gains and
losses in one join (`provisioningDriftSQL`). Nothing else changes in what is found or when
it is repaired.
See [operator metrics](../../RUNNING.md#postgresql-connection-budget) for
pool, admission and writer-lock counters.

## Local proof and limits

`TestPostgresStorageBatchMatchesOneOrgPath` checks the batch read against the one-org
path, and `TestPostgresRepairDiscoveryMatchesReference` checks discovery against the
queries it replaced. `TestPostgresRepairDiscoveryEdges` covers that difference, a token
that expires exactly now, and direct and group grants that end at different times. `KY_BACKGROUND_COST=1` runs `TestPostgresBackgroundPassCost`, which
prints each query's shared buffers and median time at 1,000 organisations beside the one
it replaced.
`TestPostgresStorageBatchStatementBound` covers 100 and 500 real reports, including
batch-wide over-pool transitions; `TestPostgresStorageBatchOrderVisibilityAndRollback`
covers hidden orgs, replays, audit failure and cursor order. The expiry tests pin quiet
sweeps and retry after a failed chunk. The PostgreSQL race leg runs the tests above. `BenchmarkPostgresConcurrentStorageWrites` uses eight concurrent writers to eight separate orgs on one pool, one small real grant transaction per operation. Run both on loopback and with a synthetic 3 ms write delay (inside the transaction). Compare against the same workload and code with the old exclusive key restored. It measures the database path, not HTTP, peak cell capacity, PgBouncer, or synchronous replica latency. Do not extrapolate a new user ceiling from it.

## Sign-in write scope (1 December 2026)

Run 6a on the fsn1 cell failed password sign-in at 2/s: two global writes per sign-in
(`CreateAuthorizationInteraction`, and `RecordInteractionPassword`, an autocommit write
that took the exclusive key on every sign-in with an interaction) queued behind every
shared holder, and the org-scoped issuance writes ran one at a time per org.
`TestPostgresSignInWriteInventory` prints the scope and time of each sign-in write;
`TestPostgresSignInCapacity` (`KY_SIGNIN_CAPACITY=1`) offers rising rates to three store
handles with the cell's 3/3/1 pool split, a 3 ms in-transaction delay on each sign-in row
write and, in its busy mode, an org writer holding its org lock 20 ms every 200 ms. It
measures the database path only, not Argon2, HTTP or PgBouncer.

## Sign-in reads off the writer pool (3 December 2026)

Run 14 broke at 25 sign-ins/s on the writer pool: about 11 waits per sign-in, with pods
at 0.6 core and the database at 51%. An honest sign-in (PoW, OPAQUE start and finish,
`/me`, sign-out) took a writer connection 20 times, and only two of those were writes.
The rest were plain reads outside a transaction: the session lookup, principal and
enrollment status on every authenticated request, the username lookup, the lockout check,
factor and passkey lists, legacy recovery codes and delegations. A plain read takes no
writer lock but holds a writer connection, so it queued behind every write transaction.
Those reads now use `Store.rdb`, which reads the same primary (`target_session_attrs`
primary) with one statement and one snapshot, as they did before. Nothing that decides
a grant moved: each write still rechecks in its own transaction. Sign-out
(`RevokeSession`) took the exclusive org key, so every sign-out waited for every
sign-in in flight in the org and stopped new ones (`other/shared_and_org` in Run 14);
it now takes the principal scope.

`TestPostgresSignInUsesTheWriterPoolOnlyToWrite` drives the flow across two replicas and
fails above two writer connections per sign-in. `kyidentity_db_writer_uses_total` on the
loopback metrics counts writer-pool uses, so a cell can read uses per sign-in.
`TestPostgresSignInLoad` (`KY_SIGNIN_LOAD=1`, `KY_SIGNIN_ATOMIC`, `KY_SIGNIN_RATES`)
offers the HTTP flow to three replicas with the cell's 9-connection budget and prints
pool waits per sign-in. It runs everything in one process against a local database, so
it compares code and splits; it does not predict a cell's ceiling.

## Background writers off the global lock (4 December 2026)

Run 15 held sign-in near 20/s: the alert pass took the exclusive writer key four times
every 3 s on each replica (quiet-login resolution, the queue batch, spray and outages, each
whether or not it had work), about 4.3 times a second on three replicas, and each one
drained every sign-in in flight and stopped new ones.

Alert and logout-delivery writes now take a **worker scope** (`workerScope`): the writer
key in shared mode and one exclusive key per worker (`worker:alerts`,
`worker:logout-delivery`, in the principal key space, caller `alerts` or
`logout_delivery`). Global writers still exclude them, and a worker's passes on every
replica still run one at a time; sign-in, org and principal writers run beside them.

- Alert tables are written only by the alert worker and by global writers (settings,
  acknowledgment, erasure, retention, restore), so the worker key serializes every
  non-global writer of `alerts`, `alert_queue` and `alert_deliveries`. Two replicas never
  classify one queued event twice (`TestAlertPassesAcrossReplicas`). What the rules read
  (`audit_events`, names, connector state) was never fenced: failed sign-in audits are
  atomic-pool inserts.
- A logout claim's own predicates keep a row single-leased; the worker key also keeps two
  replicas from leasing two rows of one client (`TestLogoutClaimsAcrossReplicas`).
  Revocations still queue rows and administrators still retry them under their own locks.
- A pass with nothing to do takes no writer connection: each step probes on `Store.rdb`
  first (`pollHasWork`), as the claim paths already did. The batch drains its queue rows in
  one statement; retention cascades a trimmed event's queue row, so the per-batch
  `NOT IN (SELECT id FROM audit_events)` sweep is gone.

Recovery delivery uses `worker:recovery-delivery` (`recovery_delivery`) for atomic
outbox claims and acknowledgments. Recovery issuance and notice budget reservations keep
the global key because their counters span orgs. Separate email and SMS loops each lease
one message immediately before sending it. `TestPostgresRecoveryDeliverySkipsGlobalLock`
checks busy/idle claims and the retained budget lock; `TestRecoveryClaimsAcrossReplicas`
checks single leasing, and `TestRecoverySMSDoesNotWaitForMail` holds mail blocked while
SMS is delivered.

`TestPostgresBackgroundWritersSkipTheGlobalLock` fails on any global acquisition from a
busy pass and on any writer lock from an idle one. `TestPostgresSignInLoad` now runs both
workers on each replica and prints writer-lock acquisitions per second by caller and scope.

## Sign-in reads batched (6 December 2026)

Run 16 Part A: with #380 the global lock was gone, but OPAQUE sign-in was clean only to
25/s at budget 9 (write 3, read 2, atomic 4 per pod). About ten read-pool acquisitions per
sign-in queued on the two read connections, and the pod about 3 ms from the leader took all
the rejects. On Postgres, origin/master took ten; this change takes three
(`TestSignInReadPoolAcquisitions`, SQLite and Postgres):

| Step | Before | After |
|---|---|---|
| login/start | `GetUserByUsername`, `IsAccountLocked`, `OpaqueRecord` | `LoginSubject`: one statement, same predicates |
| login/finish | `GetUserByUsername`, `ListUserMFAMethods`, `ListUserWebAuthnCredentials`, `SessionEnrollmentStatus(user, "")` | `SignInSubject`: one statement (enrolled types, passkey present, `enrollment_requirements` row) |
| password alone | `PasswordUnderAttack` | unchanged: it must follow the release of this sign-in's own account-wide reservation |
| session create | `beginSignInWrite`'s org lookup (Postgres only), then `SessionEnrollmentStatus(user, session)` after commit | `Session.Org` from the loaded user (`users.org_id` never changes; the insert also requires it), and the status read inside the creating transaction |

Every check is still made, on the same rows, so behaviour is unchanged
(`TestSignInReadsMatchTheSingleReads`). A session whose `Org` is not the user's org is
refused, so a wrong lock key cannot start one (`TestSessionStartsOnlyInTheOrgItLocked`).
The in-transaction status adds one statement under the user's own key, not a new
connection. The legacy-upgrade path reads the same facts by ID (`PrimaryFactsFor`).

## Round trips per sign-in (6 December 2026)

Run 17 Part A: after #402, 30/s passed at budget 9, but 40/s gave 234 `database_busy`, all on
the pod about 3 ms from the leader. On a Postgres with 3 ms injected (`tc netem`), one warm
browser sign-in (proof, login/start, login/finish, `/me`, sign-out) was 48 statements, each
a round trip that holds the request's admission slot and one pool connection
(`TestPostgresSignInTrace`, `KY_SIGNIN_TRACE=1`):

| Request | Before: statements (read/write/atomic), slot held | After |
|---|---|---|
| proof | 0/0/1, 4 ms | unchanged |
| login/start | 1/0/6, 28 ms | unchanged |
| login/finish | 2/6/6, 58 ms | 2/6/5, 55 ms (both reservations released in one script) |
| `/me` | 9/0/0, 32 ms | 3/0/0, 15 ms |
| sign-out | 3/14/0, 62 ms | 1/8/0, 36 ms |
| total | 15/20/13, 184 ms | 7/14/12, 138 ms |

- `RequireAuth` read the session, then its user, then its enrollment status; `Me` read the
  status again and then the factors, delegations, legacy codes, reset notice and two-step
  prompt one by one. `SessionSubject` is the first three in one statement, same predicates
  (`sessionOrgSQL`, the idle, absolute and expiry limits); the status rides on the request
  context to `Me`. `AccountFacts` is the factors, legacy codes and the
  account's `hosted_guided` flag in one statement; `RecoveryNotice` runs only for a guided
  account, the only kind it can find (`TestSessionSubjectMatchesTheSingleReads`,
  `TestAccountFactsMatchTheSingleReads`). A failed `AccountFacts` read now fails `/me`
  (500); the factor list read used to be ignored and the prompt read only logged.
- Sign-out held its writer connection and lock for 14 statements. On Postgres,
  `RevokeSession` now sends the seven grant statements (seven tables, no foreign keys or
  triggers between them, under the same lock) as one script, and the driver sends any
  script with bound arguments as one pipeline, so it is one round trip. The first error
  stops the rest; outside a transaction the pipeline is one implicit transaction, so a
  failed script commits nothing (`TestPostgresBoundScriptIsOnePipeline`). SQLite binds
  every statement of a script from the first argument, so `execScript` pipelines only on
  Postgres; on SQLite, and on every other revocation path, the statements still run one
  by one. Releasing a sign-in's two lockout reservations works the same way.
- No read takes a connection while the request holds another: the trace shows each
  statement waiting only for its own pool.

Under load (`TestPostgresSignInLoad`, three replicas at budget 9 = write 3, read 2,
atomic 4, all three 3 ms from the database, so every replica is the far pod):

| Rate (all replicas) | Before: busy, read waits per sign-in | After |
|---|---|---|
| 90/s | 0, 6.7 | 0, 0.8 |
| 120/s | 177, 12.5 | 0, 1.1–1.3 |
| 150/s | 544, 10.8 | 0, 2.7 |
| 180/s | not run | 95 (1.1%), 3.8; the writer pool now waits most (47 s) |

Per sign-in, the admission slot is held 168 ms before and 127 ms after; the read
connection 52 ms before and 27 ms after; the writer 78 ms and 53 ms; the atomic pool about
52 ms both. The slot is held about as long as the connections combined: it is never idle
while its request waits for nothing. Releasing it while a request waits for a read
connection would admit more requests into the same read queue, not add read capacity,
and would drop the 1 s bound that turns overload into a quick `database_busy`. So the
slot stays, and the round trips go.

**Pools.** With these holds, a read pool of 3 (`KYIDENTITY_DB_ATOMIC_OPEN_CONNS=3`: write
3, read 3, atomic 3) is worse: at 180/s it gave 1,183 `database_busy` against 95, because the
atomic pool (about 50 ms per sign-in) then binds first, and its challenge queue has one
slot fewer. Keep budget 9 at 3/2/4: 27 connections across three pods, plus three readiness
probes, within PgBouncer's `pool_size=32`. The next software limit is the writer pool:
two transactions per sign-in, each paying a round trip for `BEGIN` before its lock.

## Atomic pool per sign-in (6 December 2026)

Run 18: after #404, 40/s passed at budget 9 and 50/s failed with 232 `database_busy`, now on
every pod. The leader stayed at or below 61% CPU and PgBouncer had nobody waiting; the
atomic pool (4 connections per pod) waited longest: 205 s at 50/s against 103 s for reads.
Each atomic statement is its own autocommit statement and its own connection. A warm
sign-in sent 12 (`TestPostgresSignInTrace`), a wrong password 11:

| Request | Before | After |
|---|---|---|
| proof | its rate limit | unchanged |
| login/start | salt, account limit, address limit, reservation, account-wide count, handle | salt; limits + reservation + count; handle |
| login/finish (success) | limit, handle, release, clear, audit | limit + handle; release (clear and audit commit with the session) |
| login/finish (wrong password) | limit, handle, failure record, audit | limit + handle; failure record; audit |
| total | 12 (11) | 6 (7) |

- **One statement, same order.** On Postgres a chain is one statement of data-modifying
  CTEs: each `rate_limits` upsert (`Rates.ctes`, `AllowRate`'s GCRA) and then the write
  run only if the step before returned a row (`WHERE EXISTS(SELECT 1 FROM prev)`), which
  is what the separate calls did when they stopped at the first refusal. The steps touch
  different rows, so no row is changed twice in one statement. The reservation and the
  account-wide count lock the address row, then `*`, as the release does. SQLite runs the
  steps as separate statements, as before: it has one writer and no atomic pool.
- **Where the shared buckets are spent.** The middleware still checks each in-memory
  bucket first (`chainRates`), so a flood is refused without a query. login/start checks
  both before its account read and spends both shared ones after it, with the reservation.
  login/finish's `RateLimitWithWrite` leaves its shared bucket to `TakeOpaqueLogin`, or
  spends it after a request that never got there (a malformed body), so the shared count
  is the same. Without a shared limiter, at the table's cap (`ErrNoBucket` and overflow),
  or from an office address, every bucket is spent where it was.
- **Refusal paths.** An admitted request spends exactly what it did. A refused one may
  spend the in-memory buckets differently: both are checked before either shared bucket,
  where before the shared account bucket came between them. In multi-tenant mode the IPv6
  /48 pre-auth bucket is now spent before login/finish's shared bucket, not after.
- **Success bookkeeping.** `ClearFailedLogins` and the `auth.login_success` audit row
  are written in the session's transaction (`Session.SignIn`), pipelined with the
  enrollment update, so the writer holds no extra round trip. They commit with the
  session or not at all; a sign-in whose audit row fails now fails instead of being
  logged. The release before the attack check stays: `PasswordUnderAttack` must not see
  this attempt's own reservation.
- **Not merged.** The proof's salt is spent in `requirePoW` before the handler knows the
  account, the handle is written after the OPAQUE answer is computed (a locked account
  must get the fake record's answer, never the real one), and a wrong password's
  failure record and audit row stay separate so a failed record never loses the audit.
  `RecordLoginSpray` (UPDATE then INSERT) has no production caller since OPAQUE: wrong
  passwords go to `opaque_login_failures`.

`TestPostgresSignInAtomicBudget` counts atomic statements and connections per request
(`pgdialect.Acquired` in the trace) and fails above 6 for a sign-in and 7 for a wrong
password. `kyidentity_db_pool_acquisitions_total{pool}` counts each pool's acquisitions
(each transaction and each statement outside one), so a cell run can divide by sign-ins.
