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
| Sign-in in one org runs side by side (principal scope) | Session create, code issue, access-token issue, client sid, refresh family and rotation, interaction password record and authorization-interaction create re-read the user, org, session, code and app-access rows they depend on in the same transaction. Every writer that changes those rows (revocation, password change, disable, group and app policy, lifecycle) is an org or global writer and excludes the principal writer; the per-account interaction cap is serialized by the user key and the per-browser cap by the browser key. The install-wide 10,000 interaction ceiling is a memory bound: concurrent creates can pass it by at most the writer connections, and the next create reclaims the excess. | `TestPostgresSignInsInOneOrgDoNotSerialise`, `TestPostgresSignInWriteInventory`, `TestAuthorizationInteraction*`, `TestProof*`. |
| Billing revisions, termination and portal grants | Lifecycle retains exclusive serialization of checks, tombstones, token burn, grant revocation, outbox and audit. Member writes still verify the live holder and its session in their mutation transaction; the shared barrier coordinates with platform policy and termination, and the same org lock coordinates with logout and password change. An org-blocks grant keeps its live check and audit in one org transaction. A replay receipt shares one key across **all** org paths; only one callback can run for the same token/key. | `TestPostgresMemberIdempotencySpansOrgs`, `TestPostgresTerminationFencesStorageGrants`, `TestPlatformMemberWritesNeedTheHolder`, `TestSuspendedTerminationGrantOnlyDeletesOnce`, `TestOrgBlocksGrant`. |
| Suite org, group and erasure feed cursors | All writers of each install-wide cursor are serialized through commit. Storage uses its own allocator lock only on a flip and excludes all ordinary org revision writers with the shared/exclusive barrier. Group changes clear the affected org's marks; global stamping still sees a stable set. Global slug allocation keeps SQLite snapshots exportable. Erasure revision allocation stays global. A bare PostgreSQL sequence is not enough: values can commit out of order. | `TestPostgresStorageBatchesOrderLocksAndRevisions`, `TestSuiteGroupChangesOrderingUnderConcurrentWrites`, `TestPostgresSuiteSlugsAreUniqueAcrossOrgsAndBackup`, erasure tests. |

Org selection is not authorization: authenticated org-bound calls use `OrgStore`; pre-org operations derive the lock key from a persisted user or opaque credential's immutable owner, falling back to the old global lock if absent. Member and storage inputs name their target orgs, but the existing holder, visibility and entitlement predicates inside the transaction decide what can be read or written. Per-org reconciliation now filters users, groups, desired state and failed outbox work by the same org. Control-plane reconciliation still runs globally. No caller treats lock acquisition as proof of identity, tenancy or permission. Row locks and uniqueness suffice for single-row spends and constraint conflicts; multi-row predicates such as seat counts, the last administrator and aggregate storage headroom require the advisory protocol even under `READ COMMITTED`.

## Write-path inventory

The table records the lock at the outer transaction or statement boundary. Helpers that accept a `*sql.Tx` inherit their caller's scope; this includes cascades, triggers, audit inserts, `queuePlatformEventTx`, `endOrgAccessTx`, `reconcileOrgProvisioningTx`, `revokeUserAccessTx`, and all migrations' DDL/DML. The only classified write pool bypass is in the last row. Plain read transactions are listed separately because some intentionally use the write pool to get an existing writer fence.

| Store files / paths | Scope and protected state |
|---|---|
| `storage_pool.go`: `ReportStorage`, `SetOrgLimits` | **Org set:** batch metering/grants. **Global:** `SetOrgLimits`, used-seat and pool acknowledgment, plus the shared feed revision. |
| `platform_orgs.go`, `platform_members.go`, `hosted_passkey.go`, `org_apps.go`, `termination_grants.go`, `org_blocks_grant.go`, `staff_orgs.go` | **Org:** `PlatformMemberWrite` for a plain `AddMember`, `ResendInvite`, `SetMemberEnabled` and `RemoveMember`; `IssueOrgBlocksGrant`. **Global:** `PlatformWrite` for create (including hosted passkey), patch, suspend, resume, schedule, expiry, hosted resume, delete, terminate and mailbox mutations; `ResumeOrgForStaff`, `ResendHolderActivation` (lookup by address, then recheck), `ActivateHostedPasskey`, `IssueTerminationGrant` (staff notifications), `EnsureStaffOrg`, `PinStaffPasskey`, and `DeleteExpiredPlatformRequests`. This protects cross-org billing uniqueness, the `<token,key>` replay table, settings, global revision allocation and credit/revocation ordering. |
| `store.go` account methods, `disable_user.go`, `onboarding.go` | **Customer org:** `createUserWithSyncEvents`, `EditUser`, `DeleteUserWithSyncEvents`, and their same-org outbox reconciliation. **Org:** `IssueAccountToken*`, `RedeemAccountToken`, `ChangePassword`; **global:** default/staff account mutations, `DisableUserByName` and connector callbacks, and `DeleteExpiredAccountTokens` (find/notify all expired holder invites and remove abandoned users). |
| `sessions.go`, `store.go` session/OAuth methods, `client_sessions.go`, `refresh_tokens.go`, `authorization_interactions.go`, `session_limits.go` | **Principal:** `CreateSessionForInteraction`, `EnsureClientSession`, `CreateAuthorizationCode`, `RecordIssuedToken`, `CreateRefreshFamily`, `rotateRefreshToken`, `RecordInteractionPassword`, `CreateAuthorizationInteraction` (browser key, plus the user's when bound). `ExtendAuthorizationInteraction` takes both the user and browser keys; `RevokeSession` takes the user key. **Atomic:** `CancelAuthorizationInteraction`. **Org:** `RevokeUserClientAccess`, `RevokeRefreshFamily`. **Global:** `RevokeOtherSessions`, `DeleteSession`, `CleanupExpiredSessions`, `RevokeToken`, `RevokeUserTokens`, `DeleteExpiredAuthorizationCodes`, `DeleteExpiredIssuedTokens`, `SetSessionLimits`. Rechecks protect session and code issuance against account/access revocation. |
| `store.go` MFA/device methods, `stepup.go`, `enrollment_policy.go`, `mfa_reset_approval.go`, `authentication.go`, `group_enrollment.go`, `attestation_settings.go` | **Org:** `MatchDevicePairingPIN`, `SetNativeDeviceCanSignOn`, `SetMFAMethod`, `CreateWebAuthnCredential`, `DeleteWebAuthnCredential`, `ReplaceRecoveryCodes`, `changeEnrollmentDevice`, `CreateStepUpToken`, `CreateStepUpChallenge`, `CompleteStepUpChallenge`, `CancelStepUp`. **Global:** `CreateDevicePairingToken`, `RegisterNativeDeviceWithPairingToken`, `UpdateNativeDevicePushToken`, `ExpireDevicePairingTokens`, `DeleteExpiredDevicePairingTokens`, `ConsumeDevicePairingToken`, `SetNativeDeviceAttestation`, `ClearNativeDevicePushToken`, `TouchNativeDeviceLastSeen`, `CreateMFAChallenge`, `CreateLoginPushChallenge`, `TransitionMFAChallengeStatus`, `DeleteExpiredMFAChallenges`, `CreateMFAToken`, `ReserveMFAAttempt`, `ConsumeMFAToken`, `DeleteExpiredMFATokens`, `ConsumeTOTPCounter`, `ConsumeRecoveryCode`, `CreateWebAuthnChallenge`, `ConsumeWebAuthnChallenge`, `RecordWebAuthnUse`, `DeleteExpiredWebAuthnChallenges`, `ConsumeDeviceSignOnJTI`, `FailStepUpChallenge`, `ConsumeStepUpToken`, `DeleteExpiredStepUpTokens`, `SetEnrollmentPolicy`, settings, reset/approval and `RevokeUserAccess`. Includes row guards still using the default pool and paths with global policies or more than one potential principal. |
| `groups.go`, `suite_groups.go`, `suite_group_revisions.go`, `app_access.go`, `access_requests.go`, `app_roles.go`, `app_registry.go`, `app_authentication.go`, `delegations.go`, `expiry.go` | **Org:** `CreateGroup`. **Global:** group edit/delete/membership, `SetSuiteGroup` (install-wide slug allocation for SQLite snapshots), `stampSuiteGroups`, assignment and access-request writes, app policy, app role/revision and claims changes, linking/unlinking, authentication policy, delegations and expiry. Their follow-ups can revoke access across the entire install or change the global app's role binding; these cannot use an org lock based on their method receiver alone. |
| `mailbox_address.go`, `suite_settings.go`, `reserved_names.go`, `reserved_staff.go`, `home_region.go` | **Global:** mailbox, email domains and theme, shared name admission audits/exceptions/rules, and client region origins. Cross-field uniqueness, common policy revision and cross-org staff authority. |
| `keyring.go`, `keyring_transfer.go`, `launcher_prefs.go` | **Org:** `keyringTx` (create, add/revoke wrappers, rotation, app key). **Global/default pool:** transfer request/approval/claim/cancel/sweep and launcher preference set/delete; transfer updates check both participants, request limits and one-use transitions. |
| `forward_auth.go`, `workstation.go`, `store.go` app/launcher methods, `launcher.go` | **Global:** proxy app setup/edit/rotation and forward issuance, redemption, session end and sweep; workstation app settings and device issuance, approval, poll, redemption, replay and sweep; OAuth client and launcher app/icon create, edit, delete and orphan cleanup. App policies and revocations span orgs, and device grants can start before their user is bound. |
| `ad.go`, `hr.go`, `scim.go`, `scim_inbound*.go`, `provisioning.go`, `reconcile.go`, `sync_delivery.go`, `store.go` paired-system/sync methods | **Global:** connector configure/create/delete and credentials, import/claim/finish and retry/expiry, SCIM links/fences, `ClaimDueSyncEvents`, `UpdateSyncEventStatus`, `ReleaseSyncEventLease`, `DeleteDeliveredSyncEvents`, delivery start/finish/resume, full reconcile/resync/repair. Keeps connector leases, outbox supersession and cross-org desired state consistent. |
| `platform_events.go`, `logout_deliveries.go`, `alerts.go`, `erasure.go` | **Org:** `RetryLogoutDeliveryNow`. **Global:** platform secret and events claim/finish/retention, logout claim/retention (finish is a claim-token-guarded atomic update), alert settings/evaluation/acknowledgment/deliveries/retention, org erasure/finalization/notice writes, and install-wide tombstone revisions. |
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
large group. See [operator metrics](../../RUNNING.md#postgresql-connection-budget) for
pool, admission and writer-lock counters.

## Local proof and limits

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

## Password path and pool allocation (2 December 2026)

- Proof-of-work spends already used the lock-free pool: the salt primary key is
  the single-use guarantee. MFA token attempts and MFA and WebAuthn spends use the
  row lock and recheck of the conditional update. They do not have to exclude org writes.
- A spray upsert uses the keyed-name primary key and keeps the newest observation.
  The cap on distinct rows is soft on PostgreSQL by at most the inserts already in flight.
  Alert evaluation is separate: queue processing and opening or resolving one live
  alert with a rule-wide mail cooldown keep the writer lock (`alert_evaluation`).
- Login MFA token issuance must serialize with password changes and account disable.
  The pending push check must serialize with other pushes for that user. Single-session
  revocation invalidates that session and its grants and inserts the audit row and
  any back-channel deliveries in the same transaction. These three writes take the
  principal lock and share the org and install barriers. Org-wide revocations still
  take their original locks.

`TestPostgresConcurrentPasswordSignInsAvoidGlobalLock` drives concurrent password
success, refusal, login MFA issuance and logout across three instances; it checks
lock metrics as well as the responses. `TestPostgresPasswordSignInCapacity`
(`KY_PASSWORD_CAPACITY=1`) measures challenge fetch, client proof and password login
on the production router with three server instances in one Go process. Each has
its own pools and rate limiter but they share the process's Argon2 slots. A test-only
`KY_PASSWORD_CAPACITY_WRITE_MS` adds a per-row delay to selected writes; it is not
PgBouncer or a synchronous standby. `KY_PASSWORD_CAPACITY_SPLIT=3/2/2` compares
pool allocations, and `KY_PASSWORD_CAPACITY_CONFIRM=10` samples at least 3,000 sign-ins
at one rate. These measurements do not establish the cell's ceiling.

### Cell retest follow-up

- Keyring handoff renewal retains the two interaction cap locks and checks the
  user, browser, session and live deadline in the update. Cancellation deletes
  only its browser's pending row. Consuming or binding it still requires the
  row to exist in the transaction; deletion cannot create a grant.
- PostgreSQL's idle logout, connector sync, reconciliation, HR, platform event
  and alert delivery polls probe for work on the read pool. A miss skips a writer
  checkout; a hit does not grant a lease. A real claim rechecks the predicates and
  still takes the global lock, including the one-active-logout-per-client check. Expired final logout leases
  count as work even when there is nothing to claim: the failure must commit.
  Logout completion checks its claim token in one row update; it can only remove
  a lease, not grant another. Alert evaluation and session cleanup retain their
  locks. Fixed caller labels distinguish these transactions in the next sample.
- The `KY_PASSWORD_CAPACITY_RTT=1` benchmark adds 750 µs each way to socket
  transfers, exercises challenge fetch, password verification, session profile and
  logout, and runs periodic worker polls. With this toggle the optional write
  delay models extra session transaction hold time, not real synchronous replication.
