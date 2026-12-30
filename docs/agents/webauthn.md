## WebAuthn

`internal/webauthn` is pure verification over `github.com/go-webauthn/webauthn`: no database,
no HTTP. Challenges stay in the store; keys stay base64url SPKI DER, converted to COSE per
assertion and from COSE at enrolment, so rows from before the library need no migration.
ES256 and ML-DSA-65, ML-DSA-65 preferred (`credParams` in `internal/webauthn/webauthn.go` lists COSE -49 before -7; `spkiToCOSE` and `coseToSPKI` handle both key types), attestation `none`, user verification preferred. The library flags a counter
that fails to advance; the package refuses it unless the credential is backup-eligible.
`TestVerifyAssertionAcceptsLegacyStoredCredential` pins the stored-row format.

**Current behaviour:** KyIdentity records whether a passkey is backup-eligible but never rejects one for it. No provider rule is enforced anywhere today. The older rule that KyAuth kept the KyIdentity login passkey in its device-local vault ended when KyAuth removed its passkey provider (KyAuth-android `df9cdf2`; its `docs/agents/product-contract.md` "KyAuth offers no passkey").

**Launch policy.** The hosted launch policy, decided by the owner on 15 Dec 2026, is specified in [the fast mobile re-sign-in spec §9.2](../superpowers/specs/2026-12-11-fast-mobile-signin-design.md#92-passkey-providers-and-the-launch-passkey-policy-owner-q4-15-dec-2026):
- Krotri Auth's device-bound passkey is recommended, never required.
- Synced passkeys stay accepted.
- AAGUID and provider labels are advisory copy only (no label is shown yet).
- A label-free recovery-readiness guard refuses deletions that would leave an account unable to recover, and never blocks sign-in.

The guard is `internal/store/recovery_readiness.go` (schema version 82), hosted customers only. `recoveryStateTx`
answers `ready`, or what is missing: `codes`, `passkeys`, `passkey_limit`, `policy`. `/me` carries it as
`recoveryReadiness`; the key is absent for staff and self-hosted. No sign-in path reads it. Codes count only once
their holder typed one (`POST /api/user/recovery-codes/confirm`, which leaves the code unused); a new set, or codes
an earlier release wrote, count as unconfirmed. A step-up grant names the passkey that proved it
(`step_up_tokens.proved_by`). `DeleteWebAuthnCredential` spends that grant and deletes in one transaction under
the account's write lock, and `checkPasskeyRemovalTx` reads after the delete: an account without a password needs a
proving passkey that is still enrolled (so never the deleted one), whether or not it was ready, and an account
that was ready must stay ready. A grant that names no passkey never deletes one there. An older release has none of
this, so hosted servers don't roll into it: `docs/RUNNING.md`.
`TestRecoveryReadiness`, `TestConfirmRecoveryCodes`, `TestPasskeyRemovalNeedsAnother`, `TestPasskeyRemovalRaces`,
`TestRecoveryReadinessUpgrade`, `TestPasswordlessPasskeyDeletion`.

Hosted passkey signup (multi-tenant only) uses the platform's
`POST /platform/v1/orgs/passkey` with a browser-generated grant digest. The pending
holder's sign-in and mailbox address match on a configured suite mail domain. The
`/enroll-passkey` page enrolls a discoverable, user-verified credential by spending
the grant, and `/api/auth/hosted-passkey/login/*` signs in through a separate verified
assertion. The sign-in page shows its button only while some account signs in that way
(`inUse` of `GET /api/auth/hosted-passkey/enabled`, read at most once a minute). Email activation and reset exclude these users. A hosted holder can confirm
actions and enroll another passkey with user-verified step-up. The last credential
cannot be removed while it is the account's only sign-in method. The platform
`expire-hosted` and `resume-hosted` writes bind lifecycle changes to the confirmed
activation and recorded deletion deadline. Once the holder has activated or guided
onboarding has completed, `expire-hosted` requires `delete_after` to fall between
`now + 7 days` and `now + 90 days` (`hostedExpiryMinGrace`/`hostedExpiryMaxGrace`,
`TestExpireHostedDeleteAfterBounds`, `TestExpireHostedHTTPBounds`); abandoned unactivated
signups keep the `0 < delete_after <= now + 90 days` bound (`TestExpireHostedAbandonmentStillAllowsPastDeadline`). The full wire contract is in the
[tenancy design](../superpowers/specs/2026-11-19-tenancy-design.md#platform-provisioning-api).

Hosted holder application bootstrap (`internal/store/holder_apps.go`): platform customer
org creation assigns the pending holder ordinary access to requested, enabled entitlements
through `applyAppAssignmentTx`, with `platform.holder_apps_assigned` in the same transaction.
The disabled pending holder has no effective access before activation. Do not alter global
or org access modes or grant roles. New members have their own path,
`grantMemberAppsTx` (see [database backends](../../internal/store/AGENTS.md)). The explicit operator command
`backfill-holder-apps --org UUID` loads the hosted configuration and repairs one active
customer org's active ordinary holder. Backend selection follows `openStore`: a configured
PostgreSQL URL needs no local SQLite file; SQLite requires an existing database file.
Missing grants and `platform.holder_apps_backfilled`
commit together, existing grants/expiries remain unchanged, and staff orgs are refused.
`TestHostedHolderAppsCreateRetries`, `TestBackfillHostedHolderApps`, the guided completion
regression and `TestBackfillHolderAppsCommand` run on SQLite and PostgreSQL. Operator steps:
[Accounts and access](../ACCOUNTS-AND-ACCESS.md#onboarding-and-passwords).

Guided hosted signup is a separate lane (`internal/store/guided_onboarding.go`, migration 29).
Read [the approved spec](https://github.com/Busnes-app/KyIdentity-server/pull/347) and the
OPAQUE spec (#357, row P12). No guided route, store call or page takes a password, and a
trigger refuses any `password_hash` on a guided account. The credential step completes
only through `Store.CompleteGuidedCredential(ctx, tx, userID, grantHash)`,
which OPAQUE `register/finish` calls under authority kind `onboarding_grant`
(`Store.RegisterGuidedCredential`: grant and record in one transaction). Keep the holder pending until the credential, contact, factor and
kit facts commit with the outbox event. `TestGuidedHostedSetup` and
`TestGuidedRoutesTakeNoPassword` cover the HTTP side, `TestCompleteGuidedCredentialRefusals`
the hook, and `TestGuidedCompletionRequiresEveryStep` the later proofs with test-only
fixtures. Keep admission closed; the legacy activation and expiry clock belongs only to the
passkey-first lane.
Build B (`internal/api/guided_onboarding.go`, `internal/api/recovery.go`, `internal/store/recovery.go`,
migration 37) adds the later steps. Each goes through `Store.ApplyGuidedSetupStep`, which
checks the step, tries completion and rotates the setup credential in one write. A step
returning `ErrProofRejected` commits the spent attempt. The order is contact, then factor,
then keyring, and the keyring step completes onboarding (`ErrGuidedOrder` refuses it
earlier). The store never sees a contact, code or link: callers pass sealed values, keyed
digests (`recoveryDigest`) and code MACs. Send budgets (`reserveRecoverySendTx`) run under
the global writer lock. Delivery claims and acknowledgments use `recoveryDeliveryScope`;
keep the atomic claim and separate email/SMS loops (`TestPostgresRecoveryDeliverySkipsGlobalLock`,
`TestRecoveryClaimsAcrossReplicas`, `TestRecoverySMSDoesNotWaitForMail`). A reset ticket is the only `recovery_ticket` authority; it comes
from a verified contact's link or code, or a fresh UV passkey assertion, never from KyAuth.
`recoveryStart` spends the per-name brake it shares with `Forgot` (`forgotTargetOpen`,
`TestRecoveryStartHasTheBrakePerName`), answers before any lookup and works in the outbox
(`internal/api/outbox.go`), for which `Server.WaitResets` waits at a stop. An address
without a recovery contact goes to `startMemberReset`, which needs the contact to be that account's
own verified email; `Store.StartMemberReset` commits link, `recovery_sends` caps, outbox mail and
audit together (`TestRecoveryStartMailsAnInvitedMember`). An unknown address for a passkey writes a
`login_decoys` row, as a real one writes a challenge (`TestPasskeyBeginWritesForEveryAddress`). `/recover` and `/onboarding` are
`no-store` and `no-referrer`, and the page spends a link only on Continue
(`TestRecoveryPageAndOptions`, `ForgotPassword.test.tsx`).
`ResumeGuided` after a proved factor gives only a `guided_onboarding_confirm` credential: status
and the four confirming routes accept it, no setup step does, and `ConfirmGuidedFactor` trades it
for a setup credential on a fresh proof of that same factor (`guided_factor_id`; for KyAuth the
phone that approved). `onlyFactor` refuses the routes of the other kind (`409 wrong_factor`). It
never moves `onboarding_deadline`, and its pushes ring only that phone under every sign-in push rule
(`loginPushTo`: one open request, hourly cap, push-fatigue audit). `GuidedFactorProved` lets such a
person past the password-attack rule, which stops only a password that would be enough by itself.
Completion deletes every passkey and phone but the proved one (`dropUnprovedFactorsTx`): anything
else was only begun, perhaps by somebody else. `TestGuidedProvedStepsStayAndResumeNeedsTheFactor`,
`TestGuidedResumeWithKyAuth` and `TestGuidedPasskeyBeginKnowsTheOthers` cover it.
The hosted passkey button's cache (`passkeyOnlyCache`) holds "no" for 5 s and answers "yes" on an
error; an activation with a passkey alone sets it.
For Verify configuration, country policy, attempt fences or security notices, read
[VERIFY-RECOVERY.md](../VERIFY-RECOVERY.md). `internal/sms/verify.go` supplies typed
SMS/Voice custom codes; provider Check is post-commit reconciliation, never local authority.
`voiceCountries` (empty = no calls) and the limit per country (`SetRecoveryCountryLimit`, never the US) belong
to the same policy; a new way to send must pass `recoveryCallAllowed` and set `RecoverySend.Country`.
`TestVerify*`, `TestCountryPolicy`, `TestSelectableCountries`, `TestRecoveryCountr*`, `TestVoice*` and the guided browser fixture cover this boundary.
`KYIDENTITY_ACTIVATION_SINK` (`loadActivationSink`, staging/e2e only) also governs `OnboardingHandler.issue`: a `.test` activation link is answered in `X-Activation-Url`, never mailed (`TestStaffInviteSink*`).
`KYIDENTITY_SMS_SENDER=sink` is test-only (`loadSMSSender`). `TestGuidedOnboardingEndToEnd`
and `TestGuidedSMSAndKyAuth` drive every step and both resets over HTTP, and
`TestRecoverySendBudgets` checks the owner's caps. `restoredCleared` includes `recovery_proofs` and
`recovery_outbox` (`TestRestoreClearsRecoveryState`). Contacts are long-lived and send budgets only refuse, so
both are kept.

# Ponytail, lazy senior dev mode

Use the smallest correct change.

1. Reuse what already exists.
2. Prefer stdlib and native platform APIs.
3. Add dependencies only when they remove meaningful code.
4. Fix shared root causes, not one caller.
5. If a shortcut has a limit, mark it with `ponytail:` and name the upgrade path.

Non-trivial logic must include one runnable check (unit test or minimal self-check).
