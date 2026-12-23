# Upgrades and recovery

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Proxy trust configuration

Before upgrading, inspect `TRUSTED_PROXY_CIDRS` and `KYIDENTITY_FORWARDED_HEADER`.
Startup now refuses a range wider than its private block with `X-Forwarded-For`
(the default) or `Forwarded`. IPv4-mapped ranges and header-name case variants
receive the same check. The refusal names the offending range and header.

Prefer the exact proxy peer as KyIdentity sees it (`<proxy-ip>/32` or `/128`),
keeping the existing multi-hop header. If a tunnel needs catch-all trust, use its
overwritten single-IP header (Cloudflare: `KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP`)
and ensure only the tunnel can reach the port. The edge must replace client input,
not append or forward it; direct access to the port remains unsafe with broad trust.
Verify the resolved address through the existing `/api/installer/network` response
and sign-in audit, following [Security](../SECURITY.md#verification-confirm-your-setup).
No client-IP parser or installer-network response change accompanies this check.

## Sign out everywhere

From schema version 61, "Sign out other sessions", an administrator's Revoke sessions and a
password change or reset also reach devices and tokens in other apps
([contract](INTEGRATIONS.md)). Update in this order, also when you host the apps yourself:

1. KyMessages, and every KyDrive replica.
2. KyIdentity.

KyPost can be updated before or after KyIdentity. Until an app has its part, its devices or tokens
stay. An older KyMessages also ends the account's sessions that carry no sign-in ID.

**Several KyIdentity replicas:** do not roll them for this upgrade. Stop every replica on an older
release, then start the first one on this release (on Kubernetes, scale to zero or use the
`Recreate` strategy once). A replica on an older release keeps running on the new schema, but tells
the apps only what it told them before when it handles one of these events. Startup does not always
stop such a replica from coming back: a build that has schema version 63 but not 61 (63 came out
first) still starts on the new schema. So check that no older replica is left.

**App sessions from before the upgrade.** This matters to an install that is already in use. An app
session whose KyIdentity sign-in had already ended before this upgrade is not reached, because
KyIdentity no longer knows it. It ends by itself, within about a month where the app sets an end. To
end it at once, end it in the app. Disabling the account in KyIdentity also ends it in every app
that gets its accounts from KyIdentity's directory, but not in an app connected for sign-in only.

## OPAQUE sign-in

From schema version 32 KyIdentity never receives a password ([design](superpowers/specs/2026-12-01-opaque-design.md)):

- **Scripts and clients that post a password stop working.** `POST /api/auth/login`, `/api/auth/activate`, `/api/auth/password/reset`, and the `password` fields of `POST /api/user/password` and the admin user routes are gone; a body carrying one gets `400 password_not_accepted`. Use an OPAQUE client (the web app, or the Go client in `internal/opaque`).
- **Bootstrap.** Remove `BOOTSTRAP_ADMIN_PASS` from your environment: startup refuses it. The first start writes a one-time activation link to `first-run-password.txt`; `kyidentity bootstrap-admin` prints one.
- **Administrators** invite accounts and issue reset links; they cannot set a password.
- **Existing passwords (schema version 33).** The first start keys every stored Argon2id hash: `users.password_hash` becomes empty and only `HMAC(K, H)` stays (K derived from the encryption key), with the salt and parameters. From then on a database copy allows neither offline guessing nor signing in with the stored value. Each account upgrades at its next sign-in: the browser recomputes the old hash `H` with the stored salt, the server compares it, and then the account's **second factor** (or, without one, an eight-digit code mailed to its **verified** address, valid 10 minutes) must pass before the new OPAQUE record is stored together with the session. The user gets a "your sign-in was upgraded" mail. An account with neither a factor nor a verified address, and mail set up, needs a reset link from an administrator.
- **The window.** `KYIDENTITY_LEGACY_PASSWORDS=upgrade` (the default) keeps it open until `KYIDENTITY_LEGACY_PASSWORD_UNTIL` (a `YYYY-MM-DD` date, UTC), by default 90 days after the first start of this release. A date less than 30 or more than 180 days after that start refuses startup. At the first start after the deadline, every verifier left is wiped and those accounts need a reset link. `KYIDENTITY_LEGACY_PASSWORDS=reset` skips the window: the first start wipes them all. Both settings are shared replica settings. The hosted build is always `reset`.
- **Old copies.** Database copies and backups made **before** the upgrade still hold unkeyed hashes. They cannot sign anyone in (the second proof is live), but they still allow offline cracking, as before: let them expire on your normal schedule.
- **Active Directory password sync** pauses until the client-side sealing release in this series.
- **Rollback** across this migration means restoring the backup taken just before the upgrade ([RESTORE.md](RESTORE.md)); OPAQUE registrations made since are lost.

## Proof of work on sign-in

This release puts a proof-of-work check in front of password sign-in, link redemption,
recovery codes and the mail-sending routes ([Proof of work](PROOF-OF-WORK.md)). It is on by
default. Schema version 27 adds the `pow_spent` table. The browser pages solve it without
anything to click. A sign-in usually takes 0.1–0.3 s longer on a phone, and up to a few
seconds while the server is under pressure.

A script or test harness that posts to `/api/auth/login`, `/api/auth/activate`,
`/api/auth/password/*`, `/api/auth/mfa/recovery/verify` or the activation-resend and
termination routes now gets `428 pow_required` until it sends a solved challenge in
`KyIdentity-PoW`. Add a solver to it, or start the server it tests with `KYIDENTITY_POW=off`.
On PostgreSQL the four new settings join the shared configuration, so set them the same
on every replica. A first start after the upgrade records them.

## Password spraying

Schema version 28 adds `login_spray`, the shared count of failing sign-in names behind the
spray response ([Proof of work](PROOF-OF-WORK.md#password-spraying)). `KYIDENTITY_POW_SPRAY`
(default 30) joins the shared configuration on PostgreSQL: set it the same on every replica.
The alert settings gain `loginSprayAccounts` and `loginSprayWindowSeconds`; a client that
omits them keeps the defaults.

## Queued MFA resets

Stop old workers and settle their remote operations before starting the upgraded source,
as required by the delivery recovery procedure in [Provisioning](PROVISIONING.md).
Queued resets retain their event ID/type and get a distinct persisted delivery version
on their first unfenced claim. Historical failed resets resume through reconciliation;
held uncertain attempts still require the existing quiescence and step-up recovery.
Current app roles and lost access constrain old reset snapshots, so replay cannot restore
queue-time administrator authority or reactivate a removed account. A removal still runs
ahead of an unfenced reset, which keeps its inactive profile through a later regrant.
After a restore, resets retain their desired-state revision, wait behind the connector
hold and acquire their delivery version only after the operator resumes provisioning.

## Explicit application administrators

Before upgrading KyIdentity and the KyMessages, KyPulse or ky-server-base receivers:

1. In **App connections**, use the same application identity for the product's OAuth
   client and provisioning connection. Define its exact `admin` role and assign it
   explicitly to the dedicated application administrator (directly or through a group).
   Verify that administrator also has access to the app. Global KyIdentity `admin`
   alone is insufficient; keep everyday identities outside these administrator grants.
2. Verify those assignments before upgrading receivers that require per-app `admin`.
   After this KyIdentity update, app-backed SCIM and signed webhooks send `roles: []`
   if the app has no roles or the user has none. Deleting the final role also clears
   downstream roles; it never restores global administrator status.
3. Upgrade the source and receivers together as a coordinated rollout. On each
   connector use **Resync** (or `kyidentity resync-system --client <client-id> --wait 2m`)
   after the source upgrade to replace retained and queued old profiles; check delivery
   success. Before any new delivery attempt, the source refreshes only the role array
   of unfenced app-backed user events (including old queued profiles and MFA resets)
   from current explicit app assignments. Event ID, type and desired-state revision
   stay intact. Reset access may additionally narrow as described above; delivery
   versions are separate from that desired-state revision. Held uncertain attempts are never rewritten or retried by this
   refresh; establish remote quiescence and use the existing attempt-recovery action
   before they can be claimed again. Resync and verify delivery after recovery.
   Startup alone cannot undo an old write that already reached a receiver or stop
   an in-flight request from an older process; stop the old source before upgrading.
4. Sign in afresh to each product as its dedicated administrator and verify an
   administrator action. Verify an unassigned global administrator and an everyday
   account have no product administrator access. Confirm existing content is retained.
   Receiver updates must treat empty `roles` as ordinary user, clear previously cached
   grants, and never fall back to the separate legacy `role` claim.

ID-token and UserInfo `roles` remain per-app. **Legacy global role claim** still emits
singular `role` for clients deliberately retaining that compatibility switch; it is
not an application administrator grant. Truly unmapped legacy provisioning systems
retain their historical global-role payload. This change does not migrate mixed-use
accounts or end sessions already held by a receiver; verify the receiver's revocation
and role-refresh behavior during rollout.

## Emailed account links

Schema version 47 binds each emailed activation or reset link to its original canonical
recipient. Existing emailed links have no trustworthy recorded recipient and expire on
upgrade. Issue new activation/reset links after every replica has upgraded. While old and
new binaries overlap, older issuers that omit the recipient cannot issue emailed links;
manual hand-over links retain their existing behavior.

Changing a primary address or moving a suite mailbox expires the account's outstanding
emailed links, even when an older replica performs the change. A new request is required.
Self-service reset rechecks the verified address under the issuance lock and mails only
the returned recipient. Redeeming an emailed link rechecks that recipient against the
current primary before changing credentials or proof. Schema version 48 also normalizes
verification provenance on inserts from older installer binaries.

Schema version 49 preserves local-part bytes when canonicalizing recipients and detecting
primary changes. Only domains are case-normalized; external plus addresses remain supported.
It retires existing emailed links, retains manual hand-over links and independent proof,
and clears allocation proof where the primary differs from its allocated mailbox. Issue
fresh emailed links after every replica has upgraded.

## Upgrades and restores

Upgrading is starting the new image on the existing data directory: migrations run at
startup, identifiers are stable, and an app that existed before per-app access modes is
marked `all_active_users` rather than quietly locked down, because that is what the old
server did. Running the migrations again changes nothing, which is checked by comparing
the schema of a twice-upgraded database with a fresh one.

Restoring is two commands and one deliberate consequence. `kyidentity restore -capsule
<file> -to <dir> -expect-digest <sha256>` checks the capsule against the digest KyRecovery
recorded at deposit, unpacks it (custodian shares on stdin, never argv) and marks
the directory as restored. The next start reads that marker once and invalidates what
the capsule carried: sessions, issued tokens, authorization codes and interactions,
MFA and step-up challenges and grants, invitation and reset links, device pairing
tokens and in-flight delivery fences. Spent device sign-on assertion IDs are kept until
they expire, so an assertion used before the capsule was taken cannot be replayed into the
restored server; they only ever refuse. The replica configuration record is removed, and
the first start afterwards records the restored environment's. Back-channel logouts go the other way: a restore
ends every login here, so before the sessions go it queues a logout for each one to the
relying parties that saw it, and keeps the logouts it already owed rather than deleting
them. App logins whose browser session had already expired are kept as they were in the capsule. Nothing else would re-derive that work, and a receiver told nothing keeps its own
session until its own timeout. Queued outbound
deliveries are closed out with a reason rather than sent, except queued removals
(disables and deletions), which keep waiting behind the hold, and outbound provisioning is
held on every connector that is not disabled. Scheduled backup deposits are turned off;
set the schedule again once the restored server is the one in service. A `system.restored` audit row records the
counts, and the marker is removed only after that has committed, so an interrupted
start repeats the work rather than skipping it.

A held connector delivers nothing until a repair reconciliation has compared this
directory with what is really on the far side and written the difference through; the
Suite sync page shows the hold. Nothing else releases it: not a preview, not a failed
run, not a listing that was refused or truncated, and not a connector whose kind cannot
be listed at all. This is what stops a restored outbox from recreating accounts that
have since left. A connector that cannot be listed — a suite webhook has no directory to
read back — would otherwise stay held forever, so `POST
/api/admin/systems/{id}/provisioning/resume` (administrators, step-up) lifts the hold on
the operator's word instead, recorded as `admin.provisioning_resumed`. Connectors that
were disabled at snapshot time are held too, so re-enabling one later does not deliver
what was queued before it was disabled.

The capsule's active profile work never delivers on those paths. Closing a row out is not
enough by itself: the worker re-pends exhausted work that still matches a connector's
desired state, and a restore leaves every row eligible for that. So the closed-out rows
are marked with a revision no connector can carry, which the re-pending cannot match and
the next pass deletes. Deletions and MFA resets still retry behind the hold. Resets preserve their revision
and are constrained to current roles and access before first delivery; an inactive reset
stays inactive through a regrant. What reaches a resumed connector is what this
directory wants now, not what the capsule was in the middle of. Passwords, enrolled
factors and recovery codes are in the capsule and keep working, so the restore runbook
asks for connector credentials to be reviewed for rotation before delivery resumes.
Procedures are in [docs/RUNBOOKS.md](RUNBOOKS.md) and [docs/RESTORE.md](RESTORE.md);
release verification steps are in [docs/VERIFYING-RELEASES.md](VERIFYING-RELEASES.md).

## Replica drain, leases and configuration check

This release changes what a stopping or misconfigured server does. Nothing needs migrating.

- **Replicas** (`KYIDENTITY_REPLICATED=true`) take up to 20 s to stop: `/readyz` answers 503
  for 5 s before the listener closes. Give them a 30 s grace period. A single server stops
  within 8 s as before. See [RUNNING.md](RUNNING.md#stopping-a-replica).
- **PostgreSQL** installs, a single server included, record a fingerprint of the shared
  settings on first start and refuse a start that differs. Upgrade by stopping every server,
  starting one, then the rest; change a shared setting later by stopping every server,
  running `kyidentity accept-replica-config` once with their full environment, then starting
  them. See [RUNNING.md](RUNNING.md#shared-configuration).
- Every request has a 25 s deadline (`503 request_timeout`), apart from named long routes;
  give a proxy at least a 30 s upstream timeout, and 16 minutes for the three backup routes.
- The backup and drill leases are 2 minutes, renewed while the run lasts, and a crashed
  holder no longer blocks backups for 2 hours. A renewal that does not answer (a replica
  cut off from the database) ends the run before the lease can pass to another replica. A
  backup cancelled by shutdown or a lost lease is recorded as a failed `admin.backup_run`.
- A settings read that fails makes the backup page answer 503 and Back up now or export
  answer a server error, instead of reporting the instance unpaired; the page then shows
  the status as unknown. The pinned key's k-of-n is now written once: offering the same key
  with another split is refused with 409 naming the pinned split. A wrong pinned split is
  corrected by clearing the pin by hand ([RUNNING.md](RUNNING.md#keys)).
- A session the database cannot look up is answered 503, not 401, and the web app offers
  to retry instead of showing the sign-in page.
- A sign-in or step-up waits at most 10 s for its push sends; the push still goes out.
- `migrate-to-postgres` also refuses a source that fails SQLite's integrity or foreign key
  check, or that changes while it is copied.

## RSA signing-key minimum

KyIdentity loads only RSA signing keys with a modulus of at least 2048 bits,
in either PKCS#1 or PKCS#8 PEM format. First start still generates a 2048-bit
key when the configured key file does not exist. Larger existing keys are
retained. There is no opt-out for undersized keys.

An installation using a smaller key now stops with a size error. Its existing
key file is preserved; it is not automatically replaced or upgraded. Before
upgrading such an installation, back up the existing state and arrange a
deliberate signing-key rotation with the administrators of dependent clients.
Replacing the signing key changes its JWKS key ID and makes tokens signed by
the old key fail verification against the new key. Do not delete the key file
as a troubleshooting shortcut. Recovery from an older backup with an
undersized key also requires this planned rotation before the server can start.
