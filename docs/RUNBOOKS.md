# KyIdentity runbooks

Seven procedures an operator runs rarely and under pressure. Each says what to do, what
it changes, and what it does not fix. Restoring from a capsule has its own document,
[RESTORE.md](RESTORE.md); the reconciliation half of it is below.

## Moving an app from broad access to assignments

An app upgraded from a pre-access-lifecycle server carries `all_active_users`: the old
server let every active account reach every client, and the upgrade states that rather
than silently locking the app down. Narrowing it is a two-step move, in this order.

1. Grant first. Assign the users and groups that should keep access on the app's page,
   or open the app to requests and let owners approve. `GET
   /api/admin/app-registry/{id}/access-users` lists who is reaching it today, which is
   the list you are trying to reproduce.
2. Then switch the mode to `assigned_only`. Anyone not covered loses access at the next
   token issue, and any connector linked to the app deprovisions them.

Switching first and granting afterwards is an outage plus a round of deprovisioning and
reprovisioning at the far end. Check one account either way with
`GET /api/admin/app-registry/{id}/access-users/{userId}/explain`, which names the grant
that allows it or the reason it does not.

## Setting up an inbound SCIM connector

The upstream directory pushes accounts to KyIdentity. Create the connector, issue a token,
hand the token over once, and watch the first sync. The full route list and payload
shapes are in [Provisioning](PROVISIONING.md); what matters operationally:

- The token is shown once, at issue. There is no way to read it back; reissue instead.
- A connector owns the accounts it creates. Local administrators cannot lift an
  upstream deactivation, only add one, so an account disabled upstream stays disabled.
- Deleting a connector does not delete its accounts. Decide deliberately whether the
  people it brought in should be offboarded first.

## Emergency administrator recovery

Nobody can log in as an administrator.

1. Stop the server. A second administrator being created while the first is being reset
   is how two half-configured accounts appear.
2. `kyidentity bootstrap-admin -username <new name> -email <address>` against the same
   data directory. It creates a pending administrator with an `admin.user_created` audit
   row and prints a one-time activation link (24 hours; run it again for a fresh one). No
   password is read or accepted: `-password` is refused. It never resets a password,
   promotes or re-enables an account: a name that exists and is not an administrator is an
   error, so pick an unused one.
3. Open the one-time link `bootstrap-admin` printed and choose the new administrator's
   password in the browser. If mail is configured, use it to send the locked-out one a
   password reset link.

If the first-run link was never used, it is at `<data>/first-run-password.txt`, mode 0600,
and the server deletes it once that account has signed in.
Enrollment policy still applies: an administrator who owes a second factor is restricted
to enrolling one until they do, which is deliberate and not a lockout.

## An offboarding that did not reach a connector

Access was removed here but the far end still has the account.

1. Read the alert. A connector whose deliveries are failing, given up, a removal still
   retrying after five attempts, or blocked past recovery raises one, and the alert names
   the connector rather than the account. During a transient failure (408, 423, 425, 429,
   bare 401/403, unlisted 4xx, 5xx, or a transport error) a removal keeps retrying at
   most 30 minutes apart, honouring `Retry-After`, so once the far end is back it arrives
   without a step from you, unless it is queued behind an uncertain attempt (step 4).
2. `GET /api/admin/systems/{id}/provisioning` shows what this connector still believes.
   `GET /api/admin/systems/{id}/deliveries` shows the attempts whose outcome is unknown;
   `GET /api/admin/systems/{id}/deliveries/failing` shows given-up work, refused work and
   retrying removals with their errors, the receiver's last HTTP status (`httpStatus`), the
   first 200 printable characters of a signed webhook's error body (`errorBody`; SCIM
   bodies are never stored, a bearer-token target may echo its token) and `refusedAt`.
   A connector shows `failing` while it holds stuck work: an undelivered event the receiver
   permanently refused (explicit permanent statuses 400, 404, 409, 410, 422, or 401/403 with
   a permanent machine-readable code such as `revoked_token`, unless a transient error code
   overrides it; a 409 is never read as delivery), a removal undelivered for an hour, or an attempt
   held past its recovery time. A later, unrelated delivery no longer sets it `active`;
   delivering or superseding the stuck work does.
3. A permanent refusal stops automatic retries at once and is not revived by
   reconciliation. A refused removal becomes an operator task:
   `GET /api/admin/directory-tasks` (Suite sync, "Refused removals") lists them
   across connectors with the app, the user, the status, the body and when it was first
   refused. `kyidentity_directory_refused_removals` on the metrics listener counts them,
   and the refused attempt logs `"event":"directory_removal_refused"` (IDs and status
   only) for log alerting. Fix the cause at the far end; for example, KyPost answers 422
   to a removal of its only active administrator, so give it a second administrator that
   KyIdentity provisions. Then click Retry in Refused removals (or `POST
   /api/admin/systems/{id}/provisioning/{userId}/retry`) to deliver and clear the task.
4. An "uncertain write" hold: when a create or update wrote its request but got no
   definitive answer (lost response, timeout, 202, 408, a 5xx other than 503), the worker
   keeps its `sync_delivery_attempts` row and never resends it on its own, because the far
   end may still apply it later, after newer writes. Every later event for that user on
   that connector waits behind it, removals included. A removal's own hold is released
   automatically after its recovery time (removals are safe to resend); a hold on any
   other write stays until an operator resolves it. Read the far end yourself, then
   resolve it with the read-back and resume routes (Deliveries, "Resume delivery"): resume
   needs step-up, `{"confirmedQuiescent": true}` (you stopped the old workers and checked
   the old request finished) and an expired recovery time, and records
   `admin.sync_delivery_resumed` in the same transaction. Resume re-sends the held event
   and the queue behind it continues. Do not simply retry, which is how a second account
   appears upstream. Nothing clears a hold automatically.
   When a stopped worker or outage left many expired attempts on one connector,
   `POST /api/admin/systems/{id}/deliveries/resume` with `{"confirmedQuiescent": true}`
   releases all of them under one step-up and one `admin.sync_deliveries_resumed` audit
   listing the released tokens. It refuses `allowCreateRetry` and never clears an
   uncertain-create guard; resume those one attempt at a time after a read-back.
5. If the connector is broken rather than slow, disable it. Delivery stops, the
   directory keeps recording what should happen, and a repair reconciliation catches up
   when it is fixed.

Removing the user here is not enough on its own: the far end is only converged by a
delivery or a reconciliation.

## Reconciling after a restore

`kyidentity restore` unpacks a capsule and marks the directory as restored. The next start
invalidates the credentials the capsule carried (sessions, tokens, authorization codes,
step-up and MFA challenges, invitation and reset links, device pairing tokens), closes
out the queued outbound deliveries with a reason, and holds outbound provisioning on
every connector. It records `system.restored` with the counts, naming the connectors you
have to act on now.

Ending every login here is not something the relying parties can see, so the restore
queues a back-channel logout for each login it ends, to the clients that registered a
receiver, and keeps any logout it already owed. Expect those deliveries to go out
shortly after the start; a client that is down raises the usual failed-delivery alert.

**These logouts erase phones.** They carry `ky_reason: "sign_in_again"`, which tells an app to
end the session as expired. An app that doesn't know that value yet ends it as revoked, and its
phone app then erases its copy of the person's data. See *Before you start* in
[RESTORE.md](RESTORE.md).

Two things the capsule brings back that are not credentials of the operator's: an
inbound SCIM token revoked after the snapshot is live again, and so is any connector
credential rotated after it. Clearing the inbound tokens would break every upstream
sync, so they are kept; if a token was revoked because it leaked, revoke it again as
the first thing you do after the restore.

While a connector is held, nothing is delivered to it. The console shows the hold on the
Suite sync page. To resume:

1. Review the connector's stored credentials. They are in the capsule; treat a bearer
   token or signing secret that has been in a capsule handled by custodians as due for
   rotation, and rotate it before you resume delivery, not after.
2. Run a preview reconciliation to see the drift between this directory and the far end.
3. Run a repair reconciliation. Only a repair that listed the far side completely and
   wrote the difference through releases the hold. A preview does not, a failed run
   does not, and a listing that was refused or truncated does not.

A connector whose remote cannot be listed at all — a suite webhook has nothing to read
back — can never produce that evidence. Rather than stay held forever, it is resumed
deliberately: `POST /api/admin/systems/{id}/provisioning/resume`, administrators with
step-up, recorded as `admin.provisioning_resumed`. That is you accepting the capsule's
view of that connector. The capsule's outbox still does not deliver: those rows are
marked so the worker cannot re-pend them, and what reaches the connector is what this
directory wants now. The exception is deletions and MFA resets, which carry no desired
state and retry, and only ever remove access. A connector that was disabled when the
snapshot was taken is held as well, so re-enabling it later does not quietly deliver
work queued before it was disabled.

The hold exists because a restored outbox is a list of decisions made before the
snapshot. Replaying it would recreate accounts that have since left and miss the ones
that arrived. Reconciliation derives the work from what is actually there instead.

Everyone's session ended. Users log in again with the passwords and factors they had;
those are in the capsule too. Recovery codes issued before the snapshot still work, so
rotate them for anyone whose account matters if the capsule's handling was not clean.
Invitations and reset links sent before the snapshot are dead: reissue them.

## Upgrading to schema version 62 with several replicas

**Stop every replica on an older release, then start the first one on this release** (on
Kubernetes, scale to zero or use the `Recreate` strategy once). It costs a short outage, and
[Sign out everywhere](UPGRADES-AND-RECOVERY.md#sign-out-everywhere) needs it too. Update every
connected app to a release that knows `ky_reason` first. A single server only needs that, and
nobody needs the rest of this section.

Startup does not always stop an older replica from coming back: a build that has schema version
63 but not 62 (63 came out first) still starts on the new schema. So check that none is left.
The same goes for a rollback: stop every replica on this release first, and run *Resync
directory* for each connector afterwards.

### If you roll the replicas anyway

From version 62 on, a logout and an account update say when only the organisation is the cause
(`ky_reason`; [INTEGRATIONS.md](INTEGRATIONS.md), Back-channel logout). Two things go wrong if
an organisation is suspended or an app is turned off while old and new replicas run together,
and nothing repairs them later:

- An old replica sends the logout without the reason. The app ends the logins as revoked, and
  a phone app erases its copy of the person's data.
- An old replica that ends one person's sign-ins doesn't take the reason from that person's
  logout. The app may then keep a login it should end.

Before:

1. Every connected app runs a release that knows `ky_reason`.
2. From now until step 5, nobody suspends an organisation, schedules its deletion or turns an
   app off, for one organisation or for everyone. Hosted: pause whatever does this through the
   platform API, billing included.
3. No `logout_outage` alert is open. A logout that was given up is sent without a reason when
   somebody retries it.
4. Note the time, then upgrade.

After:

5. The last old replica has stopped (a new one being ready is not enough). Note the time. The
   rule in step 2 ends.
6. Resync every suite connector: an app may have refused the repeat of an update whose first
   answer was lost.
7. Search the audit log between the two times for anything that turned an organisation or an
   app off:
   - an organisation: `platform.suspended`, `platform.deletion_scheduled`,
     `platform.hosted_expired`, and `account.erased` with `"scope": "org"`. The last one is an
     account holder's own *Delete everything*, which nobody can hold back.
   - an app: `platform.org_updated` with the app set to `false` in `apps`,
     `admin.staff_org_app_changed`, `admin.app_access_changed`, and
     `admin.oauth_client_updated` with `enabledChanged`.

   **None:** done.

   **Any:** the people concerned may have to sign in again, and their phones may have erased
   their copy. Go on with step 8.
8. Search the same period for what ended the logins of one of those people:
   - signed out: `auth.logout`, `user.session_revoked`, `user.other_sessions_revoked`,
     `user.password_changed`, `auth.password_reset`, `admin.session_revoked`,
     `admin.sessions_revoked`, `admin.user_mfa_reset`, `admin.session_limits_configured`,
     `keyring.wrapper_revoked`, `keyring.seen_heads_key_reset`, `device_grant.replayed`,
     `admin.workstation_app_updated`
   - the account or its rights: `admin.user_updated`, `admin.user_deleted`,
     `admin.delegations_updated`, `account.ended`, `account.erased`, `scim.user_updated`,
     `scim.user_deactivated`, `admin.scim_connector_deleted`, `hr.employee_imported`,
     `platform.member_*`, `platform.org_updated` with a new account holder,
     `platform.org_deleted`, `platform.org_terminated`
   - the app, or a role in it: `admin.app_access_revoked`, `admin.app_access_changed` to
     assigned people only, `admin.app_assignment_removed`, `app.assignment_expired`,
     `admin.app_role_*`, `admin.group_member_added`, `admin.group_member_removed`,
     `admin.group_deleted`, `group.membership_expired`, `scim.group_updated`,
     `scim.group_deleted`

   For each person found, use *Revoke sessions* on the Users page again. Doing it twice does no
   harm. Somebody who is still disabled, deleted or without the app needs nothing: the new
   release corrects their logout by itself. An app that was deleted (`admin.oauth_client_deleted`)
   can't be told any more.

## Mailbox addresses that stay unavailable

Hosted platform only. An address an account leaves is never given to anyone else, here or in
KyPost, and there is no switch for it: test and review accounts that are deleted and made
again need a new address each time, or should be kept and reset instead.

- **Aliases and extra mailboxes** that staff add in KyPost are not known here. Reserve the name
  in KyIdentity when you add one, so that nobody can sign up with it.
- **Addresses left before schema version 63** are not recorded, and cannot be filled in later.
  KyPost still refuses them.
- **During an upgrade,** stop every older replica first. One that still runs deletes accounts
  without recording their addresses.
- **After a restore,** entries made since the capsule are gone. KyPost still refuses those
  addresses, so nobody receives another person's mail, but a new account could be given one
  and get no mailbox. Reapplying the deletions, as a restore asks for anyway, records them again.
- **"retired mailbox addresses: the encryption key is missing or is not the one…"** in the log
  means `encryption.key` was replaced. New hosted accounts and deletions are refused until the
  original key is back. Do not delete the entries or the `retired_mailbox_address_key` setting.

## Downstream product compatibility notes

KyIdentity can express more than every downstream product currently consumes. Adopters
should not read a feature's presence here as end-to-end coverage across every client:

- **Back-channel logout**: delivered and retried by KyIdentity, but each relying party
  must implement and register a verified logout-token receiver before it ends local
  sessions on logout.
- **App roles**: pushed in the `roles` claim and over SCIM. Until a consuming product
  reads `roles`, keep its per-app legacy role claim enabled; turn it off per app once
  the consumer reads `roles`.
- **Expiring access, access requests, and alerts**: enforced and recorded by KyIdentity.
  A product that caches authorization decisions locally will lag by its own cache
  lifetime rather than by KyIdentity's revision.
