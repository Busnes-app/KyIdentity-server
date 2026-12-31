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

## Blocking an organisation (multi-tenant)

Staff administrators only, on the staff organisation page: select the organisation and open
**Organisation seats, storage, restore hold and block**.

1. Choose the kind of abuse and write a short reason, without names or addresses. Only staff
   can read it, on this page; it is deleted with the organisation. The activity log has the
   kind (`staff.org_blocked`).
2. **Block for abuse** asks for a fresh second factor. Members can't sign in from then on, also
   not to export, and the apps close within about a minute. Nothing is deleted, phones keep
   their data, and a scheduled deletion keeps its date.
3. The plan and its payments go on. Stop them at the payment provider if needed.

No platform call lifts the block: `resume` answers `409 org_state`. To lift it, use the same
place: **Open**, **Keep closed, open payment** (members can export again), or **Lift the block**
for one that waits for its deletion. Members can then export until the date. If it is less than
7 days ahead, it moves to 7 days ahead, because nobody could export during the block; a date
from the account holder's own *Delete everything* stays. Once the date has passed, nothing is
left to open.

Meanwhile the platform can still suspend for payment, schedule the deletion or end a trial: the
block stays, and only the date is set.

An organisation that a restore holds is settled first ([RESTORE.md](RESTORE.md)).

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
   error, so pick an unused one. On a hosted server it must start with `adm_`.
3. Open the one-time link `bootstrap-admin` printed and choose the new administrator's
   password in the browser. If mail is configured, use it to send the locked-out one a
   password reset link.

If the first-run link was never used, it is at `<data>/first-run-password.txt`, mode 0600,
and the server deletes it once that account has signed in.
Enrollment policy still applies: an administrator who owes a second factor is restricted
to enrolling one until they do, which is deliberate and not a lockout.

## Making someone's phones erase their copies

An app decides from the logout it is sent whether a phone keeps its copy of the person's data
(`docs/INTEGRATIONS.md`, Back-channel logout).

- **"Revoke sessions" (Users) or disabling the account** tells every app to end the sign-ins as
  revoked (`ky_reason: "access_revoked"`). Phone apps then erase their copies, and computers linked
  to KyDrive the files they synced; what was never uploaded stays. Use one of them when a phone is lost, or when
  someone must not keep what they had.
- **Taking away administrator rights alone no longer does that.** It signs the person out
  everywhere, as before, but asks them to sign in again (`ky_reason: "sign_in_again"`), and phones
  keep their data. The same goes for changed delegated permissions, a changed role in an app, a
  new account holder and tighter session limits.
- **"Reset MFA" doesn't do it either.** The person signs in again and sets up a second factor, and
  phones keep their data. After a lost phone you need both.
- **Nor does a new password,** whether the person changes it, uses a reset link or recovers the
  account. Every other sign-in, linked device and agent token ends, and phones ask to sign in again.
- **Nor does signing out** in the app or here. Ending one session in somebody's list erases only the
  phone that was signed in with it.
- If the phones have to be erased too, use "Revoke sessions" as well. The order does not matter,
  and it also works after the apps were told.
- An app that doesn't know `sign_in_again` erases in all these cases. One that doesn't know
  `access_revoked` yet may erase in none: update the apps first
  ([INTEGRATIONS.md](INTEGRATIONS.md), Back-channel logout).

## An offboarding that did not reach a connector

Access was removed here but the far end still has the account.

1. Read the alert. A connector whose deliveries are failing, given up, a removal still
   retrying after five attempts, or blocked past recovery raises one, and the alert names
   the connector rather than the account. During a transient failure (408, 423, 425, 429,
   bare 401/403, a suite app's bare 404, unlisted 4xx, 5xx, or a transport error) a removal keeps
   retrying at most 30 minutes apart, honouring `Retry-After`, so once the far end is back it
   arrives without a step from you, unless it is queued behind an uncertain attempt (step 4).
   The alert says how many accounts or groups are held that way.
2. `GET /api/admin/systems/{id}/provisioning` shows what this connector still believes.
   `GET /api/admin/systems/{id}/deliveries` shows the attempts whose outcome is unknown;
   `GET /api/admin/systems/{id}/deliveries/failing` shows given-up work, refused work and
   retrying removals with their errors, the receiver's last HTTP status (`httpStatus`), the
   first 200 printable characters of a signed webhook's error body (`errorBody`; SCIM
   bodies are never stored, a bearer-token target may echo its token) and `refusedAt`.
   A connector shows `failing` while it holds stuck work: an undelivered event the receiver
   permanently refused (explicit permanent statuses 400, 404 from a SCIM target, 409, 410, 422, or 401/403 with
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
   /api/admin/systems/{id}/provisioning/{userId}/retry`) to deliver and clear the task. It
   asks for your password and second factor.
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
   appears upstream. Nothing clears such a hold automatically.
   Drive, Mail, Chat, Notes and the hosted Calendar need none of this: they apply updates by
   version, and an unanswered update is sent again by itself
   ([Sent again without an answer](PROVISIONING.md#sent-again-without-an-answer)). **Holds that
   already exist for them when this version starts are released with the first delivery pass,
   not silently:** each pass writes one `system.sync_holds_released` audit row with the released
   attempts per connector, and the log line `unanswered_updates_released` with their number. The
   held update is then sent again, or what is newer for that person instead. To look at the holds
   first, open Deliveries before the upgrade, and settle there what must not be sent again by
   itself. No switch keeps a single connector still during the upgrade.
   When a stopped worker or outage left many expired attempts on one connector,
   `POST /api/admin/systems/{id}/deliveries/resume` with `{"confirmedQuiescent": true}`
   releases all of them under one step-up and one `admin.sync_deliveries_resumed` audit
   listing the released tokens. It refuses `allowCreateRetry` and never clears an
   uncertain-create guard; resume those one attempt at a time after a read-back.
5. If the connector is broken rather than slow, repair the far end. No switch pauses a single
   connector, and none is needed: tries get rarer, the directory keeps recording what should
   happen, and a repair reconciliation or **Resync directory** catches up. **Disconnect** is only
   for an app that is gone: it also drops what was not delivered yet.

Removing the user here is not enough on its own: the far end is only converged by a
delivery or a reconciliation.

### Before you resync a suite app

**Resync directory** tells a suite app again of everyone who was removed here. People deleted here
are deleted in the app too, and that can't be undone. On a self-hosted install that takes their files in KyDrive and their
personal calendars, so after restoring an app's backup, copy out what you still need of a deleted
person before you resync. People who are only disabled, unassigned or not yet activated keep
everything. Generic SCIM and Active Directory targets only disable, as before. It asks for your
password and second factor, and says afterwards how many people it named as deleted.

**After restoring an app's database, always run a full resync for that app.** The hourly
`resync-system --removed-only` doesn't replace it: that one leaves out removals older than 45 days,
and people who are out only because the app is switched off (for their organisation, for the whole
installation, or by any app switch on a self-hosted install). In this order:

1. Restore the app's database and start the app closed to the public. KyIdentity must reach it.
2. Pause the alert mails.
3. Run `kyidentity resync-system --client <client id> --wait 30m` in the KyIdentity container, or
   **Resync directory** on the connector (on a hosted server only the latter). It also works while
   the app is switched off.
4. Wait until every removal is confirmed: the command answers `"status":"delivered"` with
   `"pending":0` and `"failed":0` and exits 0. With `timeout` or `failed`, look at the connector's
   **Deliveries** and run it again.
5. Only then open the app, and turn the alert mails on again.

A new person can't get the username of somebody deleted earlier? Older versions
of the apps kept it. Update the app, then run **Resync directory** once on its connector.

## Reconciling after a restore

`kyidentity restore` unpacks a capsule and marks the directory as restored. The next start
invalidates the credentials the capsule carried (sessions, tokens, authorization codes,
step-up and MFA challenges, invitation and reset links, device pairing tokens), closes
out the queued outbound deliveries with a reason, and holds outbound provisioning on
every connector. It records `system.restored` with the counts, naming the connectors you
have to act on now.

Ending every login here is not something the relying parties can see, so the restore
queues a back-channel logout for each login it ends, to the clients that registered a
receiver, and one for every person to each client that has them, because sign-ins made after the
capsule are unknown here. It keeps any logout it already owed. A login that an app may have kept because its
organisation wasn't active (`org_not_active`) ends too, as `sign_in_again`. Expect those
deliveries to go out shortly after the start; a client that is down raises the usual
failed-delivery alert.

After restoring KyIdentity itself, somebody deleted since the capsule was made is active here again.
Before you resume the connectors, delete these people again. If they were **erased** since then, that is
final in the apps: they never open that account again. Delete it and use *Erase now* (Users → status
*Deleted*). Somebody who should have access after all needs a new account; *Erase now* first frees the
username. For 7 days after a restore nothing is erased by itself, so there is time to compare.

A notice that waited for a settled email address when the capsule was made can go out a second time.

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
directory wants now. The exception is removals and MFA resets, which retry and only ever
remove access. Run **Resync** on the connector afterwards: it sends every account's state
again, with versions above any the app has seen, so the app also takes back what changed
there after the snapshot. A connector that was disabled when the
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
connected app to a release that knows `ky_reason` first; a single server needs that too.

Startup does not always stop an older replica from coming back: a build that has schema version
67 but not 62 (67 came out first) still starts on the new schema. So check that none is left.

Don't delete an app's client while people's logouts with `org_not_active` or `sign_in_again` are kept
for it, up to 90 days: they go with it, also if you make the client again, and the app then isn't told when such
a person's own access ends. Turn the app off instead. This lists the clients concerned:

```sql
SELECT client_id, COUNT(*) FROM logout_deliveries
  WHERE reason NOT IN ('', 'access_revoked') GROUP BY client_id;
```

### Going back to an older release

This is for a single server too. **The way back closes with the first sign-out, password
change, suspended organisation, scheduled deletion, app turned off or restore on this release. From
then on, only go forward.**

1. Stop every server on this release, and start none until step 3 or 4.
2. Ask the database whether anything carries a reason the older release would lose
   (`access_revoked` means what a logout without a reason meant):

   ```sql
   SELECT
     (SELECT COUNT(*) FROM logout_deliveries
       WHERE reason NOT IN ('', 'access_revoked')) AS logouts,
     (SELECT COUNT(*) FROM sync_resource_state WHERE reason = 'org_not_active'
       AND system_id NOT IN (SELECT id FROM paired_systems
         WHERE system_type IN ('scim', 'active_directory'))) AS updates;
   ```

3. **Both are 0:** start the older release, then run *Resync directory* for each connector. While
   it runs, suspending an organisation or turning an app off ends the logins as revoked again.
4. **One of them is not 0:** don't start the older release. Start this one again, or a later one
   that has schema version 62, and repair the problem there.

Deleting these rows doesn't open the way back. The older release doesn't know the reason:

- It sends a waiting logout, and in a resync the account update of everyone whose app is off,
  without the reason. The app ends the logins as revoked, and a phone app erases its copy of the
  person's data.
- It doesn't tell an app again about a login that the app kept. If that person signs out
  everywhere later, the app keeps the login. That is so for a logout already delivered, and for
  one whose row was deleted.

A backup from before the upgrade is no way round this for phones: an older release that restores
it signs everyone out without a reason.

You can't hold the way back open while people use the server: an ordinary sign-out closes it.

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
3. No `logout_outage` alert is open. A logout from before the upgrade that is still tried is sent
   without a reason.
4. Note the time, then upgrade.

After:

5. The last old replica has stopped (a new one being ready is not enough). Note the time. The
   rule in step 2 ends.
6. Resync every suite connector: an app may have refused the repeat of an update whose first
   answer was lost.
7. Search the audit log between the two times for anything that turned an organisation or an
   app off:
   - an organisation: `platform.suspended`, `platform.deletion_scheduled`,
     `platform.hosted_expired`, `staff.org_blocked`, and `account.erased` with `"scope": "org"`. The last one is an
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

## Keeping directory updates in order

Every directory update to a suite app carries a version, and the app acts only on a higher
one than it has seen. The version is the time in milliseconds on the database's clock, or the
last one plus one if that is higher. Five things are yours to get right:

- **Pairing an app again:** delete the old connector first, then pair. While both exist, both
  send the app updates, and an old connector still sends what changes in its own scope.
- **A clock that is far ahead:** check the database server's clock before you pair an app
  again or restore. Versions given out under a clock that was ahead stay with the app. After a
  new pairing or a restore, updates are too low for it until real time has caught up. Run
  **Resync** on the connector then. Without a new pairing or a restore nothing is lost:
  versions go on from the last one.
- **A database put back without KyIdentity's own restore**, such as a PostgreSQL snapshot or
  a copied SQLite file: updates still queued in it keep the version they had. Run **Resync**
  on every connector, one at a time; it sends everybody's state again as new updates. Such a
  copy also brings back its old sessions, so prefer the restore in [RESTORE.md](RESTORE.md).
- **Upgrading from a release that numbered updates from 1:** stop every old server before the
  first new one starts. The older release can give an update a version lower than the app
  already has. If both ever ran at once, stop the old ones, then run **Resync** on every
  connector, one at a time. It sends every account's state again, and every deletion and MFA
  reset that is still undelivered. It cannot repeat an MFA reset the app has already answered:
  do the resets made in that time again.
- **Rolling back to such a release:** stop every new server first. The backup from before the
  upgrade holds the old, low versions, and the older release counts on from them, so the apps
  would ignore what it sends. Raise them above everything an app may have seen:

  1. In the database you are leaving, note the highest version it gave out. If that database
     is lost, use 0:

     ```sql
     SELECT MAX(delivery_revision) FROM sync_resource_state;
     ```

  2. Put the backup back. Before the first start, run this on it, with your number in place of
     the 0:

     ```sql
     -- PostgreSQL
     UPDATE sync_resource_state SET delivery_revision = 3600000 + GREATEST(0,
       (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint,
       (SELECT MAX(delivery_revision) FROM sync_resource_state));
     -- SQLite
     UPDATE sync_resource_state SET delivery_revision = 3600000 + MAX(0,
       CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER),
       (SELECT MAX(delivery_revision) FROM sync_resource_state));
     -- both
     UPDATE account_sync_events SET delivery_revision = 0 WHERE status IN ('pending','failed');
     ```

  3. Start the older release and run **Resync** on every connector, one at a time.

  The 3600000 is one hour in milliseconds. It covers versions that the database you are
  leaving no longer shows, those of a deleted connector for example, given out while its clock
  was up to an hour ahead.

  The older release starts from 1 for what the backup does not know: a person who was given an
  app after it was made, or an app that you pair again. The app ignores that. Once the person
  has the app again, or the app is paired, run the first `UPDATE` and **Resync** once more.
  Each run adds another hour. After you upgrade again, do not pair an app again until the
  clock has passed that point: a new connector starts from the clock and would be too low.

## Mailbox addresses that stay unavailable

Hosted platform only. An address an account leaves is never given to anyone else, here or in
KyPost, and there is no switch for it: test and review accounts that are deleted and made
again need a new address each time, or should be kept and reset instead.

- **Aliases and extra mailboxes** that staff add in KyPost are not known here. Reserve the name
  in KyIdentity when you add one, so that nobody can sign up with it.
- **Addresses left before schema version 63** are not recorded, and cannot be filled in later.
  KyPost still refuses them.
- **Mail stopped after an address change** made before schema version 66. KyIdentity doesn't know
  which address KyPost has and refuses every change (`mail_address_in_use`). Settle it by hand:
  first look up the person's address in KyPost, and never take one from memory or from the
  person. Then set `users.mailbox_address` of that account to exactly that address in
  KyIdentity's database, and run **Resync directory** for KyPost.
- **KyPost was set up again without its old mailboxes.** KyIdentity still keeps the addresses of
  everybody the old one knew, because it can't tell. Stop KyIdentity, delete the rows of
  `mail_users`, start it and pair KyPost. Connectors deleted before schema version 66 left no
  record.
- **KyCalendar and KyVault keep a person's address too** (`calendar_address_in_use`,
  `vault_address_in_use`): Calendar's encryption is tied to it, and Vault keeps it for good.
  KyIdentity refuses the change for everybody who may open the app, whether they use it or not,
  and for whoever the app's connector or a recorded sign-in names. It cannot refuse it for
  somebody who no longer has the app and whom no such record names. So on a hosted cell:
  - Pair both apps before the first person signs in. A connector's record stays; a sign-in is
    recorded only for some logins and at most until 33 days after the login ended.
  - After a connector was deleted, or unlinked from its app, change nobody's address, also once
    it is paired again: KyIdentity no longer knows everybody the app has.
- **During an upgrade,** stop every older replica first. One that still runs deletes accounts
  without recording their addresses, and at once instead of after 30 days (schema version 71).
  An older one also still changes an address that Calendar or Vault keeps.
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
