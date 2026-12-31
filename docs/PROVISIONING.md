# Provisioning

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Outbound provisioning

In **Suite sync**, choose **Generic SCIM 2.0** and enter the target's HTTPS SCIM
base URL and its provisioning Bearer token. KyIdentity encrypts the token at rest;
**Replace token** changes it without changing the connector or application identity.
The token is never returned in listings or copied into delivery errors. **Test
connection** performs a filtered Users read; success does not prove write permissions
or that an account has been provisioned.

The target must support `externalId eq "..."` filtering, standard ListResponse totals,
User creation, PUT updates, and PATCH of `active`. Lookup requests ask for the first
two matches: zero permits creation, one identifies the managed account, and more
than one requires intervention. Partial or inconsistent pages fail closed. Responses
are bounded to 1 MiB. KyIdentity sends its stable user ID as `externalId` and stores
the remote ID returned by create or lookup. URLs ending in `/Users` from the old
connection form are normalized to their base URL. Generic SCIM requires HTTPS even
with private callbacks enabled; the existing outbound dial restrictions still apply.

A source account deletion deactivates the remote account with `active=false`; it
never sends DELETE. Local MFA resets send no generic SCIM mutation. Suite products
retain their signed webhook events, including the existing deletion contract.

Per connector/user, only the earliest pending event can begin delivery. Backoff holds
later events for that user; other users and connectors continue. A durable attempt
survives process restart and local user deletion. Unsent claims may expire, but an
attempt whose request was written stays blocked after a lost response, HTTP 408 or
5xx other than 503, or asynchronous acceptance (202), except where the receiver applies by
version ([Sent again without an answer](#sent-again-without-an-answer)). A request that never left (DNS,
refused connection, TLS failure) and 429/503 refusals back off without blocking
([Busy apps](#busy-apps)). A response acknowledging completion
and its event status are persisted atomically. These rules rely on the receiver honoring
its synchronous success/rejection responses; they cannot fence a nonconforming receiver.

Removals are the exception to both the attempt budget and the block. A removal is an
inactive update, a deletion or a group deletion; every receiver applies one
idempotently. It retries with the same backoff, at most 30 minutes apart, until the
receiver accepts it, for as long as it is current (a re-grant supersedes it). A removal
whose answer was lost is resent rather than blocked. A removal queued behind another
write that is blocked waits with it, even past its recovery time: that write may still
land and restore access, so it needs the operator recovery below. The alert stays open
meanwhile. A removal goes ahead of an undelivered MFA reset for that connector, and the
reset follows it with the inactive profile, so a re-grant never reactivates the account with its old factors. If that reset was sent before, it follows as a new event. The same holds for a reset that was being sent when the removal was queued, however it is sent again; if the receiver answered "later", the removal is due at once, not when the reset would have been. MFA resets also retry past five attempts and hold later profile changes in order. An uncertain reset still needs operator recovery, except where the receiver applies by version; it is never treated as an idempotent removal. A reset that the receiver refuses for good (such as 400) stays listed as failing and holds nothing back. **Retry** and **Resync directory** then send it as a new event with a new version and the person's data of that moment, since later updates have passed it; a refused deletion or erasure goes out as a new event too. One that only waits for its next try keeps its event ID and version, unless a higher version was given out for the person meanwhile. Once the person is deleted, a reset carries only their ID, and an update whose attempt has ended is stored without the profile.

#### Sent again without an answer

Some receivers apply an update only if its `meta.version` is above the last one they applied for
the person, also after a removal or an erasure. An unanswered update changes nothing there when it
arrives twice or late, so KyIdentity sends it again by itself: same event ID, version and content,
after the attempt's 60 seconds and with the usual pauses and attempt budget. If something newer for
the person waits by then, that goes out in its place; an MFA reset follows a waiting removal as a
new event. A role that has expired can still go out with such a repeat until the next expiry pass,
at most a minute, like every expiry. A disabled connector, or one held after a restore, keeps its
attempts until it is delivered to again. These connectors are treated so:

- type `kypost` or `kynotes`
- type `suite_webhook`, linked to the app `kydrive`, `kypost`, `kymessage`, `kymessages` or
  `kynotes`
- on the hosted platform also `suite_webhook` linked to `kycalendar`

Every other connector holds the update for an operator, as described above: generic SCIM, Active
Directory, other webhooks, and a self-hosted KyCalendar, whose receiver hasn't been tested against
the conditions below.
A connector is added to that list (`versionedReceivers` in `internal/store/sync_delivery.go`,
pinned by `TestOnlyReceiversThatApplyByVersionAreSentAgain`) only after tests in the receiver's own
repository have shown, through its real sync route, that:

1. the same event sent twice is answered as delivered and changes nothing the second time;
2. after a removal, an older or equal version doesn't make the person active again, also for
   somebody the receiver has never seen, and also with a new event ID;
3. after an erasure, an older version brings nobody back;
4. an MFA reset with a new event ID after a removal leaves the person inactive;
5. when an old update, its repeat and a newer one arrive at the same time, the newer one stands.

**Self-hosted: update the apps before KyIdentity.** The rule needs KyDrive 0.6.1.1, KyPost 0.4.2,
KyNotes 0.4.2 and a KyMessages from October 2026 or later.

In **Suite sync → Deliveries**, inspect in-flight/blocked attempts and read remote state.
**Failing deliveries** lists work given up after five attempts and removals or MFA resets still retrying
past five; the connector's provisioning alert stays open while any of these, or an expired
blocked attempt, remains.
Read-back only reports a matching externalId; it neither proves a request has finished
nor resumes delivery. Signed suite webhooks have no read-back contract.

To recover an expired attempt:

1. Stop **all** KyIdentity worker instances. Confirm at the receiving service that the
   old request has finished and cannot commit later. A timeout or empty lookup is
   insufficient. If this cannot be established, keep the attempt blocked.
2. Restart one instance, open **Deliveries**, and confirm these steps. **Resume delivery**
   requires fresh operation-bound step-up and records the recovery audit atomically.
3. For a lost create, keep the existing create guard unless the receiver explicitly
   confirms no account was created. The separate fresh-create checkbox additionally
   requires an empty externalId lookup before clearing that guard. Otherwise restore
   the account's correct externalId at the target and resume; lookup recovers its ID.
4. When a receiver outage blocked many users, **Resume all expired for this system**
   releases every expired attempt of that connector after the same confirmation, with one
   step-up and one audit (`admin.sync_deliveries_resumed`). It keeps every create guard;
   clearing one stays a per-attempt decision.

The oldest 100 attempts are shown; resolving them exposes the next page. A definitive
4xx rejection (except 408) uses ordinary backoff and the five-attempt budget
(removals and MFA resets have none); Retry-After extends backoff up to 30 minutes. A 503
spends no attempt at first ([Busy apps](#busy-apps)). Do not use resync or disconnect/reconnect
as an uncertain-write recovery mechanism. Stop old-version workers before upgrading;
they do not honor the new persisted fences. Existing remote operations must finish
before the upgraded worker starts.

Known KySecurity product types and **Custom signed suite webhook** use a generated
signing secret shown once. They send bare SCIM user bodies with `syncauth` signatures,
never a Bearer header. Legacy `custom` or unknown types show **Protocol review
required** and retain pending events without spending retries. **Review connection**
requires step-up: select the actual protocol, supplying a target-issued token for
SCIM or retaining the existing signing secret for a suite webhook. Review preserves
the destination URL, connection ID, application linkage and assignments.

### Busy apps

An app that can't take an event now answers `503`, with `Retry-After` if it knows when to
come back. KyIdentity treats that as "later", not as a failure:

- A create or update waits and spends none of its five attempts, for up to 30 minutes from
  the first `503`, whatever `Retry-After` says. After that each `503` counts like any other
  failed attempt. A newer change to the same account or group takes over the time already waited.
- The app gets no other create or update for the length of `Retry-After`, at least 5 seconds
  and at most a minute (10 seconds without the header). For five minutes after that it gets
  them one at a time.
- Removals and MFA resets go out during that time too and keep their own retry schedule. So
  does an update that an MFA reset for the same person waits behind; it is retried within a
  minute, whatever `Retry-After` says.
- A create or update that was being sent when a removal of the same account or group was queued
  is dropped once the app has answered without taking it. The removal goes out next.

An app that only answers busy for about five minutes, without accepting anything, or that keeps one event
waiting for 30 minutes raises the provisioning alert ([Alerts](AUDIT-AND-ALERTS.md#alerts)).

### Provisioning scope

Each connector provisions exactly the users who hold effective access to its linked
application: the access policy, direct and group assignments, user status, app enabled
state and OAuth client state all apply. Existing connectors migrated with the
all-active-users policy keep their whole-directory scope until an administrator
changes it. A user who gains access is created, or reactivated with `user.updated`
and `active=true`, and a user who loses it is deactivated with `user.updated` and
`active=false`; this is the same event a local disablement sends. Accounts are never
deleted downstream. Generic SCIM never creates an account for an inactive state. A suite
app confirms every update with 200, 201 or 204, also for an account it doesn't know. Any other
answer is no confirmation. A 404 is tried again like an outage, unless the body names a
permanent error code. The same holds for other software behind a `suite_webhook` connector: it
has to answer a removal of an account it doesn't have with 200, 201 or 204, or the removal is
tried again without end and the connector shows as failing. Generic SCIM targets may still
answer 404 for an account that is gone.

#### Why an account is inactive

A signed suite webhook with `active: false` also carries `ky_reason`, in a `user.updated` and
in a `user.mfa_reset` that finds the account inactive. Generic SCIM and Active Directory
targets don't get it.

| `ky_reason` | Cause | An app that knows it |
|---|---|---|
| `org_not_active` | the app was turned off, for the organisation or for everyone; the person would still have it otherwise | refuses the person with `403 org_not_active` and keeps their sessions and devices |
| `access_ended` | the account was disabled or ended, or this person lost the app | revokes the person's sessions and devices |

- If both hold, it is `access_ended`.
- When the cause changes, the app gets another update with a higher `meta.version`. After
  `access_ended`, revoke, even though the person was inactive already. After a change to
  `org_not_active` (the person is back, the app is still off), what was revoked stays revoked;
  the person signs in again once the app is on.
- `active: true` lifts either one.
- The update normally arrives before the logout with the same `ky_reason`, which waits for it up
  to 10 seconds ([Back-channel logout](INTEGRATIONS.md)).
- `user.deleted` and `user.erased` carry no `ky_reason`: they always end access.
- After `user.deleted` or `user.erased` the username is free: it can come back under a new
  `id`, for example when the same person is invited again. Match accounts by `id`, never by
  username, and release the username at such a removal. Keep it on every other
  `active: false`: that account still holds it.
- A suspended organisation, or one whose deletion is scheduled, sends no update per person.
  Read its status from `GET /api/suite/orgs`.
- An update without `ky_reason`, or with a value the app doesn't know, means what it always did.
  That includes every update queued before schema version 62. **Don't turn an app off during
  the upgrade, or before the apps know the field:** they would treat everyone who had it as
  having lost it.
- **Update the apps first and KyIdentity last,** on a self-hosted install too.
- Some receivers accept only one body per `meta.version`. If an older replica sends an update
  without the field during the upgrade and gets no answer, they refuse the repeat with the field.
  The person was already switched off by the first one. Resync the connector after the upgrade.
- With several replicas, follow
  [Upgrading to schema version 62](RUNBOOKS.md#upgrading-to-schema-version-62-with-several-replicas).

#### When it happened

A signed suite webhook that ends sign-ins carries `ky_event_at`: when the event itself took place,
in whole Unix seconds, by the clock of the KyIdentity server that handled it. These are
`user.mfa_reset`, `user.updated` with `active: false`, `user.deleted` and `user.erased`. Every other
update, generic SCIM and Active Directory don't have it.

- The signature's timestamp and `meta.version` say when an update was sent, so they are later, by
  days if the app was down. `ky_event_at` is the same at every attempt, also when an administrator
  sends the event again. A removal repeated by `resync-system --removed-only` carries the time of
  the removal (for people removed before version 87 of the database: of the app's confirmation, or
  of the upgrade). After a full resync it is the time of the resync.
- **After `user.mfa_reset`,** end the sessions, devices, app passwords and tokens made up to
  10 seconds after `ky_event_at`, and keep only what is newer than that: the person signed in again
  since. For a sign-in through KyIdentity compare the `iat` of its ID token.
- **Why 10 seconds:** with several KyIdentity servers each uses its own clock, so the server that
  issued a token and the one that handled the reset can differ by a few seconds. At most, somebody
  who signed in again within those seconds has to do it once more. Keep the clocks of all servers
  synchronised ([Running more than one replica](RUNNING.md#running-more-than-one-replica)).
- **After `active: false`, `user.deleted` or `user.erased`** the person has no access: do what the
  update always meant, whatever the time says. It only tells since when.
- An update without the field was queued by an older KyIdentity. End everything then, as before.
- An app that doesn't know the field ignores it. KyIdentity and the apps can be updated in any
  order for it.

A logout token doesn't need it: it names one login by its `sid`, and the `sid` of a "sign out
everywhere" notice has the time in it ([Back-channel logout](INTEGRATIONS.md)).

The access policy preview reports how many users would gain or lose access, which is
the number of downstream account changes a linked connector will receive. Mutation,
audit and provisioning work commit in one transaction. A slower worker pass also
reconciles cascades (client deletion, foreign-key removal) within a minute.

A newer desired state supersedes queued work for the same connector and resource that
has not begun delivery; an attempt that has begun keeps its place and the newer state
queues behind it, so an old create can never undo a later disable. An account removed
before its create was acknowledged (pending, retrying or failed) still receives the
inactive update in the create's place: the app may know the person another way, such as
its own setup or a sign-in. Only a never-acknowledged group is forgotten. The outbox desired-state revision controls supersession and retry revival. User delivery
versions are separate per-resource numbers that only rise, persisted on the first safe claim
and retained for ordinary retries/restarts. Each is the larger of the last version plus one
and the time in Unix milliseconds on the database's clock, so versions keep rising when the
connector is paired again or KyIdentity is restored, and when the clock is set back. Receivers
need a 64-bit number and must not expect the next version to be the last plus one. Explicit operator recovery re-prepares an
MFA reset at a new version after remote quiescence, allowing it to revoke credentials
with current authority even if its uncertain version already landed. Suite receivers receive the delivery version as
`meta.version` (`W/"<n>"`) and should refuse older versions and different events at the
same version. A reset therefore gets its own version without obsoleting profile work.
Old queued resets acquire a version above pre-upgrade state when first safely claimed;
current roles and lost access constrain their profile without rewriting held uncertain
evidence. Conditional
`If-Match` writes to generic SCIM targets are not implemented.

Work that exhausts its attempt budget is not abandoned: each reconcile pass returns it
to the queue with a 30-minute backoff when it still describes current desired state,
and discards it when a newer state has overtaken it. This covers suite webhooks as well
as generic SCIM. Removals and MFA resets never exhaust; they keep retrying. A local deletion is sent to every
enabled connector; only a connector known to hold the account receives the profile,
the rest receive the identifier and `active=false`.

**Resync** re-sends every in-scope account (and assigned group) and never provisions a
user outside scope. It also replays every removal: each account the connector ever held
or was meant to hold (a state row, delivered or not, or a remote ID mapping) that is now
disabled, unassigned or deleted is sent as inactive again, so a target restored from an older
backup cannot readmit it. A signed webhook hears of somebody whose account is gone as
`user.deleted` (`user.erased` if that was sent), as it did the first time, because an app
gives a username back only then. **On a self-hosted install KyDrive then removes the account with
its files, and KyCalendar the personal calendars**, if a restore of the app had brought them back.
Everybody who still has an account here, also disabled, out of scope or not yet activated, gets an
inactive update and nothing more; so does everybody on generic SCIM and Active Directory, where
nothing is ever deleted. Retrying somebody follows the same rule. Repeating a resync queues
nothing extra. Both ask for your password and second factor, because a deletion in an app can't be
undone. The answer, the server's log and the command below say how many people go out as active,
inactive, deleted and erased. **Retry** also sends a deletion at once that waits for its next attempt.
A connector whose status is `disabled` is told nothing meanwhile, erasures included. KyIdentity sets
that status nowhere itself; whoever switches such a connector on again must resync it.
Removals go out first. Everybody else waits until the app has answered each removal queued before
theirs once, in the same organisation. No answer within the time of the request (5 seconds for a suite
app, 20 for SCIM and Active Directory) counts too. So an app that still holds a deleted
person's username gives it up before it hears of the person who has it now. The same order holds for
every other update. It costs a new person one round of about three seconds at most: the queue goes
oldest first anyway, at 50 updates per round and server. If the app answers a create or update with 409 while a removal of
somebody else is still not delivered, the update is tried again within the five attempts instead of
being given up at once.
A deletion or
MFA reset that is still undelivered, also one the app refused, goes out again ahead of them as
a new event with a new version.
One that is being sent at that moment is left alone, and its repeat waits behind it. The repeat of
a deletion always goes out, in case the app was restored meanwhile; the repeat of an MFA reset is
dropped if the app accepts the first.
A refusal stays in the connector's failing deliveries until a newer one is delivered.
After upgrading from a release that numbered updates from 1, run one resync per suite
connector that was ever paired again, or on each if KyIdentity was ever restored. A resync
is delivered at up to 50 accounts every three seconds per server, removals first, and other
updates queue behind it: resync one connector at a time, at a quiet hour.
While it is being queued, sign-ins, sign-outs, token refreshes and directory changes wait, for
every organisation of the install; sessions that exist go on working. On PostgreSQL each of them
waits at most 5 seconds and then fails: people have to try again, and an app gets a 503 for a
refresh and keeps its token. Queueing 10,000 people took 1.3 seconds on a laptop; slower hosts take several times as long.
Installers run the same resync from inside the container with
`kyidentity resync-system --client <client id> [--wait <duration>]`; see
[Resyncing after a downstream restore](INSTALLER-SETUP.md#resyncing-after-a-downstream-restore).
With `--removed-only` it repeats only removals that are due, and to KyPost and KyNotes recent losses of a role, small enough for an hourly timer; those
wait behind every other update, at most 10 per round. A hosted build has only that form. See
[Repeating removals on a timer](INSTALLER-SETUP.md#repeating-removals-on-a-timer).

For KyPost recovery (type `kypost`, or a suite webhook linked to the client `kypost`), `POST /api/admin/systems/{id}/recovery-evidence`
(global admin, operation-bound step-up) returns a nonce-bound complete signed
snapshot for 1–256 requested restored subjects, including explicit inactive
entries and known sync revisions. Version 2 of the same request signs up to 10,000 people in
parts, each with a new number, and `POST /api/admin/systems/{id}/recovery-release` states whose
updates KyPost has not confirmed. See the [wire and operator contract](KYPOST_RECOVERY_EVIDENCE.md).
This does not release either restore hold; a held identity connection refuses export.

### Reconciliation

**Suite sync → Provisioning** shows, per user, what the directory wants (desired), what
was last queued (queued, with its revision), what the receiver acknowledged, what the
last listing observed, the last delivery outcome with its next retry, and whether an
attempt is blocked. **Retry** re-queues one user's current desired state, superseding
exhausted work.

**Preview drift** and **Repair drift** queue a reconciliation job for a generic SCIM
connector. One job runs per connector at a time under a ten-minute lease; a job
interrupted by a restart is re-run up to three times, which is safe because repair only
queues the same idempotent desired-state work delivery already uses. A job walks the
target's Users (and Groups when group delivery is enabled) page by page. Every page
must answer 200 with a stable `totalResults`; a failed page, a short page, duplicate IDs
or more than 20,000 resources makes the run **incomplete**: the accounts that were seen
are recorded, safe attribute repairs may be queued, and nothing is deactivated or
inferred absent.

Only accounts this connector manages are compared: resources whose `externalId` names a
user with effective access to it, a held desired-state row or a stored remote mapping. A
target cannot make itself the holder of an account by naming an arbitrary local user;
everything else is left alone and counted as unrelated. A preview writes nothing but
observations. Repair stores remote IDs learned from the listing; a target ID that
disagrees with a stored mapping the target still lists is counted as a conflict and never
written through. A stored mapping to an ID a complete listing does not hold is dead (the
target was wiped or restored without it): repair replaces it with the listed resource that
carries the same `externalId`, or drops it so delivery looks the user or group up and
creates it again. A wiped target therefore gets its users and assigned groups back from
one repair. A complete run classifies each managed
account as **missing** (desired, absent), **stale** (desired, but inactive or with
different userName, displayName or email) or **orphaned** (active at the target without
effective access). Repair queues a create for missing, an update for stale, an inactive
update for orphaned accounts, re-queues assigned groups and deletes managed groups that
are no longer assigned. Repair always lists afresh; a preview is never applied later.
Repair requires operation-bound step-up. Every repair, scheduled or requested, records an
audit event when queued and another with its counts when it finishes; a preview records
only its request. Listings run on their own worker with a two-minute budget per
collection, so a slow target cannot delay outbound delivery to any connector.

Signed suite webhooks have no read contract. Their jobs record every held account as
**unsupported**, so an acknowledgment is never presented as an observed match.

**Scheduled repair every N hours** in Connection settings queues a repair job at that
interval (0 disables it). The last twenty jobs per connector are kept.

### Offboarding

Disabling an account, deleting it, and (when it ships) an account end date all run the
same transaction: every browser session ends and its back-channel logout is queued,
every token, code and step-up grant is revoked, and an inactive desired state is
recorded for every connector that holds the account, including a connector that only
knows the user through a remote ID mapping and never had a tracked grant. **A deleted account waits 30 days**
([Deleting an account](ACCOUNTS-AND-ACCESS.md#deleting-an-account)): the apps hear an inactive
profile with `access_ended`, and an ordinary active update if it is restored. Only its erasure,
which nobody can take back, sends what apps treat as final, `user.erased` on the hosted platform and
`user.deleted` on a self-hosted install, and then removes the directory row; the
completion state, the remote ID mappings and the audit trail outlive it so retries and
reconciliation still work. A connector with no recorded account still receives a bare
deletion, in case it holds one from whole-directory delivery that predates tracking, and
it appears in the completion view like any other target. Disabling does not send to such
a connector: nothing shows it holds the account, and nothing is hidden from the view. Re-enabling records a new desired-state revision, so a deactivation still in
flight cannot land after the reactivation, and the user must sign in again.

**Users → Offboarding status** (also opened automatically after a delete) shows, per
connector, what was queued, whether the connector acknowledged it, and what the last
listing observed, with attempts, next retry and a retry button; below it are the
sign-out notifications. The summary reads *Pending* while any target is outstanding,
*Acknowledged* once every connector and app accepted its delivery (decided over every
delivery, not just the ones listed, and recorded on the connector's state row so it
survives outbox pruning), and *Complete* only when a later listing verified
the account inactive or absent at every connector. A
connector whose listing is unsupported can be acknowledged but never verified, and a
connector whose later listing still shows the account active is marked *Still active at
target* and counts as neither; the view says so rather than rounding up.

### SCIM Groups

Generic SCIM connectors may enable **Deliver SCIM Groups** under Connection settings.
Every group assigned to the connector's application is created at the target with the
group's ID as `externalId`, its name as `displayName`, and `members` holding the
target's IDs of in-scope members that already exist there. Membership, rename, scope
and assignment changes replace the whole member list; a member's first acknowledged
create re-queues its groups. Stored group mappings are re-verified by `externalId`
before every write, and only 200/204 completes a write. Unassigning or deleting a
group deletes the remote group (404 is accepted). Disabling the flag leaves remote groups untouched. Group attempts
appear in Deliveries with the group ID as the resource; read-back and lost-create
recovery use the Groups collection. Suite receivers never receive group events.

## Inbound SCIM

An upstream directory can own accounts here over SCIM 2.0. **Administration → Inbound
SCIM** creates a connector and issues its Bearer tokens (shown once, stored as hashes,
`read` or `write` scope, last use recorded, revocable at any time; issue a new one and
revoke the old to rotate). The base URL is `<issuer>/scim/v2`. Connector tokens work
only there: they never authorize the browser API, and a browser session never
authorizes SCIM. Every request is rate limited per connector, and failed
authentications per address.

**Supported profile.** `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`
describe exactly this: Users only; create, get, list with one exact-match filter
(`userName`, `externalId`, `emails.value` or `id` with `eq`), `startIndex`/`count`
paging up to 200, replace, PATCH with `add`/`replace` of `active`, `userName`,
`displayName`, `name` and `emails` (single or path-less operations, 50 at most, applied
atomically), and DELETE. KyIdentity keeps only a display name: `name.givenName` and
`name.familyName` paths (Entra's default mapping) are accepted and ignored, so the
display name stays the upstream's `displayName`. A `remove` (Entra sends one when a value
is cleared) is accepted and changes nothing; the rest of the PATCH, such as
`active=false`, still applies. `remove` of `userName` or `externalId`, or without a path,
is refused. Weak ETags are returned and honoured on `If-Match`; a stale
version is refused with 412. Bulk, sorting, other filters and other attributes are
refused with a SCIM error rather than ignored. Password provisioning is unsupported and
a `password` attribute is rejected outright; `roles` are ignored.

**Ownership.** An account the upstream creates is keyed by connector plus its immutable
`externalId`; a changed `externalId` is refused. It starts pending with no credential,
like any invited account: an administrator issues its activation link (or mail delivery
does), and only then can it sign in, be provisioned or hold app access. No activation
link is issued while the upstream marks the account inactive or a local override holds,
and activation never outranks either: the password is set, the status follows the
source state. `userName`,
`displayName`, `name`, the primary email and the `active` flag belong to the upstream
and are read-only for local administrators; role is a local decision the upstream
cannot make. A clash with an existing username or email, local or from another
connector, is a 409, and so is a `userName` equal to some account's email or the
reverse: an upstream never takes over or shadows an account. A connector sees and
touches only its own accounts. DELETE deactivates; nothing is erased.

**Overrides.** A local administrator disabling an upstream account sets an override the
upstream's `active: true` cannot lift; enabling it locally lifts the override and takes
effect only if the upstream also wants the account active. Upstream deactivation runs
the full offboarding transaction. Local accounts, including emergency administrators,
are outside every connector's reach by construction.

**Groups.** `/scim/v2/Groups` maps onto the flat directory groups: create, get, list
with one exact-match filter (`displayName`, `externalId` or `id`), replace, PATCH and
delete. A group's `displayName` and member set belong to the upstream; every member it
adds must be a User of the same connector (a local account, another connector's account or a
group is refused with a clear SCIM error and nothing is applied), and nested groups are
refused. A member a local administrator added never blocks the upstream's writes; it stays
until an upstream write leaves it out. A PATCH is validated in full and applied as one replace, so an invalid
operation anywhere means nothing changes. Weak ETags apply as for Users. Deleting a
group removes what its memberships granted and never deletes a user. A group with a
required MFA policy is refused to the upstream for any change, its name included, since
only a local administrator with a compliant sign-in may change such a group. One request
carries at most 1000 members; a conditional write (`If-Match`) is re-checked inside the
write transaction, so two writes that read the same version cannot both land. Locally, an upstream group's name is
read-only (`source_owned`); its description stays local. Group membership drives app
assignment and downstream provisioning exactly as local membership does.

**Setup.** Create the connector, issue a write token, and add a SCIM provisioning target
in the upstream directory with tenant URL `<issuer>/scim/v2` and the token as the Bearer
secret. Map `userName`, `externalId`, `displayName`/`name`, the primary email and
`active` for users, and `displayName`, `externalId` and `members` for groups; do not map
passwords or roles. Provisioned accounts appear pending on the Users page and take an
activation link; groups appear on the Groups page marked SCIM. Every SCIM write is in
the audit log under `scim.*` with the connector as actor. The supported profile is
proven by the protocol test suite and a local curl run only; it has not yet been
validated against a real upstream tenant, so do not claim compatibility with a
particular directory product until that run is recorded.

**Disconnecting** a connector requires a choice for the accounts it owned: keep them as
ordinary local accounts as they are, or disable them first. Disabling is refused when it
would leave no active administrator. Its groups become ordinary local groups, its
tokens die with it, and the choice is audited.
