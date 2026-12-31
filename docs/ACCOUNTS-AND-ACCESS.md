# Accounts and access

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Onboarding and passwords

**Guided hosted setup (not open for signup).** The private platform route
`POST /platform/v1/orgs/onboarding` reserves a hosted consumer org and pending holder
without mailing an invite. The browser opens `/onboarding#grant=…` on KyIdentity. The
password is set there with OPAQUE, so KyIdentity never receives it: the onboarding grant
authorizes the OPAQUE registration, which then grants only a short-lived setup credential,
not a normal sign-in. The OPAQUE client is not built yet, so the page shows the password
step as a placeholder. A verified recovery contact, a working passkey or KyAuth factor,
and Emergency Kit setup are still required before activation. Leave billing admission
closed. Passkey-first reservations use their existing routes and activation clock.
Until the setup deadline the holder can come back by signing in: without a second factor that
continues the setup, with one the same passkey or phone must confirm first. Coming back never
moves the deadline; after it the holder signs up again.

The platform org read identifies this lane with `hosted_signup_mode: "guided"`.
When a setup commits all requirements, the same write activates the holder, records
`onboarding_completed_at` once, and queues `org.onboarding_completed` through the signed
platform outbox. Guided expiry compares that exact timestamp; absent completion it requires
the original setup deadline to have passed. Hosted conversion uses `resume-hosted` with
the recorded deletion deadline and cannot revive a never-completed reservation.

**Agreement at first setup (hosted customer organisations).** Everybody who sets up an account
in a customer organisation agrees to the EULA and confirms having read the Privacy Policy, once.
The box is greyed out until the person has opened both documents from the page. The server can't
prove that somebody opened or read them; it only checks that the setup names the current versions,
and refuses it with `409 agreement_required` before a password or a passkey is stored, so the same
link still works. The versions are the documents' "Last updated" dates, `KYIDENTITY_EULA_VERSION`
and `KYIDENTITY_PRIVACY_VERSION` (`YYYY-MM-DD`). They are never fetched: change them when a
document changes. A hosted build doesn't start without both. While servers have different dates,
a setup that meets two of them is asked again. `user_agreements` keeps the time and the versions,
no IP address and no browser, and the row goes when the account is erased.

Not asked: the holder whose agreement billing passed on (`holder_agreement`, see
[SUITE-DIRECTORY.md](SUITE-DIRECTORY.md)), also if the versions here are newer by then; staff
accounts; anybody whose account was set up before; and recovery, a new device or a password reset.
A server with one organisation shows and stores nothing, and refuses to start with these settings.

**Plan-holder application access.** Platform org creation gives its holder ordinary
assignments for the requested apps whose entitlement, application and OAuth client are
enabled. These grants commit with org creation and the `platform.holder_apps_assigned`
audit row. The pending holder is disabled, so the grants provide no application access
or active provisioning before activation. Guided signup activates only after all setup
requirements complete. App modes, app roles and other members' assignments are unchanged.
Later entitlement changes do not automatically assign existing members.

**Apps for a new member (hosted customer organisations).** A new member gets an ordinary
direct assignment for every app the organisation has enabled at that moment, in the
transaction that creates the account, whether the account holder adds them in the billing
portal or staff add them under Users. The assignments open nothing until the member
activates. The billing portal's own client (`KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID`) is left
out: billing belongs to the account holder. While that setting is empty or names no
registered client, the server cannot tell the portal from the other apps, so new members get
no apps at all: the server logs a warning at start, *Create user* says so, and staff assign
apps by hand. *Create user* lists the apps, all ticked; untick
one to withhold it. To take an app away later, use App connections › Manage access › Remove
direct assignment. Nothing but creation adds these assignments, so a removed one stays
removed: activation, disabling and enabling, adding the same member again, and turning the
app off and on for the organisation do not bring it back. An app enabled for the
organisation later goes to members added from then on; existing members keep what they have,
and staff assign it to them or to a group. The audit rows are
`platform.member_apps_assigned` and `admin.user_apps_assigned` (opaque IDs only). Members
owned by a SCIM or HR source get none: assign the apps to the groups that source manages.
Staff accounts, administrators and self-hosted installs are unchanged.

To repair a holder created before this behavior, run inside the hosted container with
its normal server environment (including database and mounted keys):

```sh
kyidentity backfill-holder-apps --org CUSTOMER_ORG_UUID
```

This operator command requires an active customer org and an active, non-pending ordinary
holder. It adds missing direct assignments for enabled entitled apps and records
`platform.holder_apps_backfilled` in that org's audit log with actor `kyidentity-cli`.
The JSON result reports `assignmentsAdded`; repeating it returns zero. Existing grants,
including their expiry times, stay intact. Staff orgs and other members are excluded.
The command does not deploy or change the plan; verify the holder's launcher and sign-in
after repair. No repair runs automatically at startup.

For a local billing integration test, set `KY_TEST_GUIDED_BILLING_EVENTS_URL` to the
billing fixture's loopback `http://IP:PORT/kyidentity/events` URL and run
`go test -count=1 -v ./internal/api -run '^TestGuidedBillingFixture$'`. The fixture
prints ephemeral listener URLs and test credentials. Provision on its private platform
listener, then on the same listener call `POST /__fixture/onboarding/credential` with the
raw grant as `Ky-Test-Grant`. It stands in for OPAQUE registration and returns the setup
credential as `setup`. Pass that as `Ky-Test-Setup` to `POST /__fixture/onboarding/email`
or `POST /__fixture/onboarding/sms`. Use the fixture control bearer for those calls and for
`POST /__fixture/flush` (deliver signed events) and `POST /__fixture/stop`. The fixture
uses a disposable database and synthetic credential, contact, factor and kit proofs. It
never sends email or SMS, and it does not prove sign-in or recovery. The fixture routes
are not compiled into the server.

**Inviting.** Creating a user without a password invites them: the account is pending
and disabled, holds no credential at all, and cannot sign in, be provisioned or hold app
access until an activation link sets a password. Users → the link button issues the
link (step-up required); it is shown once for hand-over, or mailed when mail delivery is
configured. Activation links last 24 hours, reset links 30 minutes, and a new link of
the same kind retires the previous one. The token is stored as a hash; emailed links also
retain their canonical recipient so they can only prove that same current primary.
In a hosted customer organization, the invitation also tells a member that the person who
manages the organization's account can see their email address. The account holder's own
invitation does not say this, and neither does any mail from a self-hosted server.
On a single-tenant install, changing the email of somebody who uses Mail needs a confirmation:
if Mail hosts their mailbox at that address, it can't move it yet, and they are locked out of
their mail until the old email is back. An upstream directory (SCIM) can't confirm, so its
change is refused until an administrator makes the same change under Users › *Edit user*.
This never holds up disabling the account: a new email in the same change is left out, and
the account keeps the one Mail has. The same goes for an upstream's change that enables the
account again.

**An email kept this way is unsettled.** The other email says that the old address may be
somebody else's by now. So it counts as unverified, links mailed to it before stop working, and
no link, alert or notice goes there, also when only the upstream's change was refused, for
whatever reason and whether or not the person uses Mail. Alerts and notices wait and are sent within about an hour after the email is
settled; a notice waits 30 days at most. It can't be chosen as a new alert recipient either. The person can still sign in. It is settled when the upstream names the kept
address again, or when an administrator ticks the box under the email in *Edit user* and saves
it, or the right one.
That decision lasts while the upstream goes on sending the same other email.
Until then an administrator can hand a link over personally. Such a link stops working
when its account gets a delegation or administers an app; the administrator makes a new one. After that, "forgot password" works
again once the person has used a link mailed to the address.
Changing the primary or moving a suite mailbox expires outstanding emailed links.
Recipient canonicalization preserves local-part bytes and normalizes the domain.
Domain case-only edits, including external plus addresses, retain verification and links.
Local-part case changes require fresh verification and links.
The raw link never appears in the audit log. A link is only redeemable while the account is
still in the state it was issued for, and every link dies when access is revoked: to
cancel an invitation, use the account's Revoke Sessions action (or delete it); setting a
password on a pending account also retires its activation link. Opening a link only shows the form; submitting it
spends the token and sets the password in one transaction, so a mail scanner that
follows the link changes nothing. Activation makes the account active and, when the link
was mailed, records the address as verified; the page then signs the person in, leads
them through any required factor enrollment and signs them in again with that factor,
which opens their apps ([First sign-in](#first-sign-in-of-an-invited-member)). Only the link activates a pending
account: an administrator never sets a password, and flipping its status alone is refused.

**Hosted accounts hold a second factor (owner, 10 Dec 2026).** On the hosted (multi-tenant)
platform every org, whatever its plan, requires a passkey, a six-digit code or KyAuth
approval with no grace, and its administrator cannot relax that. A member without one
signs in only to the enrollment session, so a new account enrolls before it reaches the
dashboard or any app. Recovery codes never count as the factor. Keyring changes there
need a step-up that proved the factor. A self-hosted install has no such rule: its
operator's enrollment policies decide.

<a id="first-sign-in-of-an-invited-member"></a>**First sign-in of an invited member.** After
the activation form the page signs in with the password just chosen. If a policy asks for a
second factor, it shows one page, *Add a second factor*, naming the account, with only the permitted methods,
then ends that restricted session and signs in again with the password and the new factor.
The restricted session itself never gains access: the apps open only through that second,
complete sign-in. While a grace period runs, the step can be put off with *Not now*. The
browser keeps the typed password in memory only, for at most ten minutes while the factor is
set up and ten more on the sign-in page that follows, and drops it on
any sign-out it did not make itself; after that the page asks for it again. A link opened
beside a live session signs nobody in and ends on *Your account is ready*. The same page
serves every later sign-in that a policy restricts.

**Given passwords (data from before OPAQUE).** A password the account's owner did not choose,
which an earlier release let a bootstrap setting or an administrator set, must be replaced
at the next sign-in. No release with OPAQUE sets one. Sign-in, MFA included, succeeds but opens only **Choose a new
password**. Until the change, the session can read `GET /api/auth/me` (which reports
`passwordChangeRequired: true`), step up for the change, call `POST /api/user/password`,
enroll a replacement factor (for a sign-in with a recovery code, whose step-up cannot
authorize the change), and sign out. Every other API answers `403
password_change_required`, `/oauth/authorize` returns `interaction_required` to the app, no
code or token is issued, and the account's earlier tokens stop validating. The given
password is entered once more, in the step-up dialog; the form itself asks only for the new
one, which must differ from the given one. The change clears the flag, ends every other session, token
and app grant, and is audited as `user.password_changed` with `required: true`; a reset link
also clears it. Invitations, setup-created accounts (`apply-setup`) and an administrator
setting their own password are not flagged.

**Upgrading.** The first start of this version flags, once, an existing bootstrap
administrator still on its first password, audited as `system.password_change_required`. It
is identified by its `admin.user_created` audit row from the `bootstrap` actor with no later
`user.password_changed`, `auth.password_reset` or password-setting `admin.user_updated` row;
or, once retention has pruned its creation row, as an administrator whose row was never
modified. Nothing is reset: the account still signs in with its current password, then
chooses a new one. Setup-owned and SCIM-owned accounts are never flagged.

**Passwords.** Settings → Account → Password changes your own password after a
step-up; every other session, token and app grant ends, this browser stays signed in.
Changing it clears a required password change.
"Forgot your password?" on the sign-in page always answers the same way whether or not
the account exists or mail is configured, is limited per address and per account, and
mails a 30-minute reset link when it can. Redeeming a reset link signs the account out
everywhere and clears the lockout counter; it never removes a second factor. Losing a
factor is a recovery-code sign-in or an administrator MFA reset, not a password reset.
Hosted, an MFA reset is refused (`409 only_passkey`) for an account that has no password:
its passkey is all it signs in with. There is no reset for such an account, and the link above
isn't sent to it either.

**Getting back in after losing a phone (hosted).** The portal tells a customer when losing one
sign-in method could lock them out, and what to do: save new recovery codes, add a second
passkey, remove an unused one when the account holds ten, or ask the administrator when the
organisation's policy allows none of these. Recovery codes count once the person has typed one of
them back; the code stays unused. The notice never stops a sign-in. An account without a password
removes a passkey only after confirming with a different one (`409 other_passkey_required`), and
only if two are left (`409 recovery_not_ready`), so it needs three to remove one.

On a hosted server the same link opens a form for the sign-in address and the recovery
contact. A plan holder who signed up alone gets a 15-minute link to `/recover` by email, or a
five-minute code by text or call; a passkey works too. Either leads to a new password within
ten minutes, and the next sign-in uses the factor already set up. An invited member enters the
verified email address they sign in with as the contact and gets a 15-minute reset link; the
passkey way is not for them. The answer is always the same and is written before any lookup. At
most three messages a day go to one contact, one a minute, whoever asked. A reset ends every
session and does not bring back encrypted data; the reset page says both.

An unfinished sign-up continues after signing in again. Once the passkey or phone is set up, that
same one has to confirm. When the sign-up completes, any other passkey or phone that was begun and
never confirmed is removed.

**Signing out everywhere.** Settings → "Sign out other sessions" signs out every other browser
and closes the sessions your apps opened from any earlier sign-in, also when that browser
session has already expired. A password change or reset and an administrator's Revoke sessions
do the same. All three also disconnect the computers and phones linked to KyDrive: syncing
stops and each shows that it must be linked again. After "Sign out other sessions" and Revoke
sessions, phone apps delete their copy of the person's data and linked computers the files they
synced, also those not signed in again since an earlier password change; what was never uploaded
stays. A password change or reset deletes nothing. Ending one other session in the list deletes
the copy only on the phone that was signed in with it, and signing out yourself deletes none.
Tokens made before that moment end too: for AI agents in KyPost, bots in KyMessages and
services in KyDrive. Each needs a new one. Signing out of one browser ends only that sign-in:
no device is disconnected and no token ends. This needs the app versions named in
[Update order](UPGRADES-AND-RECOVERY.md#sign-out-everywhere).

**Lockout.** Ten failures, with no 15-minute gap between them, lock an account for 15
minutes. Wrong passwords (at sign-in and step-up) count per client address (an IPv6 /64),
so a stranger's guesses lock out only the stranger's address, never the owner signing in
from elsewhere; a spray across many addresses raises the repeated-login-failures alert.
Every password attempt also counts for the account from every address. Fifty wrong ones
with no 15-minute gap between them never lock the account, but from then on the right
password alone no longer signs in, because the spray may have found it. An enrolled second
factor is asked for as usual. An account without one gets `403 second_factor_required`
until the password is reset (by recovery or an administrator), which clears the count; a
passkey sign-in still works meanwhile. The sign-in puzzle for that name goes to the
proof-of-work ceiling. Wrong second factors (at sign-in and step-up) count for the account from every
address, since only someone holding the password can make them. A quiet 15 minutes
starts a new count; a full sign-in clears that address's count and the second-factor
count, so a known password does not buy fresh TOTP guesses.
Each sign-in allows five second-factor attempts. A locked, disabled, pending or unknown
account gets the same `401 invalid_credentials` as a wrong password, at the same hashing
cost, even with the right password; only the audit row says which. A locked account that
already passed its password learns it is locked at the second factor (`429
account_locked`). Each password hash takes 64 MiB, so
hashing runs as many at a time as fit the container's memory limit (cgroup v2
`memory.max`) next to the rest of the server: one in a 512 MiB container, five at 768 MiB,
eight (the most) from 1 GiB or with no limit. Past that, requests wait up to three
seconds, then get `503` with `Retry-After`, which never counts as a failure.

**Memory under load.** Under a memory limit the server also sets Go's soft memory limit,
unless `GOMEMLIMIT` is set: 90% of the container's limit less 192 MiB for what Go does not
count, but at least half the limit. And it bounds its open connections: 256 on the public
listener (more when `KYIDENTITY_MAX_INFLIGHT_REQUESTS` is raised, but never more than a tenth
of the memory limit can hold at 256 KiB each), 32 on the platform listener. An idle connection
makes way for a new one. When every place has a request, `/livez` and `/readyz` are still
answered and other new requests get `503` with `Retry-After`. Without
a memory limit nothing of this applies. Give KyIdentity 1 GiB in production, and at least
768 MiB.

**Push sign-in limits.** A user has at most one pending login push; a second sign-in
while it is live sends none (the browser falls back to the other factors) until it is
answered or expires. Login pushes are capped at five per user per hour. Three login
pushes denied or left to expire within an hour record `auth.mfa_push_fatigue`, which
raises the `push_fatigue` alert: someone else may know the password.

**Email verification.** `email_verified` in ID tokens and userinfo is true only after a
link mailed to the address was redeemed; existing addresses start unverified. Changing
an address clears verification and retires every outstanding link.

**Mail delivery.** Administration → Mail delivery holds one SMTP relay (host, port,
STARTTLS or implicit TLS, sender, optional credentials). The password is stored
encrypted with the deployment key and is never returned; a blank password keeps the
stored one only while host, port, username and transport are unchanged, so the stored
credential can never be pointed at a different relay, and a blank host turns delivery
off. "Send test to me" mails the signed-in
administrator and audits the outcome. Cleartext SMTP is not offered: a relay without
STARTTLS is refused before any credential is sent. Without mail delivery every link is
handed over by an administrator and self-service reset is unavailable.

**Branding.** Administration → Branding sets the organisation's name (up to 64 visible
characters) and logo, shown on the sign-in page and in the brand at the top of the menu
instead of the KyIdentity name and mark. Only global administrators may change them; no
step-up is asked, since branding grants nothing, and every change is audited
(`admin.branding_name_changed`, `admin.branding_logo_uploaded`,
`admin.branding_logo_removed`). The logo must be a PNG or JPEG of at most 128 KiB and
512 × 512 pixels. The server decodes and re-encodes it, so only the pixels are kept, and
serves it under a sandboxing Content-Security-Policy. SVG, custom CSS and scripts are not
accepted, and the page's Content-Security-Policy is unchanged. `GET /api/branding` returns
`{"name","logoUrl"}` without sign-in, for the sign-in page; other suite products could
read it there too, but none does yet.

**Suite settings.** Administration → Suite settings holds two platform-wide values every suite
app reads (contract: `docs/SUITE-DIRECTORY.md`). *Mail domains* lists the domains users'
addresses use (for example `example.com`; IDNs are stored in punycode, at most 50, no
duplicates); changing it asks for step-up, is audited as `admin.suite_email_domains_changed`
and reaches apps only through the authenticated `GET /api/suite/email-domains`. KyIdentity
does not refuse sign-in addresses outside the list. On the hosted (multi-tenant) platform the
list also bounds members' mailbox addresses (below), and a domain one of them uses cannot be
removed.

**Mailbox address (hosted platform only).** A member of a hosted customer org (any paid plan) may
have a mailbox address: where KyPost delivers their hosted mail. It is separate from the
sign-in email, which still receives activation and reset mail. It must be on a suite mail
domain and unique across the platform, including against every other account's sign-in
email. It is set once when the member is added; afterwards only staff change it, under
Users › ⋯ › *Mailbox address*, with step-up, audited as `admin.user_mailbox_address_changed`
(old and new domains only). It cannot be cleared. **Once the member uses Mail, the address
stays:** Mail can't move a mailbox to another address yet, so a change would lock them out of
their mail, and KyIdentity refuses it. If an earlier change did that, save the previous address
and tick that they had it before. An address KyIdentity has no record of for this person is
refused ([the runbook](RUNBOOKS.md#mailbox-addresses-that-stay-unavailable) covers changes from
before schema version 63). An address a member leaves, by deletion or
by a change, is not given out again; the page says it is in use. A single-tenant install never shows or
stores one. Contract: `docs/SUITE-DIRECTORY.md`, "Mailbox address". *Default theme* picks the theme every app applies
until a user picks their own; the user's choice always wins. It is display only, so no
step-up is asked; it is audited as `admin.suite_default_theme_changed` and public at
`GET /api/appearance`, which the sign-in page reads.

## Directory groups

Administrators can create, rename and delete groups under **Groups**, manage each group's
members, or open membership controls from a row in **Users**. Names are trimmed and unique
under the directory's SQLite `NOCASE` collation; renaming preserves the group's stable ID.
Membership does not change the user's global role. Group assignments grant app access;
SCIM Groups delivery is available per generic SCIM connector; see Outbound provisioning.

Group and membership mutations require a single-use step-up grant for their exact method
and path and commit with their audit event. Repeated add/remove requests are idempotent;
each accepted request is audited. Deleting a group or user removes its membership rows.

| Method and path | Purpose |
| --- | --- |
| `GET /api/admin/groups` | List groups; optional `userId` annotates each group's `member` flag for that user. |
| `POST /api/admin/groups` | Create a group from `name` and `description`. |
| `PUT /api/admin/groups/{id}` | Replace the name and description. |
| `DELETE /api/admin/groups/{id}` | Delete the group and its memberships. |
| `GET /api/admin/groups/{id}/members` | List members; `includeNonMembers=true` includes candidates to add. |
| `PUT /api/admin/groups/{id}/members/{userId}` | Ensure the user is a member. |
| `DELETE /api/admin/groups/{id}/members/{userId}` | Ensure the user is not a member. |
| `GET /api/admin/groups/{id}/suite` | Suite group settings: `enabled`, `slug`, and each app's `enabled`. |
| `PUT /api/admin/groups/{id}/suite` | `{enabled, apps?}`: create shared resources for the group in suite apps; omitted apps keep their setting. |

**Suite groups.** "Create shared resources for this group" (off by default) makes every
suite app that supports it give the group one shared resource: a KyDrive workspace, a
KyCalendar group calendar, a KyMessages room and, opt-in per group, a KyPost distribution
list. Hosted KyDrive has no group folders yet, so it isn't offered there and a request for it is
refused. Members are the group's active everyday members who also have access to that app;
dedicated administrator accounts never are. Turning the group or one app off, or deleting
the group, archives the resource in the app (read-only, kept, no members); nothing is ever
deleted. A deleted group's slug is never reused. Apps read the state from
`GET /api/suite/groups` ([SUITE-DIRECTORY.md](SUITE-DIRECTORY.md)) about once a minute, so a
removed member loses access within a minute or so. Design:
[2026-11-15-suite-groups-design.md](superpowers/specs/2026-11-15-suite-groups-design.md).

Both list endpoints accept `limit` (1–100, default 25), `offset` (0–1,000,000, default 0),
and `q` (up to 200 characters). Group search matches names; member search matches username,
display name or email. Responses include `total`, `limit`, and `offset`, with results under
`groups` or `users`. Counts and results share a database snapshot. Membership and deletion
audits retain the group name and, for membership changes, the username captured in the
mutation transaction. Names allow 1–128 characters, rejecting control/format marks,
private-use characters, and whitespace other than ordinary spaces. Descriptions allow up
to 2048 characters without Unicode format marks. All routes require an active administrator;
member lists expose only public directory fields.

## Delegated administration

Global administrators (`role: admin`) hold every permission and are the only ones who
can delegate. Users → the delegation button on a user sets fixed, narrow permissions
for an ordinary account; each is read on every request, so removing one takes effect
on that user's next call without waiting for their session to end.

| Delegation | May | May not |
|---|---|---|
| Helpdesk | List users and groups; view a user's sessions and offboarding status; reset MFA, revoke sessions and app grants, retry logouts, issue activation and reset links, for ordinary users | Touch an administrator's or another delegate's account in any of those ways; reset, revoke, retry or issue a link for somebody who administers an app, directly or through a group; create, edit or delete users; assign privileges |
| Auditor | Read every administration page: users, groups, app connections, provisioning, connectors, clients, policies, mail settings, backup status, audit log | Change anything, including step-up protected writes and the recovery capsule export |
| App owner (per app) | List users and groups to pick principals; see the owned app's access, roles and access explanations; assign users and groups to the app; create and delete its roles and map principals to them; decide access requests for the app | See or touch any other app; change the app's access mode, authentication policy, claim switches, links, OAuth credentials or provisioning connection |

On a hosted (multi-tenant) server the deployment sets the app connections, so nobody deletes an
app's role or decides an access request there.

Everyone holding a delegation falls under the *administrators* MFA enrollment policy
from the moment it is granted: a required policy restricts their session until they
enrol, and a user who cannot satisfy it cannot be delegated to. Nobody but a global
administrator can change delegations, global MFA policy, connector secrets, mail
settings, recovery material or OAuth credentials. Writes keep their step-up
requirement and audit row (`admin.delegations_updated` records each change). Ownership
names an app record; unlinking a connection into a new record ends ownership of it, so
re-delegate after an unlink. The `GET /api/auth/me` answer carries an `access` block
the SPA uses to show the pages a delegate can use; the server enforces every route.

## Expiring access and account end dates

A direct user assignment on an app connection and a membership in a group can each
carry an expiry instant; an account can carry an end date. The operator enters a
wall-clock time in their own zone and the page shows the exact UTC instant beside it,
so a DST edge or a wrong zone is visible before it bites. Instants must lie in the
future; repeating the grant moves or clears its instant.

Expiry is decided where access is decided: the access views exclude an expired grant
and an ended account on every authorize, token exchange, UserInfo and provisioning
decision, so it holds even with no background work running. Access is a union, so an
expired grant changes nothing while another live grant remains, and a token issued on
bounded access ends with that access (`expires_in` and the ID token `exp` stop at the
latest live grant, capped by the account end date).

The expiry follow-up runs at start and once a minute: it removes expired assignments and
memberships (roles mapped through the group end, MFA policy requirements lift), revokes
the tokens and codes that depended on them, sends back-channel logout to the apps that
saw those logins, deactivates the downstream accounts, and ends accounts past their end
date (disabled, not deleted; sessions and grants revoked; profile deprovisioned). Every
removal writes an audit row with actor `expiry`. Each item commits on its own: one row
the follow-up cannot process is audited as a `*_failed` row with outcome `failure`,
returned to the log, and retried next minute, while everything else due still lands.
The rows themselves are the persisted due work, so a restart drains overdue expiries
first and an instant extended before the follow-up runs is simply not due. The last
active administrator, counted as an administrator whose end date has not passed, can
neither be scheduled to end nor ended by the follow-up: the schedule is refused with
`cannot_remove_last_admin`, and an end date that would remove the last administrator is
cleared and audited as `account.end_refused`. Over the API, omitting `endsAt` keeps the
current schedule; an empty string clears it.

## Deleting an account

**Users → Delete** ends the account's access at once and erases the account 30 days later. The
question before it names the day and what each app does then.

| | At the deletion | For 30 days | At the end, or with *Erase now* |
|---|---|---|---|
| Sign-ins, tokens, links | end | none | none |
| Account, keys, two-step methods, roles, groups | stay | stay | gone |
| Username, email, mailbox address | taken | taken | free; a hosted mailbox address stays retired |
| Suite apps are told | access ended | nothing | hosted: erase this person's data; self-hosted: the account is deleted |
| Generic SCIM, Active Directory | disabled | nothing | stays disabled |
| Seat (hosted) | free | free | free |

- **Users → status *Deleted*** lists the accounts with their day. *Restore* gives an account
  back as it was, if the organisation has a free seat. The person signs in anew everywhere;
  data that was only on their phone, app tokens and connected computers don't come back. Neither do
  KyDrive's public and guest links, which KyDrive ends for good with any loss of access; the person
  gives out new ones. Files, folders shared with colleagues, calendars, their shares, mail, notes
  and chats are as they were.
- ***Erase now*** ends the wait: use it when somebody else needs the name. It asks for the
  username and can't be undone. Both actions need a step-up. On the hosted platform only the
  account holder erases a member early; staff can restore one.
- Nobody signs in to a waiting account, resets it, or reads its keys, and nothing about it can be
  changed. It counts as no administrator. An upstream directory can't bring it back either: until
  *Restore*, only its active flag is taken over, and the audit entry says which names were kept
  (`usernameKept`, `emailKept`, `displayNameKept`). Its next update after that applies in full.
- **What only that person manages stays without a manager until then,** for example a notebook they
  alone own. The apps settle that at the end.
- An account that was never activated is erased at once.
- Nothing is erased while an organisation is suspended or waits for its own deletion, and
  7 days are left at least when it comes back, or after this server is restored from a backup.
- The log keeps what administrators did, by ID. `account.erased` names who deleted the account.
- The clock is the database's. When it jumps by more than a day, or the server was off that long,
  erasures wait another day.

**What a self-hosted erasure removes in the apps.** They know no erasure yet and are told
`user.deleted`: KyDrive deletes the person's files, KyCalendar their personal calendars. KyPost,
KyNotes and KyMessages close the account for good and keep its data. People deleted before schema
version 71 were announced that way at the time; nothing more is sent about them. On the hosted
platform the apps kept their data. It stays until the operator starts the server with
`KYIDENTITY_ERASE_EARLIER_DELETIONS=true` (default `false`), and at least 30 days after the
update. That can't be undone. While it is off, the log says at each start how many people wait.

## Access requests and approvals

An administrator opens an assigned-only app to requests with *Users may request access*
on its access page. A user who lacks access then sees the app under *Request access* on
their dashboard, states a reason and picks a duration (none, 1, 7, 30 or 90 days);
apps that are not open to requests are never named, whether by listing or by guessed
ID. One pending request per app, at most five pending per user, ten filings per
minute, and a request nobody answers expires after fourteen days.

Owners of the app and global administrators see the request in *Access requests*; a
delegate's inbox holds only their apps. Approving or denying spends a step-up grant and
writes an audit row. An approval is an ordinary direct assignment with the requested
expiry, written through the same path a manual grant takes, so there is no second way
to hold access and everything in "Expiring access" applies to it. The decision re-reads
the approver's current authority, the app's policy and the request's state under the
write lock: a requester cannot approve their own request, a request is decided once,
an owner whose delegation was withdrawn cannot approve from a stale form, an app closed
to requests in the meantime cannot be approved, and a request withdrawn or expired
before the click grants nothing. The requester is told by mail when delivery is
configured.

## Explaining access decisions

*Explain* on a user's row of an app's access page shows why that user can or cannot
open the app, read from the same rows that decide it: the verdict and reason, every
direct and group grant with its expiry and whether it is still live (an upstream-managed
membership is marked), the app roles held and through which group, when access ends,
the account's status and end date, the app's authentication policy, and the access,
authentication and role revisions. The reason words are the ones the listing uses
(`user_disabled`, `account_ended`, `app_disabled`, `client_disabled`,
`all_active_users`, `direct_assignment`, `group_assignment`, `not_assigned`,
`grants_expired`), so the two never disagree. The access page's policy preview still
shows who would lose or gain access under a proposed policy without changing it.

Explanations follow viewer permissions: administrators and auditors may explain any app,
an app owner only their apps, and the answer names only groups assigned to that app,
which the same viewers already see. A user can ask `GET
/api/user/access-explanation?clientId=…` about themselves, ten times a minute, and gets
the verdict and whether the app is requestable; every denial reads the same
(`no_access`) whatever its cause, a client that does not exist reads like a denial,
and the app is named only when they have access or may request it, so the answer
discloses nothing an authorize attempt would not. A denied
authorization is audited with the reason and the access, authentication and role
revisions of that moment, so an old denial is never explained with today's policy, and
the redirect tells a user of a requestable app to ask from their dashboard.
