# Applications

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## App connections

Administrators can use **App connections** to associate an OAuth client, launcher card,
and provisioning system that belong to the same application. Review the connection names
and IDs, then confirm the link with step-up authentication. **Unlink** separates one
connection again. Each app has at most one connection of each type; overlapping types and
stale selections are rejected. Linking/unlinking commits with its audit record. Linking requires matching access and authentication settings
and no assignments on either app; unlinking copies both policies and assignments, and the
organisations that have the app.

The selected app is the one that stays; the other record goes. So a link is refused while
organisations have the other app or have stored data with it, while it has app owners, or while
a request for access to it is pending. The refusal names which. Usually the answer is the other
direction: select the app people use and link the other connection to it.

**An app with roles can't be unlinked**, so linking a connection to one can't be taken back
without deleting its roles. A connection that was unlinked keeps the organisations it had at
that moment: turning an app on or off for an organisation reaches the record with the OAuth
client only. An unlinked provisioning system takes the access settings and assignments with it,
but no authentication settings. To link it again, remove its own assignments first; the system
then deactivates those people until the link announces them again.

A provisioning system can also be linked to an app whose people are already assigned. Choose
the app with the OAuth client as the one to keep. Its assignments, their end dates, its
roles and its authentication settings stay as they are, and nobody is signed out. The system's
own record must hold nothing else, have no assignments or roles, and match the app's access
mode, enabled state and claim settings; its authentication settings don't count, because nobody signs in through
it. The link queues one account creation at the system for everybody who has access to the
app, with the person's roles in it. People the system already holds are sent once more if the app
has roles, so that they get theirs. From then on the system hears of every change. It doesn't
hear of anybody who lost access before the link.

If an organisation is suspended or scheduled for deletion at that moment, its people are
announced like everybody else: a suspension reaches the apps through the organisation list,
not through accounts. If the app is turned off for an organisation, its people are announced
when it is turned on again; unlike a system that was linked all along, this one doesn't hear
of somebody who is disabled before that.

Before you link an app that people already use, give its administrators their role in
KyIdentity: the system is told everybody's roles in the app, also that somebody has none.

Link a new system before anybody gets the app. The link queues all accounts at once and holds
the database's write lock meanwhile, on PostgreSQL about 2 ms per person: about 1,900 people
reach 4 seconds, in which every other change waits. Link a larger app in a quiet moment.

Existing connections initially receive separate stable app IDs, even when their names or
URLs match. Linking retains the selected app ID and all original connection IDs, client
secrets, callback URLs, launcher cards and sync settings. New connections automatically
receive their own app ID. Deleting a connection removes its reference; the app ID survives
while another connection remains. Connection settings stay in their existing admin views.

Turning an app off stops new sign-ins to it. For people who are already signed in, pair the
app's provisioning connector: the pause takes effect as soon as the connector has delivered to
the app that their accounts are paused. Until then, or without a working connector, somebody
who is signed in to KyDrive or KyCalendar keeps their own files or calendars, and the group
folders and group calendars they share, until the app receives their logout or their session
there ends. The app's groups keep their members while it is off (`docs/SUITE-DIRECTORY.md`).

Use **Manage access** to assign users or groups and preview effective access. Existing
apps migrate to explicit **All active users** access. New apps default to **Assigned users
only**, with no grants. Direct and group assignments combine by union; removing one grant
preserves access while another applies. Administrators need assignments too. Disabled
users, disabled apps, and disabled linked OAuth clients cannot sign in. Use **Manage
launcher cards** to edit cards independently of your own app entitlements.

Policy changes show how many users would lose access across the directory, even when the
list is filtered. The preview reflects current membership; edits use app revisions to
reject stale settings. Mutations require operation-bound step-up and atomic audit records.
Launcher-only access controls visibility, not authorization at the destination website.
Provisioning follows effective access; see Outbound provisioning, Provisioning scope.

Each user arranges their own **Applications** page under **Customize**. They can make,
name and order groups, hide apps, and choose **Tiles** or **Dock + list**, where the first
group is shown as large icons. The layout is stored per account
(`PUT`/`DELETE /api/user/launcher-preferences`), and `GET /api/user/applications` returns
it as `preferences`. It only arranges apps the user can already reach. Hiding an app does
not remove access, and a hidden app stays one click away at the bottom of the page. Apps
granted after the last save appear in a **New** group.

**OAuth clients → ⋯ → Launcher card** sets how a client's card reads for everyone: a card
name in place of the client name, and who sees it, **Everyone with access** or **This app's
administrators** (holders of the app's administrator role, or KyIdentity administrators when
the app has none). It is display only: a hidden card's app still signs the user in, and
tokens and provisioning are unchanged. `PUT /api/admin/clients/{id}/launcher` takes
`launcherName` and `launcherAudience` (`everyone`|`admins`) alongside `description` and
`iconName`; omitted fields keep their value. The suite directory applies both. On a hosted
server only staff administrators can call it, and it takes `launcherAudience` alone: `admins`
hides a card, such as billing's, from every customer's launcher and app switcher, and
`everyone` shows it again. Signing in to the app isn't affected.

OAuth authorization and token exchange both enforce current access. Losing effective
access revokes online tokens and invalidates authorization codes in the same transaction.
Token registration rechecks access and the originating code atomically, including during
membership-removal races. Re-granting access cannot revive invalidated codes or tokens.
Offline JWT consumers may accept old access tokens for up to 15 minutes, and an app's own
session lasts until it asks KyIdentity to sign out or receives the back-channel logout
documented in [Integration requirements](INTEGRATIONS.md#integration-requirements); an app with no back-channel receiver is never told.

Admin API: `GET /api/admin/app-registry` accepts the same pagination bounds as group lists
and searches connection names and IDs. `POST /api/admin/app-registry/{id}/link` accepts
`sourceId`, `targetRevision`, and `sourceRevision`; the target app ID is retained.
`POST /api/admin/app-registry/{id}/unlink` accepts `kind` (`client`, `launcher`, or `system`)
and `revision`, returning the new app ID. Both mutations require operation-bound step-up.
A `409` means the selection is stale or something on one of the two apps prevents linking; `error_description` names it.
Reload before choosing again.

Access API: `GET /api/admin/app-registry/{id}/access-users` returns paginated users,
current/preview access, the current app revision and an unfiltered `losingAccess` count.
Optional `mode` (`assigned_only` or `all_active_users`) and `enabled` preview policy changes.
`GET /api/admin/app-registry/{id}/access-groups` lists groups and assignment state.
Both accept the same pagination bounds as group lists. `PUT .../{id}/access-policy`
requires `mode`, `enabled`, and `revision`. `PUT`/`DELETE
/api/admin/app-registry/{id}/assignments/{kind}/{principal}` adds/removes an individual
assignment (`kind` is `users` or `groups`). Duplicate assignments are idempotent.

## Proxy apps (forward-auth)

A **proxy app** protects a web app behind your nginx edge, including one with no single
sign-on of its own: nginx asks KyIdentity on every request. Open **App connections**, then
**Proxy apps**. Each proxy app is a launcher card for one exact host, with its own edge secret
(shown once), login header, bypass paths and session length. Assign users and set the MFA
policy with **Manage access** and **Authentication** as for any app. New proxy apps require
MFA. Setup, the nginx configuration and the three ways an app can take the sign-in are in
[FORWARD-AUTH.md](FORWARD-AUTH.md).

## Workstation login

A **workstation app** lets people sign in to Linux desktops through Himmelblau with the
device grant: the desktop shows a code, the person approves it at `/device`. Open **App
connections**, then **Workstation login**. Device sign-in is off until you turn it on; assign
groups with **Manage access**, set the code lifetime and offline window in **Edit settings**, and
copy the generated `himmelblau.conf`. Setup, break-glass and the offline trade-off are in
[WORKSTATION-LOGIN.md](WORKSTATION-LOGIN.md).

## App roles and token claims

**Roles.** App connections → Roles defines the fixed role names an app understands
(letters, digits, `_`, `.`, `:`, `-`) and maps groups or users to them. A token for the
app carries exactly the roles the user holds there, sorted, under the `roles` claim,
and nothing about any other app; an app with no roles gets an empty list. Unassigned
apps issue no token at all, so they receive no claims. Any role, mapping or claim
setting change revokes the affected users' live tokens and pending codes for that app,
bumps the app's role revision so a code issued before the change cannot be exchanged
after it, and re-sends the users' profiles to the app's provisioning connection with
the new roles. Those users sign in to the app again; its phone apps keep their data
(`docs/RUNBOOKS.md`, Making someone's phones erase their copies). Every app-backed SCIM or signed-webhook connection receives only that
app's explicit roles, including `roles: []` when no roles are defined or assigned.
A KyIdentity global administrator is not automatically an application administrator.
KyMessages, KyPulse and ky-server-base require an explicit per-app `admin` role;
assign it to dedicated administrators before upgrading those receivers. See
[the rollout steps](UPGRADES-AND-RECOVERY.md#explicit-application-administrators).

**Claims by scope.** `profile` grants `preferred_username`, `username` and `name`;
`email` grants `email` and `email_verified`; `openid` always grants `sub`, `sid`, the
authentication claims and `roles`. The ID token and UserInfo apply the same rules to the
same granted scope, so neither can widen the other. Allowed scopes on a client are drawn
from `openid`, `profile` and `email`; an unknown scope is refused at registration, not
silently accepted. Removing an allowed scope from a client signs its users out of that
app: its tokens and refresh tokens are revoked and its unused codes deleted. It sends no
back-channel logout, and an ID token already issued keeps its claims until it expires. A
stored list that is empty, null or not a JSON list allows no scope at all. Reordering
or adding scopes changes nothing for existing sign-ins. An edit saved after someone else
changed the same app is refused (`409 client_changed`) rather than writing back the older
values; reload and try again. Launcher card edits change only the card. A multi-tenant install also puts `org_id`, the user's organisation as an
opaque UUID, in every access, ID and logout token and in UserInfo; a single-tenant install
never does, so an absent `org_id` means single-tenant. If the roles and groups mapped for a user do not fit in a token
(4 KiB of identity claims), the token request fails with `invalid_request` naming the
counts rather than truncating a permission set.

**Upgrade note.** Before this release every ID token and UserInfo answer carried the
name and email claims regardless of scope. A relying party that requests only `openid`
must now also request `profile` and `email` to keep receiving them; there is no switch
for this, because emitting claims a client did not ask for is the defect being fixed.
Group membership changes, including deletion of a mapped group and changes arriving
over inbound SCIM, count as role changes for every app that maps the group, and a
provisioned account whose roles are revoked receives an explicit empty `roles` list. An
app's first role, and its last one going, re-send every account provisioned through its
connection, with an explicit empty role list when no assigned roles remain. That alone signs
nobody out: only the people who held the last role sign in again. A role cannot be renamed;
remove it and define a new one.

**Per-app switches.** *Legacy global role claim* keeps the directory-wide `role`
(`user` or `admin`) in the app's tokens; apps that existed before app roles keep it on,
new apps start with it off, and it should be turned off for each app once that app reads
`roles`. *Groups claim* adds a `groups` claim listing the app's assigned or role-mapped
groups the user belongs to, never the user's other groups. Both are per app; flipping
either revokes every live grant for the app so the token shape changes cleanly.
