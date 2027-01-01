# Integrations

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Integration Requirements

These rules are enforced strictly. Each is a constraint on how a client integrates.

**Redirect URIs must match exactly.** There are no host aliases, port families, trailing
slash tolerance, or per-client fallbacks. A client that needs three callback ports
registers three URIs. This is the single control deciding who receives an authorization
code; anything looser makes registration advisory.

**PKCE (`S256`) is mandatory for every client**, public and confidential, and `plain` is
rejected everywhere. A public client presents no secret, so the verifier is the only thing
binding a code to the party that requested it; for a confidential client it stops an
injected authorization code (RFC 9700). A code stored without a challenge never redeems.

**Clients are confidential by default.** Registration issues a client secret unless
`"clientType":"public"` is passed explicitly. A suite server such as KyPost, KyDNS, KyNotes or KyCalendar can hold a secret, so it
should be confidential; `public` exists for SPAs and native apps that genuinely cannot.
The admin API refuses to register or switch these client IDs to public: `kypost`,
`kycalendar`, `kydrive`, `kymessage`, `kydns`, `kynotes`, `kybookmarks`, `kypulse`,
and the legacy `kypasswords` client ID (`suiteClientIDs`). The suite directory needs their secret.
A confidential client with an empty `client_secret_hash` is rejected rather than
authenticated by existing.

**Rotate or correct a client in place** with `PUT /api/admin/clients/{id}` —
`{"clientType":"confidential"}` promotes a public client and returns a fresh secret,
`{"rotateSecret":true}` rotates an existing one. The secret appears in that response only.
This exists so a misregistration is recoverable; delete-and-recreate would break the
integration it is meant to secure, which guarantees nobody ever does it.

**The suite directory** lets suite servers find each other with their own client
credentials: `GET /api/suite/apps` lists the apps a user may open (for an app switcher)
, `GET /api/suite/people` searches or resolves the organisation's people the calling app may
offer (for a people picker), and `GET /api/suite/peer` gives a paired app (KyCalendar and
KyPost, KyCalendar and KyMessages, KyDrive and KyPost, KyMessages and KyPost) its peer's URL and a derived shared
secret. On a multi-tenant install `GET /api/suite/standing?org=&sub=` says what holds now for one
person of an organisation the app serves; callers must fail closed: anything but a complete `200`
allows nothing. Contract: [SUITE-DIRECTORY.md](SUITE-DIRECTORY.md).

**Access tokens live 15 minutes** and carry a `jti` recorded server-side.
`POST /oauth/revoke` (RFC 7009, client authentication required) invalidates one;
disabling a user, resetting their MFA, changing their password, or revoking their sessions
invalidates all of theirs. Services that validate tokens offline against JWKS cannot see a
revocation until expiry — call `/oauth/userinfo` where revocation must take effect at once.

**When KyIdentity's database doesn't answer**, the code exchange, `/oauth/userinfo` and
`/oauth/revoke` answer `503` `temporarily_unavailable` with `Retry-After: 5`, as the refresh
does. That is no refusal: keep the session and send the same request again after the wait.
Device sign-on answers the same way; there the phone signs a new assertion, as the first may
already count as used.
Only `invalid_grant` or `invalid_token` says that the code or the token is no longer good.

**Refresh tokens** are off until an administrator turns them on for an app under
**Authentication** (confidential clients only; a public client has no secret to protect
them). The app then receives a `refresh_token` at code exchange and calls
`POST /oauth/token` with `grant_type=refresh_token` and its client credentials. Each token
works once: the response carries the next one, and presenting a spent token again ends the
whole family and every access token it minted (audited `oauth.refresh_reuse`). A family
lasts no longer than the browser session that signed in, the app's refresh lifetime
(15 minutes to 7 days), its re-authentication ages and the user's access; each token must
be used within the app's refresh idle limit (5 minutes to 24 hours). Logout, session
revocation, disabling the user, SCIM deprovisioning, a change of the person's access
or their own roles in the app, its claim settings, policy edits and client-secret rotation end
it, as they end access tokens. Somebody else's role change doesn't. A refresh counts as session
activity, so a user working in one app stays signed in for the others. Refreshed ID tokens
keep the original `auth_time`, `amr` and `acr` and carry no `nonce`; `scope` may narrow but
never widen. Tokens are stored hashed. `POST /oauth/revoke` accepts a refresh token and
ends its family. Design and threat model: `docs/refresh-tokens-and-reauth.md`.

**Sessions.** A browser session lasts 24 hours and ends after 8 hours with no request to
KyIdentity. Apps keep their own sessions and come back only to sign in or refresh, so that
is the activity that counts; a short idle limit asks for the password at nearly every app
sign-in. Administrators change both under **Sign-in policies → Sign-in sessions**
(`GET`/`PUT /api/admin/session-settings`, `{absolute, idle}` in seconds, step-up, audited
`admin.session_limits_configured`): lifetime 1 hour to 7 days, idle 5 minutes to 24 hours
and no longer than the lifetime. Saving ends, for good, every session beyond the stricter
of the old and new limits, with its tokens and refresh families, and queues back-channel
logout for them (`sessionsEnded` in the audit row), so relaxing the limits later revives
nothing; a longer limit never extends a session past the expiry it was given.
`KYIDENTITY_SESSION_TTL` and `KYIDENTITY_SESSION_IDLE_TTL` seed the values until an
administrator saves them, and startup refuses values outside the same bounds.

**Step-up for sensitive actions** is standard OIDC. The app sends a new authorization
request with `acr_values=urn:kysignon:acr:mfa` and `max_age=N` (or `prompt=login`), then
checks the ID token: `auth_time` within N seconds and `acr` `urn:kysignon:acr:mfa` means
the user proved their password and a second factor within N seconds, because the factor
is always verified after the password in the same sign-in. With `prompt=none` an
insufficient sign-in answers `login_required` instead of showing a page. Refresh never
updates `auth_time` or `acr`, so a refreshed ID token cannot pass a step-up check its
sign-in did not. An administrator can impose the same per app (Authentication: maximum
password age, required factor and its age). Settings → Account lists where an account is signed in: each live browser
session with its address, browser, sign-in and last-activity times, expiry and the factor
used, plus the apps currently holding access tokens. `GET /api/user/sessions`,
`DELETE /api/user/sessions/{id}` and `POST /api/user/sessions/revoke-others` act on the
caller's own account; revoking the current session also clears its cookies. Administrators
use `GET /api/admin/users/{id}/sessions`, `DELETE /api/admin/users/{id}/sessions/{sid}` and
`POST /api/admin/users/{id}/apps/{clientId}/revoke` (revoke one app's tokens and pending
codes while the browser session survives). Revoking a session removes its authorization
codes, tokens, step-up grants and pending authorization interactions in the same
transaction as the audit event. These routes need CSRF but no step-up, like the emergency
button. Revoking all of an account's sessions also ends the app sessions opened from
earlier sign-ins and disconnects the computers and phones linked to KyDrive, which delete what
they synced and must then be linked again. The app list is derived from issued tokens: it shows which apps can still call
KyIdentity, not whether the app's own login is alive. The "Sign-out notifications" list
below it shows, per app, whether the back-channel logout for an ended login is pending,
acknowledged or failed; apps without a receiver never appear there.

**RP-initiated logout.** Discovery advertises `end_session_endpoint` at `/oauth/logout`
([OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)).
Every ID token carries a `sid`: an opaque value minted per client and login, so two apps
cannot correlate a user's sessions through it and no app learns the internal session ID.
An app sends the browser to `/oauth/logout` with `id_token_hint`, optionally `client_id`,
`post_logout_redirect_uri` and `state` (GET or POST). A hint this server signed for that
client whose `sid` names the session held in this browser ends it at once. Without such a
hint, or with a hint for another user or another login of the same user, KyIdentity shows a
confirmation page whose form carries a session-bound token; a cross-site POST cannot
confirm on the user's behalf. A cross-site POST carries no session cookie (`SameSite=Lax`),
so it is answered with a 303 to the same request as a top-level GET on this origin rather
than reported as a sign-out.
`post_logout_redirect_uri` must match one of the client's registered post-logout URIs
exactly (register them on the client, https or loopback http only); anything else is a 400
page and nothing is changed, never a redirect. `state` is echoed on the redirect. Expired
hints are accepted, forged or foreign-issuer hints are not. Ending the session revokes its
codes, tokens, step-up grants and pending interactions in the same audited transaction as
the browser logout button.

**Back-channel logout.** Discovery advertises `backchannel_logout_supported` and
`backchannel_logout_session_supported`
([OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)).
A client may register one back-channel logout URI (public HTTPS, same guard as
provisioning callbacks). Whenever a login ends, whether by the logout button, RP-initiated
logout, "sign out other sessions", an administrator revoking a session or an app's tokens,
or an account being disabled, KyIdentity queues one delivery per client that saw that login
and has or once had a receiver, in the same transaction as the revocation.

An app's own session may last longer than the browser session it was opened from. When a
browser session expires, KyIdentity tells the app nothing, but remembers which login the app
saw for another 33 days: only the `sid`, the client, the account and the time. "Sign out other
sessions", an administrator revoking sessions, a password change or reset, an MFA reset, a
replaced authenticator app, revoking one app, a change of role, delegated permissions or account holder, and disabling or
deleting the account end those logins too. Signing out of one browser ends only that browser's
login. End every app session, and every device paired from one, at most 32 days after its last
sign-in with KyIdentity, so that a logout can still reach it.

**Sign out everywhere.** After "sign out other sessions", an administrator's revoke sessions, or
a password change or reset, and when an account is disabled (by an administrator, a directory
source or its end date), deleted or erased, three apps also get a marker: a logout token that names
no login. Its
`sid` is `<name>.<unix seconds>.<random>`. An ID token's `sid` never contains a dot.

| `sid` starts with | Sent only to | What ends |
|---|---|---|
| `devices.` | `kydrive` | the computers and phones `sub` linked, and the service tokens `sub` made, before that time. With `access_revoked` they delete the files they synced; what was never uploaded stays |
| `agents.` | `kypost` | the AI agent tokens of `sub` created at or before that time |
| `agents.` | `kymessages` or `kymessage`, whichever is registered | the bot tokens of `sub` created at or before that time |

Each app gets its own delivery. An app that is not registered, is off or takes no logout does not
stop the others.

For example, the claims sent to KyPost:

```json
{"iss": "https://id.example.com", "aud": "kypost", "sub": "7c1f0c0e-6a55-4f3c-9d2e-0b8f1c2d3e4f",
 "sid": "agents.1787520000.<64 hex digits>", "iat": 1787520003, "exp": 1787520123, "jti": "<UUID>",
 "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}
```

A receiver of a marker:

- Ends only what the table names. Web sessions, paired phones and their data stay.
- Compares creation times with the time in the `sid`, or with `iat` if that is earlier, and never
  with the time of arrival. A late or repeated marker then ends nothing newer. An `agents.`
  marker compares whole seconds, and a token of the same second ends.
- Answers 200 when there was nothing to end, and 400 to a marker it cannot read.

The time comes from KyIdentity's clock (UTC). There is no allowance for a difference, so keep both
servers on network time. The marker goes to every account the event is about, also one that never
opened the app. No other event sends one: not an ordinary sign-out, not suspending or resuming
an organisation, scheduling its deletion or lifting that, not switching an app off, and not a restore.

A disabled account's devices and tokens stay ended after the account is enabled again: the person
links the devices and makes the tokens anew. A marker after a password
change or reset carries `ky_reason: "sign_in_again"`, any other `access_revoked`.

**Update order.** Update KyMessages, and every KyDrive replica, before a KyIdentity release that
sends the markers. This holds for self-hosted installs too. KyPost can be updated before or after.
A release without its part answers 200, and:

- KyMessages ends the account's sessions that carry no `sid`, and no bot token.
- KyDrive disconnects nothing and ends no token. A computer or phone linked through an older
  KyDrive replica can also stay linked after a later notice.
- KyPost ends nothing.

With several KyIdentity replicas, stop those on an older release before the first new one starts
([upgrade notes](UPGRADES-AND-RECOVERY.md#sign-out-everywhere)).

A worker POSTs
`logout_token=<JWT>` as a form body with no redirects followed, a ten-second timeout and a
fresh token per attempt; 200 or 204 acknowledges. After any other answer, or none, the delivery
is tried again until the app takes it: after a minute, then ever more slowly, up to every 30
minutes. 429, any 5xx and no answer also pause that app's queue for its `Retry-After` (at most
five minutes; 30 seconds without one).

In one app's queue, logouts with `access_revoked` go first, so that a lost phone doesn't wait, and
those with `org_not_active` last. Logouts not tried yet go before those the app refused.
One delivery in four, on average, is the one that has been due longest, so none waits for ever.
Deliveries run on four workers with at most one in flight per client, so a receiver that
never answers delays only its own queue.

Administrators get the logout alert once an app has refused a delivery for 15 minutes, and it
stays open until the app takes it. They see each delivery in the user's Sessions modal, "Not told
yet" with its last answer, and can retry one at once; the retry is audited as
`admin.logout_retry`. Only administrators see the transport error text, since it can name the
receiver's host.

90 days after it was queued, a delivery the app never took is removed: no session, linked device or
token from before the logout lasts longer. The audit log of the person's organisation then says so
once per app (`system.logout_given_up`, with the app and the number of logouts), and the offboarding view
says that the app was never told instead of showing the sign-out as acknowledged. Delivered rows are pruned after seven days; one
delivered with `sign_in_again` or `org_not_active` (below) is kept for 90 days more, because a later
event can still send it again with a stronger reason. The logout of a whole person is not.

Deliveries that an earlier release gave up after five attempts are tried again after the update,
spread over some minutes for each app. After going back to such a release, retry the pending ones
by hand: it leaves a delivery with five or more attempts alone.

Nothing is sent to an app whose OAuth client is disabled, or whose logout URI was removed. Its
deliveries stay pending without an attempt and go out once the app can be told again; until then the
Sessions view shows them as "Waiting until the app is on again" and the
offboarding view of a removed account stays open. They end after 90 days like any other. An app that never had a logout URI is owed nothing.
Disabling the client signs nobody out of the app by itself. Deleting an app drops the deliveries it has not received, and its
receiver is no longer known: end the app's sessions first, and wait until the deliveries are
acknowledged. That includes sessions it kept because of `ky_reason`: it hears nothing more about them.

A session that reaches its idle or absolute limit is dropped without a logout token:
expiry is not a sign-out action, and apps rely on their own session lifetimes for it.

The logout token is an RS256 JWT with header `typ: logout+jwt` and claims `iss`, `aud`
(the client ID), `sub`, `sid` (the client-scoped session ID from the ID token), `iat`,
`exp` (two minutes), `jti` and `events` containing
`http://schemas.openid.net/event/backchannel-logout`. It never carries `nonce` or
`token_use`, and this server rejects it as an ID token hint and as an access token. A
receiver must verify the signature against the JWKS, the issuer, that `aud` is its client
ID, that `typ` is `logout+jwt`, that the events claim is present and `nonce` absent, and
reject a `jti` it has already seen; it should then end every local session tied to that
`sid` (or to `sub` when it keys sessions by subject) and answer 200 with `Cache-Control:
no-store`. An acknowledgement means the receiver accepted the token, not that it proved it
ended a session; "Acknowledged" in the UI carries exactly that meaning.

**A logout of the whole person** has a `sub` and no `sid`. It ends every session that `sub` has in the
app, whatever `sid` it was opened with. KyIdentity sends it after a restore from a backup only, once
for each person and app, because it no longer knows who signed in after the backup was made. It
always says `sign_in_again`. Answer 200 also when the app doesn't know the person or they have no
session. Every other delivery names one login or is a marker.

`ky_reason` says why the login ended:

| Value | Cause | An app that knows it |
|---|---|---|
| `access_revoked` | "Revoke sessions", "Sign out other sessions", one other session ended by the person or an administrator, a removed browser, one app revoked for the person, the account disabled, deleted or erased, or the person's own access to the app over | ends the session as revoked; a phone or computer deletes what it keeps |
| `sign_in_again` | the person signed out, or used the app's own sign-out through `/oauth/logout`; their administrator role, delegated permissions or role in an app changed, they became or stopped being the account holder, their password was changed or reset, their second factors were reset, they replaced their authenticator app, the session limits were tightened, a computer app's sign-in rules changed, their KyDrive record was reset, an app held more than 1,000 sign-ins of the account, a computer's sign-in code was used twice, or KyIdentity was restored from a backup | ends the session as expired, not as revoked: devices keep their data and ask for a new sign-in |
| `org_not_active` | the organisation was suspended, its deletion was scheduled, or the app was turned off for the organisation or for everyone | may keep the session |
| none | a KyIdentity server from before this value existed: anything but the causes above that it knew | ends the session as it did before |

What a device does with its copy follows from this:

- **A phone or computer deletes its data only on a revocation:** `access_revoked`, or an account
  update that ends the access ([Why an account is inactive](PROVISIONING.md#why-an-account-is-inactive)).
- **A browser clears what it holds after any logout except `org_not_active`,** keys included, unless
  the logout says `ky_restored` (below). It keeps
  it when its session merely ran out by time, for which KyIdentity sends nothing.
- `access_revoked` for one `sid` is about that one login. Delete only on the device that was signed in
  with it, never on the person's others. The markers above are what reaches all of them.
- A marker carries `access_revoked`, or `sign_in_again` after a password change or reset, also for
  somebody who has lost the app. An earlier marker can arrive after a later one: a device that was
  revoked stays revoked.

**`ky_restored: true`** says that KyIdentity was restored from a backup and that nothing else ended this
login. It comes only with `sign_in_again`: for each sign-in that the backup still had, and in the logout of
the whole person.

- End the session as expired, as for any `sign_in_again`. A browser may keep its keys, so that people
  don't have to unlock everything again because of a restore.
- Absent, or any other value than `true`: treat the logout as any other `sign_in_again`.
- Read it only from the logout token, after verifying that. It is never sent in another way.
- Every retry carries it. It is gone once anything else ends that login too: a password change, for
  example, or the end of the person's access. The logout then comes again without it, also when the
  first one was acknowledged. Clear the keys then, so remember the `sid` for which a browser kept them.
  One exception: if the same person has already signed in again in that browser after the `ky_restored`
  logout, it may keep the keys when an older logout for the previous sign-in arrives late.
- A restore on PostgreSQL leaves it out while other sessions use the database. That server may be of a
  release that doesn't know the claim and wouldn't take it back.
- A logout that was already waiting when the backup was made had another cause and doesn't carry it.
- **A sign-in made after the backup** is one that the restored server doesn't know. Only the logout of the
  whole person ends it, with `sub` and no `sid`, and that one carries the claim too.
- **There the claim says less.** KyIdentity can't know what happened after the backup: a login may have been
  revoked since, and the restored server has no trace of it. The claim only says that KyIdentity knows of no
  other cause. So never let it replace a stronger cause that your app has recorded itself, for example a
  revocation, a sign-out or a disabled account, no matter which came first.
- Once something else ends the person's logins, the logout of the whole person stays as it was. The
  logouts that name a login carry the new cause.

The same `sid` can come again with a stronger reason, also when the first token was acknowledged:

- `access_revoked` replaces every other and is never replaced. Delete then, also on a device you have
  only signed out. An app that keeps data on phones therefore has to remember the `sid` of each one.
- `sign_in_again` replaces only `org_not_active`. End the kept session as expired then. It also comes
  again without `ky_restored` (below) once something else ends a login that a restore had ended.
- A logout of somebody whose own access is over always says `access_revoked`, for whatever cause it
  is sent. Only the logout of the whole person after a restore says `sign_in_again` for them too: the
  backup can be wrong about their access. An account update tells the app that it is over.

**A logout can come again although it was acknowledged,** in case the app lost it, for example because its
database was restored. KyDrive, KyCalendar and KyMessages get a `sign_in_again` logout twice more, about 12
and 36 hours after the first, as long as KyIdentity itself no longer knows that login. It is the same
logout: same `sid`, `ky_reason` and `ky_restored`, in a new token with its own `jti`.

- End only the login it names. One that is already over needs nothing but the acknowledgement.
- Nothing is repeated later than 48 hours after the first, nor are logouts with `access_revoked` or
  `org_not_active`, nor markers, nor the logout of a whole person. A person whose access is over altogether is named again by
  account updates instead ([on a timer](INSTALLER-SETUP.md#repeating-removals-on-a-timer)). If an app loses an
  `access_revoked` logout of somebody who stays active (one session ended by an administrator,
  or a browser removed), nothing tells it again.
- KyPost and KyNotes get their repeats as account updates, also on that timer.
- Nothing is repeated to an app that is switched off or whose connector is disabled.

And in general:

- A logout has no field for the time of its event. It ends the one login its `sid` names, however late it
  comes, and a marker has the time in its `sid`. The logout of a whole person ends whatever the app has
  when it comes, so an administrator keeps an installation closed after a restore until all are
  delivered. A signed account update has one, `ky_event_at`
  ([When it happened](PROVISIONING.md#when-it-happened)): use it so that a two-step reset that
  arrives late ends no newer sign-in.
- When an app with a suite connector is turned off, its `org_not_active` logout waits up to
  10 seconds until the app has confirmed the person's account update, so normally the update is
  there first. If the app confirms none in that time (it was unreachable, its connector is on
  hold, or many people are concerned), the logout goes alone. Every other logout goes at once.
- An app that doesn't know the claim or its value ends the session, as before.
- An app that keeps a session because of `org_not_active` refuses its requests with
  `403 org_not_active` while the organisation isn't active (`GET /api/suite/orgs`) or the
  person's last account update says `org_not_active`
  ([Why an account is inactive](PROVISIONING.md#why-an-account-is-inactive)), and
  acknowledges the token. If it can't read the organisation's status it answers 503, and the
  token is sent again.

**Update the apps before KyIdentity,** on a self-hosted install too. An older KyCalendar takes
`access_revoked` for a value it doesn't know: it ends the session, but no longer tells a phone to
delete its copy. A lost phone then keeps its calendar, also after KyCalendar is updated, because
an `access_revoked` logout is not repeated.

**Authorization re-authentication (PR05a).** Ordinary requests reuse SSO. Following
[OpenID Connect authentication requests](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest),
`prompt=login` and `max_age=0` require a new password and any enrolled second factor
for each authorization request. A positive `max_age` (whole seconds, at most
2147483647) limits password age at authorization and again when the code is exchanged.
`prompt=none` never opens a login screen; missing or insufficient authentication returns
`login_required` to the validated redirect URI with the original state.
When the person chooses **Cancel sign-in**, the redirect URI gets `error=access_denied`
with the original state. Show a way to try again; do not start another sign-in by itself.
A phone app gets it from a button the person taps. KyIdentity knows a phone app by its
redirect URI: `https` with the path `/auth/android/callback` or `/auth/ios/callback`, or an
own scheme written as a reversed domain name (`com.example.app:/callback`). Use one of these.
The sign-in page also leaves out its link to the signup page (`KYIDENTITY_SIGNUP_URL`) for them.

`acr_values` supports `urn:kysignon:acr:password` and `urn:kysignon:acr:mfa`.
The first value is the requested minimum; MFA can satisfy password assurance.
Recovery codes do not satisfy MFA. Unsupported values, unsupported prompt modes,
combined prompts, duplicate parameters, malformed ages, and alternate `request`,
`request_uri`, or `claims` inputs return `invalid_request`. Discovery advertises the
two supported request classes. Administrator passkey requirements strengthen either class
without changing the documented ID-token claim values.

Interactive login uses the existing password, TOTP, push, passkey and recovery screens.
A five-minute, single-use interaction binds the original validated request (including
client, redirect, scope, PKCE, nonce and state) to a signed HttpOnly browser cookie and the
resulting login session. A signed-in user must re-authenticate as that same account.
Up to ten interactions can be outstanding per browser and per account, with a server-wide
cap of 10000. Completing an anonymous login assigns its interaction to that account and
enforces the same bound. Upgrade and capacity recovery trim pre-existing account overages
to ten requests, preferring completed proofs; affected requests must restart authorization.
Expired interactions are cleaned on creation. At capacity, only the oldest anonymous,
unfinished interactions are evicted; account-bound requests and completed proofs are
preserved within the account bound. Every authorization request spends an IP allowance
of 300 requests with five requests/second refill. Browser identities never allocate
rate-limit buckets, so rotating cookies cannot reset the source allowance or fill the
shared limiter map. The separate interaction caps still apply per browser and account.
Throttling uses `temporarily_unavailable` after validating the redirect URI; database
failures use `server_error`. A different tab's login cannot satisfy
another interaction; if the browser's session changes, restart from the app. Cancel
sign-in burns the interaction and returns to the dashboard. If password/MFA verification
has already completed when its interaction expires or is cancelled, the valid login is
preserved and the UI asks the user to restart from the application. The new session
cannot resume the cancelled request; a spent recovery code still bought a valid login.
Concurrent completion and
cancellation serialize at the database; a code already issued cannot be recalled by
cancelling the former interaction. Administrative step-up grants are never accepted.

Choose **App connections → Authentication** on an OAuth app to configure:

- **Reuse SSO**, **Maximum password age**, or **Fresh sign-in every authorization**.
- Password with existing enrollment rules, mandatory ordinary MFA, or password plus
  passkey. Recovery never meets mandatory MFA; TOTP and push cannot meet passkey policy.
- An independent maximum second-factor age. Zero means no additional factor age limit;
  positive ages are whole seconds up to 2147483647. Expired evidence uses the existing
  full password/second-factor flow, with each proof retaining its actual verification time.

Client requests can strengthen these settings but cannot weaken them. Silent requests
with insufficient evidence return `login_required`. An account missing a required factor
receives an enrollment explanation after password verification; sign in normally to the
account dashboard to enroll before restarting from the app. A passkey here means a
verified WebAuthn second factor, not a guarantee about hardware or device-local storage.
Existing apps default to reuse SSO with existing enrollment rules; legacy unknown proof
can still reuse ordinary SSO but cannot satisfy freshness, mandatory MFA or passkey policy.

`PUT /api/admin/app-registry/{id}/authentication-policy` accepts `revision` (the app's
current revision) and `policy`: `mode` (`reuse`, `max_age`, `fresh`), `primaryMaxAge`,
`factor` (`password`, `mfa`, `passkey`), and `factorMaxAge`. Maximum-age mode requires a
positive primary age; other modes require zero. Password-only requirements require zero
factor age. The route requires an OAuth connection, administrator rights, CSRF and
operation-bound step-up. Lists expose `authentication` and `authenticationRevision`.

Every actual policy change increments its policy revision and atomically cancels that
client's pending/completed interactions, deletes pending/spent codes, revokes registered
tokens, and records the audit. Even a relaxation invalidates old grants; reverting a
policy never revives them. Code creation rechecks current policy in its transaction;
token registration checks the app identity, policy revision and the earliest password or
factor deadline atomically. Other apps and the central login session remain usable.
Offline JWT consumers may accept a token for up to 15 minutes, and destination app cookies
may last longer; these settings apply when an app initiates OAuth authorization.
Launcher visibility and provisioning scope remain governed by their existing controls.
On first upgrade, old pending codes and interactions restart without deleting existing
sessions or already-issued tokens. Subsequent startups preserve live requests.

**Required MFA enrollment.** Administrators can preview and apply organization
and administrator requirements under **Sign-in policies**, and each group's requirement
under **Groups → MFA policy**. Allowed TOTP, signed push and passkey methods intersect
across every applicable policy. Grace is 0–90 days; each user's scope
obligation stores an epoch-second deadline when it first applies, including account
creation, promotion and group membership. The earliest applicable deadline wins. Logins,
longer grace, disabling/re-enabling a policy and removing/re-adding membership never
extend an existing deadline. Deleting a group with an MFA requirement checks compliant
administrator login evidence as well as step-up, then deletes its policy and obligations;
a newly created group has a new identity and starts without an MFA requirement.

Unenrolled users may continue during grace, subject to stricter app policies. Users with
a permitted factor must sign in with it immediately. At the deadline, password-only
sign-in produces an enrollment-only session only for accounts with no enrolled factor.
An existing factor still has to be verified even when policy no longer permits it.
Pairing a new approver phone requires operation-bound step-up, including during enrollment. Recovery sign-in is also restricted when
MFA is required. Such sessions can inspect identity/factors, obtain operation-bound
factor-enrollment grants, enroll and sign out; they cannot access applications, admin
APIs, OAuth codes or online tokens. Completing enrollment does not upgrade that session:
sign out and sign in with password plus a permitted factor. There is no background
heartbeat keeping idle sessions alive; the server checks every authenticated request.

Applying policy requires operation-bound step-up and, whenever the administrator is
covered by the resulting policy, an actual permitted MFA login within five minutes.
Step-up cannot replace that login evidence. The preview and application use the same
transactional rules; revisions prevent stale writes. Applying cancels all outstanding
OAuth sign-ins and revokes registered tokens with its audit event. Online token checks
also enforce deadlines at use time; offline JWTs may remain valid for up to 15 minutes,
and destination app sessions can outlive them. Changing membership in an MFA-required group cancels that user's outstanding OAuth
interactions/codes and revokes registered tokens, even when the change relaxes policy.
An actual membership change requires a current administrator session; if that account
is subject to MFA, its permitted login proof must be within five minutes. Conflicting
factor intersections reject the entire membership or policy transaction. Promotion to
administrator also rejects conflicting requirements. Group previews summarize all applicable requirements for that group's members;
organization/admin previews summarize the directory.
Removing the last compliant factor is
rejected atomically, including concurrent device/passkey removals. Administrator MFA
reset remains available, revokes sessions and ends any remaining enrollment grace.

**Authentication claims describe the login that established the session.** `auth_time`
is the primary proof time: when the password was verified, or the passkey in a passkey-only
sign-in (for device sign-on, the time the device assertion was verified), preserved across
later SSO redirects. The second
factor's verification time is recorded separately; completing MFA or issuing a token
does not refresh the password's age. ID tokens expose these method/context values:

| Login | `amr` | `acr` |
|---|---|---|
| Password | `pwd` | `urn:kysignon:acr:password` |
| Password + TOTP | `pwd`, `otp`, `mfa` | `urn:kysignon:acr:mfa` |
| Password + signed push | `pwd`, `urn:kysignon:amr:push`, `mfa` | `urn:kysignon:acr:mfa` |
| Password + passkey | `pwd`, `urn:kysignon:amr:webauthn`, `mfa` | `urn:kysignon:acr:mfa` |
| Passkey only (one ceremony) | `urn:kysignon:amr:webauthn`, `mfa` | `urn:kysignon:acr:mfa` |
| Password + recovery code | `pwd`, `urn:kysignon:amr:recovery` | `urn:kysignon:acr:recovery` |
| Paired device key, unattested or App Attest (iOS) (device sign-on, single factor) | `pop` | `urn:kysignon:acr:device` |
| Paired device key, hardware-attested (TEE or StrongBox) | `hwk`, `user`, `mfa` | `urn:kysignon:acr:mfa` |

A device sign-on ID token also carries `signon_method: device`, `device_id`, and `origin`:
the `https://host[:port]` of the relay address the user typed into the consumer app (KyPost),
which the device signed and KyIdentity matched against the origins of the client's registered
redirect URIs. Register every public origin a consumer server is reached on (its browser SSO
redirect URI already does this); a relay on any other origin is refused. The binding is per
origin (scheme, host, port): relays sharing an origin with different paths are one trust
domain. Each consumer server accepts only its own configured base-URL origin, so registering
extra aliases at KyIdentity does not widen what a consumer accepts.

When the device's assertion carries `cnf: {"spki#S256": <thumbprint>}` (base64url SHA-256 of
the consumer app's per-sign-on public key, SPKI DER), the ID token carries the same `cnf`;
without one in the assertion it has none, and any other `cnf` shape refuses the assertion.
This is sign-on token binding: the consumer server requires proof of that key, so an ID token
read off the wire is useless without it. KyIdentity only passes the thumbprint on; consumers
enforce it.

An attested device's ID token also carries `attested: tee|strongbox`. At pairing,
KyAuth Android uploads its Android Key Attestation chain; KyIdentity verifies it and grades the
device `none`, `tee` or `strongbox`. KyAuth iOS uploads an App Attest object instead, graded
`appattest` or `none` (below). Pairing never fails because of attestation, but only `tee` and
`strongbox` devices earn MFA-grade sign-on; `none` and `appattest` stay single factor. Configuration:

- `KYIDENTITY_ATTESTATION_STATUS_URL`: Google's revocation status list (default Google's; empty
  disables the check and logs a startup warning).
- `KYIDENTITY_ATTESTATION_EXTRA_ROOTS`: extra PEM trust roots, added to Google's.
- `KYIDENTITY_KYAUTH_CERT_SHA256`: comma-separated SHA-256 digests of accepted KyAuth signing
  certificates. The default accepts the release key (GitHub builds) and Play's three signing keys
  (`DefaultKyAuthCertSHA256` in `internal/config/config.go`). Setting it replaces the default, so
  repeat any default digest you still want; this is how to add an F-Droid build's key.
- Admin setting `attestation.requireLockedBootloader` (Enrollment policies, "Device sign-on";
  default off): refuse, and daily downgrade, devices whose bootloader is unlocked. The boot state
  is recorded either way.

iOS App Attest (`internal/appattest`, contract `2026-10-11-ios-app-attest.md` in [KyAuth-iOS specs](https://github.com/Busnes-app/KyAuth-iOS/tree/master/docs/specs)):
graded only for `platform: "ios"` with an `appAttest {keyId, attestation}` field; Android chains
are graded only for `platform: "android"`. The object must chain to the embedded, fingerprint-pinned
Apple App Attestation Root CA at the current time, carry the nonce
`SHA256(authData || SHA256("kyidentity-appattest-v1|" + credential + "|" + publicKey))`, match the
`keyId`, a configured App ID, sign count 0 and the accepted AAGUID. This proves a genuine KyAuth
build on a genuine Apple device, not that the signing key lives in the Secure Enclave or needs
user presence, so it is a level of its own and grades as one possession factor: an iOS device
signs on only to apps whose policy is `reuse` + `password` for users without mandatory MFA. A pass is `appattest` with boot state `unknown`; the daily sweep skips these devices
(no serials, no boot state). Failures grade `none` with the reason in the log and audit row only.

- `KYIDENTITY_APPATTEST_APP_IDS`: comma-separated `<TeamID>.<bundleID>`. Unset, it defaults to KyAuth
  iOS (`TATYN4X57D.org.kysecurity.authenticator`, `DefaultAppAttestAppIDs`); setting it replaces the
  default; set but empty disables grading and logs it at startup.
- `KYIDENTITY_APPATTEST_ALLOW_DEVELOPMENT`: `true` also accepts the development App Attest
  environment (debug and sandbox builds). Default `false`; anything but `true`/`false` refuses startup.

The roots and status list are refreshed whenever the list goes stale (a failed fetch retries within
15 minutes; redirects are refused, and a newly published root is logged), and a daily sweep
downgrades devices whose key was revoked.
Audit actions: `device.attestation_downgraded`, `admin.attestation_configured`; `device.registered`
records `attestedLevel`, `bootState` and `attestationReason`. Emulators ship software KeyMint and always grade `none`, so the `tee`/`strongbox` path has not
been verified on hardware yet; pair a physical phone to confirm. Likewise the `appattest` path is
tested only against a generated CA; the simulator has no App Attest.

These are KyIdentity context classes, not NIST assurance levels. Only `hwk` from a verified
attestation asserts a hardware-backed key. Recovery does not claim ordinary MFA. The standard method names
follow [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html); the URNs are local contracts.
Administrator per-app freshness policies are enforced as described above.

Existing sessions survive the upgrade but omit `auth_time`, `amr` and `acr` until a new
login supplies evidence. Pending legacy authorization codes and MFA flows are invalidated;
users in those flows restart login. New codes and access tokens bind internally to the
originating session: removing it blocks exchange and online UserInfo access. Already-issued
legacy access tokens retain their previous expiry/revocation behavior. Internal session IDs
are listed to their owner and administrators for revocation; ID tokens publish a separate
per-client `sid` for RP-initiated and back-channel logout.

**System pairing requires the PIN** shown next to the token, and callback URLs must be
`https` and resolve off-network. `KYIDENTITY_ALLOW_PRIVATE_CALLBACKS=true` admits http and
private LAN ranges (RFC 1918, ULA, carrier-grade NAT), as services on `kypost-net` need; it is
off by default and never admits loopback, link-local or cloud metadata addresses.
Sync events are queued per paired system; a system only receives what was queued for it.

**Device pairing requires a P-256 public key.** A device without one can never approve a
push, and pairing it previously enrolled push MFA that no response could satisfy.
Five wrong pairing PINs for one account end the PIN of each code that was live for them; its
QR code keeps working. Scan it, or generate a new code to try a PIN again. A paired phone signs in to suite apps only when the pairing request
sent `signOn: true` (the web UI sends the checkbox value); an omitted field means no.
Removing a phone or changing whether it approves MFA or signs in spends a step-up grant.
Push stays offered at sign-in only while some approver phone with a key remains.

**`TRUSTED_PROXY_CIDRS` defaults to empty.** Forwarding headers are ignored unless the
immediate peer is a CIDR you named. Set it to your proxy's address and nothing wider: every
host inside a listed range can choose its own rate-limit bucket and its own entry in your
audit log.
IPv6 clients share one rate-limit bucket per /64, since one subscriber usually holds the
whole prefix; the audit log keeps the full address.

**`RATE_LIMIT_EXEMPT_CIDRS` and Sign-in policies → Office networks list office networks**
whose sign-in, authorize and second-factor requests share one 300-a-minute allowance per
limit instead of the per-address limits, then meet those again; per-account lockouts,
MFA and every other limit still apply. Empty by default; ranges broader than /16 or /48,
loopback and invalid entries are refused. `GET`/`PUT /api/admin/rate-limit-networks`
(administrators only, PUT step-up, body `{"networks":"203.0.113.0/24,2001:db8:1::/48"}`,
reply `{networks, environment, exempted}`, audited `admin.rate_limit_networks_configured`).
On a multi-tenant server the list applies only to the second factor of staff accounts: every
request before the account is known, and every customer, keeps the per-address limits.
List only networks you control, never guest Wi-Fi, a VPN exit or your proxy; see
[SECURITY.md](../SECURITY.md#rate_limit_exempt_cidrs-office-networks).

**`KYIDENTITY_FORWARDED_HEADER` names the one header that is believed, defaulting to
`X-Forwarded-For`.** Behind Cloudflare, set it to `CF-Connecting-IP`. Exactly one header is
honoured per deployment because trying several in turn means whichever one your edge does
*not* overwrite is the one an attacker gets to choose. The value must parse as an IP
address, and the chain is walked from the right past hops inside `TRUSTED_PROXY_CIDRS`, so a
client-supplied entry prepended to the list is never attributed.

**Backups are sealed to the suite recovery key and this server never holds what opens
them.** The key arrives by pairing with KyRecovery, or is pasted from the ceremony page on
the Disaster recovery screen for a server with no KyRecovery. Every capsule is sealed to it
and goes to each configured destination: KyRecovery when paired, and `KYIDENTITY_BACKUP_DIR`
when set. Files there are named `<KYIDENTITY_APP_NAME>-<capsule-id>.kycap`; the newest
`KYIDENTITY_BACKUP_KEEP` (default 7) with that prefix are kept and anything else in the
directory is never listed or deleted. The schedule is set on
the same screen; `KYIDENTITY_BACKUP_DEPOSIT_INTERVAL` (default 24h, 15m floor, `0` disables)
is only the default until an admin picks one. Custodian cards come from the KyRecovery
ceremony, and a restore is `kyidentity restore -capsule <file.kycap> -to <dir> -expect-digest
<sha256>` with k shares typed on stdin. The digest is required because the recovery key is
public: anyone who can write `KYIDENTITY_BACKUP_DIR` can seal a capsule the shares open, and
only the digest from KyRecovery's deposit record (or printed by `export-capsule`) tells this
server's capsules apart. A local-only deployment should keep those digests off the server.
A server with no key pinned can run drills but cannot make a capsule.

`KYIDENTITY_RECOVERY_KEY_ID` (optional on a single instance, required with replicas) holds
the server to one recovery key: it pins and seals to the key with that ID and refuses any
other, whatever the database or `recovery.pub` say. Take the ID from KyRecovery.

**KyRecovery must be reached over HTTPS, and by default at a public address.** TLS is not
for the capsule, which is sealed anyway; it protects the recovery public key that arrives at
pairing (trust on first use), the deposit token, and the receipts. For a KyRecovery on your
own network behind a TLS proxy, set `KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY=true`; HTTPS is
still required, the choice is recorded on every pairing, and loopback stays refused. Either
way, pin the key by hand from the ceremony page before pairing, or compare the key ID the
screen shows with the fingerprint in the KyRecovery dashboard; a swapped key then fails
loudly. In Docker, a name that exists only on your LAN may not resolve inside the container when the
host uses a loopback stub resolver; append `docker-compose.lan-dns.yml` to `COMPOSE_FILE` in
`.env` (see the file's header) and recreate with `KYIDENTITY_DNS` set to your LAN's resolver. It replaces the host's resolvers for every lookup
the container makes, which is why it is an override and not the default.

**Passkeys are bound to the issuer's origin.** The relying party ID is the hostname of
`KYIDENTITY_ISSUER_URL` and the accepted origin is its scheme, host and port. Changing the
issuer URL invalidates every enrolled passkey, because the browser will not offer a
credential registered under a different RP ID. Browsers permit WebAuthn over plain HTTP only
on `localhost`, so a deployment reached by IP or by a name without TLS cannot enrol one.

**Enrolling or removing a passkey spends a step-up grant**, like every other change to an
account's factors. Resetting a user's MFA deletes their passkeys along with their TOTP
secret and recovery codes. Step-up requires your password plus an enrolled TOTP, push,
or passkey factor whenever any factor is enrolled. Recovery codes authorize only
enrolling a replacement TOTP or passkey; the recovery grant cannot directly authorize
administrative actions, factor deletion, or the standalone recovery-code regeneration
endpoint. TOTP enrollment itself reissues recovery codes. Replacing an authenticator app,
or setting one up with a recovery code, also signs out your other sessions. Setting up a
first one ends only what the password alone had opened: unused grants and pairing codes, and
other sessions that may only enroll a factor. From then on no grant for the password alone
counts.
A newly enrolled factor can authorize subsequent step-up operations.

Grants last at most five minutes, are single-use, and bind to the current session and
the exact HTTP method and target path. Enrollment preparation shares the grant with
its final enrollment request. Push and passkey step-up challenges are separate from
login challenges. Challenge issuance has a distinct `auth.step_up_challenge` audit event;
locked-account and missing-factor denials remain visible in `auth.step_up` events.
Dismissing the shared prompt aborts the action and cancels any pending challenge or late grant; it does not refresh the session's OIDC authentication evidence.
Upgrading invalidates old, unscoped step-up grants, so an open confirmation must restart.

**Destructive admin operations require step-up re-authentication.** Creating or editing an
account, resetting someone's MFA, deleting a user, registering or deleting an OAuth client,
connecting or removing a paired system, and exporting, pairing, unpairing, pinning a key,
running or rescheduling a backup each
spend a single-use grant that costs your password and an enrolled factor. A stolen session
cookie cannot produce one. Read-only views and the emergency "revoke sessions" button stay
on the session alone, so locking an account down during an incident is not slowed by a
second prompt.

**`KYIDENTITY_SECRET_KEY` and `KYIDENTITY_ENCRYPTION_KEY` must be exactly 64 hex characters.**
A malformed value is a startup error, never a silently weakened key. Generate with
`openssl rand -hex 32`. Left unset, they are generated into the data directory and reused.

---
