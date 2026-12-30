# Audit and alerts

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Audit search and export

An event names people by ID only. The page shows the username the account has now above the
event's target; once the account is gone, the ID is what remains. Exports carry the IDs.
Events from before schema version 70 lost the usernames, device names and mail addresses
they held at the upgrade. Every event stays, with its time, action, IDs and outcome.
Events recorded before the version of 12 December 2026 also hold the caller's IP address
and user agent. The upgrade leaves those, because they are evidence; they go when the event
is deleted at the end of the retention period (below). For a staff exception (a reserved name or a custom domain) the event
holds the ticket number; the explanation is in the ticket. Schema version 71 took what staff
had typed out of older events, and the source address out of older login alerts.

The audit log page filters by actor (id or username), target id, action prefix (for
example `oauth.` covers every OAuth event), outcome and a time range entered in the
operator's zone. Filters are bounded, indexed, and paged in a total order (time, then
id), so paging never repeats or skips a row under tied timestamps. In multi-tenant mode,
each audit page request records a `staff.read` event in the selected organisation. The
page omits reads of the audit list itself to keep page offsets stable as you browse.
Both export formats include those reads. *Export CSV* and
*Export JSONL* carry the same filter as the page, over `GET
/api/admin/audit-events/export?format=csv|jsonl&…`, at most 50,000 rows and 30 seconds
per export (response headers `X-KyIdentity-Export-Total`, `-Limit` and `-Truncated` say
when a filter exceeded the bound), with a burst of five exports refilling at about six a
minute per address and sixty listing calls a minute. An export that stopped short of the
filtered set, whether by the row bound, the deadline or a failed write, ends with an
in-band marker (`_export: incomplete` with the reason and row counts) so a downloaded
file is never mistaken for a complete one. Each export is recorded before the first
byte leaves (`admin.audit_export_started`; if that row cannot be written the export is
refused) and again when it ends (`admin.audit_exported` with the outcome and row count). Details whose keys look like
credential material (`secret`, `token`, `password`, `hash`, `credential`, `private`) are
redacted at any depth, CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage
return are prefixed with a quote so no spreadsheet treats them as formulas, and the
recorded rows carry the filter and row count. Administrators
and auditors may search and export; nobody else. `KYIDENTITY_AUDIT_RETENTION` sets
how long events are kept: 180 days (`4320h`) unless set, at least `24h`. An event stays for
the whole period and goes within about 15 minutes after it, or later if the alert rules
have not read it yet; search and every export then no longer have it. A resolved alert stays
until its mails are sent and as old as the period too. Shortening the period deletes the older events at the next start, for good.
The minimum is also the longest window an alert rule may count over. A multi-tenant install
has two more deletion paths, both from Delete everything (tenancy design, amendment
2026-11-21): deleting an org removes its whole log and leaves one platform row with the
row counts, and a member who erases themselves takes with them every row of their org's log and every
alert that names them (as actor or target, as a whole ID, username or email value in the details,
or as the key of an alert raised about them; never by display name or a part of a value), leaving one `account.erased` row that names only their opaque ID. For external log
collection use the structured process log; there is no second audit delivery path.

## Alerts

The alerts page turns the audit trail and connector state into a short list an
administrator or auditor can act on: privilege changes (an account made or unmade an
administrator, delegations changed), recovery use (a recovery code consumed, a second
factor reset by an administrator, a password reset link redeemed), connector credential
changes (inbound SCIM tokens issued or revoked, an outbound connector created or its
bearer token rotated, the mail relay changed), repeated login failures for one account
or, when the name matches no account, from one address (threshold and window
configurable, default ten in ten minutes; a submitted name never becomes an alert of
its own, past ten live login alerts further sources share a single "many sources"
alert, a login alert whose source has been quiet for a whole window resolves itself
without mail, and login-failure mail is one mailing per four hours however many
sources appear, so an attacker cycling names or addresses cannot flood the inbox, the
mail or the table), possible password spraying (`login_spray`: at least a set number of
accounts, default 20, each with fewer failed sign-ins than the login-failure threshold
within a window, default ten minutes; known accounts count by id, other names as typed;
one platform alert for the whole install, visible to the default and staff organisations,
whose text carries counts only, never a name; an open alert updates its count without
mail, it resolves itself without mail once the count falls below the setting, and its
opening mail follows the same one-per-four-hours bound as login failures; both numbers
are in the alert settings, 5 to 10,000 accounts within 1 minute to 1 day), push fatigue (three denied or unanswered sign-in pushes for one
account within an hour),
failed or refused scheduled access removal, a database that looks restored while servers run on it
(`database_rewound`, a platform alert to every staff administrator, or to the configured recipients
on a single-tenant install; it closes with `fence-restored-database`, [RESTORE.md](RESTORE.md)),
an erasure order for KyPost that KyIdentity did not sign
(`purge_refused`, one per organisation, and one for all requests that are malformed or name an unknown organisation, issuer or app; mailed to every staff administrator, at most once in four hours; the same order refused again
adds to the count and isn't mailed again, also after an acknowledgement, until it has been quiet for seven days;
[reasons](SUITE-DIRECTORY.md#post-apisuitepurge-orders)), and outages (a connector whose deliveries are failing,
given up, a removal still retrying after five attempts or blocked past recovery, a connector that has answered busy for 30 minutes or
took nothing while busy, a client that has refused a back-channel logout for 15 minutes,
or mail of the last 24 hours that [was not delivered](VERIFY-RECOVERY.md#what-became-of-a-message), which is shown on the page and never mailed). Every audit insert
queues its id through a trigger, the evaluator writes alerts and drains the queue in one
transaction, and a worker goroutine of its own runs it every few seconds with a bounded
pass, so a crash can repeat work but never skip a trigger, a stuck relay never delays
provisioning or expiry follow-up, and history recorded before this version is not
re-alerted.
Repeats fold into one open alert per rule and subject with a count; an acknowledged
alert reopens on the next occurrence rather than hiding it; an outage stays one alert
for its whole duration. It opens once the failure has lasted three minutes and resolves
after five minutes without one, so a connector that fails on and off gives one alert, and
a later failure opens a fresh one. The mail that an outage is over goes out only if its
opening was mailed. At most ten opening mails per rule are sent in an hour; later alerts
are on the page only. An approved MFA reset is always mailed. Alert text names the account (by ID), connector or app and nothing
else (alerts from before schema version 70 got a general text at the upgrade): the audit details behind it, and any recovery code or credential, never reach the
alert, the mail or the page. Recipients (`PUT /api/admin/alerts/settings`, administrators
with step-up, usernames on the wire) must be administrators or auditors when configured
and are checked again before each message; anyone who has since lost that access is
skipped and the skip is shown. A new install has no recipients. On a multi-tenant server
staff administrators see a standing notice on Applications until one of them gets the mail,
and `kyidentity_alert_recipients` on the metrics listener counts those who do; nothing is
refused meanwhile. Mail goes through the existing relay when one is
configured, with growing retry delays and a visible failure after eight attempts, so a
broken relay or a missing configuration shows on the alert (the relay's answer as its
code only, because it can repeat an address) rather than silently
dropping it. Administrators and auditors read the inbox (`GET /api/admin/alerts`), only
administrators acknowledge (`POST /api/admin/alerts/{id}/acknowledge`), and both
settings changes and acknowledgements are audited. Resolved alerts and finished
deliveries are trimmed after the same period (`KYIDENTITY_AUDIT_RETENTION`); live alerts are kept whatever
their age. There is no second alert transport and no per-rule switch; the process log
remains the place for external collection.
