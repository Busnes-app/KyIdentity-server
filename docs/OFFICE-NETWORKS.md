# Customer office networks

Hosted (multi-tenant) only. A Business organisation can register the public address ranges
of its offices. Once a range is verified, sign-ins from it will get a larger shared
allowance, so many people behind one office address are not slowed down together. The
design, threat model and owner decisions are in
[the spec](superpowers/specs/2026-12-19-org-office-networks-design.md).

This document covers what is built so far: the data, the deny list, the interim staff path
(spec §2.5), verification and the lifecycle. **No rate limit changes yet.** Matching against
the limiter, budgets and the per-source guard come in the next part.

Code:

- `internal/officedeny`: range parsing, the deny-list sources and the fetcher (no deny
  data ships in the binary);
- `internal/store/office_networks.go` and `office_denylist.go`: schema version 57, the
  lifecycle and the deny-list store;
- `internal/api/office_networks.go`: routes, background work and the sign-in hook.

## Switch and configuration

| Variable | Meaning |
|---|---|
| `KYIDENTITY_ORG_OFFICE_NETWORKS` | `on` or `off` (default `off`). Multi-tenant only, shared by replicas. `off` is the kill switch: every office route answers `404 not_found`, sign-ins record no evidence and no `last_seen_on`, and the lapse pass stops. Time off does not count toward a lapse (Service time, below). Stored ranges are kept. The one exception is staff suspend and remove (below), which stay available so ranges stored while the switch was on can still be taken out of service. |
| `KYIDENTITY_OFFICE_EDGE_CIDRS` | The cell's load-balancer and egress ranges, in `netallow` form. Multi-tenant only, shared. They are refused as office ranges, as is `TRUSTED_PROXY_CIDRS`. |

The deny-list refresher runs whenever the install is multi-tenant, even with the switch
off, so the list is current when the switch is turned on.

With the switch off, only `POST /api/admin/office-networks/{id}/suspend` and
`DELETE /api/admin/office-networks/{id}` answer (`officeGateExisting` in
`internal/api/office_networks.go`), with the same staff checks as when it is on. They only
act on a stored range; with no stored ranges both answer `404`. The list and report routes
are off too, so staff take range IDs from the org's audit trail
(`staff.office_network_requested`, `system.office_network_verified`).

Turning the switch back on does not lapse ranges for the time it was off: the lapse rules
count service time only (below). A range lapses after 30 days of service time unseen, so a
range last seen 2 weeks before 3 weeks off has 16 days left when the switch comes back on.

## Ranges

A range is an IPv4 prefix from /24 to /32, or an IPv6 prefix from /48 to /64. It is parsed
by `netallow` and then `officedeny.ParseRange`. The refusal reasons are `too_broad`,
`too_narrow` and `invalid`.

A range is refused when it overlaps:

- **`not_public`:** IANA special-purpose ranges, RFC 1918, CGNAT, NAT64, 6to4, Teredo, or
  IPv6 outside 2000::/3;
- **`cloud`:** AWS, Google Cloud, Azure, Oracle, DigitalOcean, Linode, Hetzner, OVH,
  Scaleway, or Cloudflare including WARP;
- **`relay`:** iCloud Private Relay egress or Tor exits;
- **`proxy`:** this install's edge;
- **`unavailable`:** another org's pending or verified range. The answer never names that
  org. It also raises the `office_network_contested` platform alert;
- **`duplicate`:** one of the org's own ranges.

An org may hold 8 ranges (staff may raise this to 32), at most 4 of them pending.

States are `pending`, `verified`, `lapsed` and `suspended`. Only `verified` will ever
match a limit.

No address is stored. Sign-in matching happens in memory. Audit rows carry the range ID,
family and prefix length, never the prefix. Staff responses and the cross-org report do
show prefixes, to operators only.

## Deny list

There are twelve fetched sources (`officedeny.Sources`). For providers that publish no feed
(Azure, Hetzner, OVH, Scaleway), the source is RIPEstat's announced prefixes for their ASNs.
Cloudflare adds AS13335 for WARP. iCloud Private Relay is coarsened to /24 and /48.

Source URLs and RIPEstat ASNs are constants in `officedeny.Sources`; no request, setting or
stored value can add or change one. A RIPEstat answer must be JSON with `status` `ok` (a
missing status fails too), `data.resource` equal to the ASN asked for, and at least one valid prefix.
Anything else (an HTML page, an error or missing status, another ASN's prefixes, an empty list) fails
that source, which keeps its last good copy (`TestRIPEStatAnswersAreValidated`,
`TestOfficeDenyRefreshRechecksRanges`).

Each source is fetched over HTTPS only, with no redirects, a 32 MiB cap and a 60 s timeout.
If any feed of a source fails, the whole source fails and keeps its last good copy and age.
A source is replaced atomically, together with its `fetched_at`, which the database's clock
sets in the write (`ReplaceOfficeDenySource`), never the fetching replica's. Every age is
judged on the database's clock too: each replica measures its skew from it on every poll
(`listNow`), so a replica whose clock runs days fast neither refetches a fresh list nor
stores a future time that would send the others fetching
(`TestOfficeFastReplicaFetchesOnTheDatabaseClock`).

No deny data ships in the repository or the binary. The list is only what the runtime fetch
stored: each source's last good copy in `office_denylist` and `office_denylist_sources`. A
new install, or a database that has never fetched, has no list until the first fetch of
every source succeeds. The first refresh starts in the background as soon as the server
starts. Start-up never waits for the network.

| When | Rule |
|---|---|
| Any source has never been fetched (no stored copy) | Fail closed. Staff cannot declare, approve or unsuspend a range, and the holder cannot confirm one: `503 deny_list_unavailable` with `Retry-After`. The request starts a refresh and waits up to 15 s for it first. Each refusal is audited as `denied` with reason `deny_list_unavailable`. The check runs before any step-up grant is spent or any range is read. List and report show `"complete": false`. |
| Declaring or verifying | Every source must be at most 24 h old, and dated no more than 5 minutes after the database's clock (`officedeny.FutureSkew`: a future time an earlier version wrote counts as stale and is fetched again). Otherwise a refresh starts and the request waits up to 15 s for it. If it is still stale: `503 deny_list_unavailable` with `Retry-After`, audited. |
| Matching a verified range (next part) | Uses the last good list, whatever its age. A failed fetch never removes data. |
| Each refresh pass | Re-checks every stored range, whether or not the pass fetched anything, so a suspension that failed, or a list another replica stored, is applied on the next pass (`TestOfficeDenyRecheckRunsWithoutAFetch`). A range the list now covers becomes `suspended` (`denylisted`): `system.office_network_denylisted` is written, with the category, and the holder is mailed. |
| A source older than 3 days | Writes `system.office_denylist_stale` once a day: the `office_denylist_stale` platform alert, mailed to every staff administrator. |

Background work runs on every replica:

- a 15 s poll reloads the list or the index when the stored digests, fetch times or the
  `office_networks_revision` setting change;
- one refresh at start, then every 15 minutes, refetches sources that are missing, older
  than 20 h or dated more than 5 minutes ahead, under the `office-denylist-refresh` lease. A source that fails keeps its last
  good copy and age.

Memory: the list is held in each replica's memory. With full-size feeds (about 380,000
prefixes, most of them iCloud Private Relay) it takes about 80–90 MiB of heap. A pass that
refetches every source peaks at about 280 MiB of heap while it parses the feeds and builds the
new copy beside the old one. A replica rebuilds its copy only when a stored source's digest
or fetch time changed (`syncDeny`), so polls and passes with nothing new build nothing.
Hosted replicas load the list whether or not `KYIDENTITY_ORG_OFFICE_NETWORKS` is on.
Self-hosted releases never load it: multi-tenant mode exists only in the hosted build, and
the office worker stops at once in single-tenant mode, so small self-hosted machines need
no allowance for it.

A request that finds the list stale or incomplete starts at most one refresh per replica.
If another replica holds the `office-denylist-refresh` lease, this one waits for its
result, re-reading the list and the lease (on the database's clock) every second. Once the
lease is free and the list is still stale or incomplete (the other refresh failed, or that
replica died and the lease expired), it tries its own refresh at once instead of waiting out
the lease's 10 minutes. Its own attempt ends the wait whatever the result, so the next
request after a feed recovers refreshes again (`TestOfficeDenyRefreshRetriesAfterAFailedPeer`).

Verified ranges are never switched off because the list is missing or stale. They keep
their state, and only a successful refresh that covers a range suspends it.

## Interim staff path (spec §2.5)

Every staff route below needs the customer org selected with `X-Ky-Org`, and every route
that changes something needs step-up. The two reads (list and report) do not: a step-up grant here authorizes exactly one
operation, so a read behind it would cost a password and second factor on every page
load, and they disclose no more than the other cross-org staff reads (`audit-by-actor`,
`orgs`), which are also read without step-up. They are `orgRoute` class: in multi-tenant mode the
route table already refuses anyone outside the staff org with 403 before step-up is spent,
and the step-up grant is bound to the selected org. Each handler checks again
(`officeNetworks.staffOnly`): the caller must be an active administrator (`role='admin'`)
of the staff org with administrator access, or the answer is `403` and a `denied` audit row
with reason `not_staff`. A customer org's own accounts, including its account holder (a
customer org cannot hold `role='admin'`), get 403 on every route here, whichever org they
select (`TestOfficeStaffRoutesRefuseCustomerAdmins`). A staff administrator who selects
the staff org instead of a customer org gets `400 customer_org_required`. Single-tenant
installs answer 404. Each refusal is audited in the selected org's trail, with a reason.

| Route | Who | Effect |
|---|---|---|
| `GET /api/admin/office-networks` | staff administrator (no step-up) | The org's ranges, evidence progress, budget, the switch, and the deny list's state (`fresh`, `complete`, `stale`). |
| `POST /api/admin/office-networks` `{prefix,label,supportRef}` | a D14-eligible staff administrator | A pending range with a 14-day window: `staff.office_network_requested`. `label` is at most 48 printable characters; empty means no label, and whitespace alone or at either end is refused (`label`). The holder is mailed to confirm it. |
| `POST /api/admin/office-networks/{id}/approve` | a different D14-eligible staff administrator | `staff.office_network_approved`. The same administrator gets `409 second_approver_required`. |
| `POST …/{id}/suspend` `{reason}` | staff administrator; also with the switch off | `staff.office_network_suspended`. The reason is a short code or ticket reference. |
| `POST …/{id}/unsuspend` | staff administrator | The range goes back to pending with a fresh window, or to lapsed if it had been verified (it must be confirmed again). A range the current list covers stays suspended (`409 range_denylisted`, reason its category, audited `denied`), since the next pass would suspend it again; the list loaded on that replica decides, as the pass would, whatever its age (`TestOfficeUnsuspendRefusedWhileListed`). A range going back to pending gets the declaration's overlap check first: while suspended it is invisible to other orgs, so if another org has since declared an overlapping range that is pending or verified, the unsuspend is refused (`409 range_refused`, reason `unavailable`, audited `denied`, never naming the org) and the range stays suspended. |
| `DELETE …/{id}` | staff administrator; also with the switch off | Removes the range. The audit history stays. |
| `PUT /api/admin/office-networks/limits` `{ceiling,maxRanges}` | staff administrator | Sets the budget ceiling (at most 500) and the range count (at most 32). `null` clears an override. |
| `GET /api/admin/office-networks/report` | staff administrator, cross-org (no step-up) | Suspended, pending and lapsed ranges across orgs, and deny-list freshness. |

D14 eligibility means an administrator role and a self-enrolled passkey the administrator
has signed in with, both at least 72 hours old. The requester must meet it as well as the
approver.

The org must be an active Business customer org. Its account holder must be active and not
pending, and must hold a second factor. Otherwise: `409 not_eligible`.

## Holder confirmation

`GET /api/user/office-networks` shows the account holder the org's ranges, without any
staff identity. Every other account gets 404.

`POST /api/user/office-networks/{id}/confirm` `{"attest":true}` must be sent from an
address inside the range. It needs a step-up grant for exactly that operation, and the
grant must have proved a real second factor (`totp`, `push` or `webauthn`). The grant is
spent in the same transaction as the attestation and confirmation. That transaction also
records the holder's evidence for today and writes `org.office_network_holder_confirmed`.

Three cases give the same answer, `409 not_inside_network`:

- the range does not exist;
- it belongs to another org;
- the caller is outside it or is not the holder.

The route is rate limited (`office_confirm`).

## Evidence and verification

A sign-in from inside a pending or lapsed range of the user's own org adds one evidence row
for that user and UTC day. It must be a sign-in after a real second factor (`totp`, `push`
or `webauthn`). It is written in the session's transaction, and restricted or export-only
sessions record nothing. A password-only sign-in, a sign-in from outside, or one by another
org's member adds nothing.

One definition of a member is used both when evidence is recorded and when it is counted
(`officeMemberSQL` in `internal/store/office_networks.go`): an account of the range's org
with `status='active'`, not pending, `role='user'`, and no end date that has passed. A
disabled, pending, ended or other-org account records nothing and moves no `last_seen_on`,
and an account that stops being a member drops out of both counts
(`TestOfficeEvidenceOnlyFromMembers`). A range verifies once all of these hold:

- the attestation;
- a confirmation (for a lapsed range, one newer than the lapse);
- both staff approvals and the holder's confirmation (interim ranges);
- evidence from min(3, members) members on 2 different days (a lapsed range needs this only
  after 30 days lapsed);
- a fresh deny list;
- no overlap.

Verification is tried after an approval, a confirmation, a sign-in that added evidence
(with no deny-list refresh on the sign-in path), and on each lapse pass. It writes
`system.office_network_verified`, plus `system.office_network_activated` for an interim
range. It deletes the evidence and mails the holder.

A deny-list or overlap refusal is written as a `denied` `system.office_network_verified`
row with the reason, once per reason: the range keeps its last refusal reason
(`verify_refused`), committed with that row, and a retry refused for the same reason writes
nothing, so the hourly lapse pass does not log a stuck range again every hour. A different
reason writes a new row. Verification, suspension and unsuspension clear the stored reason.

Evidence rows are deleted with the account they name (a foreign key to `users` with
`ON DELETE CASCADE`, on both backends), so every path that deletes an account (a member's
own erasure, an administrator's deletion, the org's deletion) leaves none behind
(`TestOfficeEvidenceLeavesWithTheUser`).

A sign-in from inside a verified range sets its `last_seen_on`, at most once a day per
replica. The day of an evidence row and of `last_seen_on` is the database's UTC date, read in
the session's transaction only when the sign-in matched a range, never the replica's
(`TestOfficeSignInDayIsTheDatabases`). Deny-list fetch times still come from the replica that
fetched, bounded by the 5-minute rule above.

## Lifecycle

The lapse pass runs hourly under the `office-networks-lapse` lease, while the switch is on.
Its ages are service time (below):

| Condition | Result | Audit |
|---|---|---|
| Pending past its 14-day window | deleted | `system.office_network_expired` |
| Verified and not seen for 30 days | lapsed | `system.office_network_lapsed` |
| Lapsed for 90 days | deleted | `system.office_network_deleted` |

Holders are mailed about lapses and expiries, best effort.

### Service time

"Not seen for 30 days" and "lapsed for 90 days" count only service time: time the switch
was on and a server was running. While the switch is off (or no server runs) no sign-in can
record `last_seen_on`, so that time must not count, or the first lapse pass after the switch
comes back on would lapse every range whose time off plus time unseen passed 30 days, and
each holder would have to confirm again from inside the office with a step-up.

The pending window (`verify_by`, 14 days) is a deadline the holder was mailed and keeps
counting wall time. So does the rule that a range lapsed for more than 30 days needs fresh
evidence to verify again: both only make a range wait or expire, never keep it.

How it is kept (`internal/store/office_service.go`):

- Every replica with the switch on marks service at start, every 15 minutes, and at the
  start of each lapse pass (`MarkOfficeService`). The mark is the `office_networks_service`
  row in `system_settings`: the last mark and a list of pauses.
- A mark that finds the previous one more than 2 hours old records the gap as a pause,
  shortened by 1 hour (`OfficeServiceGrace`) at each end, and writes
  `system.office_networks_resumed` (platform row: `pausedFrom`, `pausedTo`,
  `creditedHours`; no address) in the same transaction. The shortening covers the time
  between marks, so a pause is never longer than the time the switch was really off: the
  lapse clock may run up to 2 hours early, never late. Gaps of 2 hours or less are not
  credited.
- Marks and lapse decisions read the database's clock (`leaseNow`: SQLite
  `unixepoch('subsec')`, PostgreSQL `clock_timestamp()`) inside their own transaction, never
  a replica's: a replica whose clock ran hours fast would otherwise see a gap after a correct
  replica's mark and credit time the switch was on, and one whose clock ran slow would lapse
  ranges late (`TestOfficeFastReplicaClockRecordsNoPause`).
- The mark is one global write, so replicas starting together record a pause once; a mark
  never moves back. The first mark ever records no pause.
- The lapse pass turns 30 and 90 days of service time into wall-clock cutoffs by walking
  back over the pauses (`officeService.cutoff`), and `ApplyOfficeLapse` re-reads the ledger
  in its own transaction. With no pauses the cutoffs are exactly 30 and 90 days back.
  `last_seen_on` and `lapsed_at` are never rewritten, so they still say when a range was
  really last seen or lapsed.
- Pauses that end before the 90-day cutoff can no longer move one and are dropped; at most
  64 are kept (dropping one only shortens credit).
- A failed mark is logged and the next one covers the same gap. A ledger row that does not
  parse is read as no pauses, which can only lapse a range sooner.

A whole-install restore puts verified ranges back to pending with a fresh window, and drops
their evidence. Erasing an org deletes its ranges. A replica on a version before the office
tables erases without them during a rolling upgrade, so housekeeping on every replica also
deletes the ranges (with their requests and evidence) of every org whose status is
`deleted` (`DeleteErasedOrgOfficeNetworks`, `TestErasedOrgOfficeNetworksAreSwept`). It reads
on `Store.rdb` and writes only for such an org, as a range write that raises
`office_networks_revision`, so every replica drops the ranges from its index on its next
poll (`TestOfficeSweptRangeLeavesEveryReplica`).

## Audit and addresses

Office rows follow the hosted audit policy (root `AGENTS.md`, no raw IP addresses): an
office audit row stores `""` as its address on success, and on a refusal or failure the
rotating `iphash` token (`iph_<16 hex>`, 24-hour key, never persisted), through
`audit.Prepare` and `audit.Observe`. Ranges are customer-declared network prefixes, not
client addresses, and are stored as given. Evidence rows hold an account ID and a UTC day,
never an address. Rate-limit buckets on these routes use the same keys as every other
limiter (`rateLimitIP`). `TestOfficeAuditCarriesNoRawAddress` checks the audit rows, and
the API fixture scans every table for the test clients' addresses.

## Tests

- `internal/officedeny/officedeny_test.go`
- `internal/store/office_networks_test.go` (`TestOffice*`)
- `internal/store/office_service_test.go`: `TestOfficeLapseCountsOnlyServiceTime`,
  `TestOfficeServiceMarks`, `TestOfficeServiceCutoff`
- `internal/api/office_networks_test.go`:
  - `TestOfficeInterimPathOverHTTP`
  - `TestOfficeDeclarationRefusalsOverHTTP`
  - `TestOfficeStaleListBlocksDeclarations`
  - `TestOfficeNoDenyListYetFailsClosed`
  - `TestOfficeDenyRefreshRechecksRanges`
  - `TestOfficeDenyRefreshRetriesAfterAFailedPeer`
  - `TestOfficeDenyRecheckRunsWithoutAFetch`
  - `TestOfficeSignInDayIsTheDatabases`
  - `TestOfficeStaffManagementOverHTTP`
  - `TestOfficeLapsePassExpires`
  - `TestOfficeLapsePassAuditsARefusalOnce`
  - `TestOfficeLapsePassSkipsSwitchOffTime`
  - `TestOfficeFastReplicaClockRecordsNoPause`
  - `TestOfficeUnsuspendOverlapRefusedOverHTTP`
  - `TestOfficeUnsuspendRefusedWhileListed`
  - `TestOfficeFastReplicaFetchesOnTheDatabaseClock`
  - `TestOfficeSweptRangeLeavesEveryReplica`
  - `TestOfficeNetworksSingleTenant404`
  - `TestOfficeStaffRoutesRefuseCustomerAdmins`
  - `TestOfficeSwitchOffSurface`
  - `TestOfficeAuditCarriesNoRawAddress`
- `internal/config/office_networks_test.go`
