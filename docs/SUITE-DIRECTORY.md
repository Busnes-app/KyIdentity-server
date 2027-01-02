# Suite directory

KyIdentity tells suite apps about each other, so cross-app features work without an
operator copying URLs or secrets between servers. Four read-only service endpoints, called
server to server by a registered app with its own OAuth client credentials. A multi-tenant
install adds `/api/suite/orgs`, `/api/suite/erased`, `POST /api/suite/purge-orders` (KyPost
only) and `POST /api/suite/storage`, and
scopes people and groups by organisation (see Multi-tenant installs). The people route
is contract A2 of the wave-1 suite integrations (`ky-redesign/integrations/suite-integrations-contracts.md`);
this file is the durable copy.

## Authentication

HTTP Basic, `client_id:client_secret`, exactly as at the token endpoint
(`client_secret_basic`). Only enabled confidential clients. A wrong or missing credential is
`401 {"error":"invalid_client"}` with no hint which part failed. Rate limited per client
(1,000 burst, 100 a second across all of an app's calls to KyIdentity, shared by every
replica); a missing or failed authentication is limited per address instead.
Responses are `Cache-Control: no-store`.

When KyIdentity cannot read or write its database, every route here answers
`503 {"error":"temporarily_unavailable"}` with `Retry-After: 5`, never 500. Keep the last
state you read and your cursor where it was, and retry.

## `GET /api/suite/apps`

The suite apps a person can open, for an app switcher.

- `sub` (optional): a KyIdentity user ID, the `sub` of that user's ID token. With it, the
  list holds only apps the user may open (the same access rules as the launcher and OAuth
  issuance), and only when the user may open the calling app too; otherwise the list is
  empty. Without it, every launchable app in the suite, for pages with no signed-in user
  (Element's home page).
- Lists OAuth clients only, enabled, with an HTTPS launch URL. Custom launcher cards are left
  out. Order is the launcher's (sort order, then name).
- The launcher's card settings apply: `name` is the client's launcher name when set, and a
  card shown to the app's administrators only is listed only for a `sub` who is one, never
  without `sub`. Like the launcher, this hides; it grants and removes no access.

```json
{"apps": [{"id": "kypost", "name": "KyPost", "url": "https://mail.example.com/api/auth/oidc/login"}]}
```

`id` is the client ID; apps pick the mark from it (ky-ui `appMarks`). `url` is the client's
launch URL, or its redirect origin plus its SSO start path, so following it signs the user
in through their KyIdentity session without a second login.

## `GET /api/suite/people`

The organisation's people the calling app may offer a signed-in user, for a people picker
or to resolve addresses. Same authentication, rate limit and `no-store` as the app list.

- `sub` (required): the signed-in user the calling app is acting for. If that user is not
  an active everyday account that may open the calling app, the answer is an empty list.
- Exactly one of:
  - `q`: 2 to 64 characters. Case-insensitive (ASCII) match: a word of the display name
    starts with `q`, or the username or email does. `limit` 1 to 20, default 10.
  - `email`: repeated, 1 to 100 exact addresses (each at most 254 bytes), case-insensitive.
    Unmatched addresses are simply absent. `limit` is refused here.
- Result set: active users who may open the calling app (the same access rule as OAuth
  issuance, `effective_app_access`), with an email address. Dedicated administrator
  accounts (role `admin`) are never listed and get an empty list as `sub`; delegated
  administrators are everyday accounts and are listed. Pending invitations are left out.
  Ordered by display name. `name` is the display name, or the username when it is empty.
- For a user of a hosted customer organisation, `email` is the colleague's
  [mailbox address](#mailbox-address), and so is `name` when the display name is empty. `q`
  and `email` match the display name and that address only. The sign-in email, which can be a
  private one, and the username find nobody, as an answer would confirm a guess. Members without
  a mailbox address are left out.

```json
{"people": [{"sub": "…", "name": "Alice Example", "email": "alice@example.com"}]}
```

`400 {"error":"invalid_request"}` for a missing `sub`, both or neither of `q`/`email`, or
out-of-range values. No photo field exists yet. Lookups are not audited (like the app list);
nothing is logged about the query.

## `GET /api/suite/peer`

Connection details for a paired suite integration.

- `client` (required): the peer's client ID.
- Only for pairs KyIdentity knows: `kycalendar` and `kypost` (mail and calendar),
  `kycalendar` and `kymessage` (video meetings), `kydrive` and `kypost` (mail files),
  `kymessage` and `kypost` (chat from mail), `kypost` and `kypulse` (alert mail from
  a member's mailbox, KyPost `docs/KYPULSE.md`). Exact,
  case-sensitive client IDs, either side asking. Any other pair, a disabled or
  missing peer, or a peer with no HTTPS redirect origin is `404 {"error":"no_peer"}`.

```json
{"client": "kypost", "url": "https://mail.example.com", "secret": "<base64, 32 bytes>"}
```

- `url` is the peer's redirect origin.
- `secret` is the same for both sides of a pair and different for every pair:
  `DeriveKey(EncryptionKey, "kyidentity:suite-peer:v1:" + a + "|" + b)` with `a < b`. Both
  apps use it as their `ky-primitives/syncauth` shared secret. Nothing is stored; restoring
  KyIdentity's backup restores it, rotating the encryption key rotates it.
- Why this adds no trust: KyIdentity can already sign anyone into either app, so the peer
  secret gives it no power it lacks. Each app's own explicit configuration (its `*_URL` and
  `*_SECRET_FILE` variables) still wins when set.
- Each issue is audited (`suite.peer.issue`, caller and peer, never the secret).
- In a multi-tenant install, a peer served from one URL per region (see Home regions) adds
  `regions`, `{region: origin}`. Send an organisation's requests to
  `regions[home_region]`, never to `url`; an organisation whose region has no entry gets no
  peer feature. Client: `ky-primitives/suitedir` `Peer.URLFor`.

```json
{"client": "kymessage", "url": "https://us.chat.example.com", "secret": "…",
 "regions": {"us": "https://us.chat.example.com", "eu": "https://eu.chat.example.com"}}
```

## `GET /api/suite/groups`

The suite groups the calling app creates shared resources for. Same authentication, rate
limit and `no-store`. No parameters. Design and threat model:
`docs/superpowers/specs/2026-11-15-suite-groups-design.md`.

```json
{"groups": [
  {"id": "…", "name": "Sales", "slug": "sales", "state": "active", "members": ["<sub>"]},
  {"id": "…", "name": "Old team", "slug": "old-team", "state": "archived", "members": []}
]}
```

- Only the suite group apps get entries: `kycalendar`, `kydrive`, `kymessage` and `kypost`.
  Any other client gets `{"groups": []}`.
- Every group that was ever a suite group is listed, deleted ones included (a tombstone).
  `active` when the group is on and on for the caller (Drive, Calendar and Messages default
  on; KyPost's distribution list defaults off); otherwise `archived` with no members.
  KyDrive has no group folders on a multi-tenant install yet: its groups are `archived` there,
  whatever is stored.
- `members`: subjects of live members who are active everyday accounts (`role = 'user'`)
  with access to the caller (`effective_app_access`). While the caller is off, for the
  installation or for an active organisation, a member's own access counts instead
  (`own_app_access`), so an app that is turned off and on again keeps its groups; it still
  refuses everybody while it is off, so membership here is never a right to open the app.
  Dedicated administrators never.
  Sorted. The list carries no role: apps grant the ordinary member role only.
- `slug` is lowercase ASCII words joined by single hyphens, fixed when the group is first
  turned on and never reused, so a recreated namesake gets `sales-2`. `name` follows renames.
- At most 200 groups can be on at once. Ordered by `id`. Not audited.

In a multi-tenant install `org_id` (a UUID from `/api/suite/orgs`) is required, and the
list holds that organisation's groups only. Without it the answer is
`400 {"error":"invalid_request"}`; an organisation the caller is not told about by
`/api/suite/orgs` is `404 {"error":"unknown_org"}`. A single-tenant install ignores it.

### Groups across orgs: `since` and `cursor`

In a multi-tenant install, `GET /api/suite/groups` without `org_id` and with
`since=<revision>` (0 lists everything) or `cursor=<next>` (never both) lists the caller's
suite groups across every organisation `/api/suite/orgs` tells it about: a full snapshot of
each group that changed after `since`, with its `org_id` and `revision`. Same entries and
rules as the per-organisation list, tombstones included.

```json
{"groups": [{"org_id": "…", "id": "…", "name": "Sales", "slug": "sales", "state": "active",
             "members": ["<sub>"], "revision": 812}],
 "next": "812.…"}
```

- `revision` is one install-wide counter. A group's rises with every change that can alter
  its entry for any caller: its name, state and app switches, its organisation's status and
  apps, the install's app settings, and its members (a membership, an account's role,
  status, pending flag or end, its direct or group app access, an erasure). Database
  triggers record each such row change, so no write path can skip it. A membership or
  access that lapses at its expiry instant is listed once the expiry sweep removes it (the
  sync worker's reconcile tick); the per-organisation list drops it at once.
- Ordered by `revision`, then `id`. `limit` 1 to 500, default 100. A full page carries
  `next`; pass it back as `cursor`. Apps move their stored position only after a page is
  reconciled, so a failed or refused call changes nothing.
- After a KyIdentity restore the answer has a `restore_generation`, and `since` or `cursor`
  without it, or with another, is `409 org_resync_required`: a restored directory's group
  revisions are not the ones a cursor counted, so resync from `since=0`.
- A single-tenant install answers `404 {"error":"not_found"}` to `since` or `cursor`
  without `org_id`, and keeps the answer above otherwise. Client: `ky-primitives/suitedir`
  `GroupChanges`.

Apps reconcile, keyed on `id` only: poll about every 60 s; on an error change nothing; for
an `active` group ensure one resource (create, or un-archive), set its name, and set its
members to exactly the listed subjects that have a local SSO account; for an `archived`
group with a resource, archive it (read-only, no members, kept for administrators). Never
delete, and never archive because a group is absent from a response. Client:
`ky-primitives/suitedir` `Groups`.

## `GET /api/suite/email-domains`

The suite's mail domains, set by the administrator (staff on the hosted platform) under
Administration › Suite settings. Same authentication, rate limit and
`no-store`.

```json
{"domains": ["example.com", "xn--bcher-kva.example"]}
```

Lowercase punycode DNS names, at most 50, in the administrator's order; `[]` when none is set.
In a single-tenant install the list is informational. In a multi-tenant install it also
bounds mailbox addresses (below), and a domain a mailbox address uses cannot be removed.

## Reserved-name admission (hosted only)

KyIdentity checks new hosted sign-in addresses on suite domains, mailbox addresses, user labels, and org names at the write boundary. Existing unchanged claims remain usable. A name is compared both by its letters and by what they look like as written, capitals included; a word with letters unlike A to Z is read in its own script. What is refused is in the table below. A reserved hosted address gives the same `email_in_use` or `mailbox_address_taken` response as an occupied address. Billing's sealed email preflight returns `available: false` for both. It is advisory; approved exceptions are specific to the actual write, never to a preflight probe. New labels or org names can return `409 name_unavailable`. Single-tenant installs have no name policy. The local bootstrap command retains the built-in operator labels for the staff administrator; that exception is not available to API writes.

User names that start with `adm_` belong to the platform's staff. A customer's name that starts with it, or looks the same (other capitals, look-alike letters), is refused without exceptions. An address with a control character, or one that changes the direction of the text, is not valid. A refused address gets the answer of a taken one; other names get `409 name_unavailable`, like every reserved name:

| Claim | Refused |
|---|---|
| User name, mailbox address, alias; sign-in and send-as address on a hosted domain | `adm` followed by `_`, `-`, `.` or a space, and what looks like them |
| Organisation, display, sender and guest name; sign-in address on another domain; every address on the organisation's own domain | `adm_` and what looks like it; "ADM-Bau", "ADM GmbH", "Adm. Smith" and `adm.smith@` on such a domain are allowed |

"admiral" and "admin-free" are not caught by this rule. An existing name stays and appears in the report below. A staff account needs such a user name before it can become an administrator, get delegated rights or an app's administrator role (`400 staff_name_required`; a connected directory's group change gets a 409); older staff accounts keep working, and the Users page marks them. After a rename the apps get the new name in an ordinary account update; sessions, passwords and second factors stay. Nobody else can take the earlier `adm_` name of an activated account, or that of a deleted one, for 180 days (`409 user_exists`). No staff account, with or without rights, can get a name like a member's without a mailbox (`member-…`; the same answer).

The built-in list (`internal/store/reserved_match.go`):

| Entries | Refused | Still allowed |
|---|---|---|
| Role words: "support", "billing", "admin" | The whole name | "Supportive Studio" |
| Most brands: "microsoft", "paypal", the Ky and Krotri names | Anywhere in a name | |
| "apple", "meta", "visa" | The whole name; a word of it ("Apple Refunds", `apple-refunds@`, "Apple's"); joined with a role word ("applesupport", "supportapple") | "Anna Appleby", "Visalakshi Rao", "Metallica Fans", "Pineapple Studio" |
| "ky", "ups", "dhl", "irs", "hmrc" | The whole name; the whole name joined with a role word | "Kylie Woodworking" |
| Companies, banks, authorities and service names: "Amazon", "Chase Bank", "Support Team" | The whole name | "Amazonia Travel", "Uberto Rossi" |

Look-alike letters and digits for letters make no difference to these. Nor do spaces, dashes, dots and `_`, except where they part the words of a longer name for "apple", "meta" and "visa": "Ap ple" is refused, and "Ap ple Refunds" is not. None of it applies to a mailbox address on the organisation's own verified domain: `supportteam@` is theirs to use there. Only rules that staff add do. An own domain itself is compared with the brands, "apple", "meta" and "visa" anywhere in it, and not with the role words or the last row.

`policy_revision` is `<built-in list>.<staff rules>`. The first number goes up with a change of the built-in list, the second with each staff rule.

### Suite writers

`POST /api/suite/v1/reserved-names/check` uses the same confidential-client Basic authentication. Only `kypost` can check address and sender claims; only `kymessage` can check a guest label. Send the org and its home cell from trusted tenant state and a fresh UUID from the receiving application's pending claim. The org must be active, entitled to the enabled app, and in a cell registered for the calling client. The supplied cell must equal the org’s recorded home region. The app still checks that the caller owns the address or may create the claim.

```json
{
  "org_id": "3be1f745-73a5-40ab-84c4-324bacca79f4",
  "home_region": "us-east-2",
  "target": "30202afb-9c4c-4866-96de-e4c569624fb4",
  "claims": [
    {"field": "send_as_address", "value": "alice@outside.example"},
    {"field": "sender_label", "value": "Alice Nguyen", "address": "alice@outside.example"}
  ]
}
```

- Use `native_address` for a canonical hosted routing address before a mailbox or alias becomes routable. KyIdentity derives the namespace from the exact registered suite domain; custom-domain admission is not implemented.
- Use `send_as_address` and `sender_label` for a pending sender, before sending proof and again before enabling the sender. For `sender_label`, pass the effective label and the actual authorized address; when included in a pair, it must equal the paired address. Check new inline labels before accepting them or use the already checked stored profile instead. Never send arbitrary provided `From` headers through.
- Use `guest_label` for a raw guest name before appending a guest marker. Regular hosted profiles come from the checked directory.

On `200`, `policy_revision` and `decision_id` identify the check. A decision applies only to that immediate pending operation, not to future retries, new claims or lookup requests. Retain the original claim UUID for a retry; never reuse it for a new or reassigned identity. If reporting an exception use, correlate the decision ID in the consuming transaction's audit. Rate limits apply before matching (trusted network, client and client/org budgets). A denial is the neutral `409 name_unavailable`; match details are not returned. Refuse the new operation on any non-200 response, timeout, unsupported endpoint, or missing decision fields. Never cache an offline allow. Existing read, routing and authorized stored-label paths do not depend on the check.

Do not roll out enforcement cell-wide until every native mail claim, send-as proof/activation and effective `From` writer uses this contract. Run inventories first; this KyIdentity change does not enable custom domains or qualify downstream writers.

### Staff review

- `GET /api/admin/reserved-names/report` with `X-Ky-Org` inventories the directory in pages of at most 100 accounts. Pass `next_cursor` back as `cursor` and restart if `policy_revision` changes. It returns target IDs, fields, statuses and matched rule IDs, not raw names, and does not change claims. Each downstream app must inventory its own addresses and sender records separately.
- `POST /api/admin/reserved-names/exceptions` requires platform-admin step-up. After verification, submit `org_id`, `target`, `claim` (the exact stored field/value and sender `address` if applicable), and `case_reference` (see [Case references](#case-references)). Revoke with stepped-up `DELETE /api/admin/reserved-names/exceptions/{id}`. Grants expire after seven days, never permit operator-only addresses, and stop matching if another rule hits. Local writes consume them atomically; suite use is bound to the pending claim UUID. Record sensitive evidence in the referenced staff case, not in the reason.
- For an existing account/org use its ID. For a provisional local claim, use `prefix:hex(SHA-256(parts joined with the NUL byte))`. `member-create` takes the normalized sign-in email, `admin-create` the requested stored username, and `scim-create` the connector ID and external ID. Uncreated orgs and holders use empty `org_id` with `org-create` or `holder-create`, with billing reference and normalized holder email as the parts. Preflight remains unavailable for a reserved address even if staff preapproved a specific write; use the original authorized provisioning flow for that case.
- Stepped-up platform staff can add an exact rule with `POST /api/admin/reserved-names/rules` (`org_id`, `value`), and remove it with `DELETE /api/admin/reserved-names/rules/{id}` (the same `org_id`). Empty `org_id` means a deployment-wide rule. These additions cannot remove the built-in list. The hosted platform has no tenant-admin rule editor.

### Case references

`case_reference` is required and is the number of the ticket that explains the decision: at
most 40 letters, digits, `-`, `#` or `/`, with at least one digit. It is all the audit log
keeps, so the explanation belongs in the ticket. Never put a name, an address or a phone
number into it. A `reason` that an older script still sends is accepted and dropped.

## Custom email domains (hosted only)

Design: `docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md`. KyIdentity
owns which org a customer domain belongs to; KyPost owns the mail. Off until staff turn on
`custom_domains_enabled`.

- **Holder.** The active account holder of an active customer org, signed in to
  KyIdentity: `GET /api/user/org-domains`; `POST /api/user/org-domains` `{"domain"}`
  (step-up for that exact operation); `POST /api/user/org-domains/{id}/verify` (one live
  check, at most one per 10 s per domain and 60 an hour, both per person);
  `DELETE /api/user/org-domains/{id}` (step-up);
  `POST /api/user/org-domains/{id}/rotate-key` (step-up; asks KyPost for a new DKIM key,
  see [Key rotation requests](#key-rotation-requests); `409 rotation_unavailable` unless the domain is
  `verified` and has a DKIM label, `409 rotation_open` while a request waits, five requests
  and then one an hour per person);
  `POST /api/user/org-domains/{id}/check-records` (see [the pages](#custom-domain-pages)). Anyone else, and every call while the
  switch is off or on a single-tenant install, gets `404`. A domain that cannot be added
  gets one answer, `409 domain_unavailable`, whatever the rule; the plan cap and add limits
  are `409 domain_limit`.
- **Proof.** TXT `_kcdx.<domain>` = `kcdx-v1=<token>`, a random token per binding that
  names no org or cell, read through `KYIDENTITY_DOMAIN_RESOLVER` only. During the transition
  the first label, `_krotri-domain.<domain>` = `krotri-domain-verify=<token>`, still proves. States: `pending` (14 days), `verified`, `lapsed`
  (two definitive misses at least an hour apart; ends after 30 days), `releasing` (another
  org proved it and this org's record is gone; ends after 72 hours, and serves no mail)
  and `removed`. A domain is in at most one of `verified`, `lapsed` or `releasing` across
  the install. No other org may add a subdomain of a bound domain.
- **Staff** (platform administrator, staff org): `GET /api/admin/custom-domains[?domain=]`;
  with step-up, `PUT /api/admin/custom-domains/settings` `{"enabled"}`,
  `POST /api/admin/custom-domains/overrides` `{"org_id","domain","case_reference"}`
  (a lookalike domain for one org, for the rules it matches now, spent by one add or
  expired after 7 days), `DELETE /api/admin/custom-domains/overrides/{id}?in_use=true|false` and
  `POST /api/admin/custom-domains/{id}/end` `{"state","case_reference"}`
  ([Case references](#case-references)). `state` and `in_use` are the ones the list showed; if
  they differ by now, nothing changes and the answer is 409 `domain_changed`. Every change is
  audited in the org's log and, for staff actions, the staff org's. The list also carries
  `reviews`, the open cases (both proofs present, or a parent over another org's subdomain),
  each with the claim and who holds the domain, and `overrides`, the exceptions that are
  waiting or in use. A case is open while its `custom_domain.review_needed` claim is
  `pending` and somebody still holds the domain; ending either side settles it.

### Custom domain pages

Account holders get **Settings > Email domains** once `/api/auth/me` says `customDomains`
(the switch is on and they hold an active customer org). Staff administrators on a hosted
server always have **System > Email domains**. All times are unix seconds.

`GET /api/user/org-domains` adds `setup` to a `verified` or `lapsed` domain: the MX, SPF and
DMARC records to publish, as `{"kind","name","type","value"}`. MX and SPF come from
`KYIDENTITY_MAIL_CELLS`: `<home region> <MX host> <sending IP>...`, cells separated by `;`, at least
one IPv4 address each and at most ten addresses. Example:
`us-east-2 mx1.mail.example 192.0.2.10; eu-central-1 mx2.mail.example 198.51.100.10`
(the real setting refuses these documentation addresses). A region that is not listed has no
MX or SPF record on the page; nothing is guessed. Every replica needs the same value.

`POST /api/user/org-domains/{id}/check-records` reads the published records from public DNS
through `KYIDENTITY_DOMAIN_RESOLVER` and answers `{"checked_at","checks":[{"kind","selector",
"status","found","warning","suggestion"}]}`. `kind` is `ownership`, `dkim`, `mx`, `spf` or
`dmarc`; `status` is `ok`, `missing`, `wrong`, `conflict`, `weak`, `invalid` or `unknown`. One
check per 10 s per domain, and 120 at once refilled at one per 10 s, both per person and
separate from `verify`'s limits. It changes nothing and
decides nothing: KyPost makes its own checks before it sends or receives. The ownership check
never shows another value it found, which may be another account's proof.

### KyPost contract

Confidential-client Basic authentication, `no-store`; only the `kypost` client, `404` for
any other and on a single-tenant install.

- **`GET /api/suite/v1/org-domains`** pages bindings like `/api/suite/orgs` (`since`,
  `cursor`, `limit` 1 to 500, `next`), ordered by `revision` then `id`. It lists every
  state for every org KyPost is told about, except `pending` reclaim claims while another
  org holds a bound row on the same domain; filter by your `KY_CELLS` on `home_region`.
  ```json
  {"domains": [{"id": "…", "org_id": "…", "home_region": "us-east-2", "domain": "acme.example",
    "state": "verified", "proof_name": "_kcdx.acme.example",
    "proof": "kcdx-v1=…", "dkim_label": "…", "revision": 17}]}
  ```
  `dkim_label` is the [DKIM label](#dkim-label) you assigned, on `verified` and `lapsed`
  rows once there is one. Assigning it does not raise `revision`.
  `proof_name` and `proof` are included only on `verified` rows and omitted on `pending`,
  `lapsed`, `releasing` and `removed` rows. `revision` rises on every state change, not on a recheck that changes nothing, and is
  never reused, even after an org is erased. A KyIdentity restore raises all of them. `lapsed_at` and `release_at` (unix seconds)
  are present once set, so a cache rebuilt from `since=0` can enforce the receiving window.
  `org_id=<id>` limits the list to one org. Read it from `since=0` when `/api/suite/orgs`
  first shows an org enabled for KyPost: bindings made before then carry revisions your
  cursor has already passed.
  - `verified`: receive, and send once DKIM, DMARC and your other gates pass.
  - `lapsed`: send nothing. Receive for 7 days after the lapse, then refuse.
  - `releasing`: another org proved the domain. Send nothing and receive nothing.
  - `removed`: refuse at `RCPT TO` with `550 5.7.1`, and disable the domain's addresses
    without deleting them.
  - `pending`: defer `RCPT TO` with `451 4.7.0` for an org you serve.
  - An org erased from `/api/suite/orgs` (`deleted`) loses its rows here. End its domains
    from the org tombstone.
- **`GET /api/suite/v1/domain-cells`** is the domain → cell routing table (owner,
  18 Dec), read live from the directory: `verified` bindings of `active` customer orgs
  with KyPost enabled, in a cell registered for KyPost, sorted by domain. It holds only lowercase
  A-label domains and cell slugs.
  ```json
  {"domains": [{"domain": "acme.example", "cell": "us-east-2"}]}
  ```
  `?cell=<slug>` gives one cell's list, for its outbound gateway:
  `{"cell": "us-east-2", "domains": ["acme.example"]}`. A bad slug is `400`. The `ETag` is a
  hash of the body: send it back in `If-None-Match` and an unchanged table answers `304`. An
  org move changes the answer with no DNS change. A `lapsed` domain is not listed.
- **Before every allocation and send,** match `proof` at `proof_name` yourself, with the
  existing 5-minute evidence window of `NativeDomainStore`. On a definitive miss
  (NXDOMAIN, no data, other values only, or DNSSEC-bogus), stop sending and call
  **`POST /api/suite/v1/org-domains/{id}/miss`** (`204`). KyIdentity then rechecks on its
  next hourly pass.
- **DKIM label, mail status and key rotation:** the three sections below.
- **Addresses.** `native_address` in the reserved-name check
  (`POST /api/suite/v1/reserved-names/check`) admits a local part on a domain `verified`
  for **the same org** as that org's namespace: role names are allowed, and only the
  org's own and install-wide additions apply. Any other custom domain is refused
  (`mailbox_domain`). `send_as_address` on a bound domain (`verified`, `lapsed` or
  `releasing`), or a subdomain of one, is `409 name_unavailable` for every org.
  `sender_label` keeps the brand checks on every domain.
- **KyIdentity's side.** A sign-in email on a domain some org has proved (verified at
  least once, whatever its state now) is refused like an occupied one, billing's preflight
  answers `available: false`, and forgot-password sends no reset to it. A challenge that
  was never proved blocks nothing.

#### DKIM label

KyPost makes one random label per binding before it shows or signs anything: 32 random
bytes as 52 characters of lowercase base32 (`a-z2-7`, no padding). The customer's three
CNAMEs point below it for the life of the binding: `<selector>._domainkey.<domain>` to
`<selector>.<label>.<suffix>`.

`<suffix>` is `KYIDENTITY_DKIM_SUFFIX`, by default `dkim.krotrimail.com`. KyPost must have
the same one, or every report is refused. Each environment needs its own zone; staging must
never use production's. Don't change it once a domain has a label: customers have already
published CNAMEs that end in it.

**`PUT /api/suite/v1/org-domains/{id}/dkim-label`** `{"binding_revision": 17, "label": "…"}`

| Answer | When |
| --- | --- |
| `204` | Stored, or this binding already has exactly this label |
| `400 invalid_request` | Malformed body or label |
| `404 not_found` | Not a `verified` or `lapsed` binding of an org you serve in a cell registered for KyPost |
| `409 stale_binding` | `binding_revision` is not the current `revision`, or a first label for a binding that is not `verified` |
| `409 label_conflict` | The binding has another label, or some binding, past or present, has this one |

A label is never changed, reused or freed, not even when the org is erased. A new binding
of the same domain needs a new label. After a KyIdentity restore the feed may lack a label
you assigned: send it again. After a KyPost restore, take the label from the feed.

#### Mail status, version 2

**`PUT /api/suite/v1/org-domains/{id}/mail-status`** stores your report for the holder's
page. It is display data: it never changes who holds the domain or its label, and nothing
in it is permission to send. Report on every change and at least every 2 minutes. All
times are unix seconds. The example has the default
suffix. Keys are public; never send a private key, a secret reference or
a selector's internal ID.

```json
{"version": 2, "binding_revision": 17, "report_seq": 42, "key_generation": 1,
 "checked_at": 1798300000, "signing": "ready", "receiving_ready": true,
 "records": [
  {"selector": "k1", "state": "active", "key_generation": 1,
   "record_name": "k1._domainkey.acme.example", "record_type": "CNAME",
   "record_value": "k1.<label>.dkim.krotrimail.com",
   "public_key": "v=DKIM1; k=rsa; p=<base64>",
   "delegation_check": "ok", "key_check": "ok", "checked_at": 1798300000,
   "created_at": 1798200000, "activated_at": 1798250000},
  {"selector": "k2", "state": "removable", "key_generation": 0,
   "record_name": "k2._domainkey.acme.example", "record_type": "CNAME",
   "record_value": "k2.<label>.dkim.krotrimail.com", "public_key": null,
   "delegation_check": "ok", "key_check": "standby", "checked_at": 1798300000},
  {"selector": "k3", "state": "removable", "key_generation": 0,
   "record_name": "k3._domainkey.acme.example", "record_type": "CNAME",
   "record_value": "k3.<label>.dkim.krotrimail.com", "public_key": null,
   "delegation_check": "ok", "key_check": "standby", "checked_at": 1798300000}]}
```

| Field | Rule |
| --- | --- |
| `version` | `2` |
| `binding_revision` | The binding's current feed `revision` |
| `report_seq` | 1 to 2^53-1, rising with every new report of this binding; keep it durably |
| `key_generation` | The active record's generation, `0` when no record is active |
| `checked_at` | When you evaluated the whole report |
| `signing` | `preparing`, `awaiting_dns`, `ready`, `key_unavailable` or `held` |
| `receiving_ready` | Whether the cell's MX accepts the domain now |
| `records` | Exactly one each of `k1`, `k2` and `k3`, in any order |

Each record:

| Field | Rule |
| --- | --- |
| `state` | `active` (signs now), `next` (published, not signing yet), `retiring` (kept published after a switch) or `removable` (holds no key: never used, or withdrawn). At most one each of the first three |
| `key_generation` | At least 1 for a slot that holds or held a key, `0` for one never used; never the same for two slots above 0 |
| `record_name`, `record_type`, `record_value` | Exactly `<selector>._domainkey.<domain>`, `CNAME` and `<selector>.<label>.<suffix>`: lowercase, no trailing dot |
| `public_key` | `v=DKIM1; k=rsa; p=` and the canonical base64 of an RSA-2048 key (SubjectPublicKeyInfo, exponent 65537), no other tag. `null` or left out for `removable`; required when `key_check` is `ok`; otherwise the key or `null`. Never the same for two slots |
| `delegation_check` | The customer's CNAME: `not_checked`, `ok`, `missing`, `wrong`, `conflict`, `invalid` (DNSSEC-bogus) or `temporary_failure` |
| `key_check` | The TXT at its end: the same values, or `standby` for `removable` and only then |
| `checked_at` | When both checks were made |
| `created_at` | Required when `key_generation` is above 0, otherwise left out |
| `activated_at` | Required for `active` and `retiring`; left out for `next` and a slot never used |
| `keep_published_until` | Required for `retiring`; allowed for a used `removable`; otherwise left out |
| `switch_not_before` | Only for `next`, once you know it |

`signing: ready` needs an active record with `delegation_check: ok` and `key_check: ok`,
and `delegation_check: ok` on the other two. A body that contradicts any rule here, has an
unknown or missing field, or carries a time more than 30 seconds ahead of KyIdentity's
clock (`switch_not_before` and `keep_published_until` may lie up to a year ahead) is refused whole. So
is the version 1 body with `dkim_tokens`, whatever it says.

| Answer | When |
| --- | --- |
| `204` | Stored, or an exact repeat of the stored report |
| `400 invalid_request` | The body breaks a rule |
| `404 not_found` | An org you are not told about, a cell not registered for KyPost, or a `pending` or `removed` binding |
| `409 stale_binding` | Another `binding_revision`: read the feed first |
| `409 label_missing` | No label assigned yet |
| `409 stale_report` | `report_seq` is not above the stored one. The body adds `"report_seq": N`, the stored number: continue above it (a restored KyPost has fallen behind) |

What the holder sees is computed here. A report for an older `revision` counts as none.
Signing and the DKIM checks turn to *unknown* 5 minutes after their `checked_at`, receiving
after 10. Signing is shown ready only while the domain is `verified`; receiving only while
it is `verified` or lapsed less than 7 days ago.

#### Key rotation requests

A holder may ask for a new key. KyIdentity stores the request; KyPost alone decides,
creates keys and switches.

- **`GET /api/suite/v1/org-domains/rotations`** lists up to 500 open requests of the orgs you
  serve, oldest first; `?cell=<slug>` gives one cell's. Poll it once a minute.
  ```json
  {"rotations": [{"request_id": "…", "domain_id": "…", "org_id": "…",
    "home_region": "us-east-2", "binding_revision": 17, "requested_at": 1798300000}]}
  ```
  A request is open until you answer it. Any change of the binding's `revision` or state
  ends it too, so check `binding_revision` against your feed before acting.
- **`POST /api/suite/v1/org-domains/{id}/rotation`** `{"request_id": "…", "outcome": "started"}`
  closes it. `started`: the next key exists durably. `already_running`: a rotation was under
  way, and this request adds none. `refused`: it cannot be done. `204`, also for an exact
  repeat; `409 rotation_closed` for another outcome than the stored one; `404` for a
  request that is not this binding's latest, or that a change of the binding ended.
- Keep `request_id` with the key you create, so a retry after a lost answer creates no
  second key. If you cannot start yet, because the third slot still holds a retiring key,
  leave the request open and answer later.
- Progress is visible through `records`: a `next` record, then the switch.
- There is no emergency rotation by staff in this contract yet.

## Multi-tenant installs

A multi-tenant install (design `docs/superpowers/specs/2026-11-19-tenancy-design.md`) holds
many organisations under one issuer. The caller is a global client, so the organisation
always comes from KyIdentity's data, never from the calling app:

- `/api/suite/apps?sub=` and `/api/suite/people?sub=` answer for the `sub` user's
  organisation: people lists only its users, and apps only the apps its plan enables. `/apps`
  without `sub` stays global.
- `/api/suite/groups` requires `org_id`, or `since`/`cursor` for every organisation (above).
- Tokens and UserInfo carry `org_id`, and so does the body of every signed suite webhook,
  inside the `ky-primitives/syncauth` signature.
- While an organisation's entry in `/api/suite/orgs` has `"export": true`, its members sign
  in with tokens and UserInfo that carry `"export_only": true` (scope `openid email profile`,
  no refresh token). Admit only your export routes for such a sign-in, and refuse everything
  else. A token without the claim from an organisation that is not `active` is never issued.

### KyPost org sender-block grant

The customer portal backend can exchange the verified sign-in of an active customer
organisation's current account holder for a grant to administer **that org's sender
blocks only**. It is not a general org-admin role, a staff permission or an OAuth
access token. The grant does not enable any routes in KyPost by itself.

**Issue.** Call `POST /platform/v1/orgs/{id}/kypost/org-blocks-grant` on the private
multi-tenant platform listener over protected transport. Send an empty body and both:

- `Authorization: Bearer <kyp_ token>` with the standalone `kypost:org_blocks` platform
  scope. Provision it separately with `kyidentity platform-token create --name NAME
  --scopes kypost:org_blocks`; billing and member-management tokens cannot mint it.
- `KyIdentity-Holder-Token: <KyIdentity portal access token>` for
  `KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID`. The signed `org_id` must match `{id}`. Issuance
  checks live portal access, token and unrestricted session, current holder and active
  customer org. The holder must have verified their sign-in email or completed hosted
  passkey activation. Suite-primary address verification is described under
  [Mailbox address](#mailbox-address).

A success is `201 {"grant":"<compact JWS>"}` with `Cache-Control: no-store`. Every success
is a fresh issuance, even with the same `Idempotency-Key`; an old response is never
returned. The org audit action `platform.org_blocks_grant_issued` records the holder
subject, org, grant ID and service token ID, never either credential or the signed grant.
An audit failure returns no grant. Missing service credentials return `401`, the wrong
scope or holder proof `403`, a nonempty body `400`, and missing portal configuration or
an unavailable issuer/store `503`. Keep both tokens and the grant server-side and out of
URLs, logs and browser storage.

**Verify offline.** Pin the deployment's KyIdentity issuer and use the RSA signing key
with matching `kid` from its HTTPS `/.well-known/jwks.json` (OIDC `jwks_uri`). Use cached
trusted keys with rotation support, not URLs or keys supplied by the grant. Refuse
unknown or ambiguous key IDs and pin `alg=RS256`, `typ=ky-org-blocks+jwt`. After verifying
that signature, require all of:

| Claim | Value |
| --- | --- |
| `iss` | Exact configured KyIdentity issuer |
| `aud` | Exactly one audience, `kypost:org_blocks` (issued as a string) |
| `token_use` | `org_blocks_grant` |
| `sub` | Opaque holder ID; resolve the actor by `(iss, sub)` |
| `org_id` | Opaque org ID; match the actor's authoritative org and the target org |
| `home_region` | Match the org's authoritative cell and require that KyPost serves it |
| `iat`, `exp` | Integer Unix seconds; `iat <= now < exp` and `exp - iat == 60`, with no leeway |
| `jti` | Fresh random UUIDv4 |

Deny missing claims, stale/unknown or inactive local actor/org state, and scope derived
from untrusted headers or body fields. If a caller session is present, it must identify
the same subject. Admit the grant only to the portal org sender-block path. The grant is
not exact-action step-up; preserve that separate requirement for writes. Offline signature
verification cannot see Identity changes since issuance; the unspent proof is bounded
by its one-minute expiry, plus KyPost's own live admission checks.

**Spend once.** After verification and local admission, before returning any list or
committing a change, consume `(iss, jti)` using an insert into a shared durable unique
key on the org's authoritative cell. `INSERT ... ON CONFLICT DO NOTHING` must affect one
row; zero rows or a store failure denies the request. Recheck expiry at consumption.
Commit the spend with the mutation and its audit (for reads, commit before disclosing
the response). No in-memory per-replica cache or idempotent replay of a stored response.
Keep spent rows until the grants cannot verify on any replica; after a restore that
rewinds the fence, refuse pre-restore grants, or keep these routes closed until all such
grants expire. Each portal operation, including a retry after a lost response, needs a
new grant. KyPost must prove its own replay, step-up and cell checks before enabling its
routes.

### Mailbox address

A member of a hosted org may have a **mailbox address**, separate from their sign-in email:
the address KyPost provisions their mailbox from (tenancy design, "Mailbox address"). It is
sent only in a multi-tenant install: to KyCalendar in its ID tokens, as the username (both
below), in `/api/suite/people`, and to every app in the body of a signed suite webhook, as a
second `emails` entry:

```json
{"emails": [{"value": "alice@gmail.example", "type": "work", "primary": true},
            {"value": "alice@xn--bcher-kva.example", "type": "mailbox", "primary": false}],
 "org_id": "…"}
```

- `type: "mailbox"` names it. It is always `"primary": false`; the primary entry stays the sign-in
  email. Golden: `internal/sync/testdata/tenancy-golden/webhook_mailbox.txt`.
- Lowercase, with the domain in punycode, always on a listed suite mail domain, and unique
  across the install, including against every other account's sign-in email. On a suite mail
  domain `name+tag@` is the mailbox `name@` for this (KyPost delivers it there), in the
  availability question and in every claim. Outside those domains each address stands for itself.
- An address an account leaves (deleted, erased, removed with its organisation, or changed by
  staff) stays unavailable for good, as KyPost keeps it. KyIdentity records a keyed hash and a
  date, never the address, and answers a new claim exactly as for an address in use:
  `available: false`, `email_in_use` or `mailbox_address_taken`. Only the account that left it
  by a change may take it back. An account that was never activated leaves nothing behind.
- KyCalendar's ID tokens (client `kycalendar`, browser and phone sign-in) carry it as
  `mailbox_address` when the `email` scope is granted, so the calendar of a new member never
  starts with the sign-in email, which can be a private one. It is left out when there is
  none. `email` stays the sign-in email. Access tokens, UserInfo and other apps' tokens don't
  have it. A token shows the address of that moment: the webhook brings later changes.
- **The username is the mailbox address too.** A hosted customer's member signs in with an
  email that can be private, and it is their username in KyIdentity. Apps show usernames to
  colleagues, so `username` and `preferred_username` (ID tokens and UserInfo), `userName`
  (webhooks and KyPost's recovery parts) and the login header of a proxied app
  ([forward-auth](FORWARD-AUTH.md)) are the mailbox address instead. A member without
  one is `member-` and the first 8 characters of their `sub`, or the whole `sub` if an older
  account's begins the same, so no two members ever have the same username. It changes when the
  mailbox address is set or moved, so find people by `sub`, never by username. The staff
  organisation and single-tenant installs keep the username.
- `email` and the primary `emails` entry are for the member and for matching an invitation. Don't
  show them to colleagues.
- Absent means the member has none yet. A change arrives as `user.updated` with the new value.
  It is never cleared while the account exists.
- **It stays while Mail has the member.** KyPost can't move a mailbox to another address yet:
  after a change the member gets no mail and can't open Mail. So once KyPost's connector has a
  record of the member, also a disabled one or one who lost the app, and also after that connector
  was deleted or changed to another type (kept until the account is deleted), KyIdentity answers a change
  with `409 mail_address_in_use`. Setting the first address and correcting one before that
  works, unless the member signs in with that address, whatever confirmed it
  (`409 mailbox_signs_in`): the sign-in address stays, and its mail would no longer reach them. The runbook says how to settle a change from before schema version 66.
- **It stays while Calendar or Vault has the member too.** KyCalendar's keys are signed for the
  address, and KyVault keeps the first one for good. A change gets
  `409 calendar_address_in_use` or `409 vault_address_in_use` while the member is allowed to open
  the app, used or not, also while the account or the app is off. It gets the same once the
  connector linked to the `kycalendar` or `kyvault` app has a record of the member, also one
  who lost the app, and while KyIdentity still has a record of their sign-in to it. With
  several apps the answer names one: Mail, then Calendar, then Vault. Setting the first address
  is never refused for this. A connector that is deleted or unlinked from the app takes its
  records with it; the runbook says what staff must do then, and to pair both apps before the
  first sign-in.
- KyPost of a single-tenant install makes the mailbox at the sign-in email instead. There, once
  its connector has a record of the account, a new email is refused with `mail_address_in_use`
  until an administrator sends `"mailAddressConfirmed": true`: KyIdentity can't tell whether
  KyPost hosts the mailbox or reads one at another provider. An inbound SCIM change gets
  `409` until an administrator has made it. A change that also disables the account disables it and
  keeps the present email, so the person can use Mail again if the account comes back; the answer
  shows the account as stored, and the audit entry says `emailKept`. The same holds for an
  upstream that disables an account and sends a new email or `userName` that is refused, because
  another account has it or an administrator's is managed here: the refused value stays as it was
  (`emailKept`, `usernameKept`, `displayNameKept`). An upstream may repeat that,
  and its update that enables the account again is treated the same way. The next one that only
  changes the email gets the `409`. A deleted account that can still be restored keeps all three
  whatever the upstream sends, and only its active flag changes.
  Whenever another email was named and the present one stays, for whatever reason the change was
  refused (another account has the email, the account is an administrator's, or something else in
  the same request can't be applied), and whether or not KyPost has the account, it
  is `emailUnsettled`: `email_verified` turns false, mailed links end, and nothing is mailed
  (alerts and notices wait) until the upstream names the present email again or an administrator confirms one
  (`409 email_unsettled`, audited `emailSettled`). An upstream that goes on sending the email
  the administrator decided against still gets the `409`, but only another email unsettles the
  account again.
  An administrator's confirmation changes an email that an upstream owns only if KyPost has the
  account or the email is unsettled (else `source_owned`), and the audit entry mentions it only then.
  The sign-in email of a hosted member is not their mailbox and stays free.
- The `mailbox` entry is never in single-tenant webhooks, generic SCIM or Active Directory bodies,
  and `mailbox_address` never in other tokens or UserInfo.

KyPost allocates a hosted mailbox only from this entry, never from the primary email.

Identity verifies a primary address when it binds that exact mailbox on an
operator-configured suite email domain to the account. A typed address, customer
custom domain or external recovery contact does not receive that verification.
Moving the mailbox binding or changing the primary address clears the allocation
proof; a freshly allocated owner gets fresh proof. Comparisons require the suite mailbox
grammar and equal canonical recipients: preserve local-part bytes and normalize domains.
Database triggers revoke proof even when an older replica changes the primary or moves
a binding away from it. Verification records its source: emailed proof, installer-owned
proof or suite allocation. Binding moves revoke only allocation-derived proof; independent
email and installer proof survive. A primary-address change revokes every source.
Both primary changes and mailbox moves expire outstanding emailed account links; each
new link records its recipient and can prove only that same current primary.
Platform idempotent member re-adds never repair a missing verification.
Operators can repair pre-policy suite-primary rows through an audited, stepped-up
`PUT /api/admin/users/{id}/mailbox-address` with the existing mailbox value after
upgrading. No database flag edit or global backfill is needed.

### `GET /api/suite/orgs`

The organisations the calling app serves. Same authentication, rate limit and `no-store`.
`404 {"error":"not_found"}` in a single-tenant install.

- Listed: every organisation that has (or had) the calling app enabled, with `enabled`
  `false` once its plan turns the app off, and every deleted organisation (a tombstone, never
  reused). Others are absent. `enabled` is also `false` while an organisation waits for its
  deletion without being open for exports (`export` below); its app settings are kept, and a
  resume brings them back.
- `revision` rises across the whole install with each change to an organisation or its
  apps, so a poll asks only for what changed: `since=<revision>` lists what changed after it.
- Ordered by `revision`, then `id`. `limit` 1 to 500, default 100. A full page carries
  `next`; pass it back as `cursor` (instead of `since`) for the next page.
- `enabled` and `quotas` (the plan's opaque object) are the calling app's only, read from
  the organisation's `org_apps` row. The platform API writes those rows in tenancy build plan
  PR 6; until then a multi-tenant install is refused at startup, so nothing serves this.
- The platform API (billing) reaches customer organisations only, never the staff
  organisation. A staff administrator turns an app on or off for the staff organisation
  with `PUT /api/admin/app-registry/{id}/staff-org` and `{"enabled": true|false}`, with
  the staff organisation selected (`X-Ky-Org`) and a fresh step-up. Any other organisation
  is refused (`403` for a customer selection, `404` in a single-tenant install, whose
  organisation already has every app). The change and its `admin.staff_org_app_changed`
  audit row commit together in the staff organisation's log. This is how staff reach an
  app's own administration, such as KyPost's mail-domain routes for `kypost.admin`.

```json
{"orgs": [{"id": "…", "status": "active", "revision": 42, "home_region": "eu", "enabled": true, "quotas": {"storage_gb": 5}}],
 "next": "42.…"}
```

`home_region` is the region every multi-region app keeps the organisation in (see Home
regions). It never changes, so a cached value is exact.

A customer organisation also carries `storage: {"pool_bytes", "over_since"}`: its storage
pool across every app, and the unix second its usage passed the pool (`null` while within
it). Either change takes a new `revision`. The staff organisation has no `storage`. See
Storage pool.

KyPost entries also carry the top-level integers `memberSendPerHour` and
`memberRecipientsPerDay`. The stored billing plan `business` gets 60 and 1,000; all
other plans get 20 and 100. KyPost reads only these top-level fields for these
entitlements, never `quotas`. The raw plan is not published, and other apps do not get
the fields. A billing plan change takes a new `revision`. On upgrade, migration 30
revises existing KyPost-visible entries once; other apps sharing those orgs may see a
new revision with unchanged content. If old and new Identity replicas overlap, KyPost
must take a fresh snapshot after every serving replica publishes the fields, since an
old replica can return the new revision with the old response shape.

KyPost entries of customer organisations also carry `account_holder`: the `sub` of the
organisation's current account holder, the same `sub` as in the ID token and `externalId`
in SCIM. KyPost needs it for custom domains: `postmaster@` and `abuse@` reach this person
until the organisation creates them, and this person assigns the addresses. The field is
absent when there is no account holder, and always for a deleted organisation and the staff
organisation; then nobody counts as the holder. No other app gets it. The entry can arrive
before the directory update for a new holder, so a `sub` KyPost doesn't know yet is not an
error. A change of the holder takes a new `revision`. Schema version 77 gives every
organisation with a holder that KyPost is told about one new `revision`; other apps may see
it with unchanged content.

#### External mail after first payment (hosted only)

KyPost entries additionally carry `external_send` (`none`, `ramp`, `plan`, or, [without a payment](#outside-mail-without-a-payment-hosted-only), `granted`) and,
when paid, `external_send_since` (the Unix second of the first completed payment).
These are top-level authority, never values from editable `quotas`, token claims or
client input. KyDrive entries carry the same two fields, but KyDrive uses only the date:
it opens public links once its own waiting time after `external_send_since` has passed, and
without that date it offers none. `external_send` describes outside mail, so neither `ramp`
nor `plan` says that an organisation may make public links. KyNotes entries carry the same
two fields for the same purpose, its own public links, without a new `revision`: KyNotes reads
the whole list once by itself. KyDrive and KyNotes get none of the mail limits below. For all
three apps `external_send` is on every entry, `none` and deleted
organisations included; only `external_send_since` is left out. Other apps receive neither field. An unpaid or unknown hosted org without a grant is `none`,
regardless of its plan or a card on file. Self-hosted installations have no org feed and
retain their existing sending behavior.

Billing reports `first_payment_completed_at` on the existing private, authenticated
`POST /platform/v1/orgs` or `PATCH /platform/v1/orgs/{id}` (`orgs:write`). It must verify
Paddle's completed transaction; an active subscription or `transaction.paid` is not
sufficient. Identity accepts a positive Unix second at most 60 seconds ahead of its own
clock, which it keeps as its own time now, persists the first value only, and commits the audit and globally ordered revision with it.
Omitted or null values preserve it; subsequent payments never change it. The optional
create field is omitted from the create hash when absent, preserving old retries.

`POST /platform/v1/orgs`, `/orgs/passkey` and `/orgs/onboarding` also take what the holder agreed
to when signing up at billing:

```json
"holder_agreement": {"agreed_at": 1798700000, "eula_version": "2026-12-20", "privacy_version": "2026-12-20", "refund_version": "2026-12-20"}
```

`agreed_at` is the Unix second at which billing's server accepted the sign-up, at most 60 seconds
ahead of Identity's clock. The versions are the documents' dates; they are stored as sent and not
compared with Identity's own. All four are required when the object is there, otherwise the answer
is `400 invalid_request` and nothing is created. With it the holder isn't asked at first setup,
without it they are. It is part of the create hash, left out of it when absent, and in no answer or
feed. A server from before schema version 91 refuses the field.
The platform org read returns the stored timestamp when present.

For seven days from that timestamp, Identity computes `ramp`, then `plan`, at read
time. There is no expiry timer and the passage of time alone creates no revision.
**KyPost must also derive the seven-day boundary from the timestamp on each send**:
an incremental poll may legitimately return no changed org. While in ramp, outside
mail is limited to 10 messages per hour and 50 recipients per day per member, alongside
the existing member and org ceilings. The KyPost-only top-level integers
`externalSendPerHour` and `externalRecipientsPerDay` give the plan's outside ceilings:
10/50 for Personal, Couple, Family and unknown plans; 30/200 per Business seat. KyPost
clamps Business to 10/50 during the ramp. These values never come from `quotas` and
never change Krotri-to-Krotri ceilings (20/100, or 60/1,000 for Business). Missing
outside ceilings use the hosted 10/50 fallback, never an unlimited grant. An absent,
unknown, inconsistent, future or stale hosted payment grant refuses outside sending.
Krotri recipients remain eligible, mixed lists identify each refused outside recipient,
and payment state never restricts receiving. The send server, not compose, enforces it.
KyPost additionally owns the operator-only sending-IP ceiling (initially 500 outside
recipients a day, shared across the cell's replicas, with excess mail queued), the
hosted 100-recipient per-message cap and 1,000-recipient daily org ceiling. The
operator's `cell/kypost.env` change is separate from publishing these entitlements;
Identity exposes no customer or staff API that raises an IP ceiling.

Migration 38 adds the nullable timestamp without guessing which existing orgs paid,
and replays KyPost-visible orgs once above every previous checkpoint. Upgrade every
serving Identity replica before a fresh KyPost snapshot and before billing sends the
new field; an old replica can otherwise return a new revision with the old shape or
refuse the new write field. Existing paid orgs stay locked until billing supplies
verified payment evidence. No live backfill or rollout is performed by this migration.
Schema version 68 replays every organisation KyDrive is told about once more, deleted ones
excepted, so that KyDrive reads its two fields; other apps may see that new `revision` with
unchanged content.

#### Outside mail without a payment (hosted only)

Billing can let a customer organisation send mail outside Krotri before its first payment, up
to a date. `PATCH /platform/v1/orgs/{id}` (`orgs:write`) takes `external_send_until`, a Unix
second:

- Left out or `null`, nothing changes.
- A time later than now, at most 400 days ahead, is a grant until then.
- `0`, or a time already past, is no grant and never an error, so that billing can repeat what
  it stored together with a first payment. `0` ends a grant at once.
- A negative time or one further ahead is `invalid_request`, and nothing of the request is
  kept.

The last value wins. A changed value gets a new `revision` in the transaction that audits it;
the same value again changes nothing. The two calls that create an organisation don't take the
field, and other kinds of organisation never have a grant. The platform org read returns the
stored value, also after it has passed, and leaves out `0`.

A grant is **never a payment**. `first_payment_completed_at` stays empty, a trial that ends is
still a trial that ended, and everything else that waits for a payment stays closed. At read
time, the first that applies decides:

1. With a first payment, `external_send` is `ramp` or `plan` as above, whatever the date.
2. With a date later than now, KyPost's entry has `external_send` `granted`,
   `external_send_until`, `externalSendPerHour` 10 and `externalRecipientsPerDay` 30, whatever
   the plan, and no `external_send_since`. KyDrive and KyNotes read `none` and never
   get the date; no other app gets any of it.
3. Otherwise it is `none`, and always for a deleted organisation.

When the date passes, there is no new `revision`: **KyPost must also compare
`external_send_until` with its own clock on each send**.

Schema version 86 adds the column and changes no organisation. Upgrade KyPost first, then every
KyIdentity server (stop all old ones before the first new one starts), then billing: an older
KyIdentity refuses a `PATCH` with the field. For the same reason, don't go back to an older
KyIdentity while billing sends it. After KyIdentity was restored from a backup, billing sends
its value again.

`export` is `true` while the organisation is not active but its members may sign in to
export: its plan is paused for an open payment, or its deletion is scheduled and the date
has not come. It is absent otherwise, and always for an organisation blocked for abuse,
whether the block or the deletion came first, and for one that a restore still holds. Decide by `export`, never by `status`
alone: only a JSON `true` opens the export. An app that doesn't know the field stays closed
for a paused plan. An organisation in `deletion_scheduled` without `export` also has
`enabled` `false`, so an app that goes by the status closes too. Treat that as a pause:
erase and revoke nothing for it.

With `export` before a deletion the entry also has `delete_after` (Unix seconds): until then
members can sign in to export, and then everything is deleted. Show it on the export page. A
paused plan has no such date, and the entry then lacks the field.

A pause, a block or a scheduled deletion turns no app off for a person: the directory
updates stay `active: true`, and only the organisation's entry tells of it. An `active: false`
update has another cause: the app was turned off, or the person's account or access ended.

Every change of `export` comes with a new `revision`, whatever the cause: a payment
suspension, a resume, a scheduled deletion, a block for abuse, and also the deletion date
itself, within about a minute of it. From the date on KyIdentity issues no export sign-in,
whether or not an app has heard yet. Schema version 68 gives every organisation that is
suspended or waiting for its deletion one new `revision`, so that apps read it again with the
field, and every other one that KyDrive is told about (External mail after first payment). An older KyIdentity replica would answer that revision without the field, so stop all
old servers before the first new one starts.

`status` is `active`, `suspended`, `deletion_scheduled` or `deleted`. Apps poll about every
60 s. Remember the highest `revision` seen once a pass ends without `next`, and start the
next poll from it. An error changes nothing.

### Storage pool: `POST /api/suite/storage`

Each customer organisation has one storage pool shared by every app (tenancy design, "Org
storage pool"). Each app reports the bytes it stores per organisation and gets a headroom
grant: a ceiling it may fill until the grant expires, or during an outage under *When KyIdentity
cannot be reached*. Same authentication, rate limit and
`no-store`; `404 {"error":"not_found"}` in a single-tenant install. The app is the calling
client, never a body field.

```json
{"reports": [{"org_id": "…", "used_bytes": 1073741824, "seq": 17, "want_bytes": 268435456}]}
{"results": [{"org_id": "…", "result": "ok", "seq": 17, "ceiling_bytes": 1342177280, "ttl_seconds": 900,
              "pool_bytes": 21474836480, "org_used_bytes": 5368709120, "over_since": null},
             {"org_id": "…", "result": "unknown_org"}]}
```

A report that lowered the ceiling (see Safe shrink) answers, until the old grant has expired:

```json
{"org_id": "…", "result": "ok", "seq": 18, "ceiling_bytes": 1207959552, "ttl_seconds": 900,
 "pool_bytes": 21474836480, "org_used_bytes": 5368709120, "over_since": null,
 "shrunk": true, "previous_ceiling_bytes": 1342177280}
```

- 1 to 500 reports, body at most 64 KiB, every field required (`null` refused), no other fields. `org_id` is a lowercase UUID, at
  most once per request; `used_bytes` and `want_bytes` 0 to 2^53; `seq` 1 to 2^63−1.
  Anything else is `400 {"error":"invalid_request"}` and nothing is applied.
- `unknown_org`: an organisation `/api/suite/orgs` does not list for the app, a deleted
  one, the staff organisation, or none at all. All answer the same. KyIdentity notes an ID it
  has never heard of for its staff (for example an organisation created after a backup).
- `seq` rises per organisation and per app, from the app's shared database (a PostgreSQL
  sequence), never one replica's clock. A report applies only above the stored `seq`. The
  same `seq` with the same `used_bytes` is a replay: `ok` with the stored grant. A lower
  `seq`, or the same one with other bytes, is `stale` with the stored `seq` and grant, and
  changes nothing.
- `ceiling_bytes` is `used_bytes` plus the grant. The grant is at most `want_bytes`, what
  the pool leaves after every app's usage and every other app's grant, the organisation's
  cap on all grants at once (`limit = min(pool / 8, 64 GiB)`) less every other app's grant,
  and the app's fair share of that cap, `limit / N`, where `N` is the number of apps enabled
  for the organisation that can report storage (enabled confidential clients; disabled and
  public clients are not counted). An app that held more than its share gets a smaller grant at its
  next report, so within one `ttl_seconds` every enabled app can get its share (two at
  most, with the reservation below). It is `0` while the organisation is
  not `active`, the app is turned off for it (its bytes still count), or its usage is over
  the pool. A grant stays reserved until the app's next report replaces it, expired or not.
- **Safe shrink.** When a report lowers the app's ceiling, for any reason (a smaller share,
  a release, a grant of `0`, usage that dropped), the answer carries the new, smaller
  `ceiling_bytes` and the app must use it from then on. Until it applies that answer it may
  still be writing against its previous ceiling, so KyIdentity keeps the largest earlier
  ceiling reserved for it, and counts it against every other app's grant, until
  `ttl_seconds` plus 60 s after the report that lowered it: every earlier grant was sent
  before that report arrived, so it has expired by then. While that reservation lasts,
  every answer for the app (a replay or `stale` too) adds `"shrunk": true` and
  `"previous_ceiling_bytes"`, the reserved ceiling; both are absent otherwise. A report
  whose ceiling reaches the reserved one ends the reservation. Other apps get the bytes
  only on a report after it ends.
- The grant expires `ttl_seconds` after the app **sent** the request, by the app's clock.
  Take that time before the request leaves, never when the answer arrives. A grant is kept
  past it only when KyIdentity cannot be reached (below). Time the grant with a monotonic
  clock, or with the same clock the writes are checked against (the app's database clock, or one host's). The 60 s in Safe
  shrink covers only bounded clock skew. A fixed offset between the app and KyIdentity
  cancels out, because each side checks its own clock. But if the clock that checks a write
  runs more than 60 s behind the clock that stamped the grant (two app replicas, or a
  worker and its server), or KyIdentity replicas differ by that much, an old grant can
  outlive its reservation and the shrink window reopens. Keep every host NTP-synchronised
  and alert on an offset over 30 s. KyIdentity cannot check this itself: a report carries
  no client timestamp. The clients checked against this rule are listed under "Grant
  timing by client" below.
  Allow a write that adds `n` bytes only when committed usage plus `n` is at most
  `ceiling_bytes` and the grant has not expired (or the outage rule below holds), checked
  inside the write's own transaction.
  Writes that add nothing are always allowed. Report about every 60 s for each organisation
  whose usage changed, at once when half the grant is used, and at least once per
  `ttl_seconds` for every grant held (`want_bytes: 0` releases it).
- When usage passes the pool, `over_since` is set (and `/api/suite/orgs` shows it); when it
  is back within, it is cleared. Each flip is audited in the organisation's log with the
  two byte figures. Reports themselves are not audited. Nothing is ever deleted: over the
  pool, refuse new stored content and keep reads, deletes and exports working.

#### When KyIdentity cannot be reached

Owner decision, 22 Dec 2026, for every app: writes that grow storage go on for 24 hours, up to
the last ceiling KyIdentity gave.

- **How long.** 24 hours from the time the app sent the last report that was answered, by the
  app's database clock. Not from the grant's expiry. After that such writes answer `503` with
  `Retry-After` until a report is answered. Reads, deletes and writes that add nothing always work.
- **How much.** The last `ceiling_bytes`, checked as above. A report that waits for its answer
  does not lower it.
- **An outage** is a report without an answer about the organisation: a connection error, a
  timeout, a `5xx`, a `429`, or `401 invalid_client`. That `401` is about the app's own
  credentials, so the app logs it as an error for its operator. An app that cannot tell why its
  grant was not renewed (its worker stopped) may treat that as an outage too.
- **An answer is not an outage.** The latest one counts at once and for the whole outage that
  follows: a lower ceiling, a grant of `0`, `over_since`, `unknown_org`. After `stale` the grant
  ends at its expiry. A suspended, disabled or deleted organisation the app knows about stays
  stopped.
- **`ttl_seconds` stays 900.** It says when to renew, and when KyIdentity may release a lowered
  ceiling (Safe shrink).
- **What it can cost.** KyIdentity keeps an app's last ceiling reserved until that app's next
  report, expired or not, so an outage alone never takes usage past the pool. Two cases can: the
  last answer before the outage lowered the ceiling and was lost, so its bytes were released
  while the app still used them; or the pool was made smaller during the outage. Usage then
  passes the pool by at most the headroom that was unused under the earlier ceiling, which is never
  more than the organisation's cap on all grants.
- **Afterwards.** Resend the waiting report with the same `seq` and bytes, then report current
  usage with the next `seq`. A report above the pool is `ok`: it is applied, the grant is `0`
  (`ceiling_bytes` equals `used_bytes`), and `over_since` is set until usage is back within the
  pool. It is never refused, so there is nothing to retry.

#### Grant timing by client

Checked on 18 Dec 2026 against each default branch at the commit shown (lines refer to that
commit). In every client, the time the grant starts from is taken before the request is
sent, and the stored expiry is checked on each write. None times a grant from the answer's
arrival, and at those commits none used a grant past `ttl_seconds`; the outage rule above is
newer.

| Client | Send time taken before the request | Expiry = send time + TTL | Clock |
|---|---|---|---|
| ky-primitives `suitedir` (`2798b7ae`, library) | `suitedir/storage.go:23` (contract), `:37` (the caller owns admission) | n/a: it returns `ttl_seconds`, refused unless 1–900 (`:86`), and stores nothing | caller's |
| kydrive-server (`0d3778ed`) | `internal/drive/pool.go:290` (`report_sent` = `unixepoch()`, committed at `:292`), sent at `internal/api/storage_pool.go:79` | `internal/drive/pool.go:322` (`report_sent + ttl`), checked at `:177` | database |
| KyCalendar (`5d23a9f1`) | `internal/store/storage_pool.go:243` (`pool_sent_at` = database now, `:247`), sent at `internal/api/storage_pool.go:107` after `BeginStorageReports` (`:69`) | `internal/store/storage_pool.go:325` (`sent + TTL`) | database |
| KyNotes-server (`4aa7aae3`) | `internal/orgsync/report.go:262` (`sent := r.clock()`), sent at `:263` | `internal/orgsync/report.go:312` (TTL must be 900, `:295`) | host wall clock |
| KyMessages-Native (`9a4867bb`) | `internal/api/pool.go:158` (`sentAt := time.Now()`), sent at `:159` | `internal/api/pool.go:174` (TTL 1 s–`maxPoolTTL`, `:171`) | host wall clock |
| KyPost-Server (`1e49e75b`) | `backend/internal/api/tenancy_storage.go:294` (`sent := time.Now()`), sent at `:295` | `backend/internal/api/tenancy_storage.go:308` (TTL capped at `GrantTTL` 900 s), checked at `backend/internal/tenancy/storage.go:318` and `:362` | host wall clock, shared through the database |
| KyVault (`f48e1bde`) | `worker/internal/syncer/storage.go:66` (`sentAt`), sent at `:67` | `src/tenancy/ops.rs:1569`; `sent_at` is clamped to the server's clock (`:1538`), TTL to 900 s | worker clock, clamped by the server |

Drive and Calendar stamp and check with the database clock. Notes, Messages, KyPost and
Vault rely on their hosts' wall clocks agreeing to within the 60 s margin (see above).

### Storage pool read: `GET /api/suite/storage?sub=`

The account footer shows the signed-in user's organisation pool, the same in every app.
The app's server asks with the user's `sub`; the browser never calls KyIdentity. Same
authentication, rate limit and `no-store`; multi-tenant only.

```json
{"pool_bytes": 96636764160, "used_bytes": 1073741824}
```

- The organisation is the `sub`'s own, from its user row; no organisation is named in the
  request. `pool_bytes` is the computed size (`storage_bytes + storage_per_seat_bytes ×
  max_seats`, so a Business pool is per seat); `used_bytes` is the sum every app last
  reported for it, the same total `org_used_bytes` gives in a report's result.
- `404 {"error":"not_found"}` for a missing `sub`, an unknown or disabled user, a user who
  may not open the calling app, an organisation `/api/suite/orgs` does not list for the
  app, the staff organisation, and every single-tenant install. All answer the same.
- It reads only; reports, grants and `over_since` are unchanged. Fetch it when the page
  loads its session and cache it for about 60 s per organisation. An app that reports
  storage may instead show `pool_bytes` and `org_used_bytes` from its last
  `POST /api/suite/storage` answer, but only while that answer is under about 60 s old:
  apps report only when usage changes or once per `ttl_seconds` while they hold a grant,
  so an older answer can be any age. With no last answer, an older one, or an `unknown_org` result (no
  figures), use the read; on 404 (`suitedir.ErrNoPool`), show no meter.
- Reusing the report's answer skips this read's per-user checks (the user may open the
  app, the organisation is listed for it); that is acceptable because the meter is
  display-only. Either way it is a display figure, never a write check. Use the report's
  grant for that.

### One person now: `GET /api/suite/standing?org=&sub=`

What holds at this moment for one person of one organisation, for a server that must decide now
and can't wait for a webhook or its next poll. Same authentication and `no-store`; multi-tenant
only. It has its own limit per client (500 burst, 50 a second), inside the client's shared one.

```json
{"org_active": true, "org_held": false, "person_active": true, "may_open": true, "org_admin": false}
```

- `org_active`: the organisation is open. `org_held`: a KyIdentity restore holds it until staff
  release it. `person_active`: the account is active and hasn't ended. `may_open`: the person may
  open the calling app, and the organisation is open. It is `false` while the person must choose a
  new password, hasn't set up a two-step sign-in that is required and whose deadline has passed,
  or lacks the second factor or passkey the calling app itself requires (one their organisation
  permits); a sign-in that is only good for an export doesn't count. `org_admin`: the person is an
  active administrator of this organisation. In a customer organisation that is the account
  holder, in the staff organisation a KyIdentity administrator.
- `200` always has exactly these five booleans, read together from the database, never from a cache.
- `person_active`, `may_open` and `org_admin` are `false`, all three and with no further word, for
  a person who is unknown, erased or in another organisation. A closed organisation the app serves
  is `200` with `org_active` and `may_open` `false`.
- `404 {"error":"unknown_org"}` for an organisation that doesn't exist or that `/api/suite/orgs`
  doesn't list for the app. `400 {"error":"invalid_request"}` unless there is exactly one `org` and
  one `sub`. `503` when it can't be read: never `false` values.
- **Callers must fail closed.** Only a complete `200` is an answer. Without one, allow nothing: not
  after another status, a redirect, a timeout, or a field missing or added. Don't keep a "yes" for
  longer than a few seconds.

### Home regions

Each organisation lives in one region of every multi-region app (tenancy design, "Home
region"): `home_region`, a slug matching `^[a-z][a-z0-9-]{1,31}$`, set when the organisation
is created and never changed. `local` is the region of every organisation created without
one, for single-region apps. It is published in `/api/suite/orgs` and in platform event
bodies only, never in tokens: take it from `/api/suite/orgs` by the token's `org_id`.

A multi-region app is one OAuth client whose redirect URIs include each region's origin
(`https://us.chat.example.com/cb`, `https://eu.chat.example.com/cb`). Staff map regions to
those origins (`PUT /api/admin/clients/{id}/regions`). An entry whose origin is no longer a
redirect origin is ignored everywhere below, and `GET` on that route lists it under `stale`.
Then:

- `/api/suite/apps?sub=` and the launcher open the app at the `sub`'s home-region origin,
  with the launch URL's path, and leave the app out when it has no origin for that region.
  `/api/suite/apps` without `sub` is unchanged.
- `/api/suite/peer` carries `regions` (above).
- Signed suite webhooks still go to the connector's one endpoint; forward one for an
  organisation homed elsewhere. KyIdentity sends apps no `org.*` webhooks: poll
  `/api/suite/orgs` for status.

An app with no region map is one URL, exactly as before.

A region may be a **cell** (tenancy design, "Cells"): a finer slug such as `us-east-2`, one
deployment of the app holding many organisations. Several cells may share one origin. A
deployment serves only organisations whose `home_region` is one of its cells and refuses the
rest.

### `GET /api/suite/erased`

The people who used Delete everything (tenancy design, amendment 2026-11-21), those whose
account was deleted and whose 30 days are over
([Deleting an account](ACCOUNTS-AND-ACCESS.md#deleting-an-account)), and every
person of an organisation deleted after its account holder asked. Same authentication, rate
limit and `no-store`. `404 {"error":"not_found"}` in a single-tenant install.

- Listed: erased subjects of the organisations `/api/suite/orgs` tells the caller about.
  A subject is never reused, and the list never shrinks. After a KyIdentity restore the whole
  list comes again with higher revisions; an entry's revision doesn't identify it.
- `revision` is a 64-bit number. After a restore it is at least the time in Unix milliseconds.
- `since=<revision>` lists what was erased after it, in `revision` order. `limit` 1 to 500,
  default 100. A full page carries `next`, the last revision, to pass back as `since`.

```json
{"subjects": [{"sub": "…", "org_id": "…", "revision": 7}], "next": "7"}
```

Delete the data of each listed subject. Re-read the list from `since=0`, with
`/api/suite/orgs`, after restoring a backup, before serving again.

### `POST /api/suite/purge-orders`

Signs the erasure of stored mail for one KyPost database. KyPost's servers cannot erase mail
with their own rights: its database accepts only an order that this route signed, and checks
it against its own list. Same authentication, rate limit and `no-store`; client ID `kypost`
only, multi-tenant only, `404 {"error":"not_found"}` otherwise. The body is at most 8 MiB.

```json
{"org_id": "…", "issuer": "", "subject": "", "database": "<32 hex digits>", "list": "<base64>"}
```

`issuer` and `subject` name an erased member (`subject` is their KyIdentity ID, `issuer` this
install's issuer URL); both empty means the whole organisation. `list` is everything the
erasure covers, one line per entry: kind (`mailbox`, `subject` or `user`), tab, issuer (only
for a `subject`), tab, ID, line feed. The lines ascend in byte order and none comes twice.

KyIdentity signs only what it recorded as erased itself: the organisation is `deleted` (so
its export window is over), or the member is erased: they used Delete everything, or an
administrator deleted them and the 30 days are over. Every listed subject must be one of that
organisation's erased or deleted accounts. The answer:

```json
{"order": "<base64>", "key_id": 1, "ed25519": "<base64, 64 bytes>", "slhdsa": "<base64, 16224 bytes>"}
```

`order` is the line `kypost-purge-order/2`, a line feed and a JSON object with exactly the keys
`kind` (`org` or `member`), `org_id`, `issuer`, `subject`, `database`, `cell` (the
organisation's `home_region`), `list_sha256`, `list_count`, `nonce` and `issued_at` (unix
seconds). Ed25519 signs these bytes, and so does SLH-DSA-SHA2-192s (FIPS 205, pure, empty
context); both signatures are required. The receiver accepts an order for five minutes and
each nonce once. `internal/purgeorder/testdata/order.json` is a signed example that both
products test against. Signing takes about a second, one order at a time in each replica.
Each replica takes three of KyPost's requests at once, from the moment it reads their body; two
of them wait for the third for up to ten seconds. Any other gets `503` with `Retry-After` at
once, and `503` never means a refusal. Requests that aren't KyPost's never take one of the
three places.

A refusal is `409 {"error":"<reason>"}`, and nothing is signed:

| Reason | Meaning |
|---|---|
| `not_erased` | KyIdentity has not recorded this organisation or member as erased |
| `current_account` | the list has somebody who has an account now, also a deleted one that can still be restored |
| `unknown_member` | the list has somebody KyIdentity has no record of as this organisation's: it never had them, or nothing proves their deletion |
| `other_members` | a member's list has another person, or not the member |
| `other_issuer` | an issuer that is not this install |
| `unknown_org` | no organisation this app is told about |
| `no_signing_key` | no key for the organisation's cell ([Keys](RUNNING.md#erasure-signing-keys-hosted)) |

A malformed request is `400 invalid_request`. Erased people KyPost does not list are no
refusal: it never had them. Every order and every refusal is audited as `suite.purge_order`
with opaque IDs, the hash of the list and of the order, and counts; an order whose audit row
cannot be stored is not sent. Each refusal also raises the `purge_refused` alert
([one per organisation](AUDIT-AND-ALERTS.md)).

### `user.erased`

A signed suite webhook, sent to every enabled suite app when a member deletes their own
account, or when an account somebody else deleted is erased at the end of its 30 days. Until then
the person is only inactive (`access_ended`) and can come back; after it, never under this ID. The body is the bare inactive SCIM user (`id`, `externalId`, `active: false`) with
`org_id`, covered by the `ky-primitives/syncauth` signature with the event type. It means
"delete this person's data"; `user.deleted` keeps meaning "disable for good". The hosted platform
sends that only to repeat an older one; a self-hosted install sends it instead of `user.erased`. Apply it idempotently
and answer `2xx` (or `404` for a person you never held); it is retried until then. Generic
SCIM and Active Directory targets get `user.deleted` instead.

"This person's data" is only what they own alone. Other members keep what they share: a
shared item the person owns passes to its longest-standing admin, else editor, else other
member, and is deleted only when it has no other member. Their messages in shared rooms
become tombstones (text and attachments deleted, the author a deleted account). Nothing
other members wrote is deleted. Treat a subject listed by `GET /api/suite/erased` the same
way; when its whole organisation is deleted, the organisation's data goes with it.

Downstream contract, for every app run as a shared multi-tenant install: refuse a token
without `org_id`; key every row by `org_id`; bind a local account to `(sub, org_id)` and
refuse a known `sub` arriving with another `org_id`; take the org only from a verified token,
a signed webhook or a suite answer, never a URL, form or header; stop serving an
organisation whose status is not `active`, except your export routes to an `export_only`
sign-in while `export` is `true`, and drop its data only at `deleted`; enforce
your own quotas from this list. Client: `ky-primitives/suitedir` `Orgs`.

### Conditional incremental polls

An empty incremental org or bulk group page (`since` above zero or `cursor`) includes an
`ETag`. A poller may echo that tag in `If-None-Match` on the same request. `304 Not
Modified` means the authenticated page is still empty: keep the cursor and all local
state as-is. A changed page is always returned as `200`, and a restore mismatch is
still `409`. Responses remain `no-store`; keep only the validator with the poll state.
Do not extend the poll interval or reuse an old authorization or quota decision.
Clients that do not send the header continue to receive `200` with an empty list.

### Org cache reset after a KyIdentity restore

A restore gives every entry of `/api/suite/orgs`, `/api/suite/erased` and
`/api/suite/v1/org-domains` a new revision, in the same order and above any given out
before. Go on with the cursor you have: the next read lists all of them again, and an
organisation's entry is newer than the one you hold. Applying an entry twice must change
nothing. Revisions stay far below 2^53.

A restored directory also returns `restore_generation` from `/api/suite/orgs`. An app that
wants to notice organisations the restored directory no longer knows replaces its cache
from an unfiltered, fully paginated listing when that value changes, and sends
`restore_generation=<value>` with every later `since` or `cursor` request (including pages of
that replacement). A request that sends a different value gets `409 org_resync_required` and
the current one: restart the replacement. A request without one is served. Missing doesn't
mean deleted: disable access, keep the data. `/api/suite/groups` with `since` or `cursor`
always needs the value after a restore and answers `409` without it. An install that has
never been restored returns none. Reconcile external billing/erasure records too. See [RESTORE.md](RESTORE.md#multi-tenant-restore-reconcile-organisations-before-reopening).

#### Settling an organisation after a restore

A restore holds every customer organisation that isn't deleted. `GET /platform/v1/orgs` and
`GET /platform/v1/orgs/{id}` then carry `"restore_hold": "<restore ID>"`; without the field
the organisation isn't held. A suspension or deletion date from the backup stays beside the
hold. While it lasts, every changing platform call for the organisation (`PATCH`, `suspend`,
`resume`, `resume-hosted`, `expire-hosted`, `schedule-deletion`, `terminate`, `DELETE` and the
member calls) answers `409 restore_reconciliation_required` and changes nothing, `revision`
included. No date from the backup deletes or ends anything meanwhile.

Staff end the hold on their page, one organisation at a time ([RESTORE.md](RESTORE.md)), and
there is no platform call for it. The caller then gets `org.resumed`, also for one that was
active in the backup or whose suspension for payment or scheduled deletion staff took back, or `org.suspended`, with `payment`, `abuse` or `operator` as the reason
in the organisation's record. A deletion that was already scheduled goes on without an event.
In each case the record no longer has `restore_hold`. The caller's own `revision` in the
record stays; the `revision` in the event is above every earlier one. A deletion date that has passed or falls in the next 7 days becomes 7
days from then, and so do the end dates of accounts, app access and group memberships that
passed meanwhile. After that the ordinary calls work again. An organisation that isn't held
never answers `restore_reconciliation_required`; `restore_generation` on `resume` is still
accepted and has no effect.

The platform org read/list also exposes `used_bytes` (the sum of last reports) and
`storage_usage`, keyed by OAuth client ID, each with `used_bytes`, `seq`,
`ceiling_bytes` and `reported_at` (Unix seconds). Missing reports are absent, never
inferred as zero or current usage. These figures are reported usage, not a live scan.
