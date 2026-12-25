# Paired KyPost recovery evidence

This export reports current KyIdentity authority for an exact requested set of
restored subjects. Ordinary resync replays inactive state for accounts the connector
held, but its outbox carries no nonce or exact-set answer, so it is not recovery evidence.
The export does not release either product's restore hold: KyPost checks it and decides.

There are two versions. **Version 1** holds up to 256 people in one answer and is what the
next sections describe. **[Version 2](#version-2-large-sets-in-parts)** holds up to 10,000
people in signed parts and adds a [statement for the release](#statement-for-the-release).
Version 1 stays as it is, byte for byte, for every KyPost that asks for it.

## Request and operator boundary

`POST /api/admin/systems/{id}/recovery-evidence` requires a global administrator,
a live session, CSRF protection, and a single-use operation-bound step-up grant.
The grant binds the HTTP method and path, **not the request body**. Existing
`X-KyIdentity-StepUp` authentication applies. There is no scheduled delivery or
outgoing callback.

In the browser: Administration › Suite sync › ⋯ at KyPost's connection › **Sign for a recovery**,
for global administrators. Its first page shows the connection's ID, which KyPost's first step
needs. Paste one request from KyPost. The dialog shows the connection, the
server, the run, the part and the number of people. For a request of a run in parts it also
has **Start the resync of this run** ([why](#a-run-starts-with-a-resync)). It asks for one
confirmation for the resync and one for each answer, and offers the answer to copy or to save as a file, in the form KyPost takes: `bodyBase64`, `signature`,
`timestamp`, `eventType` and `eventId`. It signs evidence of both versions and the
[statement for the release](#statement-for-the-release). It keeps nothing: closing it forgets
the request and the answer. A request doesn't name its connection, so compare the server shown
with the one you restore; KyPost refuses an answer from another connection.

```json
{"nonce":"64 lowercase hexadecimal characters","subjects":["restored-subject-id"]}
```

KyPost must generate a cryptographically random 32-byte nonce
and retain its exact expected subject set. The exporter validates the canonical
encoding; it cannot prove that the requester generated random bytes. Subject IDs
are case-sensitive, 1–128 ASCII letters, digits, hyphens or underscores. Include
1–256 unique subjects; empty lists, duplicates, unknown request fields, trailing
JSON and bodies exceeding 64 KiB are rejected with 400. The whole set is one
snapshot: do not split a larger recovery into independently trusted pages. Version 2 is
the way to do that, because its parts name the set they belong to.

The connection must be KyPost's: type `kypost`, or a `suite_webhook` linked to the app with
the client ID `kypost`, which is how hosted installs and installers connect it. A suite webhook
linked to another app, or to none, is refused. It must have status `active`, no provisioning
hold and a decryptable pairing secret accepted by syncauth. Disabled/failing, restored/held,
generic SCIM and other connection types are refused with 409. A missing connection
returns 404. Missing linkage, storage or audit failures fail without evidence.
A missing linkage currently returns 404 too. Complete output over 256 KiB returns
413 without a signature; keep restore held. Profiles are never truncated.

Do not use the existing manual provisioning-resume override as evidence that a
restored KyIdentity database is current. Operators must establish which identity
instance and live directory are authoritative before consuming any recovery export.

## Exact signed response

Success returns `application/json`, `Cache-Control: no-store`, the exact signed
JSON bytes, and these existing syncauth headers:

- `X-KySignOn-Signature`: existing `v1=` HMAC-SHA256 signature.
- `X-KySignOn-Timestamp`: issuance time, UTC RFC3339.
- `X-KySignOn-Event-Type`: `recovery.evidence` (distinct from directory events).
- `X-KySignOn-Event-ID`: the request nonce.

Preserve response headers and bytes together; parsing and reserializing the body
invalidates its signature. The secret never travels in either headers or body.
HMAC proves possession of the shared pairing secret, **not independent asymmetric
issuer authorship**: the paired KyPost server also holds that secret.

The body contains `version:1`, configured `issuer` (never derived from Host or
forwarded headers), `systemId`, `nonce`, `issuedAt`, `expiresAt` (five minutes after
issuance), and `subjects` in request order. There is exactly one entry per requested
ID, with `id`, `revision`, and `profile`:

- Current effective access to this connection's linked app produces the existing
  active SCIM profile and app-specific roles. Existing global-role compatibility
  applies when the app has no role definitions. Administrators have no scope bypass.
- Deleted, disabled, expired, unknown or unassigned subjects produce only
  `{"id":"…","externalId":"…","active":false,"roles":[]}`. Their identity,
  address, global role and other app roles are not disclosed.
- `revision` is the version of the last user update numbered for this connection
  (`meta.version`), including retained acknowledged offboarding/deletion; for a
  subject with no numbered update yet, it is the ledger's desired-state revision.
  An absent ledger is explicitly `null`; it is not revision zero or proof that no
  older event exists. This is an observed version, not a newly allocated recovery
  fence or proof that the profile was queued at that version. Live expiry can change
  access without advancing it. Completeness covers the requested set only.

System state, encrypted credential, app linkage, database access/role state and
ledger revisions are read in one immediate SQLite transaction. Local signing
and the `admin.recovery_evidence_exported` audit must both succeed before bytes or
signature headers are published. The audit records actor, system and subject
count, not the challenge, profiles or credentials. No queue, hold, assignment or
revision is changed. The transaction prevents concurrent authority mutations
from interleaving with the snapshot; live expiry predicates still apply during
its reads. Authority can change immediately after commit, so this is bounded
point-in-time evidence, never a durable permission grant.

## Version 2: large sets in parts

The same route takes a request of at most 256 KiB:

```json
{"version":2,"nonce":"64 lowercase hexadecimal characters","part":1,"parts":2,
 "setCount":1200,"setSha256":"64 lowercase hexadecimal characters","subjects":["…"]}
```

Every field is required. `parts` is at most 10, `part` counts from 1, and `subjects` holds
1–1,000 IDs in ascending byte order without repeats. `setCount` is the number of people in
all parts together and must be possible with that many parts. `setSha256` is the hash of the
whole set: SHA-256 over `kypost-recovery-set/1`, a line feed, and each ID in ascending order
followed by a line feed. KyIdentity sees one part at a time, so it can't check the hash. It
signs the one it was given. For `019b0000-0000-7000-8000-000000000001`,
`019b0000-0000-7000-8000-000000000002` and `zed_9` it is
`cf503765bfa592149be21d2d61eab145d3442fd2fe30056f57e7208c6384b5c4`.

The answer is at most 8 MiB. It has version 1's envelope with `version` 2 and the same
`part`, `parts`, `setCount` and `setSha256`. The event type is `recovery.evidence.part` and
the event ID `<nonce>.<part>`, so a part passes neither as version 1 nor as another part.
`expiresAt` is one hour after `issuedAt`. Each entry of `subjects` has:

- **`revision`: a new number, reserved for this evidence** by the rule that numbers the
  updates and stored in the transaction that signs the part. It is above every update numbered
  before it and below every later one, also for a person who didn't change. An update keeps the
  number of its first delivery attempt, so a repeat of an older one stays below the evidence.
  `null` means that KyIdentity has **no record of this person at this connection**: somebody it
  doesn't know, who was never given the app after a new pairing, or whose access is so new that
  their first update isn't queued yet. It doesn't mean that the person must stay locked out.
  KyPost keeps the release closed until an update covers the person or an administrator
  confirms them there.
- **`deleted`**: `true` when the record is all that is left of the account. It is only ever
  `true` beside `"active":false`.
- **`profile`** of somebody with access: `id`, `externalId`, `userName`, `active`, `roles` (the
  first in alphabetical order is `primary`; an empty list without any) and `emails`, as in an
  update, including the hosted mailbox address. There is no display name. For everybody else,
  and for `null`, it is version 1's four fields and says only "inactive". On a hosted server the
  profile of everybody with a record, also of an inactive or deleted person, has the `org_id`
  that their updates have. So a receiver can place somebody who isn't in its own backup.
- **`profile.ky_reason`** of an inactive person with a record: why, with the values, the meaning
  and the source of the updates ([Why an account is inactive](PROVISIONING.md#why-an-account-is-inactive)).

  | In the evidence | What KyPost does |
  |---|---|
  | `org_not_active`: only the app is off | pauses the person: refuses them and keeps account, sessions and devices |
  | `access_ended`, or `deleted` is `true` | ends their access, as an update with it does |
  | inactive without `ky_reason`, or with a value it doesn't know | pauses the person and ends nothing |

  The last row includes everybody whose `revision` is `null`. A receiver that doesn't know the
  field must not end anybody because of it: **only a clear end ends.** A suspended organisation,
  or one whose deletion is scheduled, makes nobody inactive, here as in the updates: read its
  status from `GET /api/suite/orgs`. It makes no difference whether the evidence or the update
  arrives first: both say the same, and the higher number is the newer one.

Version 2 also signs for a **failing** connection, which a restored KyPost usually has. A
disabled or held one is refused with 409, as in version 1.

One entry may have 8 KiB. When somebody's roles or user name need more, the part is refused
with `413 recovery_person_too_large`, which names the person's ID. No number is used up then,
nor when the audit entry or the signature fails.

The audit entry also has `part` and `parts`. Each part needs a step-up of its own.

### A run starts with a resync

A restored KyPost can't ask about somebody who was added after its backup: it doesn't know
them, and their update counts as delivered here. So a run starts with
`POST /api/admin/systems/{id}/resync` and the body `{"nonce":"the nonce of the run"}`, by a
global administrator, with a step-up for this route. It opens an update for everybody with a record again, and in the same
transaction KyIdentity records the nonce. If the resync fails, neither is there. Only the last
nonce counts. A restore of KyIdentity ends it, and a held or disabled connection is refused
with 409. Without a body the route is the ordinary resync. "Resync directory" in the menu
is that one too and doesn't count for a run; the button in the dialog sends the nonce.

**Start a large run at a quiet hour, one connection at a time.** While a resync is being queued,
sign-ins and token refreshes wait, for every organisation of the install, and fail after 5
seconds. See [Resync](PROVISIONING.md).

The [statement for the release](#statement-for-the-release) says with `resyncQueued` whether
that happened for its nonce, and names everybody whose update is still open. KyPost refuses the
release when it is `false`, or when somebody is named who isn't in the set of the run. The
updates of the resync have higher numbers than evidence signed before their first attempt, so
they don't make the evidence invalid.

That holds for everybody in the evidence, whatever the update says. Somebody deleted here is sent
as `user.deleted` (or `user.erased`) once more, also when an earlier deletion was still waiting or
on its way while the evidence was signed.

An MFA reset that KyPost applied while its answer was still open can take effect a second time in
such a run: the evidence reserves a newer number for the person, so the reset is sent again as
a new event. The person's sessions in KyPost then end once more; nothing else changes.

### Statement for the release

Evidence says who has access when it is signed. A change after that travels as an ordinary
update, which can wait, fail or be refused. So KyPost asks for one more signed statement when
it releases: `POST /api/admin/systems/{id}/recovery-release`, global administrator with its own
step-up, at most 1 KiB:

```json
{"version":2,"nonce":"the nonce of the run"}
```

The answer has `version`, `issuer`, `systemId`, `nonce`, `issuedAt`, `resyncQueued`,
`openCount` and `open`. The event type is `recovery.release` and the event ID
`<nonce>.release`. `open` names everybody whose update KyPost has not confirmed, with one
`state` each:

| State | The person's update |
|---|---|
| `waiting` | is queued, or its first attempt is under way |
| `failing` | got an error and is tried again, or was given up |
| `refused` | was refused by KyPost for good |
| `unknown` | was sent and its outcome isn't known, or there are two or more of them |

`open` stops at 1,000 people and `openCount` counts all of them, so a receiver must refuse a
statement in which the two differ. Updates of groups and of other connections don't count.

`issuedAt` and the signature's timestamp are the database's time from **before** KyIdentity
queues what is due and not queued yet for this connection: access that has ended, an app
that was switched off, and a group membership that has ended and gave a role at KyPost, also
when the person keeps access another way. KyIdentity ends such a membership here exactly as
its worker would within the minute. It reads and signs after that. So whoever isn't named
has every change from before `issuedAt`. A change during the signing is covered only by the
time limit that the receiver sets from `issuedAt`: five minutes.

KyIdentity counts only a 2xx answer as confirmed. The audit entry
`admin.recovery_release_exported` has the number of people. The statement changes no hold.

## Required consumer rules

Verify exact bytes using the configured pairing key and require the distinct event
type, matching nonce/event ID, version, configured issuer and connection identity,
complete exact subject set, valid issuance/expiry and an unspent fresh challenge.
Consume the challenge durably once. Enforce an admission barrier against concurrent
directory changes and use per-subject revision fences: an older signed active
webhook must not undo an inactive recovery result. A `null` revision needs an
explicit ordering policy; do not invent a floor or silently accept stale events.
Do not pass version 1's artifact to ordinary user-update handlers. Version 2's entries are
whole updates apart from the display name; a receiver may build one from an entry, with the
entry's number, after it has checked the part.

Even verified evidence cannot release KyPost without the other native restore
gates: domain/account ownership, retained storage and namespace safety, credential
revocation, outbox quarantine and receiving state. Incomplete or disputed authority
keeps the whole restore held. Live provider delivery and physical clients require
separate operator qualification.

## Verification

`go test -race ./internal/store ./internal/api -run 'TestRecoveryEvidence|TestPermissionMatrixCoversEveryAdminRoute'`
checks acknowledged loss/deletion, unknown revisions and no profile disclosure,
scoped direct/group roles, expiry, held/unsupported authority, bounded input/output,
audit/signing failure, real route step-up/permissions, exact-byte tampering and event
purpose substitution, and serialization with a concurrent assignment mutation.

`-run 'TestRecovery(Part|Release|Set)'` checks version 2: numbers above every earlier update
and below every later one, every state of a person, the size limits, a full part, what each
kind of open update is called, what is queued first and from when the statement is, and that
nothing is numbered or signed without its audit entry.
