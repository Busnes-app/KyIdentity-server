# Hosted recovery delivery

This is the implementation and qualification guide for guided hosted recovery. It does
not enable hosted mode or change self-hosted SMTP, sign-in factors, org placement or keys.
No live provider delivery has been qualified by the build work.

## Verify configuration

The default has no live SMS sender. The existing `sink` remains a no-network test adapter,
refused in hosted builds and outside `.test` issuers. Production Verify is an explicit
multi-tenant deployment setting:

```text
KYIDENTITY_SMS_SENDER=twilio
KYIDENTITY_VERIFY_FILE=/run/secrets/verify.json
```

The protected JSON file contains deployment metadata and a reference to a separate secret:

```json
{
  "serviceSid": "VA00000000000000000000000000000000",
  "keySid": "SK00000000000000000000000000000000",
  "secretFile": "/run/secrets/verify-key-secret",
  "countries": ["AT", "CA", "CH", "DE", "DK", "FR", "GB", "GL", "IE", "IS", "MX", "NL", "PR", "UA", "US", "VG", "VI"],
  "voiceCountries": ["AT", "CA", "DE", "DK", "FR", "GB", "IE", "IS", "NL", "PR", "US"],
  "countryPerDay": 100
}
```

Those SIDs are placeholders, not usable credentials. Files must be regular, readable only
by their owner or group and writable only by their owner; `0400` or `0440` suits mounted
Secrets. Settings are bounded to 8 KiB. The key secret is opaque, never a browser setting
or log field. All replicas compare the loaded service, key, secret, both canonical country
lists and the limit per country through the existing keyed configuration fingerprint. The first
release with `voiceCountries` changes that fingerprint also when the file stays as it was: an
older server calls every country and doesn't record where it sent, so the two must not run side
by side. Stop every older server, run `accept-replica-config` once, then start the new ones. A
rollback needs the same. Reconfigure through
[the shared configuration procedure](RUNNING.md#shared-configuration).

`countries` may name Austria, Canada, Denmark, France, Germany, Greenland, Iceland, Ireland,
Mexico, the Netherlands, Puerto Rico, Switzerland, Ukraine, the United Kingdom, the United
States, the British Virgin Islands and the US Virgin Islands (owner decision, 23 December
2026). The example names all 17. An empty list means US only; duplicate, unknown or other
country codes refuse configuration.

`voiceCountries` is the part of `countries` that may get a call. Without it **nobody gets a
call**: Fraud Guard doesn't cover calls. The example names the 11 countries the owner turned
on for calls. A call to any other country is refused, and the page offers one only where it
is allowed. A release before this list called every selected country, so add the list when
upgrading.

Pinned `nyaruka/phonenumbers/v2` numbering metadata validates the range and country;
`+1` alone does not mean US: Canada, Puerto Rico and both Virgin Islands have it too, and so
do Jamaica, Grenada, the Dominican Republic and others, which are refused. Guernsey, Jersey
and the Isle of Man aren't the United Kingdom here, and neither the Faroe Islands Denmark nor
Réunion and Guadeloupe France. In Canada, Denmark, Mexico, Puerto Rico, the US and the US
Virgin Islands most numbers don't tell a mobile from a landline, so a landline is accepted
there and simply gets no text. In the other countries it is refused. Premium, toll-free, non-mobile and unselected ranges are
refused locally. Pattern validation is not proof that a number is active or SMS-capable.
Review numbering metadata when updating dependencies.

Local country checks apply to onboarding contact entry and verification, reset initiation,
code redemption, ticket consumption and immediately before provider start/check. Removing
a country can remove an existing recovery route. Qualify another route or support process
before changing the list; a configuration edit does not migrate a contact.

When a number is from a country that isn't selected, onboarding says so and names the recovery
email instead (`400 country_unsupported`; `call_unsupported` for a call where only texts go).
A reset request still gets the one answer everybody gets.

## Codes, Voice and local authority

The worker submits a typed six-digit local `CustomCode` to the pinned Verify Service,
using `Channel=sms` or `Channel=call`. Enable six-digit custom codes on that service before
qualification. In Twilio turn on Fraud Guard at **Max** (with custom codes it is supported at
Standard and Max only) and set the same countries in Verify's Geo permissions: `countries`
for SMS and `voiceCountries` for Voice. KyIdentity sends no `RiskCheck`: the service's setting already applies without it, and
Twilio doesn't hold a verification sent with it to Geo permissions. KyIdentity's own country
check comes first and doesn't depend on Twilio's. Neither requests nor browser state can
select a service, host, credential, Safe List or fraud bypass. Fraud Guard protects SMS,
**not Voice**; its conditional credits are not a spending limit.

Both channels use the same recovery mobile number. Where the number's country allows calls,
the guided code page offers a call fallback after explaining the minute cooldown and separate daily limit. The reset API
accepts `delivery: "call"` alongside `kind: "sms"`; this selects delivery, not a different
contact kind or factor. No Twilio passkeys, TOTP, Push or WhatsApp are enabled.

Only the local five-minute challenge, five-attempt ceiling, keyed code MAC, purpose and
contact-version binding can verify a contact or issue a reset ticket. Those checks and
consumption are atomic across replicas. The reset transaction separately consumes its
one-use ticket and rechecks the current phone policy. Factors and encrypted data remain
unchanged; a normal sign-in is required after the reset.

A successful **local** proof may trigger a SID-bound Verify Check outside the transaction,
for provider reconciliation. Its answer grants nothing locally, cannot revive an older
proof and cannot undo local consumption. Local success is not proof of Twilio billing
success. Custom-code repeats, cross-purpose traffic, service behavior and billing still
need an owner-authorized live qualification window.

## Spend, failures and operator visibility

SMS and Voice share the existing replica-wide limits: one reservation per number per
minute, three per number and account per rolling day, ten per trusted source and IPv6
prefix per rolling day, and a daily limit for all customers together. Voice additionally permits **one call request per number and
one per account per rolling day**. Another proof's call counts even if it was incomplete or
refused. The same proof may make another attempt only after an explicit refusal (no call
placed), never after an uncertain outcome.

Reservations happen before queueing and before every additional actual attempt. When a message
is first picked up after UTC midnight, or midnight passes between that check and the send, its
reservation moves to the new day, or nothing is sent when that day is full. If the clock of
the server that queued it is ahead, the day's limits of the sending server hold too. A message that was
tried before keeps the reservation of that attempt where it is. A request already on its way at midnight counts for the day it was reserved. Reservations
are never refunded.

Each country but the US gets at most `countryPerDay` texts and calls together per UTC day, 100
by default and from 1 to 2,000, so that one expensive country can't use up the day for all.
What an older server sent earlier on the day of the upgrade names no country and counts for each
of them, so for the rest of that day people there may only get the recovery email. The
US has only the limit for everyone together. The ledger stores the country's two letters next
to the number's keyed digest, for the two days it keeps a row. With several cells, each counts
for itself.

The daily limit counts texts and calls of one install per UTC day. It is 500 (owner decision,
23 December 2026) unless `KYIDENTITY_RECOVERY_TEXTS_PER_DAY` sets another number from 1 to
2,000; above that the server refuses to start. At nine tenths of it (450 of 500), or of one country's share (90 of 100), operators
get the `recovery_outage` alert; once it is spent, no code goes out by text or call until
midnight UTC, and recovery by email goes on. The person isn't told that: every answer to a reset
request is the same and says to use the recovery email or another method if no text or call arrives. It isn't shared between databases: with more
than one cell, set each cell's number so that **their sum stays within the total**, since
each starts at 500 otherwise. All replicas of a cell need the same number.

Before network I/O a transaction binds and durably fences the exact message/proof attempt.
Transport errors, HTTP 408, server errors, redirects, malformed replies and lost responses
remain uncertain and are **not automatically resent**, even after a lease expires or a
replica restarts. Explicit 4xx refusals, including 429, allow a later attempt only after
backoff and another reservation. Attempt-specific completion prevents a duplicate or late
result from releasing a newer attempt. Expired, retired and spent proofs are not sent.

The `recovery_outage` platform alert opens for recent refused sends, uncertain sends older than
five and a half minutes (so a send still in flight never raises it), a delivery
backlog older than five minutes, or nine tenths of the daily limit or of one country's used. It contains
no number or code. Inspect the provider's billing and delivery state; do not clear a fence
or resubmit an uncertain delivery merely because no receipt arrived. There is no automatic
operator fence-clear endpoint. Ledger retention is two days; code authority expires earlier.

## Security notices

Owner policy, 5 December 2026: reset and recovery-contact-change notices go to every
verified **email** contact and appear in the account. A verified recovery email is not
required. Phone-only contacts receive **no SMS or Voice security notice**. Verify is a
code-delivery service, not a free-text notification transport. An SMS notice queued before
this policy (for example by the development sink) is retired, not sent, once Verify is on.

The reset commits its audit and email notice queue atomically. Settings → Account displays
the account's last committed guided reset notice for 180 days (`password_resets`), however long the audit trail is kept.
A failed email notice remains queued within its seven-day delivery lifetime and a prolonged
backlog alerts operators. After that deadline it is held, not sent. The held notice keeps the
`recovery_outage` alert open for seven more days for operator reconciliation, then the
expiry purge deletes it and the alert resolves. The in-account notice is unaffected. No
password or reset token is included. The current build has no
post-onboarding recovery-contact editor; this policy does not claim that future editor or
its step-up/replacement workflow is implemented.

## Native Twilio Email: transport boundary, not rollout approval

The owner chose native Twilio Email, not SendGrid. The separate `DeliverySender` boundary
has TLS SMTP and native REST adapters. Native `Submit` posts JSON to
`https://comms.twilio.com/v1/Emails`; `202` returns an operation ID. `Poll` reads only the
pinned `/v1/Emails/Operations/{operationId}` endpoint. It never follows a returned URL or
resubmits while polling. `COMPLETED` does **not** mean delivered. Templates are fixed;
message content is supplied separately as recipient variables, with HTML text escaped.

The hosted build sends system mail through this adapter, configured by three Secret
files ([RUNNING.md](RUNNING.md#hosted-twilio-email)), or through its
[own SMTP server](#system-mail-through-an-smtp-server), never both; it refuses to start without
either. Beside this adapter, SMTP is
used only for the [second try](#second-try), if one is configured. Self-hosted SMTP is unchanged. The recovery queue uses each
message's ID as the delivery ID, marks it attempted before the POST, and stores the operation
ID on its send reservation. An operation ID cannot deduplicate a POST whose response was lost,
so an uncertain message stays held, never resubmitted. Other system mail is one POST per
request under a fresh delivery ID; an uncertain erasure notice counts as sent. The
adapter's fixed errors contain no provider body or credentials.

### What became of a message

KyIdentity asks Twilio what became of each accepted message: 20 and 40 seconds after sending,
then after 1, 2, 5 and 15 minutes, then hourly, until there is a result or 24 hours have
passed. Every replica does this; the database hands each message to one of them. If Twilio
answers 429, no replica asks again before the time it names, or for 5 minutes. Only the
counters decide: `undelivered` or `failed` above zero is **undelivered**, otherwise
`delivered` above zero is **delivered**. `opened`, which exists only with open tracking,
counts as delivered when the other three are zero. Neither the status `COMPLETED` nor the counter `sent`
says that a message arrived. Without a result after 24 hours it is **unknown**, and so is
every message still open when a backup is restored.

The table `mail_results` keeps the operation ID, the kind of message, the times (also how
long Twilio asked to wait) and the result for 7 days. It holds no address, name, subject, organisation or account. The results
show up in three places:

- the [metrics](RUNNING.md#postgresql-connection-budget);
- a platform alert, `mail_undelivered`, on the Alerts page while a message of the last 24
  hours is undelivered. It is never mailed;
- the guided sign-up page, which tells its holder that the address did not accept the code.

The pages for a forgotten password show nothing of this, because the answer would tell
whether an account exists. No contact or account changes.

### Second try

If the deployment [names an SMTP server for it](RUNNING.md#second-try-over-smtp), KyIdentity sends
a message once more over SMTP when all of this holds:

- Twilio's result is **undelivered**. While it is open or unknown, nothing is sent.
- The message has a code or link: sign-up code, recovery link, password reset, invitation or
  deletion code. Notices are not repeated.
- The code or link still works for at least 3 minutes. It is the same one with the same expiry,
  and the message says that there is no extra time. A deletion code also ends when its organisation,
  account holder or their address changes.
- The day's limit for mail is not used up; a second try counts towards it.

One replica gets the message from the database, and only once: if it stops in the middle, or
the SMTP server refuses, also for a limit of its own, there is no third try. The guided sign-up page says that the code was
sent again.

Until then the table `mail_second_tries` keeps the message encrypted, address included, with the
hash of its code or link. Both are deleted when the message arrived, was sent again, or stays
without a result, and within a minute after its code or link was used or replaced, or stopped working. A
restore deletes them too. The row itself goes after 7 days with the result.

### System mail through an SMTP server

[Configured with its two files](RUNNING.md#signed-as-the-main-way), the deployment's own SMTP server
takes the place of Twilio Email. The limits, the expiry of codes and links, and the rule that a
message which may be out is never sent again stay the same. The table there says what each answer
of the server means.

There are no results to look up, so nothing here claims that a mail arrived. The guided sign-up page
says that the mail isn't sent yet and is tried again, that the address didn't accept it, or that we
can't tell whether it was sent, with a button for a new code; when the server took it, the page
says nothing. An administrator who sends a link reads that it isn't sent yet and is tried for up
to an hour. The pages for a forgotten password look and answer the same in every case.

Twilio's current settings documentation describes bounce and spam-report forwarding
**by email**, not an authenticated HTTP event webhook. Its suppression guide documents
Console views/exports, but establishes no supported suppression API endpoint. Authenticated
operation/email polling can track known submissions and delivery failures; it does not
establish an authenticated complaint feed.

**Owner decision (5 Dec 2026): bounces and complaints are handled by an operator.** Krotri
sends only system mail that the user triggers (verification, recovery, security notices,
receipts), so few reports are expected. Production email readiness no longer waits on this.

- Twilio forwards bounce and spam reports by email to `abuse@krotri.com`. Anyone can mail
  that address, so a forwarded report is only a pointer to where to look.
- A person reads that mailbox once a day. For a hard bounce or a complaint, they first find
  the same event in Twilio's Console: the same address, a mail Krotri actually sent, and a
  matching time. Only then do they add the address to Twilio's suppression list. A report
  with no matching Console record is ignored.
- Each suppression is noted with its Console record, so a wrong one can be found and
  removed. Suppressing a user's verified email contact stops their verification, recovery and
  security notices, so the operator double-checks the Console record first. (Owner, 5 Dec:
  one operator for now, so there is no second-person check.)
- If a report looks like abuse, the operator checks the account in KyIdentity's own records,
  never from the mail's content. Any change to the account goes through the normal
  identity-checked support process.
- KyIdentity and billing act on no report automatically: there is no webhook and no reading
  of complaints. KyIdentity does look up
  [what became of its own messages](#what-became-of-a-message), and only shows it.
  Forwarded mail alone is never authority, for systems or people, to suppress a contact or
  change an account; Twilio's Console record is. No privileged feedback callback is
  introduced.

Owner steps: set `abuse@krotri.com` as the bounce and spam-report forwarding address in the
Twilio Console, and make sure that mailbox exists and is read.

If a supported webhook is selected later, validate Twilio's standard request signature
before effects.

Use the **restricted Twilio Email API key** that KyIdentity shares with billing: it can
send mail and read what became of it, and has no account read (owner, 5 and 30 Dec). Never use the Verify key, a Standard key or
an account-wide replacement key. Each service mounts its own copy of the key files.

## Network and qualification

KyIdentity needs outbound TCP 443, DNS and validated TLS to `verify.twilio.com` and
`comms.twilio.com` (the second only with Twilio Email; with an SMTP server, its host and port instead). The existing SMTP-465-only cell egress rule does not qualify REST.
The ky-kubernetes owner must implement and verify that change separately; no arbitrary
hosts, HTTP port 80, redirects or TLS downgrades are needed.

Before live enablement, qualify country delivery, custom codes, Voice, Fraud Guard Max,
provider billing, notices, recovery alternatives, egress and the `abuse@krotri.com`
report mailbox. Twilio sees the number, code and verification metadata in **US1,
including EU destinations**; this is not EU-only processing. SIM swaps, interception,
provider compromise, outages and fraud false positives remain risks. Native Email receives
system-email recipients and content; no EU-only residency claim is made. Tests use local
fake providers and establish no live delivery, billing or residency result.

Primary documentation:

- [Verify Verification](https://www.twilio.com/docs/verify/api/verification)
- [Verify Check](https://www.twilio.com/docs/verify/api/verification-check)
- [Verify Service](https://www.twilio.com/docs/verify/api/service)
- [Fraud Guard](https://www.twilio.com/docs/verify/preventing-toll-fraud/sms-fraud-guard)
- [Verify Geo permissions](https://www.twilio.com/docs/verify/preventing-toll-fraud/verify-geo-permissions)
- [Twilio Email](https://www.twilio.com/docs/email)
- [Email API overview](https://www.twilio.com/docs/email/api/overview)
- [Email resource](https://www.twilio.com/docs/email/api/reference/mail-send-resource)
- [Email Operation](https://www.twilio.com/docs/email/api/reference/email-operation-resource)
- [Bounce and spam notification settings](https://www.twilio.com/docs/email/settings)
- [Suppressions](https://www.twilio.com/docs/email/suppressions)
- [Restricted API keys](https://www.twilio.com/docs/iam/api-keys/restricted-api-keys)
