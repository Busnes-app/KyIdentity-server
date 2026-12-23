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
  "countries": ["US", "DE", "AT", "NL", "IE", "FR"]
}
```

Those SIDs are placeholders, not usable credentials. Files must be regular, readable only
by their owner or group and writable only by their owner; `0400` or `0440` suits mounted
Secrets. Settings are bounded to 8 KiB. The key secret is opaque, never a browser setting
or log field. All replicas compare the loaded service, key, secret and canonical country
list through the existing keyed configuration fingerprint. Reconfigure through
[the shared configuration procedure](RUNNING.md#shared-configuration).

The selectable country set is US, Germany, Austria, the Netherlands, Ireland and France
(owner clarification, 5 December 2026). France is allowed for hosted services. An empty
list means US only; duplicate, unknown or other country codes refuse configuration.
Pinned `nyaruka/phonenumbers/v2` numbering metadata validates the range and country;
`+1` alone does not mean US. Premium, toll-free, non-mobile and unselected ranges are
refused locally. Pattern validation is not proof that a number is active or SMS-capable.
Review numbering metadata when updating dependencies.

Local country checks apply to onboarding contact entry and verification, reset initiation,
code redemption, ticket consumption and immediately before provider start/check. Removing
a country can remove an existing recovery route. Qualify another route or support process
before changing the list; a configuration edit does not migrate a contact.

## Codes, Voice and local authority

The worker submits a typed six-digit local `CustomCode` to the pinned Verify Service,
using `Channel=sms` or `Channel=call`. Enable six-digit custom codes on that service before
qualification. In Twilio turn on Fraud Guard at **Max** (with custom codes it is supported at
Standard and Max only) and set the same countries in Verify's Geo permissions, for SMS and
Voice. KyIdentity sends no `RiskCheck`: the service's setting already applies without it, and
Twilio doesn't hold a verification sent with it to Geo permissions. KyIdentity's own country
check comes first and doesn't depend on Twilio's. Neither requests nor browser state can
select a service, host, credential, Safe List or fraud bypass. Fraud Guard protects SMS,
**not Voice**; its conditional credits are not a spending limit.

Both channels use the same recovery mobile number. The guided code page offers a call
fallback after explaining the minute cooldown and separate daily limit. The reset API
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
placed) or when it is first picked up after UTC midnight, never after an uncertain outcome.

Reservations happen before queueing and before every additional actual attempt. An initial
reservation crossing a UTC day must reserve in the new day too. If midnight passes between that
check and the send, the reservation moves to the new day, or nothing is sent when that day is
full. A request already on its way at midnight counts for the day it was reserved. Reservations
are never refunded.

The daily limit counts texts and calls of one install per UTC day. It is 500 (owner decision,
23 December 2026) unless `KYIDENTITY_RECOVERY_TEXTS_PER_DAY` sets another number from 1 to
2,000; above that the server refuses to start. At nine tenths of it (450 of 500) operators
get the `recovery_outage` alert; once it is spent, no code goes out by text or call until
midnight UTC, and recovery by email goes on. The person isn't told that: every answer to a reset
request is the same and says to use the recovery email or another method if no text arrives. It isn't shared between databases: with more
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
backlog older than five minutes, or nine tenths of the daily limit used. It contains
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
the account's last committed guided reset notice, bounded by the configured audit retention.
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

The hosted build sends system mail only through this adapter, configured by three Secret
files ([RUNNING.md](RUNNING.md#hosted-twilio-email)); it refuses to start without them and
never falls back to SMTP. Self-hosted SMTP is unchanged. The recovery queue uses each
message's ID as the delivery ID, marks it attempted before the POST, and stores the operation
ID on its send reservation. An operation ID cannot deduplicate a POST whose response was lost,
so an uncertain message stays held, never resubmitted. Other system mail is one POST per
request under a fresh delivery ID; an uncertain erasure notice counts as sent. Operation IDs
are stored or logged but not yet polled. The adapter's fixed errors contain no provider body
or credentials.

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
- KyIdentity and billing act on nothing automatically: no webhook, no polling of reports.
  Forwarded mail alone is never authority, for systems or people, to suppress a contact or
  change an account; Twilio's Console record is. No privileged feedback callback is
  introduced.

Owner steps: set `abuse@krotri.com` as the bounce and spam-report forwarding address in the
Twilio Console, and make sure that mailbox exists and is read.

If a supported webhook is selected later, validate Twilio's standard request signature
before effects.

Use the **restricted Twilio Email API key** that KyIdentity shares with billing: it can
send mail and has no account read (owner, 5 Dec). Never use the Verify key, a Standard key or
an account-wide replacement key. Each service mounts its own copy of the key files.

## Network and qualification

KyIdentity needs outbound TCP 443, DNS and validated TLS to `verify.twilio.com` and
`comms.twilio.com`. The existing SMTP-465-only cell egress rule does not qualify REST.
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
