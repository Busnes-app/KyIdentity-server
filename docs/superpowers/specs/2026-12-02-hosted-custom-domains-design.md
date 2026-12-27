# Hosted custom email domains, design

Date: 2026-12-02. **Status: 2 Dec design approved; 4 Dec DKIM revision pending owner
review.** Identity's binding and feed pieces have since landed; the complete feature stays
off. The owner made the product decisions below and answered every open question in
[Owner answers](#owner-answers-2-dec-2026). The 4 Dec decision replaces the sending provider,
not those product gates.

## Revision delta for owner review (4 Dec 2026)

AWS denied SES production access, finally. **Owner decision, 4 Dec:** Krotri sends users'
mail itself through KyPost's existing direct-to-MX sender and DKIM implementation. No AWS
account/region workaround or transactional-mail provider is part of this revision.

Sections labelled **Revised 4 Dec** contain the delta to the approved design:

- Invariant 4, inventory, ownership and section 1: Krotri now holds signing keys; the
  ASCII address policy remains but no longer rests on an SES limitation.
- **Owner delta, 4 Dec: TXT → CNAME delegation.** Section 2 replaces the earlier proposed
  customer-published TXT public keys with three selector CNAMEs, added once per binding.
  Krotri publishes and rotates the keys under binding-scoped, unguessable targets in
  `dkim.krotrimail.com`; routine rotation needs no customer DNS edit. AWS bounce MX and
  SPF include remain removed. This direction is owner-approved; final spec review remains.
- Section 3: replace SESv2/IAM reconcile with binding-scoped generation, sealed custody,
  whole-cell recovery, overlapping rotation and direct-delivery readiness. Replace the
  three-token status contract with versioned public selector records. Preserve feedback and
  breakers independently of the old SES enable bit.
- Sections 5–9: keep send-as isolation, specify key destruction on removal, remove AWS cell
  plumbing and replace the remaining build/qualification obligations. No key follows a
  domain to another org, or even to a replacement binding in the same org.
- Questions/answers 5 and 13: retain the historical approval but explicitly supersede Easy
  DKIM and the mail-specific AWS-account requirement. Other answers are unchanged.

**Unchanged gates:** per-org live TXT proof; DMARC quarantine or reject at 100%; lookalike
blocking with the existing scoped staff override; newly registered domains held for review
(**replaced 26 Dec** by a first-week cap, section 6);
Personal 1 / Couple 1 / Family 2 / Business 5 domains (staff can raise Business); settled
payment before sending; and the 7-day receive grace (its early end by RDAP was dropped on
26 Dec).
No code, schema, DNS, deployment or feature-switch change is made by this revision.

**Owner decisions, 2 Dec:**

- Hosted Krotri gets custom email domains (`name@theirdomain.com`) on every paid plan:
  Personal, Couple, Family and Business.
- They ship before Business plans open for sale. They do not block the invite-only opening.
- The customer keeps their DNS wherever it is. Krotri shows the records, checks them live
  and activates the domain for one org. One-click Domain Connect comes later. **Krotri never
  hosts customer DNS and never sells domains.**
- Until this ships, hosted accounts get only `@krotrimail.com`, and the site FAQ says "Not at
  launch".

**The invariants.**

1. A domain is bound to at most one org on the whole install, and only after a live DNS
   proof made with that org's own challenge.
2. An address on a custom domain is routable and usable as `From` only while its domain is
   bound to the address's org and that org's cell serves it.
3. A lapsed proof, a breaker trip, a removal or a downgrade stops new use (sending first).
   It never deletes stored mail, and it never hands an address to another org.
4. **Revised 4 Dec:** Krotri holds one independent DKIM key set per authoritative domain
   binding in its org's cell. No key is adopted by domain name alone or copied between orgs.
   No private key or sealing secret goes into DNS, APIs, logs, URLs or metrics labels.

Single-tenant installs, dedicated Enterprise installs and the self-hosted `Server → Mail
domain` flow are unchanged.

## What exists today

**Revised 4 Dec (inventory addendum).** The original inventory below read KyIdentity
`ca89b57` and KyPost `d0489b8f`. This revision checked fetched KyIdentity `origin/master`
`62ed92515129c8caf9879776ba1f8bc9ae906370` and KyPost `origin/main`
`cd0ec3238975559173f8e2add5c6cdaf55413c9f`. This is source reading, not live qualification.

Identity I1/I2 have landed (`internal/store/custom_domains*.go`,
`docs/SUITE-DIRECTORY.md`, Custom email domains): binding, feed, namespace and mail-status
storage exist, with the staff switch off. The stored report still uses `dkim_tokens` (at
most three), `identity`, `dkim`, `mail_from` and `receiving_ready`. That is **not** the new
contract below; it needs a follow-up migration/API change, not fabricated tokens.

KyPost's direct sender already signs RSA-2048 with `mailmsg/dkim.go`, stages and confirms
manual rotations in `dkim_rotation.go`, and preserves active/next/retiring keys in its
sealed relay profile and recovery capsules (`internal/backup/domain_relay_test.go`). Those
primitives are reusable, but today's domain-name-only profile is not an org-bound hosted
key store. There is no implemented SESv2 identity reconciler to replace. Hosted readiness
still needs the binding-scoped changes below, direct egress qualification and independent
feedback enforcement. The earlier SES operational premise in the inventory is superseded.

- **KyPost self-hosted domains.** `GET|POST /api/admin/mail-domains`,
  `POST /api/admin/mail-domains/{domain}/verify` and `DELETE /api/admin/mail-domains/{domain}`
  (`backend/internal/api/native_domain_handlers.go`) drive `NativeDomainStore`
  (`backend/internal/sso/native_domain.go`). The proof is TXT `_kypost-mail.<domain>` =
  `kypost-mail-verify=<64 hex>`, from 32 random bytes; a challenge expires after 24 h. The UI
  states are *awaiting verification*, *established*, *lapsed* (challenge expired before a
  match) and *retired*. `established` grants nothing by itself: every allocation, receipt and
  send does a fresh DNS match that is good for 5 minutes, and a failed match suspends only that
  domain while outbound jobs wait. Retire refuses while an active address, queued job, pending
  ingress binding or relay use remains, keeps the address records, and re-adding issues a new
  token. The registry is a file or a `vol.Document` with no `org_id`. KyPost's tenancy design
  says "No customer configures a domain in v1" (K9) and that `native-domains.json` would need a
  per-domain `org_id`.
- **KyPost DKIM** (`mailmsg/dkim.go`, `dkim_rotation.go`) is RSA-2048 per domain with selector
  `kypost-<8 hex>`, encrypted in `native-relay.json`, and is used only for direct delivery.
  Relay mode, which hosted uses, never signs.
- **KyPost feedback (Revised 4 Dec).** The SES/SNS adapter remains in source, with
  `ses_messages`, `ses_events`, `ses_suppressions` and `ses_pauses`. It is not the approved
  users' mail transport now. The reusable breakers work over 30 rolling days: account and
  org at 50 recipients minimum, 2 % hard bounces or 0.1 % complaints from at least 2
  recipients; cell at 1,000 recipients, 4 % or 0.3 %. A pause refuses sending
  (`ErrSendPaused`), never receiving. Today `Admitter.SES`, `sesOff` and sender wiring depend
  on the SES verifier: merely unsetting SES configuration bypasses suppression/pause checks
  and management APIs. Section 3 requires decoupling them before hosted direct sending.
- **Send limits.** KyPost holds hosted members to 20 messages per hour and 100 recipients per
  day (`HostedSendQuota`), with an org ceiling. KyIdentity PR #367 publishes plan-derived
  ceilings: 60 per hour and 1,000 per day for Business seats, 20 and 100 for every other plan.
- **Receiving.** Edge seal (`2026-11-29-edge-seal-design.md`) seals each copy before the first
  durable write, and multi-tenant mode forces encryption to required. Hosted forwarding is
  off. KyPost PR #824 (H5) defers a recipient whose cell is unavailable at `RCPT TO`, and
  forwards DATA only to cells that accepted a recipient. `NativeAddressFor` resolves a
  recipient (exact ledger address, else the plus base). Ledger addresses are
  `active|disabled|reserved` and never deleted.
- **KyIdentity.** `GET /api/suite/email-domains` lists the platform's suite mail domains, which
  bound hosted mailbox addresses. The `native_address` check in
  `POST /api/suite/v1/reserved-names/check` derives the namespace from the exact registered
  suite domain; "custom-domain admission is not implemented" (`docs/SUITE-DIRECTORY.md`). The
  approved reserved-names design allows role names on a domain only with "a live exact-domain
  proof bound to the same org". Orgs carry an immutable `home_region` naming their cell
  (tenancy design H1–H4 and C1–C5).
- **Names.** KyPost's source still names the hosted relay domain `zentrimail.com`. This spec
  uses `krotrimail.com`, the owner's name for it on 2 Dec. The DMARC plan for it is
  `p=quarantine`, then `p=reject`.

## Who owns what

**Revised 4 Dec:** signing custody and direct transport replace the provider identity.

| Concern | Owner | Why |
|---|---|---|
| Domain binding, challenge, proof, re-verification, transfer, plan gate | **KyIdentity** | It is the only install-wide store. Cells have separate KyPost databases, so uniqueness across cells can live only here. It already owns orgs, `home_region`, plan entitlements and reserved names. |
| DKIM generation, sealed custody, rotation/recovery, direct envelope, mail readiness, routing, receiving, sending, breakers | **KyPost** in the org's cell | It already owns direct-to-MX signing, the address ledger, edge seal and send admission. Its hosted key registry must bind each key to Identity's binding. |
| The customer page (records, live status, add and remove) | **KyIdentity** portal (Krotri Account) | The holder already manages the org there; KyPost reports mail status back to it. |
| Selling the feature | **Billing** | It owns `orgs.plan`; KyIdentity derives the domain count from it, as #367 does for send limits. |

KyIdentity does not send mail, and KyPost does not decide who owns a domain.

## 1. Ownership proof

**Normalising the name.** Trim and lowercase, then convert to an IDNA2008 (UTS #46,
non-transitional) A-label. Refuse anything over 253 octets or with a label over 63, fewer than
two labels, a trailing dot, an IP literal, or a special-use name (`localhost`, `local`,
`internal`, `arpa`, `test`, `example`, `invalid`, `onion`, `alt`). Refuse a public suffix itself
(pinned Public Suffix List, ICANN and private sections), so `co.uk` or `github.io` can never be
bound. Store and compare only the A-label, and use it in the SMTP envelope and the `From`
header. **Revised 4 Dec:** local parts on custom domains remain ASCII in v1, matching the
existing address policy; this is not a provider limitation or an SMTPUTF8 expansion. Show
the U-label to the customer.

**Refused at add**, with the neutral `409 domain_unavailable`:

- the platform list: every suite mail domain from `/api/suite/email-domains`, `krotrimail.com`,
  `krotri.com`, `busnes.app` and the former brand domains, plus every subdomain of each;
- a subdomain of a domain bound to another org. A parent of another org's bound subdomain
  is not refused: the parent's owner controls the child's DNS, so its proof opens a staff case
  for the child binding (section 1, Reclaim);
- a lookalike: any label that the reserved-names matcher blocks (protected brands anywhere in
  the label, brand plus role, digit and leet swaps, UTS #39 confusable skeletons), platform and
  third-party brands alike, and any label that fails the UTS #39 "moderately restrictive"
  mixed-script profile. Owner decision (Q9): lookalike domains are treated like lookalike
  addresses, so they are **blocked, with a staff override** (below).

**Staff override for lookalikes.** It works like a reserved-names exception. Stepped-up platform
staff grant it for one exact A-label and one org, after verifying the legitimate claim, with a
reason and a case reference. It names the matched rule IDs. It expires after 7 days unless an
add consumes it, and a consumed override belongs to that binding only: a removal, a new
binding, a different org or a new rule match needs fresh approval. Grant, use and revoke are in
the transactional audit. No customer or integration token can grant one. It never overrides
the platform list above (exact platform domains and their subdomains), a binding held by
another org, the proof, the plan cap or any other refusal. It covers the domain name only: the
org's sender labels on that domain still need their own reserved-names exceptions.

The response does not say which rule refused. MX records already show whose mail a domain
uses, so `domain_unavailable` gives away nothing an outsider cannot learn from DNS. A domain
bound to another org can still be added as `pending`, for the reclaim flow below.

**Challenge.** Adding a domain creates a *pending* row for `(org, domain)` with 32 random bytes
of token. The customer publishes TXT `_kcdx.<domain>` with value
`kcdx-v1=<base32 token>` (revised 18 Dec; see "Routing from the directory"). The token is
unique per org and domain and is not reused after removal. Several orgs may hold a pending challenge for one domain at once, so a
squatter cannot block the real owner by adding it first. Pending rows expire after 14 days
and are capped at 10 per org.

**Proof.** A check makes a fresh, DNSSEC-validating TXT lookup with a 5 s timeout and accepts
an exact match on one TXT string. A DNSSEC-bogus answer is a failure, never a temporary error.
Binding takes a row lock on the registrable domain (eTLD+1, a `domain_claims` row), so a
parent and a child, or two orgs, cannot bind in parallel. On a match, and with no other org's
binding on the domain or a parent, KyIdentity binds in one transaction: the domain becomes
`verified` for that org, a partial unique index (`UNIQUE (domain) WHERE state IN
('verified','lapsed')`) makes a second binding fail, and the other orgs' pending rows for that
domain are closed. Customer checks are rate limited (one per 10 s per domain, 60 per hour per
org). A check never sends mail and never touches DNS outside the domain.

**Re-verification.** Two layers, because a daily check alone would let a domain that has just
changed hands keep sending for days:

- **Before use, in KyPost.** The feed carries each binding's expected TXT value (it is public
  in DNS). KyPost matches it before an address allocation and a send, with the existing 5-minute
  evidence window of `NativeDomainStore`. A definitive miss (NXDOMAIN, no data, other values
  only, or DNSSEC-bogus) stops sending at once and reports the miss to KyIdentity. A temporary
  error (SERVFAIL without a bogus result, timeout) makes queued mail wait. This is the "live
  exact-domain proof" the reserved-names design requires.
- **Scheduled, in KyIdentity.** Every bound domain is rechecked every 24 h (jittered), on
  demand, and within an hour of a miss KyPost reports. Two definitive misses at least an hour
  apart move it to `lapsed`. Seven days of nothing but temporary errors also counts as a miss.

The customer keeps the TXT record for as long as the domain is in use.

**States** (KyIdentity, `org_domains.state`):

| State | Meaning | Receiving | Sending |
|---|---|---|---|
| `pending` | Challenge issued, not yet proved | No | No |
| `verified` | Bound to this org; latest proof matched | Yes | When mail readiness passes (section 3) |
| `lapsed` | Bound to this org; the proof has failed | For 7 days after the lapse, then refused | Paused |
| `removed` | The org released it, or the binding was ended | Refused | No |

A `lapsed` domain returns to `verified` on the next good proof. A domain `lapsed` for 30 days
becomes `removed`. The receiving grace is always 7 days; registration dates are not looked up
(revised 26 Dec). `removed` is final for that binding; adding the domain again is a new binding.

**Reclaim and transfer.** A domain moves to another org only through the new org's own proof.
When an org proves a domain (or a parent of a domain) that another org has bound:

1. KyIdentity rechecks the old binding's TXT at once, under the `domain_claims` lock.
2. If the old value is definitively gone (section 1, Re-verification; a temporary error
   changes nothing), the old binding stops sending and receiving immediately, its
   holder is told by mail, and after 72 h it becomes `removed` and the new org's binding
   becomes `verified`, provided the new proof still matches then.
3. If both values are present, nothing changes and a staff case opens.

The requester sees the same text for every domain that is not yet bound to them, whether or
not another org holds it: "Checking. If this domain is yours, make sure the only
`_kcdx` value in your DNS is the one shown here." So the page is not an oracle for
which domains other orgs use. Staff can end an old binding after
reviewing evidence (a registrar record, the old holder's consent), with step-up and a case
reference. The new org starts with an empty namespace on that domain: no address, alias,
suppression, mail or key moves with it.

Sign-in emails on a domain that changes hands are covered in section 5, Sign-in email.

## 2. The records shown to the customer

**Revised 4 Dec, owner-approved direction:** the customer adds three selector CNAMEs once
per binding; Krotri publishes the TXT public keys at their delegated targets. There is no
customer bounce subdomain. The page lists each customer record with its purpose, exact name
and value, a copy button and a live status. The customer keeps their existing DNS provider.

| Record | Name | Value | Gate |
|---|---|---|---|
| Ownership | `_kcdx.<domain>` TXT | `kcdx-v1=<token>` | Binding (section 1); revised 18 Dec |
| Receiving | `<domain>` MX | `10 mx.<cell>.krotrimail.com.` | Receiving works only when it points here; not a sending gate |
| DKIM (three records) | `k1._domainkey.<domain>`, `k2._domainkey.<domain>`, `k3._domainkey.<domain>` CNAME | Respectively `k1.<binding-label>.dkim.krotrimail.com.`, `k2.<binding-label>.dkim.krotrimail.com.`, `k3.<binding-label>.dkim.krotrimail.com.` | Sending: each CNAME must match its exact assigned target; the active target's public key must match sealed custody |
| SPF | `<domain>` TXT | Merge `ip4:<approved cell egress IPv4>` and, only if used, `ip6:<approved cell egress IPv6>` into the existing single SPF policy; for Krotri-only senders, `v=spf1 ip4:<IPv4> -all` | Recommended aligned SPF; exact deployment-owned IPs shown, never these placeholders |
| DMARC | `_dmarc.<domain>` TXT | A valid record at `p=quarantine` or `p=reject`, for example `v=DMARC1; p=quarantine; adkim=r; aspf=r` | Sending: required; `p=none` is refused |

**Mail clients.** No discovery records in v1. Clients use the cell's own host name, as the
tenancy design already says for IMAP and submission. RFC 6186 and RFC 8314 SRV records would
point at a host whose certificate does not name the customer's domain (RFC 7817), and an
`autoconfig.<domain>` CNAME would need a certificate for that name. Both come later, with
Outlook Autodiscover.

**SPF and envelope (Revised 4 Dec).** Reuse the direct sender's envelope: the admitted
native `From` address is the MAIL FROM, with the same exact A-label domain as the signed
header. No `kbounce` MX, AWS SPF include or fallback provider envelope is used. Show an
SPF merge instruction, never a second `v=spf1` record or an instruction to discard another
sender's mechanisms. IP literals add no DNS lookups; the existing policy still has its
10-lookup limit. SPF is recommended, not a new sending gate: aligned DKIM is mandatory
and suffices for DMARC even with strict alignment. Krotri must qualify direct SMTP outcome
and later DSN handling; this design does not invent a bounce service.

**DKIM publication (Revised 4 Dec).** Use **CNAME delegation**, RSA-2048 / rsa-sha256,
with KyPost's existing generator and signer. Allocate one immutable `binding-label` from
32 CSPRNG bytes (lowercase unpadded base32) under the binding fence, unique to the full
issuer/cell/org/domain-binding tuple. It is not a hash of a domain, an org ID or a shared
per-org label. Targets are public once installed, but unguessable before publication.
Persist the label before publication; never reuse it, even after same-org removal/re-add.
A replacement binding gets a fresh label and keys, and needs its own three CNAMEs: an old
CNAME is never adopted as proof or pointed at the new binding's key.

The customer installs `k1`, `k2` and `k3` CNAMEs once. Each points directly to its exact
assigned target under `dkim.krotrimail.com`, with no alternate target, further CNAME chain,
wildcard or TXT at the customer selector. Only Krotri publishes TXT at those targets, using
the generator's RFC 6376 public record (long character strings within **one** TXT resource
record). Idle targets may have no TXT until a key is staged. The three stable slots allow an
active key, a staged next key and a retiring key; a slot may be recycled only after the old
key's overlap and cache-drain obligations finish (section 3), never while it is still needed.

A deployment-owned publisher uses the owner's Cloudflare zone for `krotrimail.com`.
Keep its credentials out of customer APIs, Identity reports, signing rows and backups; use
least-privilege DNS access. KyPost supplies only durably committed public records for its
current authoritative binding, never a customer-supplied zone/name/value. The publisher
validates the exact binding/label/slot and generation, fences delayed writes against durable
revocations, and reconciles idempotently. Serialize DNS writes per label through completion;
an uncertain in-flight publication must be settled before deletion is acknowledged complete,
so a late provider write cannot recreate a target after its deletion receipt. It may touch only assigned targets under
`dkim.krotrimail.com`, never customer DNS or other zone records. Publication failures cannot
make a key ready. Revocation/removal deletes every TXT target for the binding and retains
label tombstones so a retry, reconcile or restore cannot republish it. No wildcard or fallback
key may make an abandoned CNAME useful. DNS caches can still retain an old public key for
its TTL; private-key revocation and dispatch fencing take effect without waiting for DNS.

Only CNAMEs, public keys and selector metadata reach the page; private keys stay sealed in
KyPost (section 3). Routine scheduled rotation changes Krotri's TXT records, not the
customer's CNAMEs. The standing DNS delegation and its limits are explicit in the
[Trust boundary](#trust-boundary) and [Residual risks](#residual-risks).

**DMARC.** Owner decision (Q3): sending needs a valid record whose effective policy is
`p=quarantine` or `p=reject`. `p=none` is refused, with no warning-only path. The effective
policy is the domain's own `_dmarc` record, or, when it has none, the organisational domain's
`sp=` (else `p=`). The record must parse, appear exactly once, and have no `pct` below 100.
The page shows *Policy too weak* for `p=none` and *Missing* or *Invalid* otherwise. It never
edits the record.

**MX.** `mx.<cell>.krotrimail.com` is a stable per-cell name under Krotri's own zone, so the
cell can change hosts without a customer edit. An MX set that also lists other hosts is shown
as a warning: mail that lands elsewhere never reaches Krotri.

**Live status (Revised 4 Dec).** Each record shows *OK*, *Missing*, *Wrong value* (with
bounded, escaped public text), *Conflict* (multiple selector TXT keys, two SPF/DMARC records,
or another MX at the same or better preference), or *Couldn't check* (temporary DNS error).
DNSSEC-bogus is *Invalid*, not a temporary error. Verify **each** customer selector's CNAME
against its exact expected target (canonical DNS names, case-insensitive, trailing dot
normalised), not just any name under Krotri's zone. At each published target, require exactly
one non-test (`t=y` refused), non-revoked RSA-2048 key matching that slot's sealed custody
and verifying a local test signature; an idle target is explicitly *Standby*, not key-ready.
A stale CNAME to a previous binding, another binding's target, direct customer TXT, extra
CNAME hop or mismatched target key fails validation. No check sends mail. Initial key
creation shows *Preparing key*; a missing/unsealable key shows *Key unavailable — sending
paused*, not *Waiting for AWS*.

The domain summary stays *Not verified*, *Receiving only* or *Receiving and sending*, with
all blocking reasons: proof, active DKIM, DMARC, plan/payment, staff hold/breaker, restore hold or
cell delivery qualification. Rotation additionally shows *Publishing next key*, *Waiting
for DNS caches*, *Ready to switch* and *Keeping old key until <date>*. No routine customer
DNS action is requested. All three delegations must stay valid; a missing or wrong CNAME
pauses sending. A next-target publication/key failure leaves a still-good active key usable
when all CNAMEs remain correct; loss or mismatch of the active target key pauses sending.

Identity checks DNS with the same validating resolver and rate limits as the proof. KyPost
reports only public key metadata, signer/rotation/receiving state and check evidence (section
3). Reports are informational, never permission to send. Stale or incompatible reports show
*Couldn't check* and never a green summary; KyPost alone enforces live send admission.

**The resolver** is a dedicated validating resolver for these checks. It refuses to query
nameservers on private, loopback, link-local or Krotri's own addresses (Unbound
`private-address` and `do-not-query-address`), so a customer's NS records cannot point the
checker into Krotri's network. Answers are cached for at most 60 s, and DNS answers are never
logged with the token.

## 3. Sending

**Revised 4 Dec: binding-scoped keys, not provider identities.** KyPost in the org's cell
reconciles Identity's authoritative domains feed (section 9, I2). It generates only for a
`verified` binding whose org it serves, never for an unproved pending claim. A key record is
owned by the immutable tuple `(issuer, cell, org_id, binding_id, A-label domain, selector)`.
Every read, transition and dispatch compares the whole tuple against current trusted tenant
and binding state. A request domain, `From` header, old profile or DNS key is never authority.
A different binding for the same name gets new keys and a new delegation label, even
though the customer selector names remain `k1`–`k3`; stale CNAMEs do not match its targets.
Same-org address relinking via `predecessor_binding_id` (section 7) relinks neither signing
keys nor delegation authority. Bind the immutable delegation label into sealed custody too;
every slot generation is distinct even when a selector is recycled within a live binding.

**Generation and sealed custody.** Reuse `mailmsg`'s CSPRNG RSA-2048/PKCS#8 generation,
rsa-sha256 signing and public-record encoding, not a new crypto library. The hosted registry
is cell-scoped shared state, not a separate database/schema per org and not today's unscoped
self-hosted `native-relay.json` domain lookup. Seal each hosted record with the existing
KyPost authenticated-envelope primitive under the cell's protected wrapping key; the
immutable ownership tuple, key generation and lifecycle metadata are inside the ciphertext
and checked against the selected row on open, so swapping ciphertext between rows fails.
A new versioned format/migration is required; do not reinterpret a legacy unscoped key as a
hosted key. Neither Identity nor a customer/staff API ever receives private key bytes.

Serialize creation/rotation/removal under the binding fence and shared-store compare-and-swap.
Generate at most one initial active key and one next key, with at most one retiring key
across the three slots; defer a rotation rather than evict a needed retiring key. Persist
the sealed record durably before publishing/reporting its public record or signing. A losing replica re-reads the winner. A
`lapsed` binding retains its sealed keys for re-proof but cannot sign. Missing, corrupt or
unsealable existing state pauses sending and alerts staff; restart never silently generates
a replacement key or wrapping secret. Initial `active` names the selected signer, not DNS
readiness: no initial send occurs until all CNAMEs, its delegated TXT key and the cache wait
pass the gate below.

The wrapping key is deployment-owned, protected like `native-relay.key`, shared only by
replicas serving that cell and absent from customer exports, images, logs and Identity's
status/feed. No API accepts a caller-supplied private key or cell key. Reuse the protected
volume/Secret loading and recovery-capsule paths, with hosted startup refusing missing key
material. The running KyPost process and the recovery custodians are trusted with signing
material: sealing protects storage, not a compromised sender host. A compromised cell can
sign for its domains; it must not expose other cells' wrapping keys. This is server-held
mail authentication, not end-to-end encryption.

**Recovery.** Extend KyPost's existing whole-cell capsule/drill to collect the hosted sealed
registry, matching wrapping key, delegation labels, slot generations, revocations, publisher
receipts and TTL/rotation timestamps. DNS-provider credentials are re-provisioned by the
operator, never collected in mail recovery capsules.
The existing self-hosted relay capsule already carries ciphertext and its key, sealed to
recovery custodians; hosted coverage and tuple checks are new build gates. A drill must open
the actual collected bytes and verify public/private agreement for every live key, including
mid-rotation state, without publishing keys or sending mail. No per-org key import/export or
copy into another org is offered.

Restore stays held before listeners/workers may send. Reconcile the live Identity generation,
org lifecycle, exact binding tuple/label and TXT proof, then all exact CNAMEs, current
delegated public keys/DMARC and external revocation/incident records before a stepped-up,
audited operator release. A restored publisher starts held too: reconcile live tombstones
before any DNS write, and never replay a capsule's publication list as current authority. Preserve holds,
queued delivery generations and uncertain-acceptance evidence. A capsule cannot prove that
its old active key was not revoked after the snapshot. If later rotation/revocation history
cannot be established, keep sending held and stage a fresh selector through the emergency
path below; never resurrect the snapshot's signer. If ciphertext or its wrapping key is
lost, preserve the failed state for investigation and use the same replacement path after
fresh binding checks. DNS public keys cannot recover private keys. Never restore an erased
org, removed binding or compromised key merely because it appears in a capsule.

**Scheduled rotation with overlap.** Reuse `active → retiring → removable` and
`next → active` from KyPost's rotation flow, with a hosted scheduler rotating at 180 days.
No holder confirmation or DNS edit is needed for routine rotation. Each automated transition
rechecks the current binding/label and key generation under the shared fence. Manual holder
requests through Identity require operation-bound step-up; staff emergency actions require
step-up and an audited case. No customer access to self-hosted administrator APIs is added.

1. Prepare one new sealed `next` key in an idle slot idempotently. Publish its public TXT at
   that slot's assigned Krotri target while the old active slot keeps signing. Never overwrite
   an active/retiring public key. All three customer CNAMEs stay unchanged.
2. Confirm only after fresh validating lookups (at most 5 minutes old) see all exact CNAMEs
   and the exact next target key, verify a local test signature and refuse test/revoked/
   conflicting records. Start the cache wait only after successful public observation, never
   from a holder assertion or the DNS write request. Wait the maximum of the customer CNAME
   TTLs, target's prior positive TTL (including a recycled slot's old key), new TXT TTL, and
   authoritative negative-cache TTL; use 24 hours for an unknown negative TTL, and hold if
   the prior positive TTL history cannot be established. Persist the highest relevant TTL
   before changing/deleting a target; lowering a TTL does not shorten an existing wait.
   Recheck the same next generation, current binding and live DNS before switching. Apply
   this wait to initial and emergency keys too. A normal next-key failure leaves the old
   active key usable if its own gates still pass.
3. Atomically make next active and old retiring. Only the new key signs subsequent dispatch
   attempts. Already-submitting old-key attempts are fenced/drained before recording the last
   possible old signature time. Keep the old public record for at least **7 days after that
   time**, and longer if any already-signed deliverable queue artifact can still use it.
   Preserve the existing rule that normal rotation does not change the transport generation
   or cause an uncertain message to be resent. Queued unsigned content is signed on dispatch.
4. At the deadline, discard the retiring private key and delete its target TXT, retaining
   generation/TTL tombstones. The customer leaves that slot's CNAME installed. Only after
   the old positive TTL has drained may the idle slot be staged again, then it must pass
   step 2 with its new key. Never reuse a delegation label for another binding or lose a
   still-needed public key to make room. Publisher failure defers retirement/reuse and alerts
   staff; it cannot shorten the overlap or turn missing publication into readiness.

**Emergency loss/compromise** is not normal overlap: fence affected dispatches, durably revoke
old/next private-key use and delete their target TXT records through the publisher. Stage a
fresh key in a safe slot, but keep sending paused until exact delegation/key checks and the
cache wait pass; do not reuse self-hosted `RotateNow`'s immediate-signing behavior. If no slot
is safe, remain paused until one is; never overwrite a still-needed key to regain availability.
The holder need not edit DNS for a signing-key-only incident. If the delegation label or DNS
control plane is compromised, keep the binding held; recovery requires trusted zone control,
a fresh label and three replacement CNAMEs, not routine automated rotation. Old mail may fail
DKIM; public DNS caches and existing backups mean revocation is not instantaneous or
retroactive. Never fail open to unsigned mail, the retired key, a platform-domain signature
or a relay. Audit transitions with IDs/selectors and reasons, not key material. A removed/
reclaimed binding cannot sign; delete all its targets so stale CNAMEs resolve to no key after
cache expiry, and never repoint them to another org or replacement binding.

**Public status contract.** Replace, do not repurpose, the landed `dkim_tokens`/`identity`/
`dkim`/`mail_from` report. A coordinated I2 follow-up adds a strictly validated version-2
body to `PUT /api/suite/v1/org-domains/{id}/mail-status` and the holder's read model:

- `version: 2`, `binding_revision` (the exact current Identity feed revision), monotonic
  durable per-binding `report_seq`, `key_generation`, `checked_at` (UTC);
- `signing: preparing|awaiting_dns|ready|key_unavailable|held`, and
  `receiving_ready: boolean`;
- `records`: exactly three public slot entries (`k1`, `k2`, `k3`), each with `selector`,
  `state: active|next|retiring|removable`, per-slot `key_generation`, `record_name`,
  `record_type: CNAME`, `record_value` (the exact delegated target), nullable `public_key`
  (the published TXT value; null for an idle slot), separate `delegation_check` and `key_check`
  (`not_checked|ok|missing|wrong|conflict|invalid|temporary_failure`; key check also permits
  `standby` for an idle slot), `checked_at`, `created_at`, and applicable `activated_at`,
  `keep_published_until`, `switch_not_before`. Idle slots use `removable` with `standby`:
  the publisher may remove their TXT, never the customer's CNAME. Private-key destruction
  does not remove the public generation/TTL history needed for safe reuse.

Validate bounded field lengths, exact `k1`–`k3` customer names and binding-assigned targets,
plus the allowed public RSA record against custody. The label assignment must reach Identity
through the coordinated authenticated cell publication contract, bound to the current binding,
never inferred from arbitrary DNS or changed by an ordinary status report. Reject unknown
versions/fields, duplicate selectors, foreign binding/cell/label, stale binding revisions and
non-increasing sequence (exact retries are no-ops).
The authenticated `kypost` suite client can report only for orgs/cells it serves, as today;
it cannot mutate binding ownership. Portal staleness is measured from check time, never
renewed by replay: after 5 minutes show unknown signer/DKIM readiness and after 10 minutes
unknown receiving readiness. Future timestamps are rejected; status is never a send grant.
During upgrade old version-1 reports may be retained as historical diagnostics but **never**
translated into `ready`; clear obsolete readiness and keep the feature off until both apps
support version 2. Update `docs/SUITE-DIRECTORY.md` and both clients together in code PRs;
this spec-only revision deliberately leaves the currently implemented API unchanged.

**Sending is enabled** for a domain only when all of these hold, in KyPost's send admission and
checked again at dispatch:

1. KyIdentity reports the domain `verified` for the sending address's org, the org's cell is
   one of KyPost's `KY_CELLS`, and KyPost's own live TXT match is under 5 minutes old
   (section 1);
2. **Revised 4 Dec:** the exact binding's active private key opens and signs correctly,
   all three CNAMEs point at their exact binding-assigned targets and the active target's
   non-test public TXT key matches custody, all validated within 5 minutes; the cache wait
   has passed, the key is neither revoked nor restore-held, and the cell's direct-delivery
   path is qualified;
3. a valid DMARC record at `p=quarantine` or `p=reject` was seen in the last 24 h;
4. no domain, org, account or cell pause applies, and no staff hold is open (section 6);
   a new domain is also within its first-week cap;
5. the plan allows the domain and the org has a settled payment (sections 6 and 7).

When a condition fails, queued messages wait and retry, as a lapsed self-hosted proof does
today. A message still waiting after 5 days fails back to the sender with a clear reason.

**Quotas and direct-delivery qualification (Revised 4 Dec).** No provider identity quota,
SES region, SMTP credential or IAM reconciler remains. Per-member limits stay 20 messages
per hour and 100 recipients per day, and 60 and 1,000 for Business seats; a custom domain
grants no extra volume. Require cell capacity/queue alarms and stable, approved egress IPs,
port-25 permission, matching PTR/forward DNS/EHLO, and controlled external delivery checks.
Keep KyPost's existing strict STARTTLS/certificate policy, bounded definite-refusal retries,
per-recipient outcomes and uncertain-acceptance fences; do not silently add plaintext
fallback or claim MTA-STS/DANE support. Port 587 is not arbitrary recipient-MX delivery.
Sending remains held until these operational and feedback gates are qualified; correct
DKIM/DMARC DNS alone is not deliverability evidence.

**Feedback attribution (Revised 4 Dec).** Persist a durable internal delivery ID with the
account, org, cell and admitted `From` binding before submission. Direct mode returns no
provider message ID, so neither a parsed SES-shaped SMTP response nor a sender-written
header can supply authority. Retain the existing SES-named historical tables if useful;
a table rename is not a prerequisite. Decouple suppression/pause checks, management and
retention from the SES verifier and configuration variables for interactive sends, background
replies and every dispatch path. Missing feedback-policy configuration must refuse hosted
sending, not bypass enforcement.

Use trusted local SMTP per-recipient outcomes and authenticated, correlated DSN/ARF feedback;
reject forged, replayed, uncorrelated or cross-binding events. Qualify Microsoft/Yahoo
feedback enrollment and processing. Gmail aggregate monitoring is not a recipient complaint
webhook and must not fabricate recipient events. Add the **domain breaker** next to the
account, org and cell ones: the unchanged org rule (50 recipients, 2 % hard bounces, 0.1 %
complaints from at least 2 recipients, 30 rolling days), keyed `domain:<binding id>`. A trip
pauses every address on that binding and opens staff review. Receiving is unaffected. Lift
requires platform admin with step-up, as org/cell pauses do now; suppressions stay per
account. A new owner never inherits another binding's feedback or pause history.

## 4. Receiving

- **MX goes to the org's cell.** The org's `home_region` names its cell, and the record shows
  that cell's MX host. An org never moves at launch (C4), so the record stays valid. The cell's
  MX host accepts only the custom domains in its own feed; P1 adds them to its hosted
  receiving profile. H5's cross-cell routing (#824) does not apply: a custom-domain address
  carries no cell code, and the MX is already per cell. If the cell's replicas are unavailable,
  the MX host defers with `4xx`, as for suite addresses.
- **At `RCPT TO`.** KyPost polls the feed every 30 s.
  - A domain known to be `removed`, or `lapsed` past its grace, is refused with `550 5.7.1`.
  - A domain that is `pending` for an org in this cell is deferred with `451 4.7.0`: the
    customer often sets MX before the proof completes, and its mail must not bounce.
  - A domain the feed does not know triggers one coalesced feed refresh (at most once per 10 s
    per replica, never once per domain, so spam to random domains cannot drive load onto
    KyIdentity). If it is still unknown, it is refused with `550 5.7.1`.
  - If the feed copy is older than 10 minutes, every custom domain is deferred with
    `451 4.4.0`. A stale copy could still name a domain's previous org, and mail must never
    land there after a transfer.
  - A replica still refuses an org whose cell is not one of its `KY_CELLS` (C5).
  - The portal shows the MX record as ready only after KyPost reports that the cell has the
    binding.
- **Resolving the recipient.** Use the existing `NativeAddressFor` rule on the ledger: an exact
  address, else the plus base. The ledger key becomes `(binding id, local part)` for a custom
  domain, so a later owner of the domain never matches an old org's rows. An unknown local part
  gets `550 5.1.1`. There is no catch-all in v1.
- **`postmaster@` and `abuse@`** must deliver (RFC 5321, RFC 2142). If the org has not created
  them, they reach the account holder's mailbox as implicit aliases.
- **Edge seal and encryption** are unchanged: each copy is sealed in `commitAccept` before the
  first durable write, with the mailbox's key, and required encryption applies. A custom domain
  adds a lookup before the seal and nothing after it.
- **No local shortcut.** Mail from Krotri to a custom-domain address goes through MX like any
  outside mail, so a customer who moves their MX elsewhere stops receiving here at once.
- **Forwarding** stays off on hosted. A custom domain does not turn it on.
- **Inbound authentication.** Mail claiming to be from the customer's own domain but arriving
  from outside is judged by the customer's published SPF, DKIM and DMARC like any other mail.
  It is not trusted because the domain is bound here.

## 5. Address admission

**`native_address` for custom domains.** Extend the KyIdentity check, without a new endpoint:

- KyPost sends the org and cell from trusted tenant state and the full candidate address.
  KyIdentity classifies the domain itself: suite domain → hosted namespace (today's rules);
  a domain bound to **the same org** and `verified` → custom namespace; anything else, including
  a domain bound to another org, `pending`, `lapsed` or `removed`, → `409 name_unavailable`.
- KyPost then applies its own ledger rules (uniqueness, tombstones, quotas, ownership, cell)
  under the existing allocation lock. A KyIdentity allow is not an allocation grant.

**Reserved names on a custom domain.** As the approved reserved-names design says: on its own
verified domain an org may use role local parts (`support@`, `info@`, `billing@`, `admin@`)
and the platform's brand list does not reserve local parts. The org's own additions still
apply. Sender **labels** keep the brand and impersonation checks on every domain, so
`PayPal Support <help@acme.example>` is refused while `Acme Support` is allowed. A domain that
itself matched a brand needed a staff override to be added (section 1). Only a separate exact
reserved-names exception lets a sender label use that brand.

**Mailbox address and aliases.** The KyIdentity mailbox address (the member's primary
`@krotrimail.com` address) does not change, and it stays the routing anchor that survives a
removed or lapsed domain. Custom-domain addresses are KyPost addresses on that mailbox, and the
member can choose one as their default `From`. The holder assigns them, and members do not
create their own in v1. They count against the existing per-seat address limit. Plus
addressing works as it does today.

**Send-as.** Native sending admits a custom-domain `From` only as an `active` address owned by
the sending mailbox, on a domain whose sending is enabled (section 3), through the same
`nativeFrom` admission as every other native address. Relay send-as of outside addresses
(`resolveMailFrom` in `server_mail_send.go`) needs a new refusal in multi-tenant mode: a send-as
address whose domain is a platform domain, a bound custom domain or a subdomain of one is
refused at create, at confirm and at every send. When a domain is bound, existing send-as
records on it in other orgs are disabled. **Revised 4 Dec:** otherwise the direct signer
could sign another org's mail with the domain owner's key and pass DMARC. Select a key only
after `nativeFrom` has admitted the exact current org/binding/address, then recheck at dispatch;
no unscoped domain-to-key lookup or alternate send-as path may bypass that boundary.

**Sign-in email.** A sign-in email may not be on a bound custom domain, as it may not be on a
suite domain. A Krotri-hosted address is controlled by whoever administers that domain's
addresses, so a holder could take a member's address and reset their account through it, and
a lost password would need the mailbox it protects. KyIdentity enforces this at every write of
a sign-in email, through the same domain policy the hosted recovery design
(`2026-11-30-hosted-onboarding-recovery-design.md`, section 2) uses to refuse hosted recovery
contacts, "including active custom hosted mail domains". I2 adds the bound domains to that
policy, and the check fails closed when it is unavailable.

When a domain is bound, or a binding is removed or transferred, sign-in emails and recovery
contacts on that domain or its subdomains, in any org, stop being used for email-based reset
or recovery. The members keep signing in with their existing credentials. They and their
holder are told to verify an outside address. Otherwise whoever controls the domain's mail
after the change could reset those accounts.

## 6. Abuse

Personal plans get custom domains, so a new account can bring its own domain. The plan send
limits are the main control: 20 messages per hour and 100 recipients per day per member.

**In v1:**

| Control | Rule |
|---|---|
| Lookalike domains | Blocked at add, with a staff override (section 1): platform and third-party brand lookalikes alike (`krotri-mail.com`, `krotrimai1.com`, `paypal-billing.example`), by the reserved-names matcher on each label. |
| Mixed-script IDN | Labels that fail the UTS #39 "moderately restrictive" profile are blocked the same way, with the same override. |
| New domains (**Revised 26 Dec**) | No wait, no staff release and no RDAP lookup: a domain sends once its DNS checks pass and the org has paid. In the 7 days after it could first send, the whole registrable domain reaches at most **200 outside recipients per day**, counted atomically on the server across all members and replicas, on top of the per-member limits. Removing and re-adding the domain, or moving it to another org, does not reset the count. The cap and the domain breaker must both be live before any customer domain sends. |
| Trials | An org in its card-free trial can add and prove a domain and receive on it. Sending waits for the first settled payment. |
| Plan send limits | Unchanged and per member; no warm-up bypass. |
| Domain breaker | Section 3. A trip pauses the domain and opens a review. |
| DMARC | A valid record at `p=quarantine` or `p=reject` is required before sending; `p=none` is refused. |
| Counts and rates | A plan cap on bound domains (question 1); 10 pending domains and 5 adds per day per org. |
| Staff review triggers | A lookalike override request, a transfer, a breaker trip, an org reaching its domain cap within 24 h of signup, and abuse reports to the platform's abuse mailbox that name a custom domain. Each opens a case in the existing staff queue. |

Staff actions (hold, release, suspend sending, end a binding) need platform admin with
step-up, are audited with the actor, org, domain and case reference, and never delete stored
mail.

**Later (Revised 4 Dec):** domain blocklist lookups (Spamhaus DBL needs a commercial licence),
outbound content scoring, per-domain warm-up curves beyond the first-week cap, RDAP lookups and expiry warnings, BIMI, MTA-STS
and TLS-RPT for customer domains, WKD for custom domains, catch-all, and Domain Connect.
Provider-specific tenant isolation is removed, not a replacement for org/binding isolation.

## 7. Lifecycle

Nothing here deletes stored mail. Address rows are never deleted (KyPost's ledger rule), only
disabled.

| Event | Sending | Receiving | Addresses | Mail |
|---|---|---|---|---|
| **Holder removes the domain** (step-up, typed confirmation) | Stops at once; queued mail fails back to the sender | Refused (`550`) | Disabled. If the same org proves the domain again within 90 days and no other org bound it in between, the new binding records `predecessor_binding_id` and the rows are re-keyed to it | Kept |
| **Proof lapses** (expiry, record deleted) | Paused; queued mail waits up to 5 days | Continues for 7 days, then refused; `removed` after 30 days | Kept active; usable again after the next good proof | Kept |
| **Domain breaker or staff hold** | Paused | Continues | Unchanged | Kept |
| **Plan downgrade below the domain cap** | Paused on the domains over the cap; the holder chooses which to keep | Continues for 30 days, then the domains over the cap become `removed` (notice at the start and 7 days before) | Unchanged until removal | Kept |
| **No paid plan left** (cancelled, unpaid) | Stops | Follows the org's suspension and deletion rules; the bindings end with the org or become `removed` 30 days after the plan ends | Unchanged until removal | Kept |
| **Org suspended** | Follows the existing org suspension | Follows the existing org suspension | Unchanged | Kept |
| **Org deletion scheduled** (export window) | Stops | Follows the existing rule for the org's suite addresses | Unchanged until erasure | Exportable |
| **Org erased** | — | — | Erased with the org | Erased with the org |

**Revised 4 Dec (key lifecycle).** On every transition to `removed`, including erasure,
fence/drain signing work, destroy that binding's live private keys and delete all its
published target TXT records. Persist publisher revocations before deletion attempts; retry
failed deletions with staff alerts and never admit a delayed write to the revoked label.
Keep only label/slot-generation tombstones and minimum non-secret audit/revocation evidence. Receiving grace
on a merely `lapsed` binding stays **7 days** (no early end by RDAP, revised 26 Dec);
its keys stay sealed but may not sign. A replacement binding, same org included, generates
fresh keys and a new delegation label after proof, even if address rows may be relinked
under the 90-day rule above. New CNAMEs must match that new binding before sending. Another
org binds only with its own proof and never receives old keys, targets, addresses or mail.

Deletion of live keys does not erase already sealed recovery capsules: retain them under
the existing recovery retention policy, restrict custodian access, and ensure restore checks
live erasure/revocation evidence before use (section 3). No claim of immediate erasure from
all backups is made. The holder gets notices at lapse, end of grace and before removal;
every state change is in the org's audit log.

## 8. Cross-cell and region

- An org's domains live in its `home_region` cell, and only that cell's KyPost reconciles,
  receives and sends for them. The feed shows each cell only the domains of the orgs it serves
  (C5), and every way into KyPost refuses an org from another cell, custom domains included.
- **Revised 4 Dec:** each cell owns its protected wrapping key, binding-scoped signing
  registry, approved direct egress identity/IPs and feedback processing. No mail-specific
  AWS account, region, identity, configuration set or topic is required. Shared deployments
  still separate keys and object-storage prefixes by cell; another cell cannot open/use
  a key just because the domain name matches.
- The MX target is the cell's own name, `mx.<cell>.krotrimail.com`.
- **Moving an org between cells (Revised 4 Dec)** remains the later audited move flow
  (H2, C4), not an operation this revision authorizes. That design must qualify new
  cell-bound keys, overlapping public selectors and SPF/MX edits without cross-org key
  copying or concurrent old-cell sending. Until it exists, orgs with custom domains do not
  move; no implicit key transfer/resealing is implemented by reconcile.
- **Cross-cell sign-in** (after launch) changes nothing here: a domain still follows its org's
  cell.

## Routing from the directory (owner, 18 Dec)

Mail routing comes from KyIdentity's own org → cell directory, not from DNS.

- **Proof.** TXT `_kcdx.<domain>` = `kcdx-v1=<token>`. The token is the binding's existing
  32 random bytes. It names no org, cell or region, and no hash of one, so it stays valid when
  an org moves cells. During the transition a check also reads the first label,
  `_krotri-domain.<domain>` = `krotri-domain-verify=<token>`, with the same token. Any TXT
  answer at either label counts, then a temporary error, then a DNSSEC-bogus answer. A
  legacy name over 253 octets is never asked and counts as absent. The holder's page shows
  only `_kcdx`. A later change drops the old label.
- **The table.** `GET /api/suite/v1/domain-cells` (`docs/SUITE-DIRECTORY.md`) is a query
  over `org_domains` and `orgs`, not a copy. It lists `verified` bindings of `active` customer
  orgs with KyPost enabled, each with the org's `home_region`, for cells registered for KyPost.
  Pending, lapsed, releasing and removed bindings, and erased or suspended orgs, never appear.
  An org move changes `orgs.home_region` only, and the next read follows it; the customer does
  nothing. (`home_region` stays immutable until the audited move flow exists.)
- **Consumers.** The shared MX (KyPost `remote.json` domain table, shared-MX design "Routing
  past one cell") reads the all-cells view; out1's per-cell sending-domain list (ky-cells
  `gateway/render.py --domains`) reads `?cell=`. Neither keeps a hand-written list.
- **Lapsed domains.** They leave the table at once, so past one cell the shared MX refuses
  them without the 7-day receiving grace. The grace still applies in-cell through the
  binding feed. The MX follow-up decides whether it needs the grace too.

## 9. Build plan

**Revised 4 Dec:** I1/I2's binding/feed are landed, but the version-2 status, hosted signer
and qualification below are still build obligations. This table is the revised scope, not
a claim of implementation or a requirement to reopen frozen green PRs. Independent
follow-ups start from current defaults; keep stacks to at most two layers.

Every piece stays off in hosted builds until the last one is qualified. A platform setting
`custom_domains_enabled` (staff, step-up, default off) gates the portal page, the add route
and the reconcile loop. Single-tenant goldens must stay byte-identical. Each PR carries
SQLite and PostgreSQL tests, mutation proofs for its safety properties and a Trust boundary
section.

| # | Repo | PR | Size | Depends on |
|---|---|---|---|---|
| I1 | KyIdentity | `org_domains` and `domain_claims` migration (new version), domain normaliser with pinned PSL, platform list, lookalike block with staff override (reserved-names matcher, audited), challenge, proof, 24 h scheduler, states, reclaim, refusal of sign-in emails on bound domains, email reset stopped on a binding change, plan cap and trial gate derived from `orgs.plan` (as #367 does), portal and staff APIs, audit, rate limits | L (~1,500 lines with tests) | — |
| I2 | KyIdentity | Landed feed/namespace contract plus a new follow-up for version-2 public selector/status records and stepped-up holder rotation requests; preserve cell/report authorization and refuse old-shape readiness | M | I1 |
| P1 | KyPost | Feed consumer and per-cell domain registry keyed by binding ID; receiving profile, `RCPT TO` rules (including the feed-lag `451`), recipient resolution, implicit `postmaster@` and `abuse@`, with the C5 refusal tested for every credential type | M (~900) | I2 |
| P2 | KyPost | Binding-scoped sealed key registry using existing DKIM primitives; immutable delegation labels and fenced public-DNS publisher; scheduled three-slot rotation/revocation, capsule/drill and held recovery; version-2 public status and holder-operation consumer, no SESv2/IAM | L | I2 follow-up |
| P3 | KyPost | Addresses through `native_address`, live TXT/DKIM, default `From`, unchanged DMARC/payment gates, first-week cap for new domains, dispatch-bound key selection and send-as refusal; durable internal attribution, feedback independent of SES, domain breaker and staff lift | L | P1, P2 |
| I3 | KyIdentity | Portal page: add, records, live per-record status (DMARC *Policy too weak*), remove; staff domain review queue and lookalike override grant and revoke | M (~900 with web tests and screenshots) | I1, I2 |
| C1 | Cell config | Cell MX names, protected wrapping-key mounts/capsule custody, least-privilege Cloudflare publisher credentials and `dkim.krotrimail.com` target lifecycle/TTL monitoring, approved port-25 egress and stable PTR/forward DNS/EHLO/IPs, capacity/feedback alarms and validating resolver; direct-delivery/abuse qualification before enablement | M | — |
| B1 | Billing | Plan table shows domain counts; no new plan field (KyIdentity derives the cap from `orgs.plan`) | S | I1 |
| S1 | Site | FAQ change, below | S | Everything above, on release |

**Order.** I1, then I2. P1 and P2 in parallel, then P3. I3 can start against I2's API.
C1 runs alongside. **Revised 4 Dec:** before enablement, qualify proof, exact CNAME delegation
and target TXT publication, DKIM/DMARC validation, direct send/receive, scheduled rotation,
held recovery, lapse, removal, breaker
and cross-org transfer in a staging cell with a real controlled domain. Keep the switch off
until all gates pass, before Business plans open for sale; no live action is authorized by
this spec revision.

**Required proof for the revised boundary (not yet run/built).** Each code PR must run the
full required SQLite/PostgreSQL and single-tenant golden suites, plus a mutation/revert that
makes each relevant safety test fail without its guard:

| Safety property | Required failing case and positive evidence |
|---|---|
| Key authority | A/B orgs with the same domain before/after reclaim; cross-cell credentials; swapped sealed rows; same-org remove/re-add with predecessor addresses. Foreign/old keys must never sign; only the current full tuple succeeds. |
| Atomic custody | Concurrent replica creation/confirm/removal, lost writes and restart. One durable initial/next key wins; corrupt/missing wrapping key refuses without replacement. No private bytes in status/export/logs. |
| DNS/readiness | Each of three CNAMEs: absent, direct TXT, wrong/cross-binding/previous-binding target, extra hop; target wrong key, duplicate TXT, `t=y`, revoked/empty `p=`, DNSSEC-bogus, timeout, stale evidence, positive/negative-cache wait. Unready first/emergency keys never reach transport. |
| Delegation lifecycle | Same domain across A/B orgs and same-org rebind gets distinct unguessable labels. Revoke/remove, leave stale CNAMEs, then deliver delayed publisher writes and restore an old capsule: targets stay absent, never expose a new binding's key, and old keys never sign. Publisher accepts no foreign zone/name or private key. |
| Rotation | Fake clock covers automatic schedule, publication/confirm/cache wait including recycled-slot old positive TTL, last old signature and 7-day overlap, private-key destruction/target deletion and safe reuse. Customer CNAMEs remain byte-identical through two complete cycles. Concurrent/uncertain old dispatch cannot shorten retention or cause duplicate sends. Verify real signatures with both public selectors during overlap; publisher failure cannot switch early. |
| Recovery | Drill actual ciphertext through a mid-rotation capsule; wrong/missing key and tuple substitution fail. Restore stays held on later erasure/reclaim/revocation or unknown history and can recover only through verified fresh authority. |
| Report compatibility | Old three-token/unknown-version reports, foreign binding/cell, stale revision, replayed sequence/future time and oversized/malformed public records cannot yield readiness or change ownership. |
| Policy/feedback | Unsetting SES variables must not bypass suppressions or any pause for interactive/background/queued sends. Forged/cross-org DSN/ARF cannot pause another binding. DMARC `p=none`, trials/unsettled payment, staff hold and send-as bypass all remain refused. The first-week cap holds for concurrent sends from several members and replicas, and after the domain is removed and re-added or moved. |
| Preserved product gates | Existing TXT/reclaim/lookalike/cap regressions, Personal 1 / Couple 1 / Family 2 / Business 5, and the 7-day receive-grace tests stay unchanged and pass. |

These are implementation acceptance criteria, **unproven by a documentation PR**. Existing
self-hosted DKIM/backup tests demonstrate reusable primitives only, not hosted isolation or
real-world deliverability.

**Site FAQ, when it ships.** Replace "Not at launch" with:

> **Can I use my own domain?** Yes, on every paid plan. Keep your domain and DNS where they
> are. Add the domain in Krotri Account, copy the records we show into your DNS provider, and
> we check them for you. Once they pass, you can receive and send as `you@yourdomain.com`.
> Krotri doesn't sell domains or host DNS.

## Trust boundary

Agent-written design boundary, not a human review statement: trust Identity's authenticated
current org/cell/binding authority, KyPost's protected cell custody and dispatch fences,
validating DNS evidence, and the owner-controlled `krotrimail.com` zone at Cloudflare.
Delegation makes that zone, its publisher credentials and the owner's account part of each
customer's DKIM trust. Krotri already holds the signing keys: delegation adds the ability to
publish keys, not new signing power for Krotri. Compromise of the DNS control plane alone
can nevertheless substitute an attacker's public key; an attacker with its matching private
key could then impersonate a delegated domain. Exact-key checks stop Krotri signing against
a substituted key, not an outside attacker using it.

Never permit a domain/From header, stale CNAME, arbitrary status report or restored snapshot
to select another binding's key or republish a revoked target. Labels are binding-scoped,
never reassigned; removal destroys signing authority and deletes targets even if customer
CNAMEs remain. Only current public key material may reach the DNS publisher; no private key,
wrapping key or DNS credential reaches the portal. The required **Key authority**,
**DNS/readiness**, **Delegation lifecycle**, **Rotation**, **Recovery** and **Report compatibility**
mutations above must fail if these boundaries break. They are future implementation gates,
not proofs supplied by this spec revision.

## Residual risks

- Cloudflare, the zone/registrar and the owner's account are a shared DKIM trust and
  availability dependency. Limit publisher privileges, protect account recovery/MFA, audit
  changes and monitor exact target keys/deletions; least privilege does not remove zone-owner
  power. Customer DNS compromise also remains out of scope for Krotri's custody protections.
- Revocation cannot evict public DNS caches or retract signatures already made. A former
  binding's targets resolve to no key after deletion and cache expiry, but a stolen old
  private key may remain useful against cached public keys until then. Deletion outages
  alert staff and leave sending held; no instantaneous global revocation is claimed.
- Routine rotation needs no customer edits; rebind or delegation-control-plane compromise
  intentionally needs fresh CNAMEs. No automatic recovery may reuse an old binding label.
- The sender host and recovery custodians remain trusted with private signing material.
  Publication/rotation/recovery code, DNS outage drills and real delivery are not implemented
  or qualified here. The hosted feature stays off until every build and acceptance gate passes.

## 10. Open questions for the owner

1. **How many domains per plan?** *Recommended:* Personal 1, Couple 1, Family 2, Business 5,
   and staff can raise Business on request.
2. **Who manages domains?** *Recommended:* the account holder only, with step-up, for v1.
   Business org admins later, when the org admin role exists.
3. **What DMARC policy before sending?** *Recommended:* require a valid record, accept
   `p=none` with a warning and suggest `p=quarantine`. **Owner changed this:** `p=quarantine`
   or `p=reject` is required; see Owner answers.
4. **Can a custom address be a member's primary mailbox address?** *Recommended:* not in v1.
   The `@krotrimail.com` address stays the anchor; a custom address can be the default `From`.
5. **DKIM (Revised 4 Dec):** the original Easy DKIM recommendation/approval is superseded
   by the owner's direct-to-MX decision. **Owner-approved direction, 4 Dec:** Krotri-held
   binding-scoped keys with three once-installed CNAMEs and scheduled rotation under
   `dkim.krotrimail.com` (sections 2–3). The full custody/rotation/recovery spec awaits final
   owner review. This is not SES BYODKIM.
6. **How long does receiving continue after a lapse?** *Recommended:* 7 days, then `550`, and
   at once if RDAP shows the domain was registered again. During the grace, a new registrant
   who leaves the MX pointing here would have their mail land in the old org, so keep it short.
   Sending stops on the first definitive miss. **Revised 26 Dec:** no RDAP lookup; see Owner
   answers.
7. **When can a domain move to another org?** *Recommended:* through the reclaim flow: when the
   new org proves it and the old TXT value is gone, the old binding stops at once and ends after
   72 h. If both values are present, staff decide.
8. **What about newly registered domains?** *Recommended:* under 30 days old (RDAP), receiving
   works but sending waits for staff review. With no creation date from the registry, sending
   waits 7 days after binding or for staff. **Owner changed this on 26 Dec:** no wait, a
   first-week cap instead; see Owner answers.
9. **Domains that look like other brands?** *Recommended:* refuse platform lookalikes outright,
   and hold third-party brand matches for staff review. **Owner changed this:** all lookalikes
   are blocked, with a staff override; see Owner answers.
10. **Catch-all addresses?** *Recommended:* not in v1.
11. **Subdomains?** *Recommended:* each needs its own proof. No other org may bind a subdomain
    of a bound domain. A proved parent outranks another org's subdomain binding, through a
    staff case.
12. **When does Domain Connect come?** *Recommended:* after Business opens, for Cloudflare and
    GoDaddy first.
13. **Cell isolation (Revised 4 Dec):** the original mail-specific AWS-account recommendation
    is obsolete after final SES denial. Proposed replacement: per-cell wrapping-key custody,
    binding-scoped registry, direct egress/feedback and C5 enforcement (section 8). This
    removes no unrelated object-storage/AWS configuration and does not authorize a new account.
14. **Custom domains during the card-free trial?** *Recommended:* add, prove and receive during
    the trial; sending waits for the first settled payment.
15. **May members sign in with an address on their own custom domain?** *Recommended:* no, as
    on suite domains. The domain's administrator controls that mailbox, so it could reset the
    member's account. Members sign in with an outside address and send from the custom one.

## Owner answers (2 Dec 2026)

The owner answered all 15 questions in section 10. Thirteen are approved exactly as
recommended; Q3 and Q9 were changed by the owner (2 Dec, about 21:05 UTC). Q6 and Q8 were
revised on 26 Dec:

1. **Domains per plan:** Personal 1, Couple 1, Family 2, Business 5; staff can raise Business
   on request.
2. **Who manages domains:** the account holder only, with step-up, in v1. Business org admins
   later, when the org admin role exists.
3. **DMARC before sending (changed by the owner):** sending requires a valid DMARC record at
   `p=quarantine` or `p=reject`. `p=none` is rejected; there is no warning-only path.
4. **Custom address as primary mailbox address:** not in v1. The `@krotrimail.com` address
   stays the anchor; a custom address can be the default `From`.
5. **DKIM:** SES Easy DKIM was approved on 2 Dec. **Revised 4 Dec:** superseded by the owner's
   decision to use Krotri's direct-to-MX sender, then **CNAME delegation rather than customer
   TXT keys**, with no routine customer DNS edits. Sections 2–3 record that approved direction;
   their full custody/rotation/recovery details await final owner review.
6. **Receiving after a lapse:** 7 days, then `550`. Sending stops on the first definitive miss.
   **Revised 26 Dec:** the early end when RDAP shows a new registration is dropped. The owner
   accepts that for up to 7 days mail for a domain that expired and was registered again can
   still reach the old org, if the new holder leaves the MX pointing here.
7. **Transfer to another org:** through the reclaim flow. When the old TXT value is gone, the old
   binding stops at once and ends after 72 h. If both values are present, staff decide.
8. **Newly registered domains (changed by the owner, 26 Dec):** no wait, no staff review and no
   RDAP lookup. A domain sends once its DNS checks pass and the org has paid, and the whole
   domain reaches at most 200 outside recipients per day in its first 7 days (section 6). The
   paid-plan condition, per-member limits, lookalike blocking, strict DMARC and the domain
   breaker stay; staff step in only when something looks wrong. The owner accepts that a paying
   spammer could send up to the cap before the breaker trips. This replaces the 2 Dec answer: a
   hold for domains under 30 days old, or 7 days where the registry gives no date.
9. **Lookalike domains (changed by the owner):** treated like lookalike addresses under the
   reserved-names and impersonation rules: **blocked, with a staff override**. This covers
   platform and third-party brand lookalikes alike; there is no hold-for-staff path.
10. **Catch-all addresses:** not in v1.
11. **Subdomains:** each needs its own proof. No other org may bind a subdomain of a bound
    domain. A proved parent outranks another org's subdomain binding, through a staff case.
12. **Domain Connect:** after Business opens, Cloudflare and GoDaddy first.
13. **AWS accounts:** one per custom-domain cell was approved on 2 Dec. **Revised 4 Dec:**
    this mail-specific requirement is superseded by final SES denial, with cell-owned direct
    sending/key custody proposed in section 8. No AWS access workaround is approved.
14. **Card-free trial:** add, prove and receive during the trial. Sending waits for the first
    settled payment.
15. **Sign-in on a custom domain:** no, as on suite domains. Members sign in with an outside
    address and send from the custom one.
