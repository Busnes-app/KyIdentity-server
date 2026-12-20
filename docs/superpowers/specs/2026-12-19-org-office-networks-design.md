# Per-org office networks

Date: 2026-12-19. Author: design sub-agent for coordinator **arrowgrass**.
Revision: **4**. It answers the Daybreak council's round 1 review (Appendix A), round 2
review (Appendix B) and round 3 review (Appendix C). Appendix D records the org-path work
equalization.
Status: **accepted — build next.** The owner decided Q1–Q11 on 19 Dec 2026, as relayed by
coordinator arrowgrass (§10). No product behaviour ships in this PR.
Base: KyIdentity `origin/master` at `eeb87fe9`.

## 0. Decision and scope

**Owner decision, 19 Dec 2026.** Before launch, hosted Krotri gets per-org office networks:

- Org admins declare their office IP ranges. Signing in from a range verifies it.
- Each org gets its own exempt sign-in budget.
- The login proof-of-work endpoint follows the exemption.
- Per-account limits, MFA and passkey checks stay unchanged.

This spec covers multi-tenant (`tenancy_mode=multi`) installs only. Single-tenant installs keep
today's install-wide list (`RATE_LIMIT_EXEMPT_CIDRS` plus `/api/admin/rate-limit-networks`)
unchanged.

### 0.1 What happens today

One hosted address with the default config and no listed network. The figures are checked
against `server.go`, `login_limits.go` and `middleware.go`, and assume each person signs in
once with no retries.

| Route (bucket) | Per-address limit | Requests per person | Time for 200 at once |
|---|---|---|---|
| `GET /oauth/authorize` (`authorize:ip`) | 300 burst, then 5/s | about 3 (one per app) | (600 − 300) / 5 = **60 s** |
| `GET /api/auth/pow` (`pow`) | 60 burst, then 1/s; a plain `RateLimit` (`server.go:266`) | about 2–3 (typing pauses refetch) | (500 − 60) / 1 ≈ **7 min** |
| `POST …/opaque/login/start` (`login`, plus `login_account` 10 then 0.2/s per account and address) | 100 burst, then 0.25/s | 1 | (200 − 100) / 0.25 = **400 s** |
| `POST …/opaque/login/finish` (`login_finish`) | 300 burst, then 5/s | 1 | 0 s |
| TOTP verify (`mfa`) | 10 burst, then 0.2/s | 1 | (200 − 10) / 0.2 = **950 s ≈ 16 min** |
| Push: finish (`mfa`) and poll (`push_poll`, 120 burst then 2/s) | as stated | 1 finish, about 7 polls | finish 950 s; polls (1,400 − 120) / 2 = 640 s |
| Push respond (`push_respond`) from phones on the same Wi-Fi | 15 burst, then 0.5/s | 1 | (200 − 15) / 0.5 = **370 s** |
| Hosted passkey (`hosted_passkey`; **begin and finish share one bucket**) | 15 burst, then 0.3/s | 2 | (400 − 15) / 0.3 ≈ **1,283 s ≈ 21 min** |
| Multi-tenant IPv6 pre-auth (`preauth_ipv6`, per /48) | 60 burst, then 2/s | about 4 | (800 − 60) / 2 = 370 s |

Revision 1 gave about 10 minutes for passkey because it counted one request per person.
Begin and finish both spend `hosted_passkey` (`server.go`, `passkeyRoute`), so the correct
figure is about 21 minutes.

Office networks today are `permAdmin` plus `platformRoute`. `officeBudget` is **one** bucket
per limit, and every listed network on the install shares it.

### 0.2 Sources read

- KyIdentity `AGENTS.md`: the rules for office networks, password sign-in limits, shared
  state, login lockout, proof of work and IP privacy.
- Code:
  - `internal/api/exempt_networks.go`, `login_limits.go`, `pow.go`;
  - `middleware.go` (`preAuthIPv6Budget`, `overflowKey`, `rateLimitIP`);
  - `hosted_passkey.go`, `webauthn_handlers.go:54` (`issueChallenge`, insert only,
    `challengeTTL` 3 min), `oauth_handlers.go:150`, `auth_handlers.go:100-150`;
  - `internal/store/shared_state.go` (`AllowRate`), `signin_reads.go`, `store.go:1476`.
- `docs/PROOF-OF-WORK.md`.
- The tenancy spec (D5: a username is a globally unique email; platform routes; ingress
  trust; two-step on every plan).
- The Org Admin spec (OA1–OA5, P2, `/api/user/org-admin/`). That spec is **design only**: no
  `org_member_roles` code exists on master yet (Q2).
- `ky-primitives/netallow` and `iphash`.
- ky-server-base `internal/api/AGENTS.md`, `docs/INTERFACES.md` and
  `docs/ASSURANCE-CASE.md`.

## 1. Data model

### 1.1 Tables (next numbered SQLite and Postgres migration)

```sql
CREATE TABLE org_office_networks (
  id             TEXT PRIMARY KEY,            -- random 128-bit
  org_id         TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  prefix         TEXT NOT NULL,               -- canonical masked CIDR from netallow
  family         SMALLINT NOT NULL CHECK (family IN (4, 6)),
  bits           SMALLINT NOT NULL,
  label          TEXT NOT NULL DEFAULT '',    -- ≤ 48 chars, display only, never audited
  state          TEXT NOT NULL CHECK (state IN ('pending','verified','lapsed','suspended')),
  origin         TEXT NOT NULL CHECK (origin IN ('org_admin','staff_interim')),
  created_by     TEXT NOT NULL,               -- user id
  attested_by    TEXT,                        -- Org Admin (or holder, §2.5) who signed the sole-use attestation
  attested_at    TIMESTAMP,
  created_at     TIMESTAMP NOT NULL,
  verify_by      TIMESTAMP,                   -- pending deadline, created_at + 14 days
  verified_at    TIMESTAMP,
  last_seen_on   DATE,                        -- day granularity, no user, §2.6
  suspended_by   TEXT, suspended_reason TEXT,
  revision       BIGINT NOT NULL,
  UNIQUE (org_id, prefix),
  CHECK ((family = 4 AND bits BETWEEN 24 AND 32) OR (family = 6 AND bits BETWEEN 48 AND 64))
);

-- Evidence for a pending range only (§2.2). Rows are deleted when the range is verified,
-- expires or is removed, so they live at most 14 days.
CREATE TABLE org_office_network_evidence (
  network_id TEXT NOT NULL REFERENCES org_office_networks(id) ON DELETE CASCADE,
  user_id    TEXT NOT NULL,
  day        DATE NOT NULL,
  PRIMARY KEY (network_id, user_id, day)
);

-- Interim staff requests (§2.5, only if Q2 is approved).
CREATE TABLE org_office_network_requests (
  network_id     TEXT PRIMARY KEY REFERENCES org_office_networks(id) ON DELETE CASCADE,
  support_ref    TEXT NOT NULL,     -- opaque support-system id, no free text
  requested_by   TEXT NOT NULL,     -- customer user id (account holder)
  staff_actor    TEXT NOT NULL,     -- staff administrator who entered it
  staff_approver TEXT,              -- a different staff administrator
  holder_confirmed_at TIMESTAMP
);

-- Deny-list reference data refreshed at runtime (§1.3). Not visitor data.
CREATE TABLE office_denylist (
  source TEXT NOT NULL, prefix TEXT NOT NULL, PRIMARY KEY (source, prefix)
);
CREATE TABLE office_denylist_sources (
  source TEXT PRIMARY KEY, fetched_at TIMESTAMP NOT NULL, digest TEXT NOT NULL
);

-- Org-path work equalization (§3.3, §4.6). Same column shapes, keys and indexes as the
-- tables they mirror, with no foreign key and no reader. Swept on the same schedule.
CREATE TABLE login_decoys (               -- mirrors login_failures
  decoy_id TEXT NOT NULL,                 -- HMAC(process key, lowercased name)
  source TEXT NOT NULL DEFAULT '',        -- iphash.HashBucket token, or '*'
  failures BIGINT NOT NULL DEFAULT 0,
  last_failure_at TIMESTAMP NOT NULL,
  PRIMARY KEY (decoy_id, source)
);
CREATE TABLE webauthn_challenge_decoys (  -- mirrors webauthn_challenges
  id TEXT PRIMARY KEY, decoy_id TEXT NOT NULL, challenge TEXT NOT NULL UNIQUE,
  purpose TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL
);

ALTER TABLE orgs ADD COLUMN office_budget INTEGER;            -- per minute, Org Admin set
ALTER TABLE orgs ADD COLUMN office_budget_ceiling INTEGER;    -- platform override, ≤ 500
-- system_settings key 'office_networks_revision' (§6.2)
```

- The three org tables are registered as **org-owned** for backup, restore, export and
  erasure. A restore sets `verified` back to `pending` and clears its evidence. The two deny
  tables are platform reference data. A restore keeps them, and the next refresh replaces
  them.
- Deleting a range never deletes its **audit history**. `audit_events` rows that carry the
  `networkId` follow the existing audit retention (`DeleteAuditEventsOlderThan`) and
  org-erasure rules, not the range's lifetime (Q9).

### 1.2 Size and count limits

| Rule | Value |
|---|---|
| IPv4 | /24 to /32 |
| IPv6 | /48 to /64. Limits already key IPv6 by /64. |
| Ranges per org | 8 in total, of which at most 4 pending. The platform may raise the total to 32. |
| Pending life | 14 days, long enough to collect the §2.2 evidence. |
| Overlap | **None.** A range that overlaps another org's pending or verified range is refused (Q3, revised). |
| Label | ≤ 48 printable characters, display only. |

Parsing goes through `netallow.Parse`, and an org-range helper adds the /24 minimum. The
helper is shared with ky-server-base.

### 1.3 Deny list, fail closed

A declared range is refused when it **overlaps** any of these:

1. **Not public:** IANA special-purpose ranges, RFC 1918, `100.64.0.0/10` (CGNAT), ULA,
   NAT64, 6to4 and Teredo.
2. **Cloud and hosting:** AWS, Google Cloud, Azure service tags, Oracle, DigitalOcean,
   Linode/Akamai, Hetzner, OVH, Scaleway, and Cloudflare including WARP.
3. **Anonymising relays:** iCloud Private Relay egress and the Tor bulk exit list.
4. **Our own edge:** `TRUSTED_PROXY_CIDRS` and the cell's load-balancer ranges.

**Runtime refresh.** Sources 1 and 4 come from code and config. Sources 2 and 3 are fetched
by a daily job under the `office-denylist-refresh` lease, the same way the attestation roots
are fetched:

- HTTPS only, with no redirects and a size cap per source;
- each source is parsed and its digest recorded;
- a source is replaced atomically, together with its `fetched_at`.

No deny data is vendored (owner decision, 19 Dec 2026: "Drop bundled lists"). The table is
filled only by the runtime fetch and keeps each source's last good copy. Until every source
has been fetched once, the list is incomplete and the feature fails closed: staff cannot
declare, approve or unsuspend a range and the holder cannot confirm one
(`503 deny_list_unavailable` with `Retry-After`, each refusal audited). Start-up never waits
for the network: the first refresh starts in the background at once.

**Freshness rules.** The owner chose **keep-last-good** (Q7, as relayed by the coordinator).

| Action | Rule |
|---|---|
| Declaring a range | Every fetched source must be ≤ 24 h old. If not, a refresh runs first. If it fails: `503 deny_list_unavailable`. New declarations stay **blocked until a fresh fetch succeeds**. |
| **Verifying** a pending range (§2.2) | The same ≤ 24 h rule, refreshing first, then re-checked against the range. Stale or failed: verification is refused, and the range stays pending until a fresh fetch succeeds. |
| A verified range keeps **matching** | It keeps matching against the **last-known-good** list, whatever its age. A failed fetch never replaces good data and never switches ranges off. A `office_denylist_stale` platform alert fires once any source is **3 days** old, and repeats daily. |

*Not chosen:* revision 2's hard 7-day cutoff. The exposure window this choice accepts is
residual 11 (§7.3).

Every refresh re-checks the stored ranges. A range that now matches the list moves to
`suspended` (`denylisted`), and its org admins are notified.

### 1.4 How this squares with the hosted IP privacy rule

The rule bans persisting **visitor** addresses; only in-memory 24 h keyed hashes are allowed.

- **A declared range is org configuration.** An Org Admin enters it deliberately, attests to
  sole use, and can delete it. It is never derived from, or stored next to, one sign-in.
  When the admin asks for "the network I'm on", the suggestion is computed from their own
  request and shown only in the response. Nothing persists unless they save it.
- **Verification and liveness compare in memory.** No address, and no hash of one, is
  stored.
- **The evidence table** stores (range, user, day) while a range is pending: "this member
  signed in from inside this declared range on this day". It holds no address, but it is
  location-like personal data, so it is minimised:
  - it exists only while the range is pending, at most 14 days;
  - it is deleted when the range is verified, expires or is removed;
  - it is visible only as a count (`3 of 3 members, 2 of 2 days`), never as names;
  - it is erased with the org.
- **`last_seen_on`** is per range and per day, with no user.
- **The decoy tables** (`login_decoys`, `webauthn_challenge_decoys`) hold:
  - a name HMAC under the per-process key;
  - an `iphash` token, the same kind failure audits already store;
  - timestamps.

  They hold no address and no user id. Nothing reads them, and they expire with
  `LockoutDuration` and `challengeTTL`.
- **No new rate-limit key contains an address.** New shared buckets are
  `<limit>:org:<org_id>` or `<limit>:org_all`. The per-source guard (§4.2) is per-replica
  memory keyed by `iphash.HashBucket`, so it is never persisted.
- **Audit, alerts and logs** carry the network id and prefix length, never the prefix.
- **Households:** a home /32 is close to personal data, so Q1 recommends Business only.

**Pre-existing, tracked separately (Q8, issue #477).** On replicated installs, raw IPv4
addresses and IPv6 /64 prefixes already persist in two places:

- `rate_limits.bucket`. The key is built in `exempt_networks.go` (`allowPerIP`),
  `login_limits.go` (`loginAccountKey`, `loginRates`, `RateLimitWithWrite`) and
  `middleware.go` (`preauth_ipv6`), and written by `shared_state.go` (`AllowRate`,
  `SpendRates`).
- `login_failures.source`. It is built at `internal/api/auth_handlers.go:124`
  (`source := h.middleware.rateLimitIP(r)`) and passed to `LoginSubject` (`:125`) and
  `ReservePasswordAttempt` (`:148`). It is also built at `stepup_handlers.go:203` and passed
  to `ReserveFailedLogin` (`:207`). Both end in `internal/store/store.go:1476`.

This design adds no rows of either kind of its own. Its use of `login_account` (§4.4)
inherits the existing row shape.

## 2. Verification

### 2.1 What has to be proven

A single sign-in from an address proves only that someone egresses through it **now**. A
café, a coworking space, a VPN or a carrier NAT all pass that test. So verification needs
**an Org Admin's attestation and confirmation, plus an independent signal**. Even so,
verification never proves sole control. Section 3's silent, account-scoped match stays the
main defence.

**Wording rule (binding on the UI, mail, audit text, docs and operator tooling).** A
`verified` range means two things:

1. the org's members sign in from it;
2. an Org Admin attests it is used only by the org.

It does **not** mean "proven", "owned" or "controlled". Never write "proof of sole control",
"proof of ownership" or similar. Approved copy:

- "Verified: your organisation's members sign in from this network, and an Org Admin
  confirmed it is used only by your organisation."
- For operators: "Verified by member sign-ins and Org Admin attestation."

The §8 copy test enforces this.

### 2.2 The rule

A pending range becomes `verified` only when **all** of these hold before `verify_by`:

1. **Attestation.** An Org Admin ticks "This network is used only by our organisation. It
   is not guest Wi-Fi, a shared building or coworking network, a VPN or mobile data." The
   attestation is recorded with the declaration step-up (`attested_by`, `attested_at`).
2. **Admin confirmation from inside.** An Org Admin proves a fresh second factor (TOTP, push
   or WebAuthn) from an address inside the range. That can be:
   - a two-step interactive sign-in (`createSessionAndRespond`);
   - the **Verify from this network** step-up.

   Password-only, recovery, workstation, export and staff sessions never count.
3. **Independent evidence.** Two-step sign-ins by **N distinct active org members** from
   inside the range, on at least **2 distinct calendar days**, within the 14-day window.
   - `N = min(3, active members)`.
   - The confirming admin counts as one member.
   - A one-member org therefore needs that member on 2 days.

   Each qualifying sign-in adds an evidence row, at most one per range, user and day.
4. **Deny list fresh and clear** (§1.3), re-checked at the moment of verification.
5. **No overlap** with another org's range, also re-checked at that moment.

Verification runs as a single transaction that re-checks 1–5, sets `verified`, deletes the
evidence, writes audit, bumps the revision and notifies every Org Admin.

### 2.3 Why this resists café, coworking, VPN and CGNAT claims

| Claim | What stops it, or limits it |
|---|---|
| A café or hotel | Three distinct members on two separate days is unlikely, and the admin has attested sole use. |
| Coworking or a shared building | It can pass when the whole team works there. Rule C plus the silent model (§3) keep the benefit to the org's own accounts, with no oracle. **Residual (§7.3).** |
| A VPN exit or cloud egress | The deny list blocks the published ones. For the rest, members would need to share one exit /24 on two days. The no-overlap rule stops a second org from claiming the same exit, and the refused claim alerts the platform (`office_network_contested`). |
| Carrier CGNAT | 100.64/10 is refused. Public carrier pools are not listable without ASN data (Q7). Members on one carrier pool /24 on two days is possible but unusual. **Residual.** |
| A compromised Org Admin | Every step needs a fresh second factor, all admins are notified, and evidence needs other members. The benefit is limited to that org's own accounts. |

### 2.4 Lapse

When a session is created, a match against the user's org's verified range triggers at most
one `last_seen_on` write per range, per replica, per day. A daily pass under the
`office-networks-lapse` lease then applies these rules:

- a range not seen for 30 days becomes `lapsed`, and is no longer exempt;
- re-verifying a lapsed range repeats §2.2 items 2, 4 and 5. Fresh evidence is not needed
  unless it has been lapsed for more than 30 days;
- a range lapsed for 90 days is deleted;
- an expired pending range is deleted.

The 30 and 90 days count service time only: time the kill switch was off (or no server ran)
is a pause, since no sign-in could record `last_seen_on` then (PR #486 review; contract in
[OFFICE-NETWORKS.md, Service time](../../OFFICE-NETWORKS.md#service-time)).

Each of these writes a `system` audit row and notifies the org's admins. Audit history
outlives the deletion (§1.1).

### 2.5 Interim staff path (only if Q2 is approved)

This applies until Org Admin ships:

1. **Customer authorization.** The org's account holder (`orgs.account_holder_user_id`,
   active, with two-step) asks support. Staff record an opaque `support_ref`.
2. **Staff entry.** A staff administrator enters the range on a `staffOrgRoute` with
   step-up. It is created `pending`, `origin='staff_interim'`.
3. **First confirmation, a second staff administrator.** A different staff administrator,
   meeting the D14 eligibility rules, approves it (`staff_approver ≠ staff_actor`).
4. **Second confirmation, the holder in product.** The account holder sees the pending range
   in Settings, ticks the attestation, and confirms it with a second-factor step-up **from
   inside the range**. That records `holder_confirmed_at`, `attested_by`, and
   `verified_by = holder`.
5. **Evidence and deny list** as §2.2 items 3–5.

Audit rows hold no visitor address or prefix:

| Action | Details |
|---|---|
| `staff.office_network_requested` | `networkId`, `supportRef`, `requestedBy` (holder id), `staffActor` |
| `staff.office_network_approved` | `networkId`, `approver` |
| `org.office_network_holder_confirmed` | `networkId`, `holder` |
| `system.office_network_activated` | `networkId`, `origin`, `members`, `days` |

When Org Admin ships, interim ranges keep their state, and Org Admins manage them from then
on.

## 3. Matching a request to an org before authentication

### 3.1 Options

The problem is that login/start and PoW happen before identity is known.

| Option | Rule | Verdict |
|---|---|---|
| A. Account only | Use the named account's org | **Rejected.** Anyone anywhere spends a victim org's budget. |
| B. Range only | Use the org whose range contains `ClientIP` | **Rejected** for evaluating guesses. Insiders could spray every account on the platform at the org's budget. |
| C. Both | The range is X's **and** the account is X's | Right authority, but a visible version leaks membership (council P2). |
| **C-silent (recommended)** | The **visible** behaviour depends only on the range. The account check decides only whether a guess is **really evaluated** past today's per-address allowance. | Rule C's authority, **with no externally observable membership difference** |

### 3.2 Range-wide decisions (no account involved)

Because ranges never overlap (§1.2), every address inside a verified range has exactly one
**owner org**. These routes depend only on the address being inside a range. They never
look up an account, so nothing about any name can leak:

| Route | Range-wide treatment | Why that is safe |
|---|---|---|
| `GET /api/auth/pow`, purpose `login` | The owner's `pow:org` bucket, then per-address. Address pressure is masked (`powSource` returns `""`) for every name from the range, except while the drain brake is on (§3.3); account and spray pressure still apply. | Issuing a challenge is a cheap HMAC and evaluates nothing. Difficulty is identical for every name from the range. |
| `loginGate` peek | Skipped for addresses inside a range | The handler decides, after PoW. |
| `preauth_ipv6` /48 | The owner's bucket, then the /48 | No guess. Uniform. |
| login/finish, legacy/finish | The owner's `login_finish:org` bucket, then per-address | Each finish needs a start handle, and the guess was counted at start (OPAQUE). A fake handle fails exactly like a wrong password. |
| `GET /oauth/authorize` | The owner's `authorize:org` bucket (capped §4.2), then per-address | Authorize checks no secret. |

Other purposes of `/pow` (forgot, activation, recovery and the rest) are never matched.

### 3.3 login/start: silent account check after PoW

The order is `loginGate` → pre-auth → **`requirePoW`** → handler. In the handler, for an
address inside owner org X's range:

1. `login_account` (10, then 0.2/s per name and address) applies to **every** name, as today
   for non-office traffic. If empty: `429`.
2. **Every name spends the same buckets, in the same order.**
   - First the per-address `login` bucket. If admitted, run the real OPAQUE start, exactly as
     today.
   - If that bucket is empty, check this source's per-source guard (§4.2), then spend X's
     `login:org` and `login:org_all` in one all-or-nothing statement (§6). If the guard or
     either bucket refuses: `429`.
3. **Reading the account.** The handler's existing `LoginSubject` read (`signin_reads.go`)
   already returns `users.org_id`. It runs once for every admitted name, as it does today.
   There is **no separate lookup and no cache**; revision 2's LRU is removed (Appendix B,
   finding 6).
4. **Only on the org bucket does the account check matter:**
   - **The name belongs to X:** run the real OPAQUE start, with the lockout reservation and
     `*` count as today.
   - **The name is not X's (including unknown names):** answer with **the install's fake
     record** (`LoginStart`'s existing unknown-account path). That is a real-shaped KE2 that
     fails at finish as a wrong password. No usable lockout reservation is made and no guess
     is evaluated.
5. **Equal synchronous work on the org path.** Members and non-members do the same work
   before the response:
   - **The reservation statement.** A member's start runs `ReservePasswordAttempt`: the
     `reserve` and account-wide `*` upserts into `login_failures`. A non-member's start runs
     the **same CTE shape** against `login_decoys`:
     - the same two upserts, conditions and `RETURNING`;
     - keyed `decoy_id = HMAC(process key, lowercased name)`, with source set to the
       `iphash.HashBucket` token and to `*`.

     `login_failures` has a foreign key to `users`, so a sibling table with identical column
     shapes, key and index is used instead. A repeated name updates its row, just as a
     member's repeat updates theirs. Nothing reads `login_decoys`, so a decoy row can never
     lock, release or unlock anything. It is swept with expired lockout rows.
   - **The handle.** Both paths create the `opaque_logins` handle through the same
     `startWith` call.
   - **Finish.** A member's wrong-password finish records its failure. A decoy handle's
     finish runs the same failure-record upsert against `login_decoys`. Both record the
     shared spray outcome, as today. Release on success exists only for members, since a
     decoy handle never succeeds.
   - **Audit.** A refusal audit (`audit.Observe`, a synchronous write) must not run on one
     path only. On the org path, `auth.login` start-time audit rows for both members and
     non-members are written **after the response** is sent, never before it. The row
     content stays as today.
   - **No other branch-specific synchronous read or write** happens before the response.
     Implementation PRs list each statement on both paths, and the §8 timing test pins
     them.

**Why this is indistinguishable.**

- **Status, `Retry-After` and timing over time.** Every name spends the same buckets in
  the same order, so bucket state evolves the same way for members and non-members. Refill
  timing cannot leak membership either. A `429` happens exactly when `login_account` is
  empty, or when both the per-address bucket and X's org bucket are empty. Revision 2's first
  draft spent in different orders, and refill rates would then have leaked membership; this
  ordering closes that.
- **The answer.** Every admitted request gets a KE2 of the same shape. The fake record path
  already answers unknown, locked and inactive accounts with a uniform shape and cost
  (AGENTS.md).
- **PoW difficulty** is range-wide (§3.2).
- **Timing.** Every admitted name costs one `LoginSubject` read, the same query whatever
  the answer. No cache exists, so no hit-or-miss or eviction timing can reflect membership
  or recent activity. Both the fake path and the real path do the same OPAQUE server work
  over a record. They also do the same reservation-shaped write, handle insert and finish
  write (step 5), and the audit writes come after the response.

**What it achieves.**

- Real guesses against names outside X from inside X's range stay bounded by today's
  per-address allowance (100, then 900 an hour).
- X's own members get X's budget.
- The cost: members spend the per-address allowance first, so in a busy office it
  empties. A visitor from another org on X's office network then gets a wrong-password
  failure instead of a real sign-in, while X's org bucket has tokens. Their password is never
  evaluated and nothing locks. They should sign in over mobile data. This is the price of
  strict indistinguishability, which the owner accepted (Q11). After repeated failed
  sign-ins, the sign-in screen suggests trying another network. The copy is shown to every
  user, so it reveals nothing.

**Draining the org bucket.** An insider can send names that land on X's org bucket, and
random names take the fake path, so they can drain it. Strict indistinguishability rules
out any control that depends on the name. Three controls act on the source and on cost
instead:

1. **Per-source guard (§4.2).** One source, meaning one IPv4 address or one IPv6 /64, may
   take at most a set share of each org bucket per minute.
   - This works when the range spans several sources: an IPv6 office where each host has its
     own /64, or an IPv4 NAT pool.
   - For a single-address range (one /32 NAT, the common case), the insider and their
     colleagues share one source, so no address-based guard can tell them apart. The guard
     does not apply there.
2. **Drain brake.** While X's `login:org` bucket is below 50 % full (the local estimate),
   the range's PoW stops masking address pressure. Difficulty then rises on the normal
   address-pressure curve, uniformly for every name from the range. A drainer then has to
   solve harder puzzles for every request.
   - The 200-user rush uses the per-address allowance (100) first and then 100 of 300 org
     tokens, so the bucket stays at 67 % and the brake stays off.
3. **Alert and remedy.** `office_budget_exhausted` goes to the org's admins and the
   platform. An admin can lower B or remove the range, and the platform can suspend it.

**Aggregate drain (accepted residual, §7.3 item 9).** The guard caps **one** source. Many
sources together can still drain the bucket:

- several /64s in an IPv6 range;
- several addresses in an IPv4 NAT pool;
- the single source of a /32, where the guard is skipped.

The drain brake is the only aggregate control, because it acts on the bucket's fill
whatever the number of sources. It raises cost but caps nothing. No name-independent cap can
tell a coordinated insider group from a busy office, and a cap that could would throttle the
office it exists to help. So this is **accepted**:

- **Worst-case effect:** for the duration of the drain, the org loses its uplift and every
  name from the range gets today's per-address service below. That is never less than
  today, and nothing is disclosed. **The risk is to availability only.**
- **Operator levers:**
  - an Org Admin can lower B, or set it to 0, which ends both the uplift and the fake path at
    once;
  - an Org Admin can remove the range;
  - staff can suspend the range or lower its ceiling (§5.3);
  - staff can use the install-wide kill switch.

  `office_budget_exhausted` and `office_drain_brake` prompt them.

**Service level when drained.** Every name from the address gets exactly **today's hosted
per-address service**:

| Route | Per-address service |
|---|---|
| login/start | 100 burst, then 0.25/s, plus `login_account` |
| PoW | 60 burst, then 1/s |
| login/finish | 300 burst, then 5/s |
| authorize | 300 burst, then 5/s |
| IPv6 pre-auth | 60 burst, then 2/s per /48 |

The fake path stops, and further requests get `429`. Drain can therefore cost an office its
uplift, but never service below today's.

### 3.4 MFA, push and passkey: no exemption; Tier 1 per-account re-keying

These follow §4.3. None of them gets an org exemption that raises any rate. The owner
approved Tier 1 for launch (Q10). It re-keys their shared buckets per server-verified
account at today's rates, as set out in §4.6, and never keys on a body field.

### 3.5 Abuse summary

| Attacker | What they get |
|---|---|
| Inside X's range, against X's accounts | X's login budget B. Each account is still bounded by `login_account`, the per-source lockout, the account-wide `*` count (50, then password-only sessions are refused), spray pricing, and mandatory two-step. MFA is never accelerated (§3.4). |
| Inside X's range, against anyone else | Today's per-address allowance, then silent fake answers. No oracle. |
| Outside every range | Today's limits, unchanged. |
| An attacker's org claiming a public range | Blocked by the deny list, the evidence rule and no-overlap. If it passed anyway, the budget covers only its own accounts. |
| Draining X's budget | Limited by the per-source guard (multi-source ranges), the PoW drain brake and the exhaustion alert. Floor: today's per-address service (§3.3). |
| Membership probing from inside | Not observable, by the §3.3 construction. Tested (§8). |

## 4. Budgets and shared capacity

### 4.1 The rule

A matched request draws on `<limit>:org:<X>` **and** `<limit>:org_all`, after its
per-source guard allows it. The two shared buckets are spent **all-or-nothing** in one
statement (§6). Where a route's order is org-first (§3.2), a request the org path refuses
draws on its ordinary per-address bucket instead. login/start is per-address-first (§3.3). The exemption only **adds** capacity: no request
is ever worse off than today. Org keys are not per-address, so at the `rate_limits` cap they
are refused rather than overflowing. The request then falls back to its per-address bucket
(`TestOverflowNeverWidensAccountLimits`).

### 4.2 Sizes

- **Default B (sign-ins per minute):** `clamp(ceil(1.5 × max_seats), 25, 300)`.
- **Org Admin** may lower B to 0. They cannot raise it above the default.
- **Platform ceiling:** at most **500** per org (revised down from 1,000).

| Limit | Per-org bucket (burst = per-minute rate) | Install-wide `org_all` (per minute, burst equal) |
|---|---|---|
| `pow:org` | 4 × B | 16,000 |
| `login:org` | B | 4,000 |
| `login_finish:org` | B | 4,000 |
| `preauth_ipv6:org` | 3 × B | 12,000 |
| `authorize:org` | min(B, 187) | **1,500** |

**Fair share and no starvation:**

- Each org's per-org bucket is at most **1/8 of `org_all`**: 500 × 8 = 4,000, and for
  authorize, 187 × 8 ≈ 1,500. So 8 orgs at the ceiling can burst at once before `org_all`
  binds.
- Beyond that, requests fall back to per-address limits, which is today's behaviour, never
  worse.
- One org can never use another org's bucket, and its draw on `org_all` is capped by its
  own bucket.

**Per-source guard.** One source (an IPv4 address or an IPv6 /64, the `rateLimitIP`) may
spend at most a share `s` of each org bucket per minute.

- It applies to every org bucket, including the Tier 1 ones.
- `s = 1 / (R + 1)`, where R is the serving replica count. R comes from a new shared setting,
  `KYIDENTITY_REPLICA_COUNT`, which is part of the replica fingerprint and defaults to 1.
- It is a per-replica, in-memory token bucket keyed by `iphash.HashBucket`. It is never
  persisted, so it adds no address to the database.
- Because each replica enforces `s` on its own, one source can take at most `R × s =
  R / (R + 1)` of a bucket cluster-wide. With hosted R = 3 that is 75 %, so at least 25 %
  always remains for the org's other sources.
- It is **skipped when the range spans only one source** (an IPv4 /32 or a single IPv6 /64),
  where it could only throttle the whole office (§3.3).
- **200-user fit:**
  - For a /32 office the guard is skipped.
  - For an IPv6 /48 office, each host's /64 gets `s × B` = 75 per minute at B = 300, R = 3,
    far above one person's 1–6 requests.
  - For an IPv4 NAT pool of k ≥ 4 addresses, each address carries about 200/k users.
    Ignoring the per-address allowance, the guard fits while 200/k ≤ 75, so k ≥ 3.

**Sizing rationale for 1/8 and 500:**

- **`org_all`** is the share of the cell's sign-in capacity that office uplift may use.
  - Let C be the measured sustainable login/start rate per cell: p99 under 250 ms in
    `TestOrgOfficeAggregateCeiling` and the cell load test.
  - `login:org_all = 0.5 × C × 60`. The other half is kept for per-address traffic, which
    keeps today's limits.
  - The starting value, 4,000 per minute, assumes C ≥ 135/s. **It must be confirmed before
    the feature is enabled.** If C is lower, `org_all` and the ceiling scale down together.
- **1/8.** That is the number of orgs at the ceiling that can burst at once before
  `org_all` binds.
  - A ratio of 1/4 would let 4 large orgs in one time zone use up the uplift together.
  - A ratio of 1/16 would halve the ceiling to 250, under a 333-seat org's default need.
  - Eight simultaneous at-ceiling rushes is above the concentration expected in a cell's
    first year. When it does bind, the floor is today's service.
- **500 = `login:org_all` / 8.** It covers the default formula up to about 333 seats
  (1.5 × 333). Raising it needs a larger measured C, never a larger ratio.
  - The platform write path enforces `ceiling ≤ org_all / 8` as a configuration invariant.
    It is not a runtime check.

**Table sizing:**

- `authorize:org_all` at 1,500 per minute × 5 minutes = 7,500 pending interactions, under
  the 9,999 reclaim point. That leaves 2,500 for per-address traffic.
- Matched login/start reserves `login_failures` rows only for real member accounts, so the
  row count is bounded by seats.
- Fake answers reserve nothing.

### 4.3 Which endpoints follow the exemption

| Endpoint | Follows? | Reason |
|---|---|---|
| `GET /api/auth/pow` (login) | **Yes**, range-wide (owner) | §3.2 |
| login/start | **Yes**, C-silent (owner) | §3.3 |
| login/finish, legacy/finish | **Yes**, range-wide | It adds no guessing capacity (§3.2). |
| `authorize:ip` | **Yes**, range-wide, capped | No secret is checked. |
| `preauth_ipv6` | **Yes**, range-wide | Uniform. |
| TOTP, push finish and poll, WebAuthn MFA, `push_respond` | **No** (default) | The owner said MFA checks stay unchanged. A higher per-address rate would speed up TOTP guessing. Tier 1 is an option (§4.6, Q10). |
| Hosted passkey begin and finish | **No** (default) | Same reason. Begin is keyed on a body `Address` and inserts a challenge row per call (`issueChallenge`), so it must not be widened by a body field. Tier 1 is an option (§4.6, Q10). |
| `mfa_recovery`, step-up, device, onboarding, reset, forgot, token, enroll | **No** | As today. |

### 4.4 Per-account limits always apply

Today a listed office skips `login_account`. Under this design, `login_account` applies to
every org-range request (§3.3 step 2). Lockout, the `*` count, `ReserveMFAAttempt`, spray
pricing and second factors are unchanged. The platform install-wide list is **not changed**
by this spec. Revision 1's Q5 is withdrawn (Appendix A, finding 6).

### 4.5 The account → org read

- **There is no separate lookup and no cache.** Org-path login/start uses the `org_id`
  column of the `LoginSubject` read the handler already makes (§3.3 step 3).
- **Read load** is therefore bounded by admissions. It is today's per-address admissions
  plus at most `login:org_all`: 4,000 per minute ≈ 67 reads/s cluster-wide at the
  aggregate maximum. Each is a unique-index point read on the reader pool.
- **No flood target.** A flood of random names is refused by the buckets and per-source
  guard before any read.
- **Why revision 2's cache was removed.** A two-partition LRU (members and non-members) let
  an insider flush the non-member partition with random names, then time a re-query: a fast
  answer meant member. A single shared cache would still have shown, by a hit, that someone
  had recently signed in with that name. Both are oracles, and the bucket bound already
  limits load.

### 4.6 The 200-user office, and Tier 1 (Q10)

**Default (this spec).** B = 300 and one IPv4 NAT address:

| Step | Time for 200 at once |
|---|---|
| PoW (1,200 org + 60 per-address burst) | 0 s |
| login/start (300 + 100) | 0 s |
| login/finish (300 + 300) | 0 s |
| authorize (187 + 300 burst, then 3.1 + 5 per second; 600 requests) | about 14 s |
| **Password-only sign-in, in total** | **about 14 s**, against about 7 minutes today |
| **TOTP**, unexempt | **about 16 min**, unchanged from today |
| **Push**, unexempt | about 16 min on finish |
| **Hosted passkey**, unexempt | **about 21 min**, unchanged from today |

That is too slow for TOTP and passkey offices, and every hosted plan requires two-step. So:

**Tier 1 (owner decision Q10, 19 Dec 2026: approved, ships before launch).** Re-key the
shared buckets **per account**, at today's rates, so colleagues stop sharing one address
bucket. No per-account rate is ever raised:

Tier 1 has two stages. **Before** any token resolution or signature verification, every
request from inside X's range spends a range-wide **work** bucket, whatever its outcome:
`mfa_work:org:<X>` (4 × B), `hosted_passkey_finish:org:<X>` (2 × B) or
`push_respond_work:org:<X>` (2 × B). Each is spent together with its `org_all` and the
per-source guard.

If any of them refuses, the request falls back to today's per-address bucket, **gated
range-wide**. For an address inside a verified range, a fallback must also spend
`<route>_fallback:org:<X>`. Its size is today's per-address allowance × min(S, 16), where S
is the number of sources the range spans (IPv4 addresses, or IPv6 /64s). The install-wide
`<route>_fallback:org_all` is 8 × the per-org maximum. If the gate refuses: `429`. Many
/64s in a /48, or many addresses in a /24, therefore cannot keep driving verification work
once the work bucket is empty.

**Aggregate verification bound per range** (at the 500 ceiling, which is the worst case):

| Route | Work bucket | Plus gated fallback | Bound | Install-wide bound |
|---|---|---|---|---|
| TOTP, push finish, WebAuthn MFA (`mfa`: 10 burst, then 12/min per address) | 4 × B = 2,000/min | 16 × 12 = 192/min, 160 burst | ≈ 2,192/min ≈ **37/s** | 16,000 + 1,536 ≈ 17,536/min ≈ **292/s** |
| Hosted passkey finish (`hosted_passkey`: 15 burst, then 18/min) | 2 × B = 1,000/min | 16 × 18 = 288/min, 240 burst | ≈ 1,288/min ≈ **21/s** | 8,000 + 2,304 ≈ 10,304/min ≈ **172/s** |
| `push_respond` (15 burst, then 30/min) | 2 × B = 1,000/min | 16 × 30 = 480/min | ≈ 1,480/min ≈ **25/s** | 8,000 + 3,840 ≈ 11,840/min ≈ **197/s** |

Hosted passkey routes also sit under the multi-tenant pre-auth budget (`preauth_ipv6`,
range-wide then per /48), which bounds IPv6 further.

**CPU.** One P-256 assertion or device-signature check takes about 0.1–0.2 ms. TOTP is a few
HMACs. At the install-wide bound, signature checks cost under about 0.1 core. The binding
cost is each verification's database write: the challenge spend, `ReserveMFAAttempt` and the
push response. Those writes fall inside the measured cell capacity C (§4.2), which the
aggregate test measures with Tier 1 on.

**Floor exception, Tier 1 only, and only while the org is drained.** In a range with more
than 16 sources, the drained floor for Tier 1 routes is 16 sources' worth of today's
allowance, shared across the range. Today each source would get its own. Ranges with 16 or
fewer sources, including every /32, keep exactly today's floor. With Tier 1 off, MFA and
passkey routes are unchanged and per-source as today.

This bounds verification work per range and install-wide, whether attempts succeed or
fail. **After** verification, the per-account bucket is spent, keyed on the
identity the server just verified.

- **MFA (TOTP verify, push finish, push poll, WebAuthn MFA).** The account comes from the
  **MFA token**, a server-issued secret granted only after a proven password and resolved by
  the handler (`resolveMFAToken`). Never from a body field. An unresolvable token also spends
  today's per-address `mfa` bucket.
  - When the token's user belongs to the address's owner org, spend
    `mfa_account:<user_id>` (10, then 0.2/s, the same numbers as today's per-address `mfa`)
    plus an aggregate `mfa:org:<X>` (2 × B).
  - Otherwise, spend today's per-address `mfa`.
  - `push_poll` works the same way with `push_poll_account:<user_id>` (120, then 2/s).
  - `ReserveMFAAttempt` per token and the account-wide `""` lockout are unchanged.
  - TOTP guesses per account stay at today's rate, and there is no oracle: getting a token
    needs the password.
- **Hosted passkey finish.**
  - **Before verification:** the work bucket above, so every finish is bounded, success or
    failure.
  - **The per-account cap is checked after verification, deliberately.** A pre-check would
    have to be keyed on the credential ID in the request, which is attacker-chosen, and would
    let anyone drain a victim's cap by sending garbage assertions under their credential ID.
  - **After verification:** a success spends `hosted_passkey_account:<user_id>` (15, then
    0.3/s), where `user_id` comes from the **verified** credential, never from `Address`. If
    that is refused, the challenge stays consumed and no session is created.
  - Failures need no extra bucket: a passkey assertion cannot be guessed, and the work
    bucket already bounds their cost.
- **Hosted passkey begin.** Split begin into its own `hosted_passkey_begin` bucket at
  today's numbers. For an address inside X's range, apply the C-silent rule (§3.3):
  - every address spends per-address first, then `hosted_passkey_begin:org:<X>` (2 × B),
    in the same order;
  - on the org bucket, X's members get a real challenge (`issueChallenge` inserts into
    `webauthn_challenges`);
  - non-members get a challenge **stored the same way**: the same random 32-byte challenge,
    UUID id, purpose, expiry and created-at, inserted by an identically shaped statement into
    `webauthn_challenge_decoys`, with `decoy_id = HMAC(process key, lowercased address)`;
  - the response is byte-identical in shape;
  - `webauthn_challenges` has a foreign key to `users`, so the decoy table mirrors its
    columns, `UNIQUE (challenge)` and indexes, without the foreign key;
  - **a decoy challenge can never authenticate.** Finish looks challenges up only in
    `webauthn_challenges` (`hosted_passkey.go`). The decoy table has no reader, no
    credential binding and no user, and it is swept at `challengeTTL`.

  Row growth across both tables is bounded by the org bucket and `org_all` (16,000 per
  minute ≈ 48,000 live rows within `challengeTTL`). No key uses `Address`. The existing
  unknown-address fake answer on the per-address path is unchanged.
- **`push_respond`** (from the phone). The work bucket is spent before signature
  verification. A success then spends a per-device bucket for the **verified** device (15,
  then 0.5/s). A failure also spends today's per-address `push_respond`.

**Tier 1 result** for 200 TOTP, push or passkey users: 0 s of limiter wait. Per-account
guessing rates are unchanged.

## 5. Admin UI, API, audit and platform overrides

### 5.1 Org Admin API

All routes sit under `/api/user/org-admin/office-networks`. The org comes from the subject.
They need live Org Admin authority, an MFA session and a non-export browser session. Every
mutation needs a fresh second-factor step-up. Responses are `no-store`.

| Method and path | Effect |
|---|---|
| `GET …` | Lists each range (`id`, `prefix`, `label`, `state`, `verifyBy`, `evidence: {members, membersNeeded, days, daysNeeded}`, `lastSeenOn`). Also returns the budget (`perMinute`, `default`, `ceiling`, `available` from the org bucket's GCRA `tat`), the deny-list freshness, and `here` (the caller's own suggestion, not persisted). |
| `POST …` `{prefix, label, attest: true}` | Validates §1.2–1.3, refreshing the deny list first if needed. Creates `pending` and records the attestation. If the caller is inside, this also counts as the admin's confirmation (§2.2 item 2) and as their evidence row. Refusals are `422 office_network_refused` with `reason` ∈ `too_broad`, `too_narrow`, `not_public`, `cloud`, `relay`, `proxy`, `unavailable` (overlap), `limit`, `duplicate`, or `503 deny_list_unavailable`. |
| `POST …/{id}/verify` | Admin confirmation from inside. Verifies if §2.2 is complete, and otherwise returns the evidence still missing. From outside: `409 not_inside_network`, with the same body whether the range exists or not. |
| `PATCH …/{id}` `{label}` | Label only. |
| `DELETE …/{id}` | Removes the range. Effective everywhere within 15 s. Audit is kept. |
| `PUT …/budget` `{perMinute}` | From 0 up to the default, or up to the platform ceiling when one is set. |

Writes take the org write scope and an `If-Match` revision. They commit the audit row in the
same transaction and bump the revision counter.

**UI** (Settings → Organisation → Office networks):

- a table with state badges and an evidence progress line, for example "2 of 3 members, 1
  of 2 days";
- **Add the network I'm on**, with the attestation checkbox;
- **Verify from this network**;
- a budget slider, and a deny-list freshness warning when it applies.

Refusal copy never names another org. An overlap reads "This network can't be added. Contact
support." Verified-state copy follows the §2.1 wording rule.

### 5.2 Audit and alerts

All rows are org-scoped and contain no addresses or labels.

| Action | Details |
|---|---|
| `org_admin.office_network_added` | `networkId`, `family`, `bits`, `attested: true` |
| `org_admin.office_network_refused` (failure, carries `ipHash`) | `reason`, `family`, `bits` |
| `org_admin.office_network_confirmed` | `networkId`, `method` ∈ `sign_in`, `step_up` |
| `system.office_network_verified` | `networkId`, `members`, `days`, `origin` |
| `org_admin.office_network_label_changed`, `_removed` | `networkId` |
| `org_admin.office_budget_changed` | `from`, `to` |
| `system.office_network_lapsed`, `_expired`, `_deleted`, `_denylisted` | `networkId` |
| `staff.office_network_suspended`, `_unsuspended` | `networkId`, `reason` |
| `staff.office_budget_ceiling_changed` | `from`, `to` |
| The §2.5 interim rows | as listed there |

Every change mails all of the org's Org Admins, plus the holder for interim ranges.

Alerts:

- `office_budget_exhausted`: the org bucket is empty for 3 or more minutes with a failure
  ratio above 50 %. To the org's admins and the platform.
- `office_network_contested`: an overlap was refused. Platform only.
- `office_denylist_stale`: a source is more than 3 days old. Platform only.
- `office_drain_brake`: the PoW drain brake has been active for an org for 5 minutes or
  more. To the org's admins and the platform.

### 5.3 What platform operators keep

These are platform routes with step-up, audited in the selected org's trail:

- suspend or unsuspend a range;
- raise one org's ceiling (at most 500) or its range count (at most 32);
- resolve overlap disputes by suspending one side;
- the kill switch `KYIDENTITY_ORG_OFFICE_NETWORKS=off`;
- a report of contested, deny-listed and exhausting ranges. It shows prefixes to operators
  only;
- the interim path (§2.5), if approved.

Operators cannot attest to a customer range, confirm one, or supply its evidence. The
platform's own install-wide list stays as it is today; Q4 covers whether it should be
restricted.

## 6. Multi-replica behaviour and the shared store

Each shared limit, and how it holds under concurrent replicas:

| Limit | Mechanism | Holds because |
|---|---|---|
| `<limit>:org:<X>`, `<limit>:org_all` | **Atomic shared counters.** GCRA rows in `rate_limits`, spent by `Store.SpendRates`. The org path passes both as one `store.Rates` chain. | On Postgres, one statement checks and spends both, and **commits neither unless both pass** (a CTE whose updates depend on every check). That makes it all-or-nothing, a requirement this spec adds to the chain helper. Each row's check-and-spend is already atomic, so concurrent replicas can never over-admit. All-or-nothing also stops under-charging. Multi-replica requires Postgres; SQLite is one process with one writer. The per-replica in-memory copy only pre-filters floods; the database decides. |
| Per-address buckets (today's) | Unchanged | As today |
| Per-org ceiling ≤ `org_all` / 8 | A configuration invariant, checked on every platform ceiling write | Static, not a runtime race |
| Per-source guard | **A per-replica share.** Each replica enforces `s = 1/(R+1)` locally. | One source can take at most `R/(R+1)` cluster-wide, which is 75 % at R = 3 (§4.2). The guard holds no address in shared state. |
| Account read | Bounded by admissions (§4.5) | No separate bound is needed |
| Overlap and range-count checks | `INSERT` and the verification transaction take a Postgres transaction-scoped advisory lock (`pg_advisory_xact_lock` on a fixed `office_networks` key) and re-check overlap, counts and evidence inside it. SQLite uses its single writer. | Two replicas can never verify overlapping ranges, or exceed the count, concurrently. |
| Evidence and `last_seen_on` | Idempotent upserts keyed on (range, user, day) and (range) | Duplicate writes are harmless |

- **Lock order and isolation.** This follows the X4 writer-lock protocol
  (`2026-11-30-kyidentity-per-org-locks.md`).
  - **Range writes** (declare, verify, lapse, suspend, remove, interim steps) are
    **org writers**:
    1. In one statement, before any data statement, take the writer key in shared mode and
       org X's key exclusively.
    2. Then take the narrow global `office_networks` key (X4 rule 4: a disjoint part of the
       two-integer space, after the org lock). Overlap and count are cross-org invariants,
       so they need it.
    3. Then the data statements, under `READ COMMITTED`. The first read after the locks sees
       the previous holder's commit.

    They never take another org's key mid-transaction, never upgrade a key, and never touch
    `rate_limits`.
  - **Verification** runs in its own org-writer transaction after a session commits. It
    never runs inside the sign-in transaction.
  - **Sign-in writes** stay **principal** writers. The evidence upsert, keyed on (range,
    user, day), and the `last_seen_on` update are single-row conditional writes inside
    session creation. Neither takes the `office_networks` key.
  - **Atomic spends** (`[org:<X>, org_all]`) are one autocommit statement on `Store.free`.
    They take **no advisory lock** and lock only their `rate_limits` rows, always in the
    same order: the org row, then `org_all`. They never run inside a range or sign-in
    transaction.
  - **No deadlock is possible.** Advisory keys are always taken in the order writer key,
    then org key, then `office_networks`. Spend statements take row locks on `rate_limits`
    only, and no range transaction touches those rows. That leaves no cycle.
  - **All-or-nothing spend.** Today's chain helper commits earlier steps when a later one is
    refused ("each step runs only if the step before returned a row"). The org chain needs
    every check evaluated **before** any update: a CTE that computes both GCRA results,
    then updates both rows only if both pass. That is a small, tested change to the helper,
    and it applies only to this chain.
- **The login/start chain.**
  - The per-address bucket is spent first, by its own atomic statement. A refusal spends
    nothing.
  - On the org path, the `[org, org_all]` chain is spent before `LoginSubject`.
  - Members' lockout reservation then runs through `ReservePasswordAttempt` with no further
    rates. Fake answers reserve nothing.
  - This replaces revision 2's non-atomic `allowLogin` path for matched requests.
- **A database error** on the org chain counts as a refusal, and the request falls to the
  per-address path, which applies its own rules.
- **Configuration.** Every write bumps `system_settings.office_networks_revision`. Replicas
  poll that one integer every 15 s and rebuild an immutable index (`atomic.Pointer`) from
  verified ranges of active, eligible orgs.
  A failed re-read keeps the current index. A failed read at startup gives an empty index:
  fewer exemptions, never more.
- **Deny list.** One shared table, refreshed under a lease. Every replica reads the source
  ages on the same 15 s tick.
- **Process memory.** The per-source guard (keyed by `iphash.HashBucket`, rotating every 24
  h), the drain-brake fill estimate and the "seen today" marks. None holds a raw address.
- **Evidence** rows are (range, user, day) and are written on the session-creation replica.
  They hold no address.

## 7. Threat model and residual risks

### 7.1 Assets

- Sign-in availability for an office.
- Guess resistance for accounts.
- Second-factor resistance.
- The pending-authorization table and challenge table capacity.
- Visitor IP privacy and non-disclosure of org membership.
- The integrity of an org's range list.

### 7.2 Threats and controls

| # | Threat | Control |
|---|---|---|
| T1 | Spray from inside a range against that org | `login_account`, lockout, `*` count, spray pricing, two-step, seat-scaled B, exhaustion alert |
| T2 | Spray against other orgs from a range | C-silent: today's per-address allowance, then fake answers |
| T3 | Learning org membership | C-silent (§3.3); range-wide PoW, finish and authorize; same bucket order for every name; no cache; equal synchronous work on both org paths (decoy reservation, decoy challenge, audit after the response); tests |
| T4 | Faster TOTP or passkey guessing | No MFA or passkey exemption by default. Tier 1 keeps per-account rates at today's values and never keys on a body field. |
| T5 | Claiming a café, coworking, VPN, CGNAT or cloud range | Attestation, admin confirmation, N members on 2 days, deny list (fail closed), no overlap, contested alert, lapse, platform suspend |
| T6 | Forged `X-Forwarded-For` | `ClientIP` comes through trusted proxies only |
| T7 | A compromised Org Admin | Step-up, all admins notified, member evidence required, benefit limited to the org |
| T8 | Starving other orgs | Per-org buckets ≤ 1/8 of `org_all` (a configuration invariant); atomic shared counters; fallback to today's limits |
| T9 | DB flooding | No extra read; the account read is bounded by admissions; buckets and guard act before any read |
| T13 | An insider draining the org bucket | Per-source guard (multi-source ranges), PoW drain brake, alert; floor is today's service |
| T14 | Replica races over-admitting | All-or-nothing atomic spend of org and `org_all`; advisory lock on range writes; per-replica guard share bounded by R |
| T15 | Unbounded passkey or MFA verification work (Tier 1) | Range-wide work buckets spent before verification, whatever the outcome; fallback gated range-wide at min(S, 16) × the per-address allowance; install-wide caps (§4.6 table); per-account caps after verification on server-verified identities only |
| T16 | Lock-order deadlock between range writes and spends | X4 order: writer key, then org key, then `office_networks`; spends take only `rate_limits` row locks in fixed order and no advisory lock |
| T10 | Filling the pending-authorization or challenge tables | `authorize:org_all` 1,500; Tier 1 begin's fake path inserts no row |
| T11 | Persisting visitor addresses | §1.4; buckets keyed by org; evidence holds no address and lives ≤ 14 days; canary tests |
| T12 | Weak interim activation | Customer authorization, two staff administrators, holder confirmation from inside, evidence |

### 7.3 Residual risks

1. **A shared egress declared in good faith** (coworking) passes verification. Anyone there
   gets B against that org's accounts. Bounded by T1.
2. **An honest visitor from another org** on an org's office network gets a wrong-password
   failure, instead of a real sign-in, once the office has used today's per-address
   allowance: 100 at once, then 15 a minute. This is likely on a busy morning. No lockout
   follows. Q11.
3. **Insiders can lock colleagues out at the office address.** Pre-existing.
4. **Unlistable carrier pools and VPN exits** can pass if three members share one on two
   days.
5. **TOTP, push and passkey offices are slow until Tier 1 ships:** 16 to 21 minutes for
   200 at once. Tier 1 is approved (Q10) and is a launch requirement.
6. **Removal propagates in up to 15 s.**
7. **The raw rate-limit and lockout keys** (issue #477), a pre-existing launch issue.
8. **Org Admin is not built yet** (Q2).
9. **Aggregate drain (accepted).** One insider behind a /32 NAT, or several sources
   together (/64s, NAT-pool addresses), can drain the org bucket. The per-source guard caps
   only one source, and the drain brake raises cost without capping it.
   - **Worst case:** the org loses its uplift while the drain lasts, and every name gets
     exactly today's per-address service. It is never worse and discloses nothing, so the
     risk is to availability only.
   - **Levers:** an Org Admin can lower B (to 0) or remove the range; staff can suspend it
     or lower its ceiling; there is the kill switch. The alerts prompt them (§3.3).
10. **The per-source guard is per replica.** One source can take up to `R/(R+1)` of a bucket.
    This relies on `KYIDENTITY_REPLICA_COUNT` being set correctly.
11. **The deny-list exposure window (the owner's keep-last-good choice).** A range whose
    prefix is newly added upstream, for example a newly published cloud or relay block,
    keeps matching until the next successful fetch.
    - **Normal window:** up to 24 h, the daily refresh.
    - **During a feed outage:** the window is **unbounded**. `office_denylist_stale` fires at
      3 days and then daily.
    - **Lever:** staff can suspend a range by hand.
    - The exposure is bounded by rule C-silent: such a range benefits only its own org's
      accounts. No new declaration or verification can use a stale list.
12. **Tier 1 drained floor in ranges with more than 16 sources** is shared, not per source
    (§4.6). That applies only while the org is drained and only with Tier 1 on.

## 8. Test plan

**Unit tests (`internal/api/org_office_networks_test.go`, `internal/officedeny`):**

- Parsing and limits: the /24 and /48 bounds; every deny category; a partial overlap of a
  deny range; trusted proxies refused; a 9th range and a 5th pending range refused; an
  overlap with another org refused as `unavailable` without naming it.
- Deny freshness:
  - declaring or verifying with a 25-hour-old source refreshes first;
  - a failed refresh blocks declarations (`503`) and keeps ranges pending until a fetch
    succeeds;
  - verified ranges keep matching on the last-known-good list at 2, 8 and 30 days;
  - a failed fetch never replaces good data;
  - `office_denylist_stale` fires at 3 days;
  - a newly deny-listed stored range is suspended.
- Wording: a copy test fails if the UI strings, mail templates, audit text or the operator
  report contain "proof of", "proven", "owns"/"ownership" or "control" in connection with a
  range.
- Verification:
  - without the attestation, verification is refused;
  - an admin confirmation alone stays pending;
  - 3 members on 1 day stays pending;
  - 3 members on 2 days plus the admin verifies;
  - a 1-member org on 2 days verifies;
  - password-only, recovery, staff and export sessions add no evidence;
  - evidence rows are deleted at verification and at expiry;
  - re-verifying a lapsed range;
  - restore sets ranges back to pending and drops their evidence.
- Interim path: a single staff administrator is refused; holder confirmation from outside
  is refused; all four audit rows are written with no prefix or address.

**Indistinguishability (`TestOfficeMembershipNotObservable`).** From inside a range,
interleave names of every account kind:

- member, non-member and unknown;
- locked, pending and disabled members;
- a member deleted between the bucket spend and the `LoginSubject` read;
- an account created between the two.

Run them through every bucket state:

- all empty;
- only per-address empty;
- only the org bucket empty;
- `login_account` empty;
- per-source guard empty;
- drain brake on and off.

Cover every read path. Revision 2's LRU is removed, so:

- `TestOfficeLookupIsUncached` asserts that each org-path start makes exactly one
  `LoginSubject` read and no other user read;
- any future cache must add hit, miss, stale-positive and eviction-flush cases to this test
  before it merges.

Assert byte-identical status, headers (including `Retry-After`) and KE2 response shape, and
identical PoW challenge difficulty. Also run a **refill probe**: after one member or
non-member request, wait 0.5–5 s, then drain with random names. The admitted count must be
identical.

**OPAQUE real and fake timing (`TestOfficeRealAndFakeStartTiming`).** Compare server-side
handler duration over 2,000 trials each for:

- a member's real record;
- a non-member's fake record on the org path;
- an unknown name's fake record on the per-address path;
- a real wrong password.

Include an **org-path pair with the per-address bucket empty**: member against non-member,
for both login/start and the following wrong-password finish. Run it on SQLite and on
Postgres. The test also counts statements per request through a store hook. Both org-path
branches must issue the same number of writes, to tables of the same shape, before the
response, with no audit write before the response. A decoy row must never change
`IsAccountLocked`, `ReleaseFailedLogin` or `*` for any account.

Medians and p95s must differ by no more than the existing unknown-account bound, and a
two-sample KS test must not reject at p = 0.01. Assert that a
non-member's admitted request beyond the per-address allowance reserves no `login_failures`
row and evaluates no record.

**The 200-user office load case (`TestOrgOfficeTwoHundredUsers`)**, on a fake clock:

- One Business org with 200 seats and B = 300, one verified /32. Each person makes 3 PoW
  fetches, login/start, login/finish and 3 authorizes.
- Password-only: zero `429` and at most 15 s of limiter wait.
- **Control** without the range: reproduces §0.1.
- **TOTP, push and passkey variants in the default:** they reproduce §0.1's 950 s and
  1,283 s, proving MFA and passkey are unchanged.
- **Tier 1 variants** (Q10): 0 s, and per-account TOTP and passkey failure rates
  equal today's per-address rates.
- **Tier 1 aggregate bound:**
  - with the work bucket exhausted, 4,096 distinct /64s in one /48 each send garbage
    assertions;
  - total verifications per minute stay at or under the §4.6 per-range bound;
  - further requests get `429`, and none reaches verification;
  - a /32 range keeps today's floor.
- **Lock order:** run range declare, verify and remove concurrently with org-path spends and
  sign-ins on 3 Postgres replicas under `-race` for 60 s. Expect no deadlock (no
  `40P01`) and no lock wait beyond the statement timeout. The all-or-nothing chain test
  shows `org:<X>` unchanged after an `org_all` refusal.
- **Tier 1 begin timing (`TestOfficePasskeyBeginTiming`).**
  - With the per-address bucket empty, compare member against non-member begins over 2,000
    trials, using the same median, p95 and KS bounds.
  - Both must insert exactly one challenge row, in `webauthn_challenges` or the decoy table.
  - The responses must have the same shape.
  - A finish presenting a decoy challenge, with any credential, fails exactly like an
    unknown challenge.
- **Tier 1 work bound:**
  - a flood of garbage passkey assertions, both with random credential IDs and with a
    victim's credential ID, is bounded by the work bucket and guard before any
    verification;
  - the victim's per-account cap is untouched;
  - successful assertions over the per-account cap create no session;
  - invalid MFA tokens spend the work bucket and today's per-address `mfa`.
- **Adversarial:** 50 foreign names mixed in get real evaluation only up to today's
  allowance and fake answers after it. The org's 200 users finish without a `429`.
- **Visitor:** a member of another org signs in during the 200-user rush and gets the fake
  path, with no lockout row. This pins residual 2.
- **Exhaustion:** honest users see no worse than the control, and the alert fires.
- **Drain:**
  - on a /32, an insider flooding random names turns the drain brake on (PoW difficulty
    rises for every name);
  - when the org bucket is drained, every name gets exactly the §3.3 per-address service;
  - on a /48 with 50 hosts, one host is capped at `s × B` per minute and the other 49 still
    sign in on the org bucket;
  - on an IPv4 /28 pool, the 200 users fit with the guard on.

**Aggregate capacity (`TestOrgOfficeAggregateCeiling`, Postgres, two replicas):**

- 8 orgs at the 500 ceiling burst together and are admitted in full.
- A 9th org falls back to per-address limits, no worse than the control.
- One org flooding cannot reduce another org's admitted count below that org's own bucket.
- `authorize:org_all` keeps pending interactions under 9,999.
- **Random-name flood:** 100,000 random names per minute from a range make at most
  (admitted count) `LoginSubject` reads. Refused requests make none.
- Report the DB query rate and login/start p99 at `login:org_all`, which establishes C
  (§4.2). The feature is not enabled until C ≥ 135/s or `org_all` and the ceiling are
  scaled down.

**Replicas:**

- Shared spend is the same as on a single replica.
- **Race tests (Postgres, 3 replicas, 64 concurrent goroutines each):**
  - admitted org-path requests never exceed `org:<X>` or `org_all` capacity;
  - when `org_all` refuses, `org:<X>` is not charged (all-or-nothing);
  - two replicas verifying overlapping ranges concurrently leave exactly one verified;
  - the range count never exceeds 8;
  - the per-source guard with R = 3 caps one source at ≤ 75 % cluster-wide.
- A removal stops matching on the other replica within 15 s, using injected ticks rather
  than sleeps.
- At startup, a failed read gives an empty index.

**Privacy:** extend `TestLogPrivacyCanaryEndToEnd` with a canary visitor address inside a
declared range. Assert that it appears in no new table, evidence row, audit row, alert, log
line or org-path `rate_limits` key. Extend `TestLogPrivacyASTGuard` to the new handlers.

**Web:**

- Vitest for the page: attestation, evidence progress, refusal copy and stale warning.
- Vitest for the sign-in screen: after repeated failed sign-ins it suggests trying another
  network, for every account (Q11).
- An e2e step for add, confirm, evidence and verified.

## 9. Rollout

1. Org Admin, or the approved interim path (Q2).
2. Migration, the deny-list refresher, the store and the index, with the feature dark.
3. Range-wide routes and C-silent login/start behind the switch, with the tests. Update the
   AGENTS.md office-networks paragraph, `docs/RUNNING.md` and the ky-server-base parity
   note.
4. The UI and notifications. Enable per cell.
5. Tier 1 (approved, Q10), as its own PR with its own tests. **It must ship before
   launch.**
6. Rollback is the kill switch.

## 10. Owner decisions

The owner decided every question on **19 Dec 2026**, relayed by coordinator arrowgrass.

| # | Question | Owner decision (19 Dec 2026) |
|---|---|---|
| Q1 | Which plans get office networks? | **Business only.** A household /32 is closest to personal data. |
| Q2 | Org Admin is design-only. If it slips past launch, how do customers get ranges? | **The §2.5 interim staff path, as revised:** holder authorization, two staff administrators, holder confirmation from inside, member evidence, full audit. Retired when Org Admin ships. |
| Q3 | Allow overlap between orgs? | **No overlap.** With C-silent matching, overlap would make the owner org ambiguous and bring back a membership oracle between co-located orgs. Overlaps are refused generically and the platform is alerted. Disputes go to support. |
| Q4 | Should the platform's install-wide list keep exempting any account in multi-tenant mode? | **Restrict it to `staff`/`default` org accounts in multi-tenant mode**, in its own PR, after checking support workflows. Single-tenant is unchanged. |
| Q5 | Restore `login_account` for the platform list | **Withdrawn.** Out of scope for this spec. |
| Q6 | Default `clamp(1.5 × seats, 25, 300)` and a platform ceiling of **500**, with per-org ≤ 1/8 of `org_all`? | **Accepted**, with the §4.2 rationale. The ceiling is `org_all` / 8 and `org_all` is half the measured cell capacity, confirmed before the feature is enabled. |
| Q7 | Deny-list source and staleness | **Keep the last good list.** Runtime refresh of the published lists, with no vendored snapshot (dropped 19 Dec 2026; until the first fetch of every source, approvals and confirmations fail closed). Declarations and verifications are blocked until a fetch ≤ 24 h old succeeds. Verified ranges keep matching on the last-known-good list, with an alert at 3 days. The exposure window is residual 11. Revisit ASN data after launch. |
| Q8 | The pre-existing raw-IP rows in `rate_limits` and `login_failures` | **Separate, tracked as hosted launch issue #477.** Fix it, or record an owner-accepted exception, before launch. |
| Q9 | Lapse after 30 days unseen, and deletion 90 days later? | **Accepted, and audit history is kept.** Deleting a range never deletes its `audit_events`. |
| Q10 | MFA and passkey get no exemption; 200 TOTP users take about 16 minutes and 200 passkey users about 21. Approve Tier 1 (§4.6)? | **Approved: Tier 1 per-account re-keying for MFA, push and passkey, before launch.** No per-account rate rises, no key comes from a body field, and the work and aggregate bounds of §4.6 apply. |
| Q11 | A visitor from another org on a busy office network can get a silent wrong-password failure (§3.3, §7.3 item 2). Accept that, or let members spend the org bucket first? | **Accepted.** The sign-in screen suggests trying another network after repeated failures. Org-first is rejected because refill timing would leak membership. |

## Appendix A. Round 1 findings → changes

| # | Finding | Change |
|---|---|---|
| 1 | P1: MFA and passkey bypassed the two-condition match | §3.4 and §4.3: **no MFA or passkey exemption by default.** §0.1 corrects the passkey arithmetic (2 requests per person, about 21 min). §4.6 gives 200-user figures for the default (TOTP about 16 min, passkey about 21 min) and the Tier 1 alternative (Q10): per-account buckets at today's rates, keyed on the MFA token, verified credential or verified device, never on `Address`. |
| 2 | P2: membership oracle | §3.1–3.3 **C-silent**: PoW, finish, authorize and pre-auth are range-wide with no account lookup. The login/start account check runs after PoW and only chooses between a real evaluation and the existing fake record. Every name spends the same buckets in the same order, so `429`/`503` conditions, `Retry-After` and refill behaviour are identical. §8 `TestOfficeMembershipNotObservable` includes a refill probe. The visitor cost is Q11. |
| 3 | P2: verification too weak; deny list staleness | §2.1–2.3: Org Admin attestation, admin confirmation from inside, **N = min(3, members) distinct members on ≥ 2 days within 14 days**. §1.3: runtime refresh, **fail closed** (≤ 24 h to declare or verify, ≤ 7 days to keep matching). The evidence table's privacy is covered in §1.4. |
| 4 | P2: interim staff path | §2.5: holder authorization (`support_ref`), a second staff administrator's approval, holder attestation and confirmation from inside, member evidence. An audit row for each step, with no address. |
| 5 | P2: shared capacity | §4.2: `org_all` per limit, per-org ≤ 1/8, ceiling 500. §4.5: lookup only after PoW, a two-partition LRU (40k positive, 10k negative, 60 s), per-replica and per-org admission, uniform 503. §8 `TestOrgOfficeAggregateCeiling`. |
| 6 | P2: Q5 | Withdrawn. The platform list is unchanged by this spec (§4.4, Q5). |
| 7 | Q-table | Q3 revised to no overlap; Q6 ceiling to 500; Q7 fail closed; Q8 is issue #477; Q9 keeps audit. The `login_failures` source construction is cited at `auth_handlers.go:124/125/148` and `stepup_handlers.go:203/207` (§1.4). |

## Appendix B. Round 2 findings → changes

| # | Finding | Change |
|---|---|---|
| 1 | P2: an insider can drain the org budget | §3.3 "Draining the org bucket": a **per-source guard** (§4.2) of `s = 1/(R+1)` per replica, ≤ 75 % cluster-wide at R = 3. It is skipped for single-source ranges, where it cannot separate people, and sized so the 200-user office fits on /32, /48 and IPv4 pools. A **PoW drain brake** under 50 % fill, and alerts. The **fallback service level** is stated: exactly today's per-address service. Residual 9 covers /32 offices. Tests in §8 (Drain). |
| 2 | P2: Tier 1 passkey work bound | §4.6: a range-wide **work bucket is spent before any verification, success or failure**, with `org_all` and the guard. The per-account cap is checked **after** verification on the verified credential's user. It is deliberately not checked before, because a pre-check would key on an attacker-chosen credential ID and let anyone drain a victim's cap. MFA and `push_respond` get the same structure. Tests in §8 (Tier 1 work bound). |
| 3 | P2: multi-replica races | §6 table: `org` and `org_all` are **atomic shared counters, spent all-or-nothing** in one Postgres statement. This replaces the non-atomic `allowLogin` path. The ceiling ≤ `org_all`/8 is a configuration invariant. The per-source guard is a **per-replica share with N = R stated**. Range writes take an advisory lock. §4.2 gives the **sizing rationale for 1/8 and 500**: `org_all` is half the measured cell capacity C, and C must be confirmed. §8 race tests. |
| 4 | P2: "proof of sole control" wording | §2.1 **wording rule** with approved copy. §5.1 follows it. §1.1's comment is reworded. §8 copy test. |
| 5 | §1.3 deny-list staleness | Verified ranges **keep matching on the last-known-good list**. Declarations and verifications are **blocked until a fresh fetch succeeds**. Alert at **3 days**. Marked **pending the owner** (Q7), with the 7-day cutoff kept as the alternative. Residual 11. |
| 6 | §8 C-silent equivalence tests | Explicit cases for every account kind × every bucket state. **The LRU is removed** (§4.5): its partition flush and hit timing were themselves membership and activity oracles. `TestOfficeLookupIsUncached` pins one `LoginSubject` read, and any future cache must add hit, miss, stale-positive and eviction-flush cases. New `TestOfficeRealAndFakeStartTiming` covers OPAQUE real against fake. |

## Appendix C. Round 3 findings → changes

| # | Finding | Change |
|---|---|---|
| 1 | P2: aggregate drain | §3.3 "Aggregate drain" and §7.3 item 9 make it an **accepted residual**. The drain brake is the only aggregate control: it acts on fill whatever the source count, and raises cost without capping it. **Worst case:** the org loses its uplift and gets exactly today's per-address service, never below and with no disclosure, so the risk is availability only. **Levers:** an Org Admin can set B to 0 or remove the range; staff can suspend or lower the ceiling; the kill switch; alerts prompt them. |
| 2 | P2: Tier 1 aggregate work bound | §4.6: fallback for in-range traffic is **gated range-wide** (`<route>_fallback:org:<X>`, min(S, 16) × the per-address allowance, plus `org_all`), so many /64s cannot keep driving verification. A table gives per-range and install-wide bounds for MFA, passkey and `push_respond`, with CPU notes. Floor exception: Tier 1, ranges with more than 16 sources, while drained only (§7.3 item 12). §8 test with 4,096 /64s. |
| 3a | Lock order and isolation | §6 follows X4: range writes take the writer key (shared) and org key in one statement, then the narrow global `office_networks` key, under `READ COMMITTED`. Verification runs in its own transaction after sign-in. Spends take no advisory lock and only `rate_limits` row locks in fixed order (org, then `org_all`). The all-or-nothing CTE is specified. No cycle (T16). §8 deadlock test. |
| 3b | Deny-list exposure window | §7.3 item 11: up to 24 h normally, **unbounded during a feed outage** (alert at 3 days, then daily). Staff can suspend by hand. Only the range's own org benefits. §1.3 and Q7 record the owner's keep-last-good choice. |

## Appendix D. Org-path work equalization

| # | Item | Change |
|---|---|---|
| 1 | Member and non-member login/start on the org path did different synchronous writes | §3.3 step 5. A non-member runs the same reservation CTE against `login_decoys`, a mirror of `login_failures` with no foreign key and no reader, keyed by a name HMAC and an `iphash` source. The same handle insert. The same finish failure upsert. Start-time `auth.login` audit is written after the response on both paths. A decoy can never lock, release or unlock. §1.1 tables; §1.4 privacy; §8 statement-count and timing test with the per-address bucket empty. |
| 2 | Tier 1 passkey begin stored a challenge only for members | §4.6. A non-member's challenge is generated and stored the same way in `webauthn_challenge_decoys`, a mirror of `webauthn_challenges` with no foreign key. Finish never reads it, so it can never authenticate. §8 `TestOfficePasskeyBeginTiming`. |
