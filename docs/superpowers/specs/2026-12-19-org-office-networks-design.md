# Per-org office networks

Date: 2026-12-19. Author: design sub-agent for coordinator **arrowgrass**.
Status: **design only.** No product behaviour ships in this PR.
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

One hosted address with the default config and no listed network. These figures are the
coordinator's, checked against `server.go`, `login_limits.go` and `middleware.go`.

| Route | Per-address limit | Office-exempt today? |
|---|---|---|
| `GET /oauth/authorize` (`authorize:ip`) | 300 burst, then 5/s | yes (`allowPerIP`) |
| `GET /api/auth/pow` (`pow`) | 60 burst, then 1/s | **no**: a plain `RateLimit` (`server.go:266`) |
| `POST …/opaque/login/start` (`login`) | 100 burst, then 0.25/s, plus `login_account` 10 then 0.2/s per account and address | yes, through the 300/min `officeBudget`; `login_account` is skipped |
| `POST …/opaque/login/finish` (`login_finish`) | 300 burst, then 5/s | no |
| MFA (`mfa`: TOTP verify, push finish, WebAuthn begin/verify) | 10 burst, then 0.2/s | yes |
| Hosted passkey (`hosted_passkey`) | 15 burst, then 0.3/s | no |
| Multi-tenant IPv6 pre-auth (`preauth_ipv6`, per /48) | 60 burst, then 2/s | no |

Office networks are `permAdmin` plus `platformRoute`, so only platform operators can set
them. `officeBudget` is **one** bucket per limit (`<limit>:office`), and every listed network
on the install shares it.

**Effect:** 200 password users behind one office address take about 7–8 minutes to all sign
in. The login ceiling alone accounts for (200 − 100) / 0.25 = 400 s, and PoW refetches add to
it. With TOTP it takes about 16 minutes, because the MFA bucket allows (200 − 10) / 0.2 = 950 s.
A passkey office takes about 10 minutes: (200 − 15) / 0.3 ≈ 617 s.

### 0.2 Sources read

- KyIdentity `AGENTS.md`: the rules for office networks, password sign-in limits, shared
  state, login lockout, proof of work and IP privacy.
- Code: `internal/api/exempt_networks.go`, `internal/api/login_limits.go`,
  `internal/api/pow.go`, `internal/api/middleware.go` (`preAuthIPv6Budget`, `overflowKey`),
  `internal/api/hosted_passkey.go`, `internal/api/oauth_handlers.go:150`,
  `internal/store/shared_state.go` (`AllowRate`), `internal/store/signin_reads.go`.
- `docs/PROOF-OF-WORK.md`.
- `docs/superpowers/specs/2026-11-19-tenancy-design.md`: D5 (a username is a globally unique
  email), platform routes, ingress trust, two-step on every plan.
- `docs/superpowers/specs/2026-12-13-org-admin-role-design.md`: OA1–OA5, P2 (step-up on every
  mutation), routes under `/api/user/org-admin/` with the org derived from the subject. That
  spec is **design only**: no `org_member_roles` code exists on master yet (§10, Q2).
- `ky-primitives/netallow` (Parse limits /16 and /48, `MaxEntries` 256, no loopback, no
  IPv4-mapped ranges) and `ky-primitives/iphash` (24-hour in-memory rotating HMAC).
- ky-server-base `internal/api/AGENTS.md`, `docs/INTERFACES.md` and `docs/ASSURANCE-CASE.md`
  on `allowPerIP` and `officeBudget`.

## 1. Data model

### 1.1 Tables (next numbered SQLite and Postgres migration)

```sql
CREATE TABLE org_office_networks (
  id             TEXT PRIMARY KEY,            -- random 128-bit, base32
  org_id         TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  prefix         TEXT NOT NULL,               -- canonical masked CIDR from netallow
  family         SMALLINT NOT NULL CHECK (family IN (4, 6)),
  bits           SMALLINT NOT NULL,
  label          TEXT NOT NULL DEFAULT '',    -- ≤ 48 chars, display only
  state          TEXT NOT NULL CHECK (state IN ('pending','verified','lapsed','suspended')),
  created_by     TEXT NOT NULL,               -- user id (an Org Admin, or staff, see Q2)
  created_at     TIMESTAMP NOT NULL,
  verify_by      TIMESTAMP,                   -- pending deadline, created_at + 72 h
  verified_at    TIMESTAMP,
  verified_by    TEXT,                        -- user id
  last_seen_on   DATE,                        -- day granularity, see 1.4
  suspended_by   TEXT, suspended_reason TEXT, -- platform only, reason code
  revision       BIGINT NOT NULL,
  UNIQUE (org_id, prefix),
  CHECK ((family = 4 AND bits BETWEEN 24 AND 32) OR (family = 6 AND bits BETWEEN 48 AND 64))
);
CREATE INDEX idx_org_office_networks_state ON org_office_networks(state, org_id);

-- orgs gains one column; NULL means the plan default (§4.2)
ALTER TABLE orgs ADD COLUMN office_budget INTEGER;              -- per minute, org-admin set
ALTER TABLE orgs ADD COLUMN office_budget_ceiling INTEGER;      -- platform override
-- one install-wide counter row that replicas poll (§6)
-- system_settings key 'office_networks_revision'
```

- Register the table as **org-owned** for backup, restore, org export and erasure, as
  `rate_limit_exempt_networks` and custom domains are. Org deletion and erasure remove its
  rows. A restore clears `verified` back to `pending` so the network has to be signed in
  from again (a restored range could be stale). Restore needs no other special case.
- No column holds a visitor address, a user agent, or a per-sign-in record (§1.4).

### 1.2 Size and count limits

| Rule | Value | Reason |
|---|---|---|
| Widest IPv4 range | **/24** (256 addresses) | An office NAT pool rarely needs more. `netallow`'s install-wide /16 stays for platform use. |
| Narrowest IPv4 range | /32 | One NAT address, the common case. |
| Widest IPv6 range | **/48** | One site allocation. |
| Narrowest IPv6 range | /64 | Limits already key IPv6 by /64 (`rateLimitIP`), so a narrower range buys nothing. |
| Ranges per org | **8**, of which at most 4 pending | Matching scans an in-memory index (§3.4), and 8 covers multi-site SMEs. Platform may raise it to 32 (§5.3). |
| Pending ranges | expire after **72 h** unverified, then are deleted | Stops pending entries from squatting. |
| Label | ≤ 48 printable characters, never parsed | Display only. It is not written to audit (§5.2). |

Parsing goes through `netallow.Parse` (never hand-parse CIDRs; AGENTS.md). Org-specific
checks then layer on top: bits, family, and the deny list (§1.3). Add a
`netallow.ParseOrgRange` helper, or a `MinBits` option, so the /24 rule lives in one place
that KyIdentity and ky-server-base share.

### 1.3 Deny list (cloud, CGNAT and shared ranges)

A declared range is refused (`422 office_network_refused`, with a reason code) when it
**overlaps** any of the following:

1. **Not public:** RFC 1918, `100.64.0.0/10` (CGNAT, RFC 6598), loopback, link-local,
   multicast, documentation, benchmarking, `0.0.0.0/8`, `240.0.0.0/4`, ULA `fc00::/7`,
   `64:ff9b::/96` (NAT64), `2002::/16` (6to4), Teredo `2001::/32`, and the rest of IANA's
   special-purpose registry. Hosted `ClientIP` is always public (ingress trust, tenancy spec
   2026-11-29), so a private range is either a typo or an attempt to match a proxy.
2. **Cloud and hosting** (published machine-readable lists): AWS `ip-ranges.json`, Google
   Cloud `cloud.json`, Azure service tags, Oracle Cloud, DigitalOcean, Linode/Akamai,
   Hetzner, OVH and Scaleway where published. Also Cloudflare's published ranges, including
   WARP egress.
3. **Anonymising relays:** Apple iCloud Private Relay egress (`egress-ip-ranges.csv`),
   Cloudflare WARP, and Tor exits (the published bulk exit list, at release time).
4. **Our own edge:** the install's `TRUSTED_PROXY_CIDRS` and the cell's load-balancer ranges.
   Matching a proxy would exempt everybody.

The lists are vendored into a generated Go file (`internal/officedeny/ranges_gen.go`) by
`scripts/refresh-office-denylist`. CI runs that script weekly and opens a PR when a list
changes. A stale list fails open on new cloud ranges, never closed, and the residual-risk
table (§7.3) carries that. Lists are reference data, not visitor data. Mobile-carrier CGNAT
outside 100.64/10 and commercial VPN exits are **not** reliably listable. §2.3 and §3 cover
them with crowding detection and the account-scoped match.

A range already stored is re-checked whenever the deny list changes. A match moves it to
`suspended` with reason `denylisted`. Its org admins are notified and the platform sees it
in the crowding report (§5.3).

### 1.4 How this squares with the hosted IP privacy rule

The rule (AGENTS.md, owner 11 Dec 2026) bans persisting **visitor** addresses. Only
ephemeral 24 h-rotating keyed hashes may exist, and they live in memory. This design keeps
that rule:

- **A declared range is org configuration, not visitor data.** An Org Admin enters it
  deliberately to describe the org's own infrastructure, like a custom domain's DNS
  records. The org can delete it at any time. It is never derived from, or stored next to,
  a particular sign-in.
- **Verification compares in memory.** The verifying request's `ClientIP` is tested against
  the declared prefix and discarded. The row stores `verified_by` (user id) and
  `verified_at`, never the address that verified it.
- **"Add the network I'm on" is a convenience (§5.1):** the server suggests the /24 or /48
  containing the admin's own address and shows it **only to that admin, in the response**.
  Nothing persists unless the admin saves it as a range. A saved /32 is then the office's
  egress address, declared as configuration.
- **Liveness (`last_seen_on`) is per range and per day.** It records no user and no address.
  It lets an unused range lapse (§2.4) instead of staying exempt forever.
- **No new rate-limit key contains an address.** Every new bucket is keyed by org id
  (`<limit>:org:<org_id>`) or is install-wide (`<limit>:org_all`) (§6).
- **Audit, alerts and logs carry no prefix.** They record network id, family and prefix
  length, as `admin.rate_limit_networks_configured` already does.
- **Household ranges are where it gets close.** For a Couple or Family plan on home broadband,
  a declared /32 is a household's address, which is personal data on most readings. That is
  one reason Q1 recommends **Business only**. Rows also lapse after 30 days unused and are
  deleted 90 days after lapsing.

**Pre-existing finding (out of scope, Q8).** On replicated installs, `rate_limits.bucket`
(for example `login:<rateLimitIP>`) and `login_failures.source` already store raw IPv4
addresses and IPv6 /64 prefixes in the database. The rows are short-lived and swept, but the
rule as written does not allow them. This design adds no such rows of its own. It does keep
`login_account` (per account and address, §4.4), so it inherits that existing row shape.

## 2. Verification: "confirm by signing in from it"

### 2.1 Flow

1. **Declare.** An Org Admin adds a range in Settings → Organisation → Office networks.
   This takes a fresh second-factor step-up, per OA spec P2. The row is created `pending`
   with `verify_by = now + 72 h`.
2. **Confirm by signing in from it.** The range becomes `verified` when, before
   `verify_by`, **an Org Admin of the same org** proves a fresh second factor from an address
   inside the range. Two paths count:
   - an interactive sign-in that ends in session creation (`createSessionAndRespond`) with
     a second factor. Hosted orgs require two-step on every plan;
   - the **Verify from this network** button, which runs a step-up (TOTP, push or WebAuthn)
     and then `POST …/office-networks/{id}/verify`.

   If the declaring request itself comes from inside the range (the usual case: the admin
   is in the office), the declare step-up counts and the range is verified in the same
   transaction.
3. **Effective.** Replicas pick up the new state within 15 s (§6.2). Every Org Admin of the
   org is notified by mail and an in-app notice, and so is the platform's crowding report.

Password-only or recovery-code sign-ins never verify a range, and neither do workstation,
export or staff sessions. A staff member selecting the org with `X-Ky-Org` cannot verify
one either, because staff do not sign in as customers (OA5).

### 2.2 What verification proves, and what it does not

It proves that a current Org Admin, holding a real second factor, egresses through that
range **now**. It does **not** prove the org controls the range exclusively. A coworking
space, a carrier NAT or a VPN exit all pass. Section 3's account-scoped match is therefore
the main defence. §2.3 and §2.4 narrow the gap.

### 2.3 Stopping public-range claims

| Claim | Defence |
|---|---|
| A large ISP NAT, mobile CGNAT or VPN exit | **The exemption covers only that org's own accounts (§3).** Claiming a public range buys an attacker nothing against any other org. The /24 and /48 caps and the deny list catch the listable cases. |
| Many orgs claiming the same egress (a VPN provider's exit, a carrier NAT) | **Crowding:** at most **3 orgs** may hold verified or pending ranges that contain any one address. A 4th is refused with `shared_network`, raises a platform alert, and marks the range in the crowding report. Ranges are config, so this check reads only declared data. |
| An admin on a personal VPN who verifies the VPN exit | Covered by §3: only the org's own accounts benefit, and the org's budget is seat-scaled (§4.2). |
| An attacker who compromises an Org Admin and declares a range | They need a fresh second factor (step-up). Every change notifies **all** of the org's admins and writes audit. A range only helps sign-ins to that org, which the attacker already controls. |
| Squatting pending entries | At most 4 pending per org, and they expire in 72 h. |

### 2.4 Liveness and lapse

On each successful session creation the server checks, in memory, whether `ClientIP` falls
in one of the user's org's verified ranges. If it does, and this replica has not yet marked
that range today, it runs
`UPDATE … SET last_seen_on = CURRENT_DATE WHERE id = ? AND last_seen_on < CURRENT_DATE`.
That is at most one write per range per replica per day.

A daily maintenance pass under a lease (`office-networks-lapse`):

- moves a `verified` range with `last_seen_on` older than **30 days** to `lapsed`. A lapsed
  range is no longer exempt, and the next qualifying admin sign-in from it re-verifies it;
- deletes a `lapsed` range after **90 days**;
- deletes an expired `pending` range.

Each step writes a `system` audit row and notifies the org's admins.

## 3. Matching a request to an org before authentication

### 3.1 Options

The problem is that login/start and PoW happen before identity is known.

| Option | Rule | Attacker inside a claimed range | Attacker outside, naming a victim org's accounts | Verdict |
|---|---|---|---|---|
| **A. Account only** | Use the org of the named account (by username or email domain) | Gets the budget too | **Spends the victim org's budget from anywhere.** That drains the victim office's allowance and multiplies spray capacity against the victim's accounts. | **Rejected** |
| **B. Range only** | Use the org whose verified range contains `ClientIP` | Can spray **every account on the platform** at the org's budget | No gain: they cannot egress from the range | **Rejected** for credential routes |
| **C. Both (recommended)** | The address is inside a verified range of org X **and** the named account belongs to org X | Can use the budget only against **org X's own accounts**. Other names fall back to per-address limits. | No gain | **Recommended** |

**Why not email domain.** Under D5 the username is the sign-in email. Many Krotri members
use the shared mailbox domain, which says nothing about their org, and only orgs with
verified custom domains could be mapped. Lookup by username covers everyone at the cost of
one indexed read, and that read runs only for addresses already inside a verified range
(§3.4).

### 3.2 The rule per route

A request is **org-matched to X** when all of these hold:

1. `ClientIP`, resolved through trusted proxies only, so a forged `X-Forwarded-For` claims
   nothing, falls inside a `verified` range of org X;
2. org X is `active` and its plan is eligible (Q1);
3. the request names an account, and that account's `org_id = X`. Accounts in any state
   count: pending, locked and inactive alike. A state check here would leak account state
   through the budget.

| Route | Account source | Match |
|---|---|---|
| `GET /api/auth/pow?purpose=login&account=A` | `account` query | C. Other purposes are never matched. |
| `POST …/opaque/login/start` | `powAccount(r, username)`, the name the proof is bound to | C |
| `POST …/opaque/login/finish` | the account bound to the login handle (from the sealed `opaque_logins` state; a finish cannot name a different account) | C |
| `POST …/opaque/legacy/finish` | the same handle | C |
| MFA: TOTP verify, push finish and poll, WebAuthn begin and verify; `push_respond` | the MFA token's user, or the session user | C, with an authenticated identity |
| Hosted passkey `login/begin`, `login/finish` | `Address` in the body | C |
| `GET /oauth/authorize` with a session (`OptionalAuth`) | the session user | C |
| `GET /oauth/authorize` without a session | none | **B, restricted:** the most specific verified range containing the address wins, with ties going to the earliest `verified_at`. Allowed only because authorize checks no secret (§3.3). |
| Multi-tenant IPv6 `/48` pre-auth budget | the route's own account source, as above | C. The `/48` check moves into the match step for addresses inside a verified IPv6 range (§4.3). |

### 3.3 Abuse analysis of the recommendation

**An attacker inside org X's range** (malware on an office PC, or a guest on Wi-Fi behind
the same NAT):

- **Org X's accounts.** They get X's budget instead of the 100 + 900 an hour of today's
  per-address limits. They are still bounded by:
  - `login_account` (10, then 0.2/s per account and address), restored for matched requests
    (§4.4);
  - the per-(account, address) lockout after `MaxFailedLogins` in 15 minutes;
  - the account-wide `*` count. At 50 it sticks and refuses password-only sessions;
  - spray pricing, which stays name- and outcome-keyed, never by org (AGENTS.md);
  - mandatory two-step on every hosted plan, so a guessed password alone never yields a
    session.

  The ceiling is therefore roughly `min(B × 60, seats × MaxFailedLogins × 4)` guesses an
  hour, and none of them yields a session without the second factor.
- **Other orgs' accounts.** They fall to the per-address limits, exactly as today.
- **Draining X's budget** pushes X's honest users back to today's per-address limits.
  Sign-in still works, only slower. The `office_budget_exhausted` alert (§5.2) fires when
  the bucket empties with a failure ratio above 50 %.
- **Locking colleagues out at the office address.** This is possible, but it is a
  pre-existing property of address-keyed lockout behind one NAT and is unchanged here.
- **Membership oracle.** Once the per-address limit would refuse, a member name still gets
  X's budget and a non-member name does not, so an insider can test whether a name belongs
  to org X. This is accepted: the information is mostly known inside the office, and the
  oracle is invisible from outside a verified range.

**An attacker using a victim org's range** has to egress from it. When the victim declared
a shared egress (coworking, carrier NAT), anyone at that egress counts as an insider for the
victim's accounts only. That is why the deny list, crowding check, prefix caps, seat-scaled
budget and lapse exist. The residual is in §7.3.

**An attacker's own org claiming a public range to escape limits** gains budget only for
its own accounts. That is useless for spraying or stuffing anyone else.

**Unauthenticated authorize (rule B)** creates a pending authorization interaction (5-minute
life, capped near 10,000 instance-wide). Nobody guesses a credential there. An insider can
spend X's authorize budget and add interactions, bounded by X's bucket and the install-wide
`authorize:org_all` cap (§4.2). In a coworking space, a second org can verify a more
specific range and take the unauthenticated authorize spend for that address. That costs
the first org only its authorize exemption for first sign-ins, which falls back to today's
300 burst then 5/s. Authenticated authorize uses rule C.

### 3.4 Matching mechanics

- **In-memory index per replica.** It holds all `verified` ranges, sorted by family and
  prefix, as an immutable snapshot behind `atomic.Pointer`. A lookup is a binary search
  plus a containment scan. Today's `officeIP` cost profile is kept: requests from outside
  every verified range pay one lookup and nothing else.
- **Account → org.** This runs only when the address falls inside at least one range. It is
  a point read `SELECT org_id FROM users WHERE username = ?` on the reader pool. In front of
  it sits a bounded LRU (10,000 entries, 60 s TTL, negative entries too), keyed by
  `HMAC(process key, lowercased name)` so the cache holds no plaintext names. When every org
  that matches the address is the account's own, the read is skipped.
- **Where it runs.** For login/start, the read runs after `requirePoW`, so it sits behind a
  solved proof. For `GET /api/auth/pow`, an in-memory per-address pre-check (burst 600,
  10/s, local only) bounds reads from inside a range before the lookup.
- **`loginGate`** still peeks before the body is read. It skips the peek when the address is
  inside any verified range, as today's office path does. The handler then decides between
  the org budget and per-address limits.

## 4. Budgets

### 4.1 The rule

An org-matched request draws on **its org's bucket for that limit** (`<limit>:org:<org_id>`)
**and** the install-wide bucket (`<limit>:org_all`). If either is spent, it meets its
ordinary per-address bucket, exactly as `allowPerIP` does today. Matching never refuses a
request that the per-address limit would admit.

`allowPerIP` keeps that shape. Today's single `officeIP` test becomes
`orgMatch(r, account) (orgID, ok)`. A matched request counts as exempted only when the org
bucket admitted it.

### 4.2 Sizes

Let **B** be an org's sign-in budget per minute.

- **Default:** `B = clamp(ceil(1.5 × max_seats), 25, 300)`. A 200-seat org gets 300, and a
  10-seat org gets 25.
- **Org Admin** may lower B, to a minimum of 0 (no exemption). They may not raise it above
  the default. The value is stored in `orgs.office_budget`.
- **Platform ceiling:** operators may set `orgs.office_budget_ceiling` up to **1,000** per
  minute for one org. The Org Admin's value is then capped at that ceiling instead of the
  default. Anything above 1,000 needs a code change and a re-check of the sizing below.

Each limit spends `m × B` per minute, as a burst of `m × B`, where `m` reflects how many
requests one person makes in one sign-in:

| Limit | m | Matched routes | Burst at B = 300 | Install-wide `org_all` cap per minute |
|---|---|---|---|---|
| `pow` | 4 | `GET /api/auth/pow`, purpose `login` (typing pauses refetch) | 1,200 | 6,000 |
| `login` | 1 | login/start | 300 | 3,000 |
| `login_finish` | 1 | login/finish, legacy/finish | 300 | 3,000 |
| `mfa` | 2 | TOTP verify, push finish, WebAuthn begin/verify | 600 | 6,000 |
| `push_poll` | 30 | push poll (about 1/s while waiting) | 9,000 | 30,000 |
| `push_respond` | 1 | push respond | 300 | 3,000 |
| `hosted_passkey_login` (new name, §4.3) | 2 | hosted passkey login/begin, login/finish | 600 | 6,000 |
| `authorize:ip` | 3 | authorize (one per app opened) | 900 | **1,500** |
| `preauth_ipv6` | 6 | the /48 budget for every matched pre-auth route | 1,800 | 18,000 |

**Sizing checks.** These replace the comment on `officeBudget`.

- **Pending authorizations.** At 1,500 per minute × 5 minutes, `authorize:org_all` admits at
  most 7,500 interactions, under the 9,999 reclaim point. That leaves 2,500 for
  per-address traffic.
- **Lockout rows.** Under rule C, matched login/start creates `login_failures` rows only for
  real accounts of the matched org, so their number is bounded by seat counts, not by B.
- **Limiter map and table.** Org buckets add about 9 keys per active org. Org-keyed buckets
  are not per-address, so `overflowKey` gives them no overflow bucket. At the
  `rate_limits` cap they are refused, and the request falls back to its per-address bucket.
  The fallback never widens: this matches `TestOverflowNeverWidensAccountLimits`.

### 4.3 Which endpoints follow the exemption

| Endpoint | Follows? | Reason |
|---|---|---|
| `GET /api/auth/pow` (login) | **Yes** (owner) | It is the hidden bottleneck. PoW address pressure is also masked for matched requests (`powSource` returns `""` as for offices today), while account and spray pressure still apply. |
| login/start | **Yes** (owner) | The lockout reservation, the `*` count and `login_account` bound guesses. |
| login/finish | **Yes** | A finish needs a live handle from a start that already passed the org budget, and the guess is counted at start (OPAQUE). So a finish adds no guessing capacity. Without it, an org with B above 300 per minute, or several orgs sharing one coworking address, is limited by finish. Cost: for addresses inside a range, the handle's account is resolved before the limiter. The non-office path is unchanged, and the shared bucket is still spent in `TakeOpaqueLogin`'s statement. |
| MFA (TOTP, push, WebAuthn) | **Yes** (as today) | The account is known. `ReserveMFAAttempt` per token and the account-wide `""` lockout are reserved before the proof. |
| `mfa_recovery` | **No** | Recovery is rare and high-value, and it keeps its own limiter and PoW. |
| Hosted passkey login/begin and login/finish | **Yes** | By the §0.1 arithmetic, a 200-user passkey office waits about 10 minutes today. A passkey cannot be guessed. Begin issues one challenge per account, and the implementation must confirm, or add, a per-account cap on outstanding challenges with a test before the exemption ships. Split the bucket: login routes use `hosted_passkey_login`, and enroll begin/finish keep `hosted_passkey`, not exempt. |
| `preauth_ipv6` /48 | **Yes**, for matched requests | Otherwise an IPv6 office meets the 60 burst then 2/s ceiling. |
| `authorize:ip` | **Yes** (as today), rule C with a session, rule B without | §3.3 |
| Step-up, device, onboarding, reset, forgot, token, per-account, per-browser and instance-wide limiters | **No** | As today (AGENTS.md office-networks rule). |

### 4.4 Per-account limits always apply

Today, a listed office skips `login_account` (`allowLogin`). For org-matched requests this
design **restores it**: 10, then 0.2/s per account and address. It is per person, so it
never throttles an honest office. It also keeps the owner's "per-account limits unchanged"
literally true. Lockout, the account-wide `*` count, `ReserveMFAAttempt`, spray pricing and
the second factor are untouched. Q5 asks whether the install-wide platform list should
restore it too.

### 4.5 The 200-user office under this design

B = 300, one IPv4 NAT address, all 200 users within one minute:

- PoW: about 600 challenges, against a burst of 1,200. No wait.
- login/start: 200 against 300. No wait.
- login/finish: 200 against 300. No wait.
- TOTP: 200 to 400 against 600. No wait.
- authorize: 600 against 900. No wait.

Limiter-induced delay is **0 s, against about 16 minutes today.** A 1,000-seat org with a
platform ceiling of 1,000 behaves the same.

## 5. Admin UI, API, audit and platform overrides

### 5.1 Org Admin API

All routes sit under `/api/user/org-admin/`. The org is derived from the authenticated
subject, and any alternate org header, body or query value is refused (OA spec §3). They
need live Org Admin authority, an MFA session, and a non-export browser session. Every
mutation needs a fresh second-factor step-up bound to the operation (P2). Responses are
JSON and `no-store`.

| Method and path | Body | Effect |
|---|---|---|
| `GET …/office-networks` | none | `{networks:[{id,prefix,label,state,verifyBy,verifiedAt,lastSeenOn}], budget:{perMinute, default, ceiling, available}, here:{matches:id\|null, suggested:"203.0.113.0/24"}}`. `available` reads the org bucket's GCRA `tat`, not a count of sign-ins. `here` derives from the caller's own address, is shown only to them and is not persisted. |
| `POST …/office-networks` | `{prefix, label}` | Validates (§1.2, §1.3, §2.3), then creates `pending`, or `verified` in the same transaction when the caller is inside. Returns `201`, or `422 office_network_refused` with `reason` ∈ `too_broad`, `too_narrow`, `not_public`, `cloud`, `relay`, `proxy`, `shared_network`, `limit`, `duplicate`. |
| `POST …/office-networks/{id}/verify` | none | Verifies when `ClientIP` is inside. Otherwise `409 not_inside_network`, with the same body whether the range exists or not. |
| `PATCH …/office-networks/{id}` | `{label}` | Label only. Changing a prefix means removing the range and adding it again. |
| `DELETE …/office-networks/{id}` | none | Removes it. Effective on every replica within 15 s. |
| `PUT …/office-networks/budget` | `{perMinute}` | From 0 up to the default, or up to the platform ceiling when one is set. Out of range is `422`. |

Writes take the org write scope. They bump the row `revision` and the install counter
(§6.2) and write their audit row in the same transaction (the `event.Row` pattern). An
`If-Match: <revision>` header guards concurrent edits.

**UI** (Settings → Organisation → Office networks, Org Admin only):

- a table of label, range, state badge, last seen and actions;
- an **Add the network I'm on** button, pre-filled from `here.suggested`, where the admin
  can narrow it to /32;
- **Add a range** (CIDR text field) and **Verify from this network**;
- a budget slider, with the default and ceiling shown and a meter for the current budget.

Copy: "List only networks your organisation alone uses. Never guest Wi-Fi, a coworking
space, a VPN or mobile data." On refusal, the UI names the reason in plain language and
never names another org.

### 5.2 Audit and alerts

All audit rows are org-scoped and contain no addresses or labels.

| Action | Outcome | Details |
|---|---|---|
| `org_admin.office_network_added` | success | `networkId`, `family`, `bits`, `state` |
| `org_admin.office_network_refused` | failure (carries `ipHash`, per existing rule) | `reason`, `family`, `bits` |
| `org_admin.office_network_verified` | success | `networkId`, `method` ∈ `sign_in`, `step_up` |
| `org_admin.office_network_label_changed` | success | `networkId` |
| `org_admin.office_network_removed` | success | `networkId` |
| `org_admin.office_budget_changed` | success | `from`, `to` |
| `system.office_network_lapsed` / `_expired` / `_deleted` | success | `networkId` |
| `staff.office_network_suspended` / `_unsuspended` | success | `networkId`, `reason` ∈ `abuse`, `denylisted`, `shared_network`, `customer_request` |
| `staff.office_budget_ceiling_changed` | success | `from`, `to` |

Every change mails all of the org's Org Admins and adds an in-app notice. This matches the
OA spec's Q6 "unilateral, audited and notified" rule.

Alerts use the existing `alerts` table with opaque ids:

- `office_budget_exhausted`: an org bucket is empty for 3 or more consecutive minutes with a
  login failure ratio above 50 %. It goes to the org's admins and the platform.
- `office_network_crowded`: a refusal for `shared_network`. Platform only.

### 5.3 What platform operators keep

These are platform routes, `permAdmin` with step-up, audited in the selected org's trail:

- **Suspend or unsuspend** any org's range, with a reason code. The org admins are notified.
- **Raise one org's ceiling** to at most 1,000 per minute, or raise its range count to at
  most 32.
- **A kill switch:** `KYIDENTITY_ORG_OFFICE_NETWORKS=off` makes the whole feature match
  nothing, and replicas follow within 15 s through the counter.
- **A crowding report:** ranges that matched the deny list, were refused for
  `shared_network`, or keep exhausting their budget. It shows ids, org, family and bits. It
  shows a prefix only to the platform operator, who needs it to act.
- **The install-wide list** (`/api/admin/rate-limit-networks`) stays for staff networks. In
  multi-tenant mode, Q4 recommends that it match only accounts in the `staff` or `default`
  org (rule C applied to the platform's own list), so a staff office cannot raise limits
  for customer accounts.

Operators **cannot** verify a customer range, because verification needs a customer Org
Admin's own sign-in. They also cannot add ranges to a customer org, unless the interim in
Q2 is approved.

## 6. Multi-replica behaviour and the shared store

### 6.1 Buckets

The new buckets go through `allowRateLimit`, so with `config.Replicated` there is one GCRA
row per key in `rate_limits`, shared by every replica:

- `<limit>:org:<org_id>`, one per org and limit;
- `<limit>:org_all`, one per limit.

Both keys hold only an org id or nothing, so **no address is written by the new path.** The
in-memory bucket still goes first, so a flood is refused without a query. A database error
refuses the org path, which falls back to the per-address path, and that path then applies
its own rules. On the login/start fast path (`chainRates` / `ReservePasswordAttempt`), a
matched request uses `allowLogin`'s non-atomic path, as offices do today. Folding org
buckets into the atomic statement is allowed later if profiling asks for it.

### 6.2 Configuration propagation

- Each write bumps `system_settings.office_networks_revision` in its own transaction.
- Every replica reads that one integer every **15 s**. On a change it rebuilds the index from
  `SELECT id, org_id, prefix FROM org_office_networks WHERE state = 'verified'` joined to
  active, eligible orgs. The writing replica swaps its index at once.
- So a removal or suspension takes effect everywhere within 15 s. A failed re-read keeps the
  current index and logs. At startup, a failed read starts with an **empty** index: fewer
  exemptions, never more, as `reloadExemptNetworks` does.
- Org suspension or deletion drops the org's ranges from the index through the same counter,
  because the org status write bumps it.

### 6.3 Request-path state

- The account → org LRU and the per-replica "last seen today" marks are process memory.
  They hold no address.
- No new table or column holds a visitor address or a hash of one. Verification and
  liveness compare in memory.

## 7. Threat model and residual risks

### 7.1 Assets

- Sign-in availability for an office.
- Guess resistance for accounts.
- The `authorization_interactions` capacity.
- Visitor IP privacy.
- The integrity of an org's range list.

### 7.2 Threats and controls

| # | Threat | Control |
|---|---|---|
| T1 | Spray from inside a range against that org | `login_account`, lockout, `*` count, spray pricing, mandatory two-step, seat-scaled B, exhaustion alert |
| T2 | Spray against other orgs from a claimed range | Rule C: other orgs' names get per-address limits |
| T3 | Claiming a public, VPN or cloud range | Deny list, /24 and /48 caps, crowding ≤ 3, account-scoped benefit, lapse, platform suspend |
| T4 | Forged `X-Forwarded-For` | `ClientIP` comes through trusted proxies only; multi-tenant config refuses broad trust |
| T5 | A compromised Org Admin adds a range | Step-up; every admin notified; audit; benefit limited to that org |
| T6 | Draining an org's budget (DoS of the exemption) | Fallback to per-address limits; alert; the admin can remove the range |
| T7 | Filling the pending-authorization table | Per-org bucket and `authorize:org_all` at 1,500 per minute |
| T8 | DB load from account → org lookups | Only for addresses inside a range; behind PoW on login/start; LRU; per-address pre-check on `/pow` |
| T9 | Learning other orgs' ranges | Refusals never name an org; `shared_network` says only "shared"; ranges are visible only to their own org's admins and the platform |
| T10 | Persisting visitor addresses | §1.4; buckets keyed by org; audit carries no prefix; privacy canary test (§8) |
| T11 | Stale ranges staying exempt | 30-day lapse, 90-day deletion, restore resets them to pending |

### 7.3 Residual risks

1. **A shared egress declared in good faith** (coworking, a building NAT): anyone there can
   use that org's budget against that org's accounts. Bounded by T1's controls.
2. **Insider membership oracle** (§3.3). Accepted.
3. **Insiders can lock colleagues out at the office address.** Pre-existing behaviour.
4. **The deny list lags new cloud and VPN ranges** by up to a week. Unlistable mobile CGNAT
   and VPN exits get through, which is mitigated by T3.
5. **A more specific co-tenant range takes unauthenticated authorize spend** at a shared
   address (§3.3). Cost: today's per-address authorize limit.
6. **Removal propagates in up to 15 s.**
7. **The raw rate-limit and lockout keys in the DB** are a pre-existing issue (§1.4, Q8).
8. **Org Admin is not built yet** (Q2). Without it, the feature cannot ship as specified.

## 8. Test plan

**Unit tests (`internal/api/org_office_networks_test.go`, `internal/officedeny`):**

- Parsing: /23 is refused and /24 accepted; IPv6 /47 is refused and /48–/64 accepted;
  IPv4-mapped ranges and loopback are refused through `netallow`. Every deny-list category
  has a representative range, plus a range that overlaps one rather than sitting inside it.
  Trusted proxy ranges are refused.
- Limits: a 9th range and a 5th pending range are refused. Pending ranges expire after
  72 h. A 4th org over one address is refused with `shared_network`, and that refusal names
  no org.
- Verification:
  - declaring from inside verifies at once;
  - declaring from outside stays pending, and `/verify` from outside gives the same `409`
    whether the range exists or not;
  - an Org Admin's two-step sign-in from inside verifies, while an ordinary member, a
    password-only, recovery, staff or export session does not;
  - a lapsed range re-verifies on the next admin sign-in;
  - restore resets ranges to `pending`.
- Matching, a table test over the §3.2 matrix:
  - in-range with an own-org account gets the org bucket;
  - in-range with another org's account, or an unknown name, gets per-address limits;
  - an own-org account from outside gets per-address limits;
  - a suspended or deleted org, or an ineligible plan, gets per-address limits;
  - unauthenticated authorize chooses the most specific range;
  - authenticated authorize uses the session's org;
  - a forged `X-Forwarded-For` from an untrusted peer matches nothing.
- Budgets:
  - default B for 1, 10, 200 and 1,000 seats;
  - the Org Admin can lower B but not raise it;
  - the platform ceiling caps at 1,000;
  - an exhausted org bucket, and an exhausted `org_all`, both fall back to per-address
    limits and never refuse what those limits allow;
  - org keys at the `rate_limits` cap are refused and fall back, with no overflow bucket
    (extend `TestOverflowNeverWidensAccountLimits`).
- Per-account limits: a matched office still meets `login_account` after 10 rapid starts for
  one name; lockout, the `*` count and `ReserveMFAAttempt` behave as before (extend the
  `TestConcurrentOffice*` cases).
- PoW: matched `/pow?purpose=login` uses the org bucket and masked address pressure; spray
  pricing still rises with failed finishes. Other purposes are never matched. Update
  `TestPoWGuardsExpensiveRoutesBeforeTheirWork` for the route-order change.
- Hosted passkey: the split bucket, the per-account cap on outstanding challenges, and enroll
  routes that stay unexempt.

**The 200-user office load case (`TestOrgOfficeTwoHundredUsers`)**, on a fake clock:

- One Business org with 200 seats and B = 300, one verified /32. All 200 accounts sign in
  from that address through a trusted proxy, inside one simulated minute.
- Each user: 3 PoW fetches, login/start, login/finish, TOTP verify, then 3 authorizes. Run
  a password-only variant and a passkey variant.
- Assert **zero 429s** and no limiter-induced wait.
- **Control:** the same run without the range reproduces today's figures: about 400 s on the
  login ceiling, about 950 s on MFA and about 617 s on passkey. This pins the baseline the
  feature improves on.
- **Adversarial variant:** 50 names from another org mixed in from the same address. They
  meet per-address limits, and the org's 200 users still finish without a 429.
- **Exhaustion variant:** an insider sprays org names until the bucket empties. Honest users
  then see today's per-address behaviour (no worse than the control), and
  `office_budget_exhausted` fires.

**Replicas (Postgres, `-tags postgres`):**

- Two servers on one database, 100 users each through each replica: total spend from
  `login:org:<id>` equals the single-replica total, and neither replica over-admits.
- A removal on replica A stops matching on replica B within 15 s, using
  `LeaseTicksForTest`-style injected ticks rather than a real sleep.
- At startup, a failed index read gives an empty index.

**Privacy:**

- Extend `TestLogPrivacyCanaryEndToEnd`: a canary visitor address inside a declared range
  (for example `203.0.113.57` within `203.0.113.0/24`) signs in, verifies, and triggers
  lapse and alerts. Then assert that the canary string appears in no new table, audit row,
  alert, log line or `rate_limits` key created by the org path.
- Extend `TestLogPrivacyASTGuard` to the new handlers.

**Web:**

- Vitest for the Office networks page: suggestion, narrowing, refusal copy and budget
  bounds.
- An e2e step in `web/e2e/` for add → verify → remove with step-up.

## 9. Rollout

1. Org Admin (OA spec) ships first: `org_member_roles`, live authority, step-up proofs.
2. Migration, the store, the deny-list generator and the index, with the feature dark (kill
   switch off).
3. Matching and budgets behind the switch, with the tests above. Update the AGENTS.md
   office-networks paragraph, `docs/RUNNING.md` and the ky-server-base parity note.
4. The UI and notifications. Enable the feature per cell.
5. Rollback is the kill switch: ranges stay stored, and nothing matches.

## 10. Open questions for the owner

| # | Question | Recommendation |
|---|---|---|
| Q1 | Which plans get office networks? The OA spec allows Couple, Family and Business. | **Business only.** Households gain little, and a household /32 is closest to personal data (§1.4). |
| Q2 | Org Admin is design-only on master. If it slips past launch, how do customers get ranges? | **An interim staff path:** staff add a range for an org on the customer's verified request (`staffOrgRoute`, step-up, audited). It stays `pending` until an org **member** with two-step signs in from it, and it is replaced by Org Admin once that ships. |
| Q3 | Overlapping ranges between orgs: allow or refuse? | **Allow up to 3 orgs per address.** Rule C keeps each org's budget to its own accounts, coworking spaces are real, and a 4th claim is a strong public-egress signal. |
| Q4 | Should the platform's install-wide list keep exempting **any** account in multi-tenant mode? | **No.** Restrict it to `staff`/`default` org accounts in multi-tenant mode. Single-tenant is unchanged. |
| Q5 | Restore `login_account` for the install-wide list too (it is skipped today)? | **Yes**, for consistency with "per-account limits always apply". It never throttles an honest office. |
| Q6 | Default budget and ceiling: `clamp(1.5 × seats, 25, 300)` per minute, with a platform ceiling of 1,000? | **Yes.** It covers the 200-user case with no wait and keeps small orgs' insider blast radius small. |
| Q7 | Deny-list sources: vendored published lists only, or add an ASN database to catch mobile carriers and VPNs? | **Vendored lists at launch**, refreshed weekly by CI. Revisit an ASN source (licence and freshness) after launch data. |
| Q8 | Pre-existing: replicated `rate_limits` keys and `login_failures.source` hold raw IPv4 addresses and IPv6 /64 prefixes in the DB, against the hosted IP rule. Fix it here? | **Separately.** It needs a replica-shared rotating key, which is a design of its own. Track it as its own issue before launch. |
| Q9 | Lapse after 30 days unseen, and deletion 90 days later? | **Yes.** Offices that close or change ISP stop being exempt without anyone acting. |
