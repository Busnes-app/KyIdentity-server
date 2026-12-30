# Proof of work

[Product overview](../README.md) · [Security](../SECURITY.md)

KyIdentity asks a client to spend a little CPU before it can try an OPAQUE password proof,
redeem a link, or trigger mail. Passwords stay on the client. The server still limits
requests and reserves lockout attempts before answering a sign-in start.

The server code is `internal/auth/pow.go` (challenge, verification, difficulty, metrics)
and `internal/api/pow.go` (routes). The browser solver is `web/src/pow.ts` and
`web/src/pow.worker.ts`. It is ported from ky_server_base's CAPTCHA (`internal/auth/pow.go`,
`web/src/components/CaptchaWidget.tsx`).

## Protected routes

| Route | Purpose | Account field |
|---|---|---|
| `POST /api/auth/opaque/login/start` | `login` | `username` |
| `POST /api/auth/opaque/register/finish` (activation link) | `activate` | none |
| `POST /api/auth/opaque/register/finish` (reset link) | `reset` | none |
| `POST /api/auth/password/forgot` | `forgot` | `identifier` |
| `POST /api/auth/mfa/recovery/verify` | `recovery` | none |
| `POST /api/auth/recovery/start` (hosted) | `forgot` | `address` |
| `POST /api/auth/recovery/redeem` (hosted) | `recovery` | none |
| `POST /api/auth/activation/resend` | `activation_resend` | `email` |
| `POST /api/auth/termination/request` | `termination` | `email` |
| `POST /api/auth/hosted-passkey/enroll/finish` | `hosted_signup` | none |

The proof check runs before the protected OPAQUE work, link lookup, or mail. The sign-in
route peeks at the address ceiling before checking the proof and spends its account and
address allowance before returning the first OPAQUE reply.

These need no proof: passkey sign-in (`/api/auth/mfa/webauthn/*`,
`/api/auth/hosted-passkey/login/*`), TOTP and push steps after a password, `/oauth/*`
(token, refresh, revoke, userinfo), discovery, JWKS, `GET /api/auth/csrf`, and every route
that needs a session.

## Protocol

1. `GET /api/auth/pow?purpose=<purpose>&account=<account>`. Send `account` with the same
   value the request body will carry in the route's account field. Case and surrounding
   spaces don't matter. Leave it out for routes without one. The answer is `no-store` JSON:

   ```json
   {"algorithm":"SHA-256","purpose":"login","salt":"<32 hex>","challenge":"<64 hex>",
    "maxnumber":25000,"expires_at":1796140000,"signature":"<64 hex>","expires_in":120}
   ```

   `busy` (true when `maxnumber` is at least `KYIDENTITY_POW_BUSY`) and `expires_in`
   (seconds) are display hints outside the signature. A client may send them back or not.

   `404` means the check is off on this server: send the request without a proof.
   The challenge endpoint is rate limited per address (60, then 1 a second).
2. Find the integer `n`, `0 <= n <= maxnumber`, with
   `lowercase_hex(SHA-256(salt + decimal(n))) == challenge`. On average that takes
   `maxnumber / 2` hashes.
3. Send the protected request with the header
   `KyIdentity-PoW: base64url(JSON of every challenge field plus "number": n)` (padding
   optional). Do this within two minutes of issue. A solution works once.
4. A missing, malformed, expired, spent, stale, wrong-route, wrong-account or forged proof gets
   `428 {"error":"pow_required"}`. Fetch a new challenge and retry once. It is never counted
   as a failed sign-in. If the spent-challenge store is down, the answer is `503` with
   `Retry-After`.

## In the browser

Each protected form opens a `PoWSession` (`usePoW` in `web/src/pow.ts`) as soon as it can
name the account: on page load for link, recovery and sign-up pages, and after a 400 ms
pause in typing the username for sign-in and forgot-password. The Web Worker usually
finishes before the user does. Submitting takes the proof, waiting for it if needed, and a
fresh solve starts at once for the next attempt. Fifteen seconds before a challenge expires,
solved or still solving, the page fetches a new one and starts again.

- **Not busy:** nothing is shown. A submit that waits more than a second shows "Checking
  this browser…" in the form's status line.
- **Busy:** `PoWCheck` shows "Checking your connection, this takes a few seconds while we're
  busy" with a labelled progress bar. The submit button gets `aria-disabled="true"` and
  `aria-describedby` pointing at the check, and the form gets `aria-busy="true"`. The button
  stays focusable, so keyboard users are never trapped, and pressing it sends nothing. The
  form's `role="status"` live region announces the start, each quarter searched and "Check
  complete". Focus is not moved when it ends. With reduced motion nothing animates.
- **Failure:** the error is shown with a "Try the check again" button.
- **JavaScript off:** the page says JavaScript is required.

The held button is only a hint. The server refuses a request without a valid proof
whatever the page shows.

Screenshots (headless Chrome, `web/e2e/pow-browser.mjs`): [not busy](ui-pow-2026-12-01/pow-invisible.png),
[busy](ui-pow-2026-12-01/pow-busy.png), [busy, done](ui-pow-2026-12-01/pow-busy-done.png).

## Difficulty

The server sizes each challenge when it issues it, from shared OPAQUE outcomes and local pressure:

- base `KYIDENTITY_POW_BASE` (default 25,000),
- doubled once each when the Argon2 slots are half busy, all busy, or have as many callers
  waiting as there are slots,
- doubled once for every fourfold of recent failures from the client's address (IPv6 /64),
  from 5 up to 3 times, and the same for failures against the named account (a wrong
  password, a dead link or a wrong recovery code that carried a valid proof),
- on mail and sign-up routes, doubled once for every fourfold of recent successful requests
  on that route from 60, up to 3 times,
- on sign-in, at least the busy size while a password spray is under way (below),
- on sign-in, straight to the ceiling once the named account's shared failure score reaches
  20 (about the pace of 50 failures in 15 minutes, spread over any addresses),
- never above `KYIDENTITY_POW_CEILING` (default 300,000).

A proof is priced again when it is spent. If the size the server would issue that client for
that account now is more than twice the proof's, the proof is `stale` (428). Otherwise
challenges fetched cheaply while the server was quiet, possibly for a victim's account, could
be solved in advance and spent after failures had raised the price. The page re-solves on its
own once.

"Recent" decays with a five-minute half-life. OPAQUE outcomes are shared and kept for 30
minutes; other routes still use local meters. Past 50,000 local keys, new addresses share
an overflow counter. Listed office networks are exempt from the sign-in address meter,
not account pricing, spray pricing, shared limits, or lockout. A multi-tenant server exempts
no network here.

In V8 the solver runs about 300,000 hashes a second on a desktop i9-10900K (measured) and
about 260,000 on a Ryzen 7 5700U laptop (ky_server_base's measurement). A mid-range phone
should do 60,000–100,000 (an estimate, not a phone measurement). That puts the base at
about 0.1–0.25 s on average on such a phone, and the ceiling at about 2–4 s on average,
with the worst case twice that.

## Password spraying

Spraying tries one common password against many accounts from many addresses, so each
account and each address sees one failure and none of the meters above moves. A rejected
finish records a failure for the typed name (known or unknown) and the start's source.
An unanswered start becomes a failure when its handle expires (60 seconds): the client
can evaluate its guess from the first reply without ever sending a finish. While a handle
is live it adds no proof-of-work or spray pressure. A success spends its own handle, but
cannot erase earlier failures. Every replica refreshes from the database every five seconds:

- **Install-wide.** When `KYIDENTITY_POW_SPRAY` (default 30) distinct names have failed
  within ten minutes, every sign-in challenge is priced at least at `KYIDENTITY_POW_BUSY`,
  so every sign-in page shows the visible check and holds the button until it is solved.
  It drops back only after the count has stayed under half the threshold for ten minutes.
- **Per typed domain.** A domain with a third of the threshold (at least 3) failing names
  in the window gets the busy size for its sign-ins on its own. The domain is what the
  client typed, recorded and applied the same way whether or not an account exists, so
  the price says nothing about which accounts exist or which organisation they belong
  to. Names without an `@` have no domain and only count install-wide.

Pressure history (migration 36) stores keyed hashes of names and source networks,
not raw names or addresses, plus the typed domain and outcome time. The maintenance
loop purges old rows once a minute. A snapshot reads at most 100,000 events; if more
are present, the sign-in price goes to the ceiling rather than ignoring pressure.
With `KYIDENTITY_POW=off`, this pricing is off; the separate audit-based `login_spray`
alert ([Audit and alerts](AUDIT-AND-ALERTS.md#alerts)) still works.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `KYIDENTITY_POW` | `on` | `off` turns the check off: no challenge endpoint, no header needed. |
| `KYIDENTITY_POW_BASE` | `25000` | Puzzle size with no pressure. |
| `KYIDENTITY_POW_CEILING` | `300000` | Largest puzzle; at most 2,000,000 and not below the base. |
| `KYIDENTITY_POW_BUSY` | `100000` | From this size a challenge is marked busy and the page shows the visible check. Default: two doublings above the base. Set it above the ceiling to never show it, or equal to the base to always show it. |
| `KYIDENTITY_POW_SPRAY` | `30` | Distinct sign-in names failing within ten minutes, install-wide, that put sign-in at the busy size (5 to 100,000). |

Replicas must agree on all five; they are part of the shared configuration check.

## Keys and state

The HMAC key is `DeriveKey(encryption key, "kyidentity:pow/1")`. It is used for nothing
else, needs no new secret, and every replica already holds the encryption key. Spent salts
are rows in `pow_spent` (schema version 27) until ten minutes after their challenge
expires. The margin covers clock differences between replicas, each of which checks expiry
by its own clock. Every replica deletes older rows once a minute.

## Metrics

On the loopback metrics listener (`KYIDENTITY_DB_METRICS_PORT`, see
[Running](RUNNING.md#postgresql-connection-budget)), per replica:

- `kyidentity_pow_issued_total{purpose}` and `kyidentity_pow_issued_difficulty_total{purpose}`.
  The second divided by the first is the average issued size.
- `kyidentity_pow_solved_total{purpose}`.
- `kyidentity_pow_failed_total{purpose,reason}`. The reasons are `missing`, `malformed`,
  `purpose`, `signature`, `expired` (the expiry count), `work`, `stale` and `replayed`.
- `kyidentity_pow_base`, `kyidentity_pow_ceiling` and `kyidentity_pow_busy`.
- `kyidentity_pow_spray_names` (distinct failing names in the window, as last read),
  `kyidentity_pow_spray_threshold`, `kyidentity_pow_spray_active` (1 while sign-in is held
  at the busy size install-wide), `kyidentity_pow_spray_domains` (typed domains held at it)
  and `kyidentity_pow_spray_raised_total` (times the install-wide state was raised).

## Clients outside the browser

No first-party app posts to these routes outside the browser: KyAuth, KyPost and KyDrive
sign in through the browser OIDC flow or their own servers. The end-to-end harnesses of
KyQuickStart (`test/e2e`) and KyCalendar (`e2e/suite`) post passwords to the routes OPAQUE
removed. They need an OPAQUE client (the Go client in `internal/opaque`, moving to
`ky-primitives`) as well as a solver (steps 1 to 3 above) or a server with `KYIDENTITY_POW=off`.
