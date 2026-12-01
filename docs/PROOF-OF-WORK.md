# Proof of work

[Product overview](../README.md) · [Security](../SECURITY.md)

KyIdentity asks a client to spend a little CPU before it spends a lot. Every password check
is an Argon2id hash (64 MiB, t=3, p=4), at most 8 at once per replica. Without a cost on the
caller's side, a flood that stays under the per-address limits fills those slots and real
users get `503`. Mail and sign-up routes have a cost of their own, so they are covered too.

The server code is `internal/auth/pow.go` (challenge, verification, difficulty, metrics)
and `internal/api/pow.go` (routes). The browser solver is `web/src/pow.ts` and
`web/src/pow.worker.ts`. It is ported from ky_server_base's CAPTCHA (`internal/auth/pow.go`,
`web/src/components/CaptchaWidget.tsx`).

## Protected routes

| Route | Purpose | Account field |
|---|---|---|
| `POST /api/auth/login` | `login` | `username` |
| `POST /api/auth/activate` | `activate` | none |
| `POST /api/auth/password/reset` | `reset` | none |
| `POST /api/auth/password/forgot` | `forgot` | `identifier` |
| `POST /api/auth/mfa/recovery/verify` | `recovery` | none |
| `POST /api/auth/activation/resend` | `activation_resend` | `email` |
| `POST /api/auth/termination/request` | `termination` | `email` |
| `POST /api/auth/hosted-passkey/enroll/finish` | `hosted_signup` | none |

The proof check sits inside each route's rate limits and before its handler: rate limit,
then proof, then Argon2, link lookup or mail.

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
    "maxnumber":25000,"expires_at":1796140000,"signature":"<64 hex>"}
   ```

   `404` means the check is off on this server: send the request without a proof.
   The challenge endpoint is rate limited per address (60, then 1 a second).
2. Find the integer `n`, `0 <= n <= maxnumber`, with
   `lowercase_hex(SHA-256(salt + decimal(n))) == challenge`. On average that takes
   `maxnumber / 2` hashes.
3. Send the protected request with the header
   `KyIdentity-PoW: base64url(JSON of every challenge field plus "number": n)` (padding
   optional). Do this within two minutes of issue. A solution works once.
4. A missing, malformed, expired, spent, wrong-route, wrong-account or forged proof gets
   `428 {"error":"pow_required"}`. Fetch a new challenge and retry once. It is never counted
   as a failed sign-in. If the spent-challenge store is down, the answer is `503` with
   `Retry-After`.

The browser does all of this in `apiRequest(path, {pow: {purpose, account}})`.

## Difficulty

The server sizes each challenge when it issues it, from this replica's view:

- base `KYIDENTITY_POW_BASE` (default 25,000),
- doubled once each when the Argon2 slots are half busy, all busy, or have as many callers
  waiting as there are slots,
- doubled once for every fourfold of recent failures from the client's address (IPv6 /64),
  from 5 up to 3 times, and the same for failures against the named account (a wrong
  password, a dead link or a wrong recovery code that carried a valid proof),
- on mail and sign-up routes, doubled once for every fourfold of recent successful requests
  on that route from 60, up to 3 times,
- never above `KYIDENTITY_POW_CEILING` (default 300,000).

"Recent" decays with a five-minute half-life. Past 50,000 tracked keys, new addresses share
one overflow counter, so a flood of fresh addresses raises the price for all of them.

In V8 the solver runs about 300,000 hashes a second on a desktop i9-10900K (measured) and
about 260,000 on a Ryzen 7 5700U laptop (ky_server_base's measurement). A mid-range phone
should do 60,000–100,000 (an estimate, not a phone measurement). That puts the base at
about 0.1–0.25 s on average on such a phone, and the ceiling at about 2–4 s on average,
with the worst case twice that.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `KYIDENTITY_POW` | `on` | `off` turns the check off: no challenge endpoint, no header needed. |
| `KYIDENTITY_POW_BASE` | `25000` | Puzzle size with no pressure. |
| `KYIDENTITY_POW_CEILING` | `300000` | Largest puzzle; at most 2,000,000 and not below the base. |

Replicas must agree on all three; they are part of the shared configuration check.

## Keys and state

The HMAC key is `DeriveKey(encryption key, "kyidentity:pow/1")`. It is used for nothing
else, needs no new secret, and every replica already holds the encryption key. Spent salts
are rows in `pow_spent` (schema version 27) until their challenge expires. Every replica
deletes expired rows once a minute.

## Metrics

On the loopback metrics listener (`KYIDENTITY_DB_METRICS_PORT`, see
[Running](RUNNING.md#postgresql-connection-budget)), per replica:

- `kyidentity_pow_issued_total{purpose}` and `kyidentity_pow_issued_difficulty_total{purpose}`.
  The second divided by the first is the average issued size.
- `kyidentity_pow_solved_total{purpose}`.
- `kyidentity_pow_failed_total{purpose,reason}`. The reasons are `missing`, `malformed`,
  `purpose`, `signature`, `expired` (the expiry count), `work` and `replayed`.
- `kyidentity_pow_base` and `kyidentity_pow_ceiling`.

## Clients outside the browser

No first-party app posts to these routes outside the browser: KyAuth, KyPost and KyDrive
sign in through the browser OIDC flow or their own servers. The end-to-end harnesses of
KyQuickStart (`test/e2e`) and KyCalendar (`e2e/suite`) do post to `/api/auth/login` and
`/api/auth/activate` directly. Against this release they need a solver (steps 1 to 3
above, about 20 lines of Go) or a server started with `KYIDENTITY_POW=off`.
