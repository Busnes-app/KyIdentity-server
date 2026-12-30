# Security Policy

KyIdentity is the single-organization OpenID Connect provider and user directory for the KySecurity suite. This document covers disclosure, known limitations and trust boundaries, deployment, and how the server protects accounts and data.

## Reporting Security Vulnerabilities

If you discover a security vulnerability in KyIdentity, please report it responsibly via GitHub Security Advisories rather than opening a public issue.

### How to Report

1. Go to the [Security Advisories](https://github.com/Busnes-app/kyidentity-server/security/advisories) page
2. Click "Report a vulnerability"
3. Provide a detailed description, affected versions, and reproduction steps if applicable
4. Do not disclose the vulnerability publicly until a patch is available

### Disclosure Timeline

The timeline for public disclosure depends on severity:

- **Critical** (e.g., unauthenticated data access, authentication bypass, remote code execution): 30 days
- **High** (e.g., privilege escalation, cryptographic weakness): 60 days
- **Moderate** (e.g., denial of service, information disclosure): 90 days

We will:
- Acknowledge receipt of your report within 2 business days
- Provide a timeline and severity assessment
- Develop and test a patch
- Coordinate a release that includes the fix before the deadline
- Credit you in the patch release notes (unless you prefer anonymity)

This timeline assumes good-faith coordination. Patches are publicly available before any advisory is published.

### Security Advisory Credits

We acknowledge security researchers and community members who help us improve. If you'd like credit in our release notes, please let us know your preferred name or handle when reporting.

## Known Limitations & Trust Boundaries

Read these before deploying or relying on specific features.

### Hosted recovery providers

Opt-in Verify SMS/Voice sends the recovery number and code to Twilio in US1, including
EU destinations; it is not EU-only processing. SIM swaps, interception, provider compromise,
outages and fraud false positives remain risks. Local expiry, attempts, purpose/contact
binding and atomic consumption remain authoritative; provider approval grants no local
access. Reset notices go to verified email contacts and appear in the account, not by SMS
or Voice. Phone-only recovery remains allowed. Undelivered notices that reach their deadline
stay held for operator reconciliation rather than being silently dropped. Read
[the delivery and qualification guide](docs/VERIFY-RECOVERY.md) before enabling a provider.
The native Email REST adapter is not runtime-wired or production-qualified; no authenticated
complaint feed is claimed from the current documentation. The Email key is a restricted,
send-only key shared with billing (owner, 5 Dec).

### Sessions

- Browser sessions are stored server-side; the cookie carries a random token and the database keeps only its SHA-256. The cookie is `HttpOnly` and `SameSite=Lax`.
- Defaults: 24 hours absolute, 8 hours idle (`KYIDENTITY_SESSION_TTL`, `KYIDENTITY_SESSION_IDLE_TTL`). Administrators can change both within fixed bounds: 1 hour to 7 days absolute, 5 minutes to 24 hours idle.
- Expired sessions are deleted by housekeeping every 15 minutes; a session past its idle limit is refused at once.
- Sign-out deletes the session, revokes the tokens and authorization codes issued under it, and queues back-channel logout to apps that registered a receiver. Apps without one keep their own sessions until they expire. The link between an app session and a login is kept for 33 days after the browser session expires, so that signing out other sessions, an administrator revoking sessions or a password change still reaches the app; it holds the login's identifier, the app, the account and a time, and no address or browser details. See [Integration Requirements](docs/INTEGRATIONS.md#integration-requirements).

### Mobile Pairing

- A KyAuth device pairs from a QR code holding a pairing token and a 6-digit PIN, both stored only as hashes and valid for 90 seconds. The QR names the server by `KYIDENTITY_ISSUER_URL`, so the issuer must be the HTTPS address devices reach.
- Device registration is rate-limited per client address.
- Sign-in pushes name the account's username only inside an RFC 8291 sealed payload: the FCM and APNs relay body of a device that registered push keys, UnifiedPush and Ubuntu Touch push. A relay device paired without keys (an older KyAuth Android pairing) gets unsealed identifiers (user, device and challenge IDs, purpose, expiry), never the username, and the relay and Google can read them. A username too long for the fixed-size record is left out rather than enlarging it.
### UnifiedPush

- A device can register a UnifiedPush endpoint instead of an FCM token. KyIdentity then posts directly to the user's distributor (ntfy, NextPush, ...), and no relay or Google service is involved.
- The payload is RFC 8291 encrypted to keys the device holds; KyIdentity never sends a UnifiedPush payload in plaintext and refuses a registration without keys. The distributor sees **when** a sign-in request happens, the endpoint, and your server's address and origin (the VAPID subject). Bodies are padded to a fixed size, so it does not learn their length or content.
- The endpoint URL is chosen by the device, so KyIdentity treats it as untrusted: HTTPS only, no private or loopback addresses (checked at registration and again when connecting), no redirects. `KYIDENTITY_ALLOW_PRIVATE_CALLBACKS` does not apply to device-supplied endpoints, so a self-hosted distributor must be reachable at a public address.
- Endpoint URLs are capabilities and are never written to logs.

### Ubuntu Touch push

- A Linux device (`platform: "linux"`) uses UnifiedPush or `ubuntupush`; FCM is refused for it, and `ubuntupush` is refused for every other platform.
- `ubuntupush` posts to the UBports push service (`KYIDENTITY_UBUNTU_PUSH_URL`, HTTPS only, through the same no-redirect, no-private-address client). The body carries the same RFC 8291 ciphertext as UnifiedPush, padded to a fixed size, plus a fixed notification text with no user, server or challenge details. UBports sees the token, the app id (server configuration, never device input), the ciphertext and the timing.
- An `unknown-token` reply clears the device's push target, as a 404/410 does for UnifiedPush. Tokens are never logged.

### iOS Device Attestation (App Attest)

Android pairings are graded from a Keystore attestation chain that describes the signing key itself: hardware-resident, user authentication on every use. iOS has no attestation for arbitrary Secure Enclave keys. With `KYIDENTITY_APPATTEST_APP_IDS` (KyAuth iOS by default), an iOS pairing is graded `appattest` when Apple App Attest proves the request, including its public key, was built by a genuine, unmodified KyAuth on a genuine Apple device.

**The grade rests on app integrity, not on key attestation**, so it is not MFA-grade. App Attest does not prove the signing key lives in the Secure Enclave or that each use requires user presence. An `appattest` device signs on like an unattested one: single factor (`pop`, `urn:kysignon:acr:device`), refused by mandatory MFA and by `fresh`/`max_age` app policies. Push approvals from it are unaffected.

## Deployment Security

Your deployment choices determine the actual security of KyIdentity. This section covers the configuration decisions that matter most.

### TLS & Network Binding

**KyIdentity serves plain HTTP only; it does not terminate TLS.** Put a TLS proxy (Caddy, nginx, Cloudflare Tunnel) in front of it.

`KYIDENTITY_ISSUER_URL` must be `https://` unless its host is `localhost` or a loopback IP; startup refuses anything else. An `https` issuer marks session cookies `Secure` on every response. `KYIDENTITY_SECURE_COOKIES=true` forces the flag for a loopback issuer.

Whichever proxy you use, set `TRUSTED_PROXY_CIDRS` to its address as KyIdentity sees it (below), and set `KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP` behind Cloudflare.

### KYIDENTITY_BIND: Which Interface to Publish

`KYIDENTITY_BIND` chooses the host interface that publishes port 5867. It defaults to `127.0.0.1`.

- **`127.0.0.1`** (default): loopback only, for a proxy on this host and local health checks.
- **One LAN address** (e.g. `<host-lan-ip>`): only when a proxy on another machine must reach this host.
- **`0.0.0.0`**: every interface. Rarely right: anything that can reach the port talks plain HTTP to the server.

**Better practice:** run the proxy as a container on `kypost-net` and point it at `http://KyIdentity-Server:5867`. Nothing needs publishing for the proxy, and KyIdentity sees the proxy's own container address, so `TRUSTED_PROXY_CIDRS` can name exactly that one address. Pin the proxy to a fixed address on the network so the setting stays true.

### TRUSTED_PROXY_CIDRS: Client IP Trust

Startup refuses `X-Forwarded-For` or `Forwarded` with a trusted range wider than
its private block (10/8, 172.16/12, 192.168/16 or IPv6 fc00::/7, including equivalent
IPv4-mapped ranges). Narrow `TRUSTED_PROXY_CIDRS` to the proxy's exact address
(`/32` or `/128`), or explicitly select a single-IP header your edge overwrites.
For Cloudflare use `KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP`. A single-IP
header is safe only when the proxy overwrites client input and only that proxy can
reach the KyIdentity port; merely renaming a header does not establish trust.
The installer network response and client-IP parser are unchanged.


When a reverse proxy sits in front of KyIdentity, the server sees the proxy's address as the client IP. The client address keys the per-address rate limits (sign-in, MFA, recovery codes, password reset, device registration) and is recorded in every audit event.

**If `TRUSTED_PROXY_CIDRS` is empty, forwarded headers are discarded entirely.** Every caller is keyed as the proxy, so all users share one rate-limit bucket and the audit log shows the proxy's address instead of the user's.

**If `TRUSTED_PROXY_CIDRS` is set, KyIdentity trusts `X-Forwarded-Proto` and exactly one client-address header from that CIDR.** This marks cookies `Secure` and keys lockouts off the real caller.

The address header is named by `KYIDENTITY_FORWARDED_HEADER` and defaults to `X-Forwarded-For`. Behind Cloudflare, set `KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP`.

Only one header is consulted, on purpose. Trying several in turn (`CF-Connecting-IP`, then `X-Forwarded-For`, then `X-Real-IP`) means the one your edge does not overwrite is a free-form string the client controls, and that string becomes a rate-limit bucket key and an audit-log identity. Naming the contract removes the choice.

Two further rules apply to the value:

- It must parse as an IP address. An unparseable entry is discarded and the request is attributed to the peer, so a caller cannot mint a fresh rate-limit bucket per request by sending a new nonsense value each time.
- The chain is read right to left, skipping hops inside `TRUSTED_PROXY_CIDRS`, and the first address you did not write is the client. Reading the leftmost entry instead would attribute the request to whatever the client prepended to the list; that is done only when every entry is inside your ranges (a Tunnel's `0.0.0.0/0` with `CF-Connecting-IP`), and startup refuses wide ranges with multi-hop headers. Narrow ranges still require every trusted peer to be under operator control.

**Name the proxy's address specifically, not a wide range.** Any peer inside the range you name can forge their own client IP and bypass every rate limit and lockout, including the per-address password lockout, by rotating forged addresses. Example:

- Proxy on the same host, through the published port: the container does not see `127.0.0.1` but the address Docker forwards from, typically the `kypost-net` gateway (`TRUSTED_PROXY_CIDRS=10.89.0.1/32` with the default subnet). Confirm it with the check below.
- Proxy pinned on `kypost-net`: `TRUSTED_PROXY_CIDRS=10.89.0.10/32` (replace with your proxy's actual Docker network IP)
- Cloudflare Tunnel: name the `cloudflared` connector's address when it is fixed (its container IP on the Docker network, as `/32`); `TRUSTED_PROXY_CIDRS=0.0.0.0/0` also works when only the tunnel can reach the port. Pair either with `KYIDENTITY_FORWARDED_HEADER=CF-Connecting-IP`. When every entry is inside the trusted ranges, the leftmost one is the client, so each visitor is still keyed by their own address.

### RATE_LIMIT_EXEMPT_CIDRS: office networks

Staff in one office usually reach KyIdentity from one public NAT address, so they share every per-address limit and can trip the sign-in limit together. List the office's networks in `RATE_LIMIT_EXEMPT_CIDRS` (comma-separated CIDRs or single addresses) or under **Sign-in policies → Office networks** (step-up, audited `admin.rate_limit_networks_configured`); the two lists are combined. Empty by default.

On a server with one organisation, requests from a listed network do not meet these per-address limits: the password sign-in limit (`POST /api/auth/opaque/login/start`), the OIDC authorize allowance (`GET /oauth/authorize`) and the second-factor limits (TOTP verify, passkey begin and verify, push poll and finish, and the phone's push response). Instead every listed network together shares one allowance of 300 a minute per limit; when it is spent, their requests meet the ordinary per-address limit again. One host inside an office therefore cannot make unlimited attempts, and with replicas the allowance is one for all of them. Everything else still applies: the 10-failure password lockout per account and address (which locks the guessed account, not the colleague behind the same address) and the 10-failure second-factor lockout per account, each reserved before the proof is checked so concurrent guesses cannot outrun them; every enrolled second factor; the 5 attempts per second-factor token; the recovery-code limit; step-up; the per-browser and per-account caps on pending sign-ins and the instance-wide one, and bounded hashing concurrency.

The match uses the client address resolved through `TRUSTED_PROXY_CIDRS` (above), never a header from an untrusted peer and never an address a client prepends to a trusted proxy's chain. Ranges broader than /16 (IPv4) or /48 (IPv6), loopback and invalid entries are refused: an invalid `RATE_LIMIT_EXEMPT_CIDRS` stops startup, an invalid setting is refused with 400, and a stored list that no longer parses is ignored at startup in favour of the variable.

**On a multi-tenant server the list covers much less.** An address says nothing about whose sign-in it is, so no request is exempt before the server knows the account: proof of work, the password step, authorize, device codes and the phone's push response keep their per-address limits for everyone. Only the other second-factor requests can be exempt, and only when the token the server issued after the password names an active staff account. A customer's token, or one the server does not know, counts as from any other address. The server looks up at most 300 tokens a minute per limit for all listed networks together, and reads at most four requests at a time to find one; above either, staff meet the per-address limit too. Plan for many people behind one address accordingly: until the second factor they share its ordinary limits.

**List only networks you control.** On a server with one organisation, everyone behind a listed address loses the per-address limit, so a password-spraying host there is held back by the per-account lockout and the shared office allowance: up to 10 guesses per account, within 300 attempts a minute for the whole office. Never list guest Wi-Fi, a VPN provider's exit, a shared or public network (a coworking space, a hotel, a carrier's CGNAT range) or the reverse proxy's own address: listing the proxy while `TRUSTED_PROXY_CIDRS` is unset exempts every caller. The screen shows how many requests skipped the limit since the last change or restart. With replicas, another replica picks up a change within a minute.

### Rate limiting under pressure

Rate-limit buckets live in this process's memory and are capped. When the cap is reached, **new** buckets are refused with `429` and existing ones are left alone.

The alternative — evicting buckets to make room — hands a fresh full allowance to precisely the clients currently being throttled, so a botnet large enough to fill the map can reset its own limits on demand. Shedding new arrivals is the failure mode that does not reward the attack.

This also means process-local rate limiting is a backstop, not a perimeter. A deployment expecting real volumetric abuse should throttle at the edge, where the state is shared across every instance.

This replaces the old `TRUST_PROXY_HEADERS=true`, which trusted forwarded headers on *every* connection from any peer and was only ever safe when nothing but the proxy could reach the port.

### Verification: Confirm Your Setup

**Verify rather than assume.** Sign in through the proxy from a machine whose address you know, then open the admin audit log and find your `auth.login_success` row. Its IP column is the client address KyIdentity resolved for you.

- Your own address: the proxy is trusted and forwards the header named by `KYIDENTITY_FORWARDED_HEADER`.
- The proxy's or a Docker gateway address (e.g. `10.89.0.1`): `TRUSTED_PROXY_CIDRS` does not match the proxy as KyIdentity sees it, or the proxy does not send that header. Every user then shares one rate-limit bucket.

### Secret Handling

Everything KyIdentity needs to keep secret lives in its data volume (`/data` in the container):

| File | Purpose |
|---|---|
| `kyidentity.db` (or legacy `kysignon.db`) | SQLite database |
| `encryption.key` | AES-256-GCM key for secrets at rest (`KYIDENTITY_ENCRYPTION_KEY` or `KYIDENTITY_ENCRYPTION_KEY_FILE`) |
| `secret.key` | HMAC key for CSRF tokens and signed browser cookies (`KYIDENTITY_SECRET_KEY` or `KYIDENTITY_SECRET_KEY_FILE`) |
| `jwt_rs256.key` | RSA signing key for ID and access tokens (`KYIDENTITY_RSA_KEY_PATH`) |
| `push-vapid-private.key` | VAPID key for UnifiedPush (`KYIDENTITY_VAPID_KEY_PATH`); startup refuses a mode looser than `0600`, or any access by others at a path you name |
| `push-relay-*.key` | Push relay keys from installs before the keys moved into the database (table `push_relay_keys`, sealed under the encryption key). Read once to seed the database, never written again |
| `first-run-password.txt` | One-time activation link for the bootstrap administrator, until its first sign-in (never a password) |

- Keys not supplied through the environment are generated on first start, written `0600` in a `0700` directory, and reused.
- With `KYIDENTITY_REPLICATED=true` no key is ever generated: a replica that cannot load all four stops at startup. See [Running more than one replica](docs/RUNNING.md#running-more-than-one-replica).
- A key of the wrong length is a startup error, never a silently weakened key. There is no key rotation: losing or replacing `encryption.key` makes the data sealed under it unrecoverable.
- RSA signing keys must be at least 2048 bits, whether loaded as PKCS#1 or PKCS#8. An undersized existing key is refused and preserved; startup never replaces it. See [signing-key upgrades](docs/UPGRADES-AND-RECOVERY.md#rsa-signing-key-minimum) before replacing an old key.
- **Back up the whole volume and protect it like the keys it holds.** See [docs/RESTORE.md](docs/RESTORE.md).

### First Run & Bootstrap

- When no administrator is active, KyIdentity creates one named `BOOTSTRAP_ADMIN_USER` (default `admin`), pending and with no password, and writes a one-time activation link (24 hours) to `first-run-password.txt` (mode `0600`). The administrator opens it and sets the password in the browser over OPAQUE. Only the file's path is logged. A restart before activation writes a fresh link for the same account. On a hosted server the name must start with `adm_`, and a new server with another name does not start.
- `BOOTSTRAP_ADMIN_PASS` is refused at startup: no server or file ever holds the password. `kyidentity bootstrap-admin` prints a one-time link on the operator's terminal instead; `-password` is refused. A replica (`KYIDENTITY_REPLICATED`) creates no administrator on its own and logs that `bootstrap-admin` is needed.
- The file is removed automatically after the first sign-in.
- An account flagged to replace its password (an administrator set it before OPAQUE) must choose a new one at its first sign-in, MFA included. Until it does, every session it holds can only read its own identity (`GET /api/auth/me`), step up for the change, change the password, enroll a replacement factor, or sign out. Every other API, admin APIs included, answers `403 password_change_required`; `/oauth/authorize` sends the app `interaction_required`; no authorization code or token is issued, and tokens issued earlier stop validating.
- Administrators never set or learn a password: creating an account always invites it, and a request carrying a password field is refused (below).

## Authentication & Authorization

### Login Flow

- **No server ever receives a password, or anything it can test a guess against offline.** Sign-in, step-up, activation, reset and change use OPAQUE (RFC 9807; ristretto255, 3DH, Argon2id on the client at 64 MiB, 3 iterations, parallelism 4). The browser runs it in a Web Worker; the server stores a registration record that allows no offline guessing without its OPRF seed, which is derived from the encryption key. Design: [docs/superpowers/specs/2026-12-01-opaque-design.md](docs/superpowers/specs/2026-12-01-opaque-design.md).
  - Routes: `POST /api/auth/opaque/login/start|finish`, `/api/auth/opaque/register/start|finish` (an activation or reset link is the authority), `POST /api/auth/step-up/start` then `/api/auth/step-up`, `POST /api/user/password/start` then `/api/user/password`. The server's state between start and finish is sealed, single use and lives 60 seconds.
  - Any `/api/` request whose JSON body has a `password`, `currentPassword` or `newPassword` field gets `400 password_not_accepted`; the value is never read (the one exception is the SMTP relay setting, a service credential). `POST /api/auth/login`, `/api/auth/activate` and `/api/auth/password/reset` are gone.
  - Unknown, disabled and locked accounts get a fake answer of the same shape and fail at finish exactly as a wrong password does.
  - Passwords are 12 to 1024 characters, checked in the browser. A modified client can skip that check and weakens only its own account.
  - Limits: compelled or compromised server-side code could serve web JavaScript that captures the password (native apps and KyVerify close this for their users); OPAQUE is not post-quantum (TLS's hybrid exchange is the outer layer); online guessing stays possible, which the lockout, rate limits and proof of work bound.
- 10 failures, with no 15-minute gap between them, lock the account for 15 minutes. An OPAQUE sign-in or password step-up counts as a failure from its start, because the client learns from the server's first answer whether its guess was right; a finish that proves the password takes it back. Wrong passwords count per client address (an IPv6 /64), so a stranger's guesses never lock the owner out from elsewhere; wrong second factors count for the account from every address, since only a password holder can make them. A locked account gets the same answer as a wrong password.
- Per-address rate limits cover sign-in, every MFA step, recovery codes, password reset and account-link redemption. Sign-in is limited per account and address (10, then one every 5 seconds) and per address (100, then 15 a minute), so an office behind one address can sign in together while a spray from one address stays bounded.
- An app's server calls (token, revocation, userinfo, suite directory) are limited per app once it authenticates as a confidential client; public clients and failed authentications keep the per-address limit.
- Before any password hash, link lookup or mail, these routes need a solved proof of work: password sign-in, account activation and password reset (link redemption), forgot-password, recovery codes, hosted sign-up, and the activation-resend and termination-code mails. The page solves it in a Web Worker while the user types; when the server is busy it shows a progress check and holds the submit button until it is done (a hint only: the server still refuses any request without a valid proof). The order is rate limit, then proof, then Argon2. Passkey sign-in, token endpoints, `/oauth/userinfo`, discovery, JWKS and CSRF need none. Protocol and settings: [docs/PROOF-OF-WORK.md](docs/PROOF-OF-WORK.md).
  - The server signs each challenge (HMAC-SHA256 under a key derived from the encryption key for this use only) and binds it to the route, the account the route names, the puzzle size, and a two-minute expiry. A solution works once, on any replica: its ID is spent in the shared database.
  - The puzzle is sized when it is issued. It starts low (about 100–250 ms on a mid-range phone) and doubles for each sign of pressure: busy or queued Argon2 slots, recent failures from the client's address (IPv6 /64) or against the account, and recent sign-up and mail rates. It never passes the ceiling (about 2–4 s on a phone). The phone figures are estimates from a desktop measurement, not a phone test.
  - A missing or bad proof gets `428 pow_required` and never counts as a failed sign-in, so bad proofs cannot lock anyone out.
  - It is on by default. `KYIDENTITY_POW=off` turns it off; the base, the ceiling and the busy threshold can be tuned.
  - Password spraying (one password tried on many accounts) moves no per-account or per-address meter, so every refused sign-in name is also counted install-wide in the shared database. When `KYIDENTITY_POW_SPRAY` (default 30) distinct names fail within ten minutes, every sign-in shows the visible check at the busy size until the count has stayed under half that for ten minutes; a typed email domain with many failing names gets the busy size on its own. Existing and unknown names count and are priced alike, so neither reveals whether an account exists. Administrators get a `login_spray` alert ([Audit and alerts](docs/AUDIT-AND-ALERTS.md#alerts)). Details: [docs/PROOF-OF-WORK.md](docs/PROOF-OF-WORK.md#password-spraying).
  - Proof of work makes floods dearer; it does not stop a well-funded attacker. The rate limits and lockout above still apply.

### Multi-Factor Authentication

- **TOTP** from an authenticator app.
- **Passkeys** (WebAuthn), bound to the issuer's origin.
- **Push approval** on a paired KyAuth device, with number matching. At most 5 sign-in pushes per user per hour.
- **Recovery codes:** 8 one-time codes, stored only as keyed hashes. With no other factor left, they are the only way back in. **Store them securely.**

Administrators can require enrollment for the whole organization, administrators only, or a group, with a grace period of up to 90 days.

### Roles & Authorization

- **Global roles:** `admin` (everything) and `user`.
- **Delegations** on top of `user`: `auditor` (read-only administration), `helpdesk` (recovery for ordinary users, never administrators), `app_owner` (grants and roles for the apps they own). See [Delegated administration](docs/ACCOUNTS-AND-ACCESS.md#delegated-administration).
- Permissions are computed on every request, never cached in the session. Disabling a user, demoting an administrator or changing a password revokes that user's sessions and tokens at once.
- KyIdentity refuses to disable, demote or delete the last active administrator.
- Destructive administrative operations require step-up re-authentication.

## Data Protection

### Encryption at Rest

Sealed with AES-256-GCM under a per-purpose key derived from `encryption.key`:

- TOTP secrets
- Connector credentials (suite signing secrets and SCIM bearer tokens)
- Mail (SMTP) settings
- The KyRecovery API token

Never held: passwords. Stored instead: OPAQUE registration records (`opaque_records`), which allow no offline guessing without the server's key. Hashed, not stored: session tokens (SHA-256), recovery codes (keyed HMAC). Accounts from before OPAQUE that have not upgraded hold only a keyed verifier, `HMAC(K, H)` of their old Argon2id hash with K derived from the encryption key, until they upgrade or the window closes (`KYIDENTITY_LEGACY_PASSWORDS`, docs/UPGRADES-AND-RECOVERY.md#opaque-sign-in). Presenting `H` alone never signs in or upgrades an account: a second live proof (the account's factor, or a code mailed to its verified address) must pass, and the new record is stored with that session. This is the design's bounded exception (§4.2): during the window the server receives `H`, a value it already stored. Database copies made before the upgrade still hold unkeyed hashes and allow offline cracking until they expire.

Not encrypted: account metadata (usernames, names, email addresses, roles, groups, status), client registrations, app assignments and the audit log. Anyone who can read the database file can read these.

### Encryption in Transit

- **Browsers and apps:** through your TLS proxy (see [Deployment Security](#deployment-security)).
- **Outbound calls** (SCIM and suite connectors, back-channel logout, UnifiedPush, UBports) go through one guarded client: HTTPS only, no embedded credentials, no redirects, and the destination is checked at connect time, so DNS rebinding cannot reach a refused address. Loopback, link-local and cloud-metadata addresses are always refused; private ranges are refused unless `KYIDENTITY_ALLOW_PRIVATE_CALLBACKS=true`.
- **`KYIDENTITY_ALLOW_PRIVATE_CALLBACKS=true` also allows plain `http`** for operator-supplied URLs. Use it only on a network you control, and prefer HTTPS anyway. It never applies to device-supplied push endpoints.
- **Push relays:** `PUSH_RELAY_URL` and `APNS_RELAY_URL` must be HTTPS. Unset, they point at the Busnes.app relays, which see each push's device token, challenge and device IDs and timing, never the number the user enters; set them empty to keep push traffic off them, or run your own from `workers/`. `KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE` sends Android pushes to FCM directly instead, with your own messaging-only service account (docs/RUNNING.md, Direct FCM push); the hosted build refuses every relay.
- **Certificates:** outbound TLS is verified against the container's trust store; to add a private CA, see [README step 4](docs/RUNNING.md#4-private-certificate-authority-lan-installs).

### Sensitive Data in Logs

- Logs go to standard output and standard error only; [LOGGING.md](LOGGING.md) is the contract.
- Passwords, password-derived values, client secrets, tokens, signing keys, TOTP values, recovery codes, authorization codes and raw request bodies are never logged. UnifiedPush endpoint URLs are capabilities and are never logged either.
- Audit events are kept in the database for 180 days. Audit exports redact keys that look like credentials.

## Security Headers & Defense-in-Depth

Every response carries:

- **Content-Security-Policy:** `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';` HTTPS images are allowed for custom launcher icons. The logout confirmation page widens `form-action` to the registered post-logout origin.
- **X-Content-Type-Options:** `nosniff`
- **X-Frame-Options:** `DENY`
- **Referrer-Policy:** `strict-origin-when-cross-origin`
- **Permissions-Policy:** `camera=(), microphone=(), geolocation=(), payment=()`
- **Cache-Control:** `no-store` on `/api/` and `/oauth/`

KyIdentity does not send `Strict-Transport-Security`; it does not see TLS. Set HSTS at your proxy.

## Development & Security Testing

### Testing

- Each security-relevant package keeps a `security_test.go` (`internal/api`, `config`, `crypto`, `mfa`, `oauth`, `sync`).
- Authentication changes: test bypasses (missing credentials, modified or expired tokens, revoked sessions).
- Authorization changes: test escalation (users and delegates reaching admin routes, helpdesk reaching administrators).
- Cryptographic changes: test sealing, opening and refusal of wrong keys.
- Input validation: test injection and URL validation (redirect URIs, outbound targets).

### Code Review

Security-sensitive PRs should include:

- A description of the trust boundary or attack surface.
- Why the approach is secure, or why a known limitation is acceptable.
- Tests for both the happy path and attack scenarios.
- Any assumption about the deployment (for example, "assumes a TLS proxy in `TRUSTED_PROXY_CIDRS`").

### Security-Sensitive Code

- Sign-in, sessions and CSRF: `internal/api/auth_handlers.go`, `internal/api/middleware.go`, `internal/store/sessions.go`
- Authorization: `internal/api/permissions.go`, `internal/store/delegations.go`
- MFA and passkeys: `internal/mfa/mfa.go`, `internal/webauthn/`
- OAuth/OIDC: `internal/oauth/`
- Passwords and keys: `internal/auth/password.go`, `internal/crypto/`
- Outbound requests: `internal/netguard/netguard.go`
- Client IP trust: `internal/api/middleware.go`

## Security Contacts

- **Vulnerability reports:** [GitHub Security Advisories](https://github.com/Busnes-app/kyidentity-server/security/advisories)
- **Maintainer:** [Yoshiofthewire](https://github.com/Yoshiofthewire)

## Additional Resources

- [Quickstart with Docker Compose](docs/RUNNING.md#quickstart-with-docker-compose) — `kypost-net`, issuer, proxy trust and private CA
- [Onboarding and passwords](docs/ACCOUNTS-AND-ACCESS.md#onboarding-and-passwords) — activation, password reset, lockout
- [docs/RESTORE.md](docs/RESTORE.md) — backups and restore
- [docs/VERIFYING-RELEASES.md](docs/VERIFYING-RELEASES.md) — verify a release image and rebuild its binary
- [docs/ASSURANCE-CASE.md](docs/ASSURANCE-CASE.md) — threat model and the argument that the protections above hold
- [LOGGING.md](LOGGING.md) — logging contract
- OWASP guidelines on secure development practices

## Key strength and Go TLS configuration

[docs/STRONG-CRYPTO.md](docs/STRONG-CRYPTO.md) owns key floors, migration and the
optional process TLS/Compose configuration. TOTP enrollment/verification refuses
undersized secrets while retaining existing records; attestation checks CA keys
outside TLS, including the actual trust anchor. FCM signing requires RSA-2048.
The Worker measures the exported JWK public modulus; its runtime can byte-round
`algorithm.modulusLength`. Signing retains a non-extractable key, and the native
runtime regression includes short-key refusal, valid signatures and cached tokens.
The Go policy does not configure the HTTPS edge or Cloudflare Worker TLS; those
limits are explicit and must be verified independently before a whole-project
key-strength attestation. No key, factor or recovery pin is rotated implicitly.
