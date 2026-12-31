# Running

[Product overview](../README.md) · [Standalone installation](../INSTALL.md)

Commands and unlinked file paths below are relative to the repository root.

## Quickstart with Docker Compose

### 1. Configure Environment
Clone the repository and copy the sample configuration:
```bash
[ -e .env ] || (umask 077; cp .env.example .env); chmod 600 .env   # an existing .env is kept; it holds secrets
```

Review and adjust variables in `.env`:
```ini
# Host interface for port 5867. KyIdentity serves plain HTTP only, so browsers reach it
# through a TLS proxy whatever you bind here.
KYIDENTITY_BIND=127.0.0.1

# Static container IP on shared kypost-net network
KYIDENTITY_IP=10.89.0.2

# Public URL used in issued tokens. Must be https unless the host is localhost or a
# loopback IP; startup refuses anything else.
KYIDENTITY_ISSUER_URL=https://auth.yourdomain.com

# Your TLS proxy's address as KyIdentity sees it, and nothing wider (see SECURITY.md).
TRUSTED_PROXY_CIDRS=<proxy-ip>/32
# Startup refuses wider-than-private ranges with X-Forwarded-For / Forwarded.
# A Cloudflare-only tunnel may use CF-Connecting-IP with proxy-only port access.
# Multi-tenant (KYIDENTITY_TENANCY=multi) requires it, one /32 or /128 per edge proxy
# host, and refuses KYIDENTITY_FORWARDED_HEADER=Forwarded.

# Optional: office networks that skip the per-address sign-in limit (SECURITY.md).
# RATE_LIMIT_EXEMPT_CIDRS=203.0.113.0/24

# Name of the first administrator (it sets its password through a one-time link; there is
# no BOOTSTRAP_ADMIN_PASS: KyIdentity never receives a password)
# On a hosted server (KYIDENTITY_TENANCY=multi) it must start with adm_
BOOTSTRAP_ADMIN_USER=admin

# Optional: native-push relays for KyAuth on Android (FCM) and iOS (APNs). Unset uses
# the Busnes.app relays below; an empty value turns one off, and then push MFA on that
# platform does not work (TOTP, passkeys and UnifiedPush still do). Without a
# *_RELAY_KEY the server self-registers, keeps the key sealed in its database, and
# re-registers once if the relay reports it superseded or unknown.
# PUSH_RELAY_URL=https://fcm.relay.kyauth.busnes.app
# APNS_RELAY_URL=https://apn.relay.kyauth.busnes.app

# Optional: send Android pushes to FCM directly with your own Firebase service-account key
# instead of through the FCM relay (see "Direct FCM push"). Unset changes nothing.
# KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE=/run/secrets/fcm-service-account.json

# Optional: Ubuntu Touch push (defaults shown; HTTPS only)
# KYIDENTITY_UBUNTU_PUSH_URL=https://push.ubports.com/notify
# KYIDENTITY_UBUNTU_PUSH_APPID=kyauth.busnes_kyauth
```

### 2. Start the Server
The compose file joins the external Docker network `kypost-net` (`KYPOST_NETWORK`) at the
fixed address `KYIDENTITY_IP` and does not create it; `up` fails until it exists. KyPost's
compose file creates it, so on a host that runs KyPost, start KyPost first. Otherwise create
it once:

```bash
docker network create --subnet 10.89.0.0/24 --ip-range 10.89.0.128/25 kypost-net
```

`--ip-range` keeps dynamically assigned addresses off the low, pinned ones such as
`10.89.0.2`. A KyPost added later finds a network its compose did not create and needs an
override marking `kypost-net` as `external: true`.

Published image:

```bash
docker compose up -d
```

Source install (never paste this into a published-image install: the build overlay wins over a
`KYIDENTITY_IMAGE` digest pin, and a source install must set this line before its first `up -d` on a
new checkout):

```bash
(umask 077; t=$(mktemp ./.env.XXXXXX) && touch .env \
  && cf=$({ grep '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-) && cf=${cf:-docker-compose.yml} \
  && case ":$cf:" in *:docker-compose.build.yml:*) ;; *) cf="$cf:docker-compose.build.yml";; esac \
  && { grep -v -e '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } > "$t" \
  && printf 'COMPOSE_FILE=%s\n' "$cf" >> "$t" && mv "$t" .env)
docker compose up -d
```

Update a published-image install on the rolling tag:

```bash
docker compose pull && docker compose up -d
```

A digest-pinned install (`KYIDENTITY_IMAGE` in `.env`) gets nothing from `pull`: re-run the pin recipe in
`docker-compose.yml` with the commit sha you want first, or delete that line to follow `:latest` again.

### 3. Retrieve Credentials & Log In
On first start KyIdentity writes a one-time activation link for `admin` (valid 24 hours):

```bash
docker compose cp kyidentity-server:/data/first-run-password.txt - | tar -xO
```

Open it through your TLS proxy (it points at `KYIDENTITY_ISSUER_URL`) and choose the
password in your browser; it never leaves the browser (OPAQUE). `docker compose exec
kyidentity-server kyidentity bootstrap-admin` prints a fresh link. `BOOTSTRAP_ADMIN_PASS`
is refused at startup. With the default
`KYIDENTITY_BIND`, port 5867 is published on `127.0.0.1` only: for a proxy on the same host
and the health checks below, not for browsers on other machines.

### 4. Private certificate authority (LAN installs)
KyIdentity verifies every outbound TLS connection (KyRecovery, SCIM and suite connectors,
back-channel logout, mail, push relays) against the container's trust store. To add a
private CA, put its PEM certificate in a directory and point Go's standard `SSL_CERT_DIR` at
it with an overlay file, for example `docker-compose.ca.yml`:

```yaml
services:
  kyidentity-server:
    environment:
      SSL_CERT_DIR: /etc/kyidentity/ca
    volumes:
      - ./ca:/etc/kyidentity/ca:ro
```

Append it to the `COMPOSE_FILE` chain in `.env` (for example
`COMPOSE_FILE=docker-compose.yml:docker-compose.ca.yml`), then `docker compose up -d`.
`SSL_CERT_DIR` adds the directory's certificates to the image's bundle, so public roots
(push relays, UnifiedPush endpoints) stay trusted. Use a colon to list several directories.
The files must be readable by the container's non-root user (`kyidentity`).

---

## Running more than one replica

Replicas share one Postgres database. An install on SQLite moves there with
`migrate-to-postgres` (below); backup, the restore drill and `restore` work on both.

Application replicas are not database high availability. PostgreSQL standby, failover and
fencing are yours to run (below), and so is the load balancer in front. The replica tests
prove correctness, not capacity: no user count or request rate is claimed.

Keep the clocks of all replicas synchronised (NTP). Each one stamps tokens and events with its
own clock, and the contract with the apps allows for a
[difference of 10 seconds](PROVISIONING.md#when-it-happened).

### Load balancer

- **Health check.** Probe `/readyz` actively, every second. It answers 503 while this
  replica cannot reach a writable database or is stopping. `/livez` only says the process
  runs; use it for restarts, never for routing.
- **Retries.** Retry a request on another replica only when it is idempotent (GET, HEAD)
  and its connection failed before anything was sent. Never retry after a timeout: the
  first replica may still be doing the work.
- **Timeouts.** Give the upstream at least 30 s. An ordinary request is answered within
  25 s (the request deadline, below). The few routes outside the deadline (mail sends, the
  KyRecovery pairing claim, the audit export) put their own timeouts on their outbound
  calls, but nothing bounds their database calls: on a frozen database they wait with it,
  so the proxy's timeout is what ends them. The listener's 30 s write timeout stops the
  answer being written, not the handler. Only the three backup routes need 16 minutes:
  `POST /api/admin/backup/deposit`, `POST /api/admin/backup/drill` and
  `GET /api/admin/backup/export-capsule`.
- **nginx and Nginx Proxy Manager** (described from their documentation, not run here).
  Open-source nginx, which Nginx Proxy Manager is built on, has passive checks only
  (`max_fails`, `fail_timeout`): it notices a replica after requests to it fail, and never
  reads `/readyz`, so a stopping replica stays in rotation until its listener closes.
  Active `health_check` is an NGINX Plus feature. `proxy_next_upstream error;` retries on
  another replica when the connection failed, but also when sending the request or
  reading the response header failed, so an idempotent request that reached the first
  replica may be sent again; nginx never resends POST, PATCH or LOCK unless
  `non_idempotent` is set, so leave it off, and leave `timeout` out of the list. Nginx Proxy
  Manager's proxy host forwards to one host: for several replicas, give it a host name
  that resolves to every replica, or define an `upstream` in its custom configuration
  (`/data/nginx/custom/http_top.conf`) and point the proxy host at it. A replica that
  drains still serves for its five seconds, so passive checks lose nothing during a stop;
  they do route new requests to a replica whose database is down until those requests
  fail.

### Stopping a replica

On SIGTERM a replica (`KYIDENTITY_REPLICATED=true`):

1. turns `/readyz` to 503 (`checks.server = "draining"`), stops starting scheduled
   backups and other background work, and answers new Back up now and drill requests 503;
2. keeps serving for 5 s, five one-second probes, so the load balancer takes it out;
3. closes its listener and lets requests in flight finish, for up to 5 s;
4. cancels any backup or drill still running;
5. waits up to 10 s for those, the sync worker and any sign-out it is just telling an app,
   to record their outcome and give back their leases.

That is 20 s at most. **Give replicas a 30 s grace period** (Compose
`stop_grace_period: 30s`; Kubernetes' default `terminationGracePeriodSeconds` is 30). A
single server has no drain step: 5 s for requests, then 3 s for backup work, 8 s in all,
inside Docker's default 10 s, so `docker-compose.yml` needs nothing. On a single server the
listener closes at once, so a new Back up now or drill request gets no answer at all
rather than the 503.

A Kubernetes sketch, **not executed by CI**:

```yaml
spec:
  terminationGracePeriodSeconds: 30
  containers:
    - name: kyidentity
      readinessProbe:
        httpGet: { path: /readyz, port: 5867 }
        periodSeconds: 1
        timeoutSeconds: 3      # /readyz allows its database read 2 s; the default is 1 s
        failureThreshold: 2    # two failed probes still fit inside the 5 s drain
      livenessProbe:
        httpGet: { path: /livez, port: 5867 }
        periodSeconds: 10
        failureThreshold: 6
```

### Request deadline

Store calls have no client-side deadline, so a database that freezes (a paused VM, a storage
hang) would hold requests open. Every request therefore has 25 s; one that has not been
answered by then gets `503 {"error":"request_timeout"}`. **A 503 after the deadline does not
prove the request had no effect**: the work may finish once the database answers, so check
before repeating a change. The routes that keep budgets of their own are the three backup
routes above and those that wait on another server: `POST /api/admin/backup/pair-remote`,
`GET /api/admin/audit-events/export`, `POST /api/admin/mail/test`,
`POST /api/admin/users/{id}/activation-link` and `reset-link`, and
`POST /api/admin/access-requests/{id}/approve` and `deny`. A sign-in or step-up that sends a
push waits at most 10 s for the push relays, so a relay key being renewed cannot take it
past the deadline. Sends continue in the background while the process remains running;
retry or use another factor if the replica stops before delivery. A session the database cannot look up is
answered `503 temporarily_unavailable`, never 401, and the web app then offers to retry
rather than showing the sign-in page. Browser navigations to `/oauth/authorize`,
`/oauth/logout` and `/forward/start` get that answer as JSON: without the database neither the
client nor its redirect can be checked, so there is nowhere safe to send the browser.

### Shared configuration

On Postgres, the first server to start records a fingerprint of the settings every replica
must share, in the database, and every later start compares its own. **This applies to a
single server on Postgres too**: after changing one of these settings it refuses to start
until the change is accepted. A server that differs refuses to start and names the
settings, never their values:

```
Refusing to start (exit 78): this server's configuration differs from the one recorded in the database by an earlier start: KYIDENTITY_ISSUER_URL. Use the same values on every server. After a deliberate change: stop every server, run `kyidentity accept-replica-config` once with the new values, then start them
```

That refusal, and a different encryption key, exit with status **78** (`EX_CONFIG`); every
other refused start exits 1. So a plain environment edit to a shared setting (`kubectl set
env`, a changed Compose file) never rolls out half way unnoticed: on Kubernetes the new pod
exits 78 and crash-loops while the old pods keep serving the old value. The pod's last
state shows exit code 78 and, with `terminationMessagePolicy: FallbackToLogsOnError`, the
line above (`kubectl describe pod`). Give the Deployment a `progressDeadlineSeconds` a
little longer than its startup probe allows, so `kubectl rollout status` fails at that
deadline instead of only timing out. Then roll back (`kubectl rollout undo`) or apply the
change with the steps below.

Shared: `KYIDENTITY_ISSUER_URL`, the secret and encryption keys, the RSA signing and VAPID
**public** keys (the paths may differ), `KYIDENTITY_REPLICATED`,
`KYIDENTITY_SECURE_COOKIES`, `KYIDENTITY_SESSION_TTL`, `KYIDENTITY_SESSION_IDLE_TTL`, `KYIDENTITY_AUDIT_RETENTION`,
`RATE_LIMIT_EXEMPT_CIDRS`, `KYIDENTITY_ALLOW_PRIVATE_CALLBACKS`, `PUSH_RELAY_URL`/`_KEY`,
`APNS_RELAY_URL`/`_KEY`, the content of `KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE`, `KYIDENTITY_UBUNTU_PUSH_URL`/`_APPID`, `KYIDENTITY_APP_NAME`,
`KYIDENTITY_BACKUP_DEPOSIT_INTERVAL`, `KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY`,
`KYIDENTITY_ATTESTATION_STATUS_URL`, the content of `KYIDENTITY_ATTESTATION_EXTRA_ROOTS`,
`KYIDENTITY_KYAUTH_CERT_SHA256`, `KYIDENTITY_APPATTEST_APP_IDS` and `_ALLOW_DEVELOPMENT`,
`KYIDENTITY_TENANCY`, `KYIDENTITY_POW`, `KYIDENTITY_POW_BASE`, `KYIDENTITY_POW_CEILING`, `KYIDENTITY_POW_BUSY`, `KYIDENTITY_POW_SPRAY`, `KYIDENTITY_LEGACY_PASSWORDS` and `KYIDENTITY_LEGACY_PASSWORD_UNTIL`. With `KYIDENTITY_TENANCY=multi` also `TRUSTED_PROXY_CIDRS` (in any
order), `KYIDENTITY_FORWARDED_HEADER`, `KYIDENTITY_PLATFORM_EVENTS_URL`, `KYIDENTITY_SIGNUP_URL`,
`KYIDENTITY_DKIM_SUFFIX`, `KYIDENTITY_MAIL_CELLS`, `KYIDENTITY_ORG_OFFICE_NETWORKS`, `KYIDENTITY_OFFICE_EDGE_CIDRS` and the public halves of the
keys in `KYIDENTITY_PURGE_KEYS_FILE`. The format of `KYIDENTITY_MAIL_CELLS` is in
[SUITE-DIRECTORY.md](SUITE-DIRECTORY.md#custom-domain-pages).

Per host, free to differ: port and listen host, data directory and SQLite path, the
database URL (host lists may differ), key file paths, `TRUSTED_PROXY_CIDRS` and
`KYIDENTITY_FORWARDED_HEADER` (single-tenant only), `KYIDENTITY_PLATFORM_LISTEN`, `KYIDENTITY_PLATFORM_PORTAL_CLIENT_ID`, `KYIDENTITY_DOMAIN_RESOLVER` and `KYIDENTITY_ERASE_EARLIER_DELETIONS` (multi-tenant only; one replica that has it on erases for all), `KYIDENTITY_EULA_VERSION` and `KYIDENTITY_PRIVACY_VERSION` (multi-tenant only; a new date can go out one server at a time), `KYIDENTITY_BACKUP_DIR`/`_KEEP`, `BOOTSTRAP_ADMIN_*` and
`KYIDENTITY_RECOVERY_KEY_ID`, so the rolling recovery-key replacement under Keys still works.

Each value is an HMAC under a subkey of the encryption key, so someone who can read the
database cannot test guesses for an issuer, a network list or a relay URL. A different
encryption key is reported alone, since every other value depends on it. SQLite records
nothing, and no command other than the server start compares.

To change a shared setting deliberately:

1. Stop every server.
2. Change the setting everywhere.
3. Run `kyidentity accept-replica-config` once, with the new configuration. It rewrites
   the record and writes an `admin.replica_config_accepted` audit row naming the changed
   settings; it never prints a value. `-h` prints its usage and changes nothing; it takes
   no other argument.
4. Start the servers.

Run it **with the servers' own, complete environment**: the same variables, key files and
Secrets. It records what that process sees, so a bare shell or a container missing some of
it records the defaults (an unset `PUSH_RELAY_URL` is the production relay, for one), and
every server then refuses; run it again with the right environment. With Compose, the
servers stopped, this runs the service's own configuration once without its ports
(checked with throwaway containers on a Postgres override of `docker-compose.yml`):

```bash
docker compose run --rm --no-deps kyidentity-server accept-replica-config
```

On Kubernetes (not executed here), scale the Deployment to zero, then use a one-off **Job**
with the Deployment's image, `env`, `envFrom`, volumes, Secret mounts and `securityContext`
(including `fsGroup`). Set `args: ["accept-replica-config"]`, `restartPolicy: Never` in the
pod spec and `backoffLimit: 0` in the Job spec; omit probes and use labels that match neither
the Deployment's selector nor the Service's. Wait for successful completion, then scale
the Deployment back up. Also allow the Job through any NetworkPolicy required to reach
Postgres. Copying the whole Deployment template unchanged is not valid.

**Never use it for the encryption key**: it refuses, because every sealed secret opens only
under the key the servers already use.

Upgrading a Postgres install to this release: stop every server, start one (it records the
configuration), then start the rest. A restore removes the record, and the first start
afterwards records the restored environment's. Turning on `KYIDENTITY_REPLICATED` on an
install that already started on Postgres is a change to a shared setting: stop the server,
run `accept-replica-config` with the replicas' environment, then start the replicas. When
moving keys into a Secret, copy them unchanged; if a key differs, fix the copy rather than
accepting the change. A different encryption key is always refused.

### Hosted SMTP

In multi-tenant mode, mount a read-only Secret at `KYIDENTITY_HOSTED_SMTP_FILE` on every
replica. The file is a JSON object with `host`, `port`, `from`, `security` (`tls` or `starttls`)
and optional `username` and `password`. Set the file to `0400` or group-readable `0440`;
use the same contents on every replica. An unset variable disables mail. KyIdentity does not
use the old database relay in this mode, and the Mail delivery API is read-only. Single-tenant
installations still configure the relay in Administration → Mail delivery.

Before switching, provision the relay in the deployment Secret and allow SMTP egress only
to that relay at the cell network boundary. Stop all old multi-tenant replicas before replacing
them: an old replica still uses the database relay. Restart to load the Secret. Use the
[shared configuration procedure](#shared-configuration) when changing the file contents.

#### Signed, as the main way

With `KYIDENTITY_HOSTED_SMTP_DKIM_FILE` beside it, KyIdentity signs each message itself, says
exactly how handing it over ended, and keeps what the server didn't take yet. The hosted build
sends system mail either this way or through [Twilio Email](#hosted-twilio-email). It refuses to
start with both, with neither, or with half of one. Other multi-tenant builds may still use the
SMTP file alone, as above. Codes by text message and call don't change.

The DKIM file has the [fields listed below](#second-try-over-smtp) and the same rules for its
mode and size. Its `domain` must be the domain of `from`, and the SMTP file needs
`username` and `password`. Both files are part of the
[shared configuration](#shared-configuration), so changing the way means stopping every replica
first. There is no fallback: in this mode nothing is sent to or read from Twilio Email, and what
it still owed an answer for at the first start counts as unknown.

Each message uses one connection and has one recipient. Its Message-ID is `<c-ID@domain>` if its
code or link works for an hour at most, and `<m-ID@domain>` otherwise. The log names the same ID
and never the address; it stays the same when the message is tried again. The server's answer
decides what happens next:

| Answer | Meaning | What KyIdentity does |
|---|---|---|
| `250` to the message | accepted: the server took it, which doesn't say that it arrived | done |
| no connection, TLS or login, or `421` | not sent; nothing else would get through either | keeps it, and leaves the other waiting mail for the next pass |
| another `4xx`, a refused sender, or a `5xx` whose text begins with `5.7.` (refused by policy, as by a server that is closed to KyIdentity) | not sent | keeps it and goes on with the next one |
| any other `5xx` to the recipient or the message | refused for good | ends it, counts it and goes on |
| the connection breaks after the text began | unknown: it may be out | never sends it again, whatever kind it is |

What is kept waits in the database, encrypted, and one replica at a time tries it:

- a sign-up code or recovery link as before: every minute, until it expires;
- the notice of a reset password: for up to 24 hours (with Twilio Email a week);
- a password reset, invitation, activation or deletion code: every minute for up to an hour, while
  its code or link works for at least 3 more minutes. It is deleted once it is sent, used or
  replaced, so only the newest goes out;
- other notices to an account: for up to 24 hours, at first every minute, later every 15. One ends
  unsent when the account's address changes in the meantime;
- deletion and new-device notices, notices held for an address that isn't settled, and alert mails
  in the queues they already have. An attempt is noted before it starts, so if a replica stops in
  the middle of one, that message counts as unknown and isn't sent again.

A code or link is checked once more right before the server is told that the message is complete, so
one that was used or replaced in the meantime isn't sent. The encrypted text of a message that may be out is deleted
within minutes.

A restore ends what waited in the backup, as it may have been sent since: codes and links, alert
mails, held notices, and new-device and deletion notices. A reminder of a deletion that is still to
come stays. More in [RESTORE.md](RESTORE.md#mail-that-waited-in-the-backup). Watch
[`kyidentity_mail_oldest_waiting_seconds`](#postgresql-connection-budget) from outside: KyIdentity's
own alert mails take the same way, so they can't report that it is closed.

### Direct FCM push

`KYIDENTITY_FCM_SERVICE_ACCOUNT_FILE` names a Google service-account key file (the JSON
Google issues). With it set, KyIdentity sends KyAuth's Android approval pushes straight to
FCM HTTP v1. Nothing goes through the FCM relay, and no relay key is registered. Leave it
unset to keep the relay or no Android push; self-hosted installs need nothing new.

- **The key.** Use a service account that holds only the Firebase Cloud Messaging sender
  role, in the Firebase project KyAuth's build uses. The private key must be RSA, at least
  2048 bits, and the file `0400` or group-readable `0440`, with the same content on every
  replica (a [shared setting](#shared-configuration)). Startup refuses anything else.
- **What is sent.** The same message the relay sent: data only, high priority, and for a
  KyAuth paired with push keys only the RFC 8291 ciphertext. Google sees the device token
  and that ciphertext, never the number to enter.
- **Tokens.** Each replica swaps a signed JWT for an access token with the messaging scope
  only, and keeps it in memory until five minutes before it expires. FCM's `UNREGISTERED`
  clears the device's push token, as the relay's 410 did; the pairing stays.
- **Relays.** An unset `PUSH_RELAY_URL` is ignored, and setting it as well is refused. iOS
  and macOS still use `APNS_RELAY_URL` (there is no direct APNs sender yet).
- **Limits.** Pushes then come out of the install's own Firebase quota, so each push
  challenge (sign-in, step-up and guided KyAuth set-up alike) that would reach an Android
  device through FCM spends from three token buckets, shared across replicas: 10 an hour per
  user, 300 an hour per organisation and 20,000 a day for the install. Over any of them, no
  FCM push is sent and the log names the challenge and user, never a token. The challenge
  still stands, and the sign-in page keeps polling it. UnifiedPush, UBports and Apple devices
  never spend from these buckets and still get their push.
- **Network.** Allow outbound HTTPS to `oauth2.googleapis.com` and `fcm.googleapis.com`.

The hosted build (Krotri) refuses every push relay: it starts only with `PUSH_RELAY_URL` and
`APNS_RELAY_URL` set empty, so its push is direct FCM or none.

### Hosted Twilio Email

With these files the hosted build sends all system mail (verification and account links, recovery
codes and notices, security and erasure notices) through Twilio Email. SMTP is then used only for
the optional [second try](#second-try-over-smtp). The other way is the deployment's
[own SMTP server](#signed-as-the-main-way). Mount three
Secret files and name them in `KYIDENTITY_EMAIL_KEY_SID_FILE` (the `SK…` API key SID),
`KYIDENTITY_EMAIL_KEY_SECRET_FILE` (its secret) and `KYIDENTITY_EMAIL_FROM_FILE` (a sender
with a display name, such as `Krotri <no-reply@krotri.app>`). Each file is `0400` or `0440`,
at most 512 bytes. Set all three or none; they are multi-tenant only. Use the restricted
Email API key shared with billing, which can send and read email operations and nothing else (owner, 5 and 30 Dec): a key SID or secret equal to the
Verify key's is refused. A hosted build refuses to start without the three files unless it has
`KYIDENTITY_HOSTED_SMTP_FILE` and `KYIDENTITY_HOSTED_SMTP_DKIM_FILE`. No
multi-tenant build takes both ways. Use the same files on
every replica; they are part of the [shared configuration](#shared-configuration).

Each message goes out as plain text and as HTML with the same text. The HTML part loads nothing
from elsewhere and links only to addresses under `KYIDENTITY_ISSUER_URL`.

Each message is posted to Twilio once, with no retry. A queued recovery email is marked attempted
before the post: a refusal returns it to the queue, an unknown outcome stays held and raises
the recovery outage alert, and an accepted one keeps its Twilio operation ID. Other mail is
sent on request, and the log names only the delivery and operation IDs. KyIdentity then
looks up [what became of each message](VERIFY-RECOVERY.md#what-became-of-a-message). It does not read
Twilio's spam reports; an operator handles them, see [Native Twilio Email](VERIFY-RECOVERY.md#native-twilio-email-transport-boundary-not-rollout-approval).

#### Second try over SMTP

Off unless configured. With `KYIDENTITY_EMAIL_FALLBACK_SMTP_FILE` and
`KYIDENTITY_EMAIL_FALLBACK_DKIM_FILE`, a message with a code or link that Twilio reports as not
delivered is sent [once more](VERIFY-RECOVERY.md#second-try) through your own outgoing mail
server. Set both or neither. Each is a Secret file (`0400` or `0440`, at most 8 KiB), the same on
every replica, with one JSON object. The SMTP file has the format of `KYIDENTITY_HOSTED_SMTP_FILE`,
which stays refused beside Twilio Email:

| Field | Content |
|---|---|
| `host`, `port` | the mail server; its certificate must carry this name |
| `security` | `tls` (from the first byte, usually port 465) or `starttls` (usually 587); nothing without TLS |
| `username`, `password` | the login, required; the server must offer `AUTH PLAIN` |
| `from` | the sender with a display name; the envelope takes its address |

KyIdentity signs these messages itself. The DKIM file:

| Field | Content |
|---|---|
| `domain` | the domain of `from` |
| `selector` | the public key is the TXT record `<selector>._domainkey.<domain>` |
| `private_key` | an RSA key of at least 2048 bits, PKCS #8 in PEM (`BEGIN PRIVATE KEY`) |

The certificate is always checked against the system's certificate authorities. One file without
the other, and an unknown or missing field, stop the start.

### Erasure signing keys (hosted)

When an organisation is deleted or a member erases themselves, KyPost erases their stored
mail only with an order that KyIdentity signs
([contract](SUITE-DIRECTORY.md#post-apisuitepurge-orders)). `KYIDENTITY_PURGE_KEYS_FILE` names
the file with the signing keys, one line for each KyPost cell. Multi-tenant only; without it,
or without a line for the organisation's cell, nothing is signed, nothing is erased and the
`purge_refused` alert says so. A server never makes a key and signs nothing else with these.

Make a key once for each cell, on a trusted machine. The command needs no configuration and
no database, never replaces a file, and prints the public line:

```bash
kyidentity purge-key new --id 1 --cell heuc1 --out purge.keys
kyidentity purge-key public --file purge.keys   # prints it again
```

1. Give the public line to KyPost: `kypost-server shared-v2 provision --purge-verify-keys`.
2. Store the file in the secret store and mount it on every replica, `0400` or `0440`. For
   several cells, put their lines in one file. Then remove the local copy.
3. The keys are a [shared setting](#shared-configuration): stop the servers, run
   `accept-replica-config` with the file in place, and start them.

**Replacing a key:** make one with a higher `--id`, give KyPost both public lines and provision,
replace the line here (step 3), then provision KyPost with the new line alone. Do it at once
if the file may have been read by somebody else: with it and KyPost's `kypost_purge` database
access, mail could be erased.

**Backup:** the secret store's own. The keys are not in the `.kycap` capsule. A lost key loses no
data and no record: make a new one. Erasures that KyPost has already started need no new order.

### Activation-link sink (staging load tests)

`KYIDENTITY_ACTIVATION_SINK=test-recipients` lets a load-test kit create accounts without
mail. It starts only in the hosted build with the issuer exactly `https://id.staging.krotri.app`
(host compared case-folded), or in the end-to-end build with a `.test` issuer. Any other
value, issuer, or build (production `id.krotri.app` included) refuses to start. For a recipient
whose domain ends in `.test` (RFC 2606), org create, member add and resend-invite skip Twilio
and answer with the link in the `X-Activation-Url` header; it is never stored, so an
idempotent replay omits it (resend-invite issues a fresh one). Every other recipient is mailed
as before. The header rides the platform listener's existing `orgs:write` and `members:write`
tokens, and each capture is audited as `platform.activation_link_captured`.

The admin activation-link route (`POST /api/admin/users/{id}/activation-link`) uses the same
sink. A staff request for a customer org always mails; with the sink on and a `.test`
recipient it mails nothing and answers the link in `X-Activation-Url` (delivery `sink`), so a
staff administrator with step-up can add test members without a mail relay. A reset link, any
other recipient, and any build whose config refused the sink are mailed as before.

### Recovery SMS

Guided hosted signup and password reset can send codes by SMS (#347). `KYIDENTITY_SMS_SENDER`
is unset by default, and SMS is then offered nowhere. `sink` records texts in memory for the
end-to-end harness, which reads them at `GET /platform/v1/test/sms/{number}` on the platform
listener (`orgs:read`). The sink is refused in the hosted build and for any issuer outside
`.test`, and it holds texts per replica. Opt-in `twilio` requires the protected
`KYIDENTITY_VERIFY_FILE` in multi-tenant mode and supports SMS plus a tightly limited Voice
fallback, to the countries `voiceCountries` names and to none without it. Every replica must agree on the loaded service, credentials and country policy.
`KYIDENTITY_RECOVERY_TEXTS_PER_DAY` (1 to 2,000, default 500) limits the texts and calls of all
customers together per UTC day; with several cells, their numbers must add up to the total.
Read [Verify recovery configuration and qualification](VERIFY-RECOVERY.md) before enabling
it: EU numbers are processed in US1 and live delivery remains unproven. `aws` is refused.

### Office networks (hosted)

`KYIDENTITY_ORG_OFFICE_NETWORKS` (`on` or `off`, default `off`) turns on customer office
networks; `off` is the kill switch: every office route answers 404 and sign-ins record
nothing, except that staff can still suspend or remove ranges stored while it was on. `KYIDENTITY_OFFICE_EDGE_CIDRS` lists the cell's
load-balancer and egress ranges, which can never be declared as an office range (nor can
`TRUSTED_PROXY_CIDRS`). Both are multi-tenant only and shared by every replica. Replicas
fetch the deny-list sources over HTTPS at start and then daily, so allow egress to the hosts
in `internal/officedeny/sources.go`. No deny data ships with the server: until the first
fetch of every source succeeds, staff cannot approve office ranges and holders cannot
confirm them (`503 deny_list_unavailable`). The rules, routes and audit rows are in
[OFFICE-NETWORKS.md](OFFICE-NETWORKS.md).

### The shared database

Replicas cannot share a SQLite file, so `KYIDENTITY_REPLICATED=true` is refused at startup
unless the database is Postgres. Set one of:

| Variable | Contents |
|---|---|
| `KYIDENTITY_DATABASE_URL` | a `postgres://` URL |
| `KYIDENTITY_DATABASE_URL_FILE` | the path of a file (a mounted Secret) holding that URL |

Setting both is refused. Unset means the SQLite file, exactly as before. The URL carries
the password: the server logs only the host and the database name, and never repeats the
URL in an error.

The server must be Postgres 16 or newer. The database must be UTF8 with the C locale, so
that names compare exactly as on SQLite (case-insensitive for ASCII letters only). Create
it with:

```sql
CREATE DATABASE kyidentity ENCODING 'UTF8' LOCALE 'C' TEMPLATE template0;
```

At startup the server checks this and refuses to start, before writing anything, when the
check fails. It creates the `citext` extension, a trusted extension since Postgres 13, so
the database owner needs no superuser for it. The first replica to start creates the schema
while the others wait.

Every connection requires a writable primary (`target_session_attrs=read-write` unless the
URL sets another value), connects within 5 s and by default is replaced after 5 min, so the
pool follows a failover. `/readyz` fails while the database is unreachable or read-only and
recovers without a restart. It checks the database on one connection of its own, so a full
pool or a long lock wait leaves it ready (busy, not unready). When it recovers after a failure, the server drops
every idle pooled connection, so requests reconnect to the new primary. Statements wait at most 5 s for a lock, and a transaction left
idle for 30 s is ended by the server.

For a primary with a standby, name both in the URL (`postgres://user:pw@db1:5432,db2:5432/kyidentity`)
or use one address that always reaches the primary. Two rules keep a failover safe:

- **Replicate synchronously** (`synchronous_standby_names` on the primary). A standby that
  lags is missing the last writes when it is promoted, and here those writes include
  sign-outs, password changes, disabled accounts and spent authorization codes: a session
  that was ended would work again.
- **A failed primary must not come back writable.** The server takes the first writable
  host in the URL, so an old primary that restarts on its own would be used again, with
  stale data. Whatever promotes the standby must also fence or rebuild the old primary.

PostgreSQL can run independent organisations’ write transactions concurrently. Sign-ins
(sessions, authorization codes, tokens and refresh rotation) of different people in one
organisation also run side by side; other writers for one organisation still wait for each
other across replicas. Install-wide changes and sweeps
still exclude organisation writes; this includes billing lifecycle transitions and changes to
shared app policy. An older replica also takes the install-wide lock, so a rolling upgrade
preserves ordering but cannot remove all global contention until every replica is upgraded.
Reads are unaffected. SQLite still allows one writer at a time.

Connect directly or through session-mode PgBouncer (`server_reset_query = DISCARD ALL`, its
default), never a transaction pooler. KyIdentity sets `lock_timeout` (5 s),
`idle_in_transaction_session_timeout` (30 s), `statement_timeout` and `search_path` if the URL
names them, and read-only mode for its read pool with a statement on every new connection, so
PgBouncer needs no entry for them. Any other setting in the URL goes out as a startup parameter,
which PgBouncer refuses or drops. A transaction pooler can't work: schema
migrations and the indexes built after them with `CREATE INDEX CONCURRENTLY` (schema
versions 52 and 58) hold a session advisory lock and session settings on one connection.
A release refuses to start on a schema newer than it knows ("database schema is version N
but this binary knows only up to M"). During a rolling upgrade that adds a schema version,
an old replica that restarts after the first new one has migrated therefore stays down, so
keep enough upgraded replicas available before old ones are stopped or rescheduled. To
roll back, restore the backup taken before the upgrade.

**The release that numbers directory updates by time is an exception: do not roll it out.**
Stop every old server before the first new one starts, and for a rollback stop every new one
before the first old one starts. An old server beside a new one also gives up logouts to a busy
app after five attempts; the new one tries them again. If both ever ran at once, or after a rollback, follow
[Keeping directory updates in order](RUNBOOKS.md#keeping-directory-updates-in-order).

**On a hosted server the release that introduces `adm_` staff names is another one.** Stop
every old server before the first new one starts, and the same for a rollback. Until then an
old server can still give administrator rights to an account with any name, and still runs the
stored backup schedule.

**On a hosted server the release with recovery readiness (schema version 82) is a third.** Stop
every old server before the first new one starts. An old server does not know the new columns:
it removes a passkey without asking for a different one, also with a confirmation a new server
gave, so an account without a password could be left with a single passkey. What an old server
writes stays safe: a new one treats its recovery codes as not confirmed, and refuses its
confirmations for removing a passkey of such an account. To go back, stop every new server
first, restore the backup taken before the upgrade, then start the old release; it does not
start on schema version 82. Self-hosted servers have no such accounts and can roll as usual.

`apply-setup`, `disable-user`, `resync-system`, `backup-drill`, `export-capsule`,
`deposit` and `restore` act on the Postgres database when the variable is set.

### PostgreSQL connection budget

These optional server settings apply to one process, across its writer, read and atomic
statement pools. They require a PostgreSQL URL. Leave them unset to keep the default pools.

| Variable | Meaning when set | Default |
|---|---|---|
| `KYIDENTITY_DB_MAX_OPEN_CONNS` | Total open connections, including idle ones. Minimum 4: at 4, splits to 1 writer, 1 read and 2 atomic; at 5 or more, reserves at least 2 writer, 1 read and 2 atomic. | Visible CPUs plus 4 each for writer and read; 8 for atomic statements. |
| `KYIDENTITY_DB_ATOMIC_OPEN_CONNS` | Atomic share of an explicit open budget, at least 2 (reserving at least one atomic slot for non-PoW work), up to total minus 2 when budget is 4 or total minus 3 when budget is 5 or more. Does not raise the total. | One fifth of an explicit budget, at least 2. |
| `KYIDENTITY_DB_READ_OPEN_CONNS` | Read-pool share of an explicit open budget, from 1 to the remaining budget minus 1 (when total is 4) or minus 2 (when total is 5 or more). Does not raise the total. | Half of the non-atomic budget (rounded down). |
| `KYIDENTITY_DB_MAX_IDLE_CONNS` | Total idle connections the pools may retain, from 0 to the effective open limit, split proportionally to each pool's open limit. 0 closes connections on return. | Each pool's open limit when `KYIDENTITY_DB_MAX_OPEN_CONNS` is set; otherwise 4 per pool. |
| `KYIDENTITY_MAX_INFLIGHT_REQUESTS` | Maximum concurrent DB-backed HTTP requests admitted before queueing/503, decoupled from the SQL pool size. | `max(KYIDENTITY_DB_MAX_OPEN_CONNS * 4, 48)` when an open budget is set; unlimited otherwise. |
| `KYIDENTITY_DB_CONN_MAX_LIFETIME` | Maximum reuse lifetime per connection. Use a Go duration such as `5m`, or `0` for no lifetime limit. | `5m`. |
| `KYIDENTITY_DB_CONN_MAX_IDLE_TIME` | Maximum time a connection may be kept idle. Use a Go duration such as `1m`, or `0` for no idle-time limit. | `0`. |

Each process also opens one more connection, for `/readyz` only, outside this budget.

If the deployment already connects through **session-mode PgBouncer**, keep **replicas × (per-replica open budget + 1) ≤ the database
pool size**. Count overlapping replicas during rollout, one-off commands, and any other
clients sharing that pool. For example, three replicas against 18 available slots can set
`KYIDENTITY_DB_MAX_OPEN_CONNS=5` each (2 writer, 1 read, 2 atomic, plus readiness) only if no fourth replica
or other client takes a slot. Otherwise leave headroom or roll without overlap. An idle
application connection can still occupy a PgBouncer server slot in session mode.

With an open budget or `KYIDENTITY_MAX_INFLIGHT_REQUESTS` set, the public and platform listeners share one admission queue. Up
to the in-flight limit can run and as many again can wait for up to one second. A full queue
or an expired wait returns JSON `503 database_busy` with `Retry-After: 1`, before the
handler runs. The health probes keep their existing checks outside the queue. A request
admitted before a timeout may still take effect; the existing request deadlines and retry
rules still apply. With an explicit atomic share greater than one, `GET /api/auth/pow`
uses its own bounded queue (share minus one active and as many waiting); challenge
fetches do not consume slots in the general queue. The challenge's shared rate limit
still applies. Separate `kyidentity_db_pow_admission_*` metrics show that queue; the
existing rejection total counts both queues.

A request's body is read before the request joins that queue. A body has 8 seconds to
arrive (15 for a KyDrive record entry), after which the answer is `408 request_timeout`.
When too many bodies are arriving at once, in total or from one address, a slow one
makes way or the new one is refused, with `503 server_busy` and `Retry-After: 1`.
`kyidentity_request_bodies_late_total` and `kyidentity_request_bodies_refused_total`
count the two. Purge orders are apart from this: they have three places of their own
([SUITE-DIRECTORY.md](SUITE-DIRECTORY.md)) and 15 seconds, and one that comes too late is
refused with `400`.

For a three-replica test against 32 session-mode PgBouncer slots, open budget 9 and
atomic share 4 give each replica 3 writer, 2 reader, 4 atomic and 1 readiness connection
(30 total). This leaves no room for a fourth replica during rollout. Do not use that
split unless the connection budget and rollout policy permit it.

Since sign-in reads moved to the read pool, the writer pool carries only writes: about
two writer connections per sign-in with its `/me` and sign-out. Atomic share 2 in the
same budget (`KYIDENTITY_DB_ATOMIC_OPEN_CONNS=2`: 4 writer, 3 reader, 2 atomic) is not
a fix for builds before that change: in a three-replica test with a 2 ms database round
trip it broke at the same rate as share 4. On current builds both splits ran 60 sign-ins
a second with no pool waits in that test; keep share 4 unless the atomic pool's own
waits say otherwise. `kyidentity_db_writer_uses_total` divided by sign-ins gives the
writer uses per sign-in. `kyidentity_db_pool_acquisitions_total{pool=...}` counts each
pool's connection acquisitions (each transaction and each statement outside one) for the
same division per pool; a warm OPAQUE sign-in takes at most six atomic acquisitions
(`TestPostgresSignInAtomicBudget`).

For local diagnostics, set `KYIDENTITY_DB_METRICS_PORT` to an unused port and scrape
`http://127.0.0.1:<port>/metrics` from the server's own network namespace. The listener
is off when unset, accepts the literal loopback Host only, and is not on either API
listener. Don't publish or proxy it outside the local monitoring boundary. It reports
open, in-use and idle connections, pool wait counters and closures for each PostgreSQL
pool. With admission enabled it also reports active permits, queued requests and
rejections that returned `database_busy`. Writer-lock attempt and elapsed-time counters
(and slow-wait logs) use fixed caller and scope labels. `shared_and_org` includes the
shared barrier and the org keys in the same SQL call, and `shared_and_user` (caller
`sign_in`) the barrier, the user's org key in shared mode and the principal keys; neither value is a breakdown of
server-side lock wait alone. Background workers report as `alerts` and `logout_delivery`
under `shared_and_user`: the barrier and one key of their own. A `global` count that
rises steadily under `other` is a writer that still drains every sign-in. No label contains an org, user, SQL string or credential.
The same listener reports the proof-of-work counters ([Proof of work](PROOF-OF-WORK.md#metrics)).
`kyidentity_name_answers_total` counts the answers of sign-in, recovery and link requests,
which take at least 250 ms each, and `kyidentity_name_answers_late_total` those that took
longer. A late share that stays above about 1% means the database is slow or the replica overloaded.
It also reports `kyidentity_directory_refused_removals`, the number of removals a
connector definitively refused (an operator task, [Runbooks](RUNBOOKS.md)); alert on any
value above zero. `kyidentity_alert_recipients` is the number of accounts that get
[alert mail](AUDIT-AND-ALERTS.md) right now; alert on zero, because then nobody is mailed
about anything, a held connector included.
`kyidentity_directory_removals_repeated_timestamp_seconds{system="…"}` is, by connector ID, when
[`resync-system --removed-only`](INSTALLER-SETUP.md#repeating-removals-on-a-timer) last finished. It
appears with the first run; a skipped or blocked run doesn't move it, nor does any run while a
repeated removal is unanswered, and a disabled connector isn't listed. With an hourly timer, alert
when it is more than 3 hours old. A removal an app refused counts in
`kyidentity_directory_refused_removals`.

With [Twilio Email](#hosted-twilio-email) it also reports
[what became of the mail](VERIFY-RECOVERY.md#what-became-of-a-message) sent in the last 24
hours. All are gauges read from the database, so every replica reports the same numbers,
except the last one:

- `kyidentity_mail_results{kind,result}`: messages by kind (`signup_code`, `recovery`,
  `password_reset`, `invitation`, `deletion_code`, `access_request`, `notice`, `alert`,
  `test`) and result (`delivered`, `undelivered`, `unknown`, `pending`).
- `kyidentity_mail_results_within{kind,result,seconds}`: how many of the delivered and
  undelivered ones had that result within 60, 120, 300, 900 and 3600 seconds after sending.
  It shows when KyIdentity learned of it, which is at one of its checks.
- `kyidentity_mail_second_tries{kind,result}`: second tries of the last 24 hours (`trying`,
  `sent`, `failed`, `skipped`), only with a [second way](#second-try-over-smtp).
- `kyidentity_mail_result_checks_failing`: 1 while this replica can't look results up,
  because Twilio refuses the key or hasn't answered for 15 minutes.

With a [signed SMTP server](#signed-as-the-main-way) nobody reports what arrived, so these four are
absent, not 0. Instead there are:

- `kyidentity_mail_handovers{kind,result}`: attempts to hand a message to the server, counted by
  each replica since it started, by the kinds above and result: `accepted`, `not_sent` (it is
  tried again), `refused` (for good) and `unknown`. Accepted means that the server took it, not
  that it arrived; bounces are for that server to count.
- `kyidentity_mail_oldest_waiting_seconds`: the age of the oldest mail that still waits to be
  handed over, 0 when none does. A notice held for an address counts from when it was written until
  its first attempt, so the value can jump for a moment when an address is settled. It has no
  labels. Every replica reads it from the database, so use the maximum, not the sum. Alert on it
  from outside KyIdentity.

With either way, `kyidentity_mail_route{route}` is 1 for the one in use (`smtp` or `twilio_email`)
and 0 for the other.

### Backups on Postgres

A backup copies the database out of one consistent Postgres snapshot into a SQLite file, so
it takes no write lock and a capsule made on Postgres has the same members as one made on
SQLite. Scheduled backups, Back up now and the drill work unchanged, and either kind of
capsule restores onto either backend.

### Moving an install from SQLite to Postgres

1. Stop the server (`docker stop` at its default timeout is enough), and any commands such
   as `deposit` that share the live file. The copy refuses a file with a `-wal` beside it,
   which a running server (or one that stopped uncleanly) leaves; start and stop it once
   if so. For replicas, set `KYIDENTITY_REPLICATED=true` before the first Postgres start
   (copy the keys unchanged, as under Keys), or accept that flag change later as under
   Shared configuration.
2. Create the database as above. Nothing else may have written to it.
3. Copy the data:

   ```bash
   KYIDENTITY_DATABASE_URL_FILE=/run/secrets/db-url kyidentity migrate-to-postgres -from /data/kyidentity.db
   ```

   It copies every table in one transaction and prints each table's row count, then
   counts again after the commit and fails if any table differs. It refuses a database
   that holds any row, and a file from a newer release than this one (a file from an older
   release is brought up to date on a private copy first). It also refuses a file that
   fails SQLite's `integrity_check` or `foreign_key_check`, and one that changes while it is
   copied (a different size, time or SHA-256, or a `-wal` that appears): it rolls back and
   leaves the database empty. The file is never modified, so it can be mounted read-only.
   `-from` may be relative. If the copy fails, the database is left as it was.
4. Set the variable on the server and start it. The keys stay where they are; for
   replicas, move them into a Secret as described under Keys.

`scripts/check-postgres-cutover.sh` runs these steps with the real image, offline, and CI
runs it on every change.

There is no command back. To return to SQLite, take a capsule on Postgres (Back up now or
`export-capsule`) and restore it with the variable unset ([RESTORE.md](RESTORE.md)).

### Restoring into Postgres

Stop every replica, then run `restore` with the variable set. The keys and configuration go
to `-to` as always. The capsule's database is loaded into Postgres in one transaction, which
also ends the capsule's sessions and tokens, holds outbound provisioning, turns scheduled
deposits off and writes the `system.restored` audit row, so no replica ever serves the
capsule's logins. `kyidentity.db` and the restore marker are then removed from `-to`; start
the servers with its `data` directory (or its keys in the Secret).

A database that holds any row is refused. `-replace-database` empties every table first,
inside the same transaction: if the load fails, the old rows are still there. If a server or
anything else still uses the database, the restore works as well, but the apps are not told that it was
one: browsers delete their keys, and KyMessages messages that aren't in the key backup yet can be lost.
The command warns before it reads the shares: stop it there, close the sessions it names and start again
([RESTORE.md](RESTORE.md#if-postgresql-was-restored-with-its-own-tools)).

After restoring PostgreSQL with its own tools, run `kyidentity fence-restored-database` before any
server starts: [RESTORE.md](RESTORE.md#if-postgresql-was-restored-with-its-own-tools). Keep the
database from before the restore until people's keyrings are
[carried over](RESTORE.md#carry-the-keyrings-over).

### Keys

Several replicas behind one load balancer must be one identity: the same four keys in each.
A replica that generated its own would reject the others' tokens, cookies and sealed secrets.

Set `KYIDENTITY_REPLICATED=true` on every replica. It then never generates a key and stops
at startup, naming the variable, when one is missing. Supply the keys from a mounted Secret:

| Key | Variable | Contents |
|---|---|---|
| Cookie and CSRF secret | `KYIDENTITY_SECRET_KEY_FILE` | 32 raw bytes, or 64 hex characters (`openssl rand -hex 32`) |
| Encryption key | `KYIDENTITY_ENCRYPTION_KEY_FILE` | the same format |
| RSA signing key | `KYIDENTITY_RSA_KEY_PATH` | PEM, PKCS#1 or PKCS#8, 2048 bits or more |
| UnifiedPush VAPID key | `KYIDENTITY_VAPID_KEY_PATH` | the base64url P-256 private scalar on one line |

- An existing install already has all four in its data directory (`secret.key`,
  `encryption.key`, `jwt_rs256.key`, `push-vapid-private.key`). Copy those files into the
  Secret unchanged; new keys would end every session and orphan every sealed secret.
- `KYIDENTITY_SECRET_KEY` and `KYIDENTITY_ENCRYPTION_KEY` (hex in the environment) still
  work; setting one together with its `_FILE` variable is refused.
- Mount the Secret with `defaultMode: 0440`. The VAPID key is refused when others can read
  it; group read is allowed at a path you name because the kubelet grants it to the pod's
  `fsGroup`.
- Without the flag nothing changes: a single instance generates and keeps its keys in the
  data directory as before.

With the flag set the server also:

- checks each cached forward-auth answer against its session row, so a forward-auth logout
  or revocation on one replica holds on all of them at once (`docs/FORWARD-AUTH.md`);
- keeps rate-limit buckets in the database as well as in memory, so a limit of five an hour
  is five an hour across all replicas, not five per replica. A limiter that cannot reach
  the database refuses the request;
- creates no administrator on its own: a link written inside one pod is one nobody finds,
  and a link in the log is a credential. Run `kyidentity bootstrap-admin` once with the
  replica's configuration and open the link it prints. On a hosted server name it with
  `-username adm_<name>`.

These hold with or without the flag, because they cost a single instance nothing:

- Work that must happen once takes a lease in the database first: the scheduled backup,
  Back up now, the restore drill, the daily device-attestation sweep and push relay
  registration. Alert mail is claimed row by row before it is sent. Lease time is the
  database's clock, so a replica whose clock is off neither takes a live lease nor keeps a
  dead one. The backup and drill leases last 2 minutes and are renewed every 30 s while the
  work runs, so a replica that crashes mid-backup delays the next one by at most 2 minutes
  and a tick. A run that loses its lease (renewal finds another holder, or keeps failing
  until the lease is nearly out) stops its upload and records a failure. A lease is single
  ownership of scheduling, not exactly-once: a deposit is idempotent per capsule, and sync,
  logout, HR and reconciliation keep their own fences.
- The push relay keys live in the database, sealed under the encryption key, so every
  replica presents the same key and one of them renews it.
- Session limits changed on one replica reach the others within five seconds.
- The other housekeeping runs on every replica with no lease: the 15-minute purge of
  expired rows and the minute's expiry, provisioning reconcile, reconcile scheduling,
  directory-password expiry and erasure passes. Each re-checks its rows inside a write
  transaction, and writes are serialised across replicas, so passes that overlap apply
  each change once.
- Two servers starting at once on one database migrate it one after the other, and the
  first administrator is created once.
- The pinned backup key is kept in the database as well as in `recovery.pub`, sealed under
  the encryption key. A replica whose data directory has no `recovery.pub` writes it from
  that copy, so whichever replica the schedule falls to can seal the backup, and a pod
  that restarts with an empty data directory keeps backing up. An install paired before
  this copy existed gains it the first time a server that holds `recovery.pub` starts.
- **Set `KYIDENTITY_RECOVERY_KEY_ID` on every replica** to the recovery key's ID, 64 hex
  characters. A backup carries the server's keys, so the database must not be able to
  choose who can open one, and the database still holds, or can be given back, the copy
  and ID of a key you replaced. A replica therefore pins, loads and seals to the key this
  variable names and no other, and without it backs up to nothing: the backup page and
  the audit log say so and name the variable. To set it up:
  1. Pair with KyRecovery, or pin the key, as on a single instance.
  2. Take the key ID from KyRecovery. The backup page shows the ID it pinned; the two
     must be equal. Do not copy it from the server alone.
  3. Add the variable to the deployment and roll it out. It is not a secret.
- Replacing the recovery key means clearing the pin by hand; no screen does it. The
  replicas can keep serving:
  1. Set the variable to the new ID on every replica and roll them. A replica that names
     the new ID backs up to nothing until step 3; one not yet rolled still seals to the
     old key.
  2. Clear the old pin in the database:
     ```sql
     DELETE FROM system_settings WHERE key IN
       ('kyrecovery_key_id', 'kyrecovery_threshold', 'kyrecovery_total_shares', 'kyrecovery_public_key');
     ```
  3. Remove `recovery.pub` from every replica's data directory that has one, then pin the
     new key. A replica still holding the old `recovery.pub` refuses to pin and to back up
     until that file is removed; it never seals to the old key.
- A pinned key's custodian split (k of n) is written once: pinning or pairing the same key
  with another split is refused with 409, naming the split it is pinned with. If that
  pinned split is wrong (a typo when pinning by hand), correct it the way a key is replaced:
  clear the pin with the `DELETE` above, remove `recovery.pub` from every data directory
  that has one, and pin it again with the right split. A refused pairing has already spent
  its pairing code: ask the KyRecovery administrator to revoke the token KyRecovery issued
  for it.
  For a **single-server SQLite install**, keep the same suite public key and
  `KYIDENTITY_RECOVERY_KEY_ID` if set, and confirm the correct split against the ceremony
  record. From the install's Compose directory, stop the server and repair its
  `kysignon_data` volume with this disposable digest-pinned Alpine helper (the server image
  has no shell; `apk` installs SQLite only in the helper, which needs access to the Alpine
  package mirror):

  ```bash
  docker compose stop kyidentity-server
  c=$(docker compose ps -aq kyidentity-server)
  docker run --rm -i --volumes-from "$c" \
    --env-file <(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" | grep '^KYIDENTITY_DB_PATH=') \
    alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf sh -es <<'REPAIR'
  apk add --no-cache sqlite
  db=${KYIDENTITY_DB_PATH:-/data/kyidentity.db}
  if [ -z "${KYIDENTITY_DB_PATH:-}" ] && [ ! -f "$db" ]; then db=/data/kysignon.db; fi
  test -f "$db" || { echo "No SQLite database at $db; check the data volume and KYIDENTITY_DB_PATH" >&2; exit 1; }
  echo "Clearing the recovery-key pin in $db"
  sqlite3 -bail "$db" <<'SQL'
  BEGIN IMMEDIATE;
  DELETE FROM system_settings WHERE key IN
    ('kyrecovery_key_id', 'kyrecovery_threshold', 'kyrecovery_total_shares', 'kyrecovery_public_key');
  COMMIT;
  SQL
  rm -f /data/recovery.pub
  REPAIR
  docker compose up -d --wait kyidentity-server
  ```

  This preserves pairing credentials, receipts and existing capsules. Pin the same key
  again with the correct split, or pair again with a fresh code. Never delete the database
  or its encryption/signing keys to repair a split. For a host install, stop it and run the
  same SQL with the host's `sqlite3` on its data file, then remove only `recovery.pub`.
- A scheduled backup that finds a pinned key it cannot load is recorded as a failed
  `admin.backup_run`; it is never skipped quietly.

`KYIDENTITY_BACKUP_DIR` takes either layout:

- **One per replica** (the default): each replica keeps the copies it made in its own
  directory, under the same names as on a single server, and lists only those. The backup
  page shows the directory of whichever replica answered it, so behind a load balancer its
  count and newest copy can change from one refresh to the next.
- **One directory shared by every replica**, on a filesystem you provide (NFS, a shared
  volume): KyIdentity implements no shared storage. Copies are written (to a temporary
  file, then renamed) and pruned to `KYIDENTITY_BACKUP_KEEP` only inside a backup run,
  which holds the backup lease, so one replica writes at a time; the backup page only reads
  the directory, so every replica lists the same copies. Set the same
  `KYIDENTITY_BACKUP_KEEP` on every replica that shares a directory: it is per host, so
  otherwise how many copies stay depends on which replica ran last. One limit remains: a
  run whose lease is lost while it is sealing a large capsule (after its snapshot) still
  writes and prunes its copy before it notices, because the sealing step belongs to the
  backup library and does not yet check for that; the copies stay complete files (written
  to a temporary name, then renamed), but for that moment two replicas may write at once.

The plaintext database snapshot a backup seals is written to a private, locked
`snapshot-*` directory under the data directory and removed as soon as the capsule is
sealed. One left by a killed process is removed when the server next starts; one in use by
a running command is left alone.

The files `apply-setup` writes under `<data>/installer/` stay per replica.

## Health & Status Verification

You can verify the status of the server at any time:

* **Suite health** (public `ky.health/1`): `/healthz` checks the database, signing key,
  encryption key, and audit persistence. Results are cached for five seconds. It returns
  `200` for `ok` or `degraded` and `503` for `down`. The JSON contains fixed check names,
  states, and a fixed audit degradation reason; it does not expose internal errors, paths,
  hostnames, versions, or uptime. This endpoint previously returned only `{"status":"alive"}`.
  ```bash
  curl http://localhost:5867/healthz
  # Response includes "schema":"ky.health/1", "service":"kyidentity", "status":"ok", and checks.
  ```
* **Liveness** (is the process running, independent of dependencies):
  ```bash
  curl http://localhost:5867/livez
  # Response: {"status":"alive"}
  ```
* **Readiness** (can this instance actually authenticate someone). Point your load balancer
  at this one. It runs a bounded database read and confirms the signing and encryption keys
  are loaded, and returns `503` when they are not, or while the server is stopping
  (`"server":"draining"`). Unlike `/healthz`, it evaluates each request immediately; only
  while every connection place is in use do requests share one check, at most three seconds
  old, and get only its `status`. Both `/readyz` and `/livez` are sent with
  `Cache-Control: no-store`.
  ```bash
  curl http://localhost:5867/readyz
  # Response: {"status":"ready","checks":{"audit":"ok","database":"ok",...,"server":"ok"}}
  ```
* **Proxy and scheme check** (public, the suite installer status endpoint that
  `kyquickstart verify-edge` reads): reports the client address and scheme as KyIdentity
  resolved them, and whether the immediate peer is in `TRUSTED_PROXY_CIDRS` so its forwarding
  headers were believed. Through your public route it should show your own address,
  `"proxyHeadersTrusted":true` and `"scheme":"https"`.
  ```bash
  curl https://id.example.com/api/installer/network
  # Response: {"clientIp":"203.0.113.6","proxyHeadersTrusted":true,"scheme":"https"}
  ```
* **OpenID Connect Discovery**:
  ```bash
  curl http://localhost:5867/.well-known/openid-configuration
  ```
* **Docker Container Health**:
  ```bash
  docker compose ps
  # Look for "Up (healthy)"
  ```

---

## Command Line Utilities

Create the first admin account directly within the running container. The password is the
first line of stdin, never an argument (argv is world-readable and lands in shell history);
`-password` is refused. An empty line generates one and prints it once.
```bash
docker compose exec kyidentity-server /usr/local/bin/kyidentity bootstrap-admin -username admin -email admin@example.com
```

`bootstrap-admin` only creates a missing account, as an active administrator, and records
`admin.user_created` in the audit log in the same transaction. `-email` defaults to
`<username>@local.kysecurity`. If the name already belongs to an active administrator it
changes nothing; if it belongs to anyone else (an ordinary or disabled account) it fails
rather than promote or re-enable them. On a hosted server (`KYIDENTITY_TENANCY=multi`) the
name must start with `adm_`, and a new server does not start with another
`BOOTSTRAP_ADMIN_USER`; a server that has its staff organisation already is not affected. Change existing passwords from the admin UI, so the
action is audited. To retire a bootstrap administrator once another exists, use
`kyidentity disable-user --username admin --require-active-admin <other admin>`
([docs/INSTALLER-SETUP.md](INSTALLER-SETUP.md#retiring-the-bootstrap-administrator)).

Restoring from a `.kycap` backup is `kyidentity restore`, with the capsule's digest from
KyRecovery's deposit record as `-expect-digest` and k custodian shares typed on stdin. The full procedure, including putting the result back into service and proving it,
is [docs/RESTORE.md](RESTORE.md).

After a database was restored with other tools, `kyidentity fence-restored-database` makes it safe to
start on ([RESTORE.md](RESTORE.md#if-postgresql-was-restored-with-its-own-tools)). On a multi-tenant
install `kyidentity put-back-records` then adds who was created after the restore point again, closed
([RESTORE.md](RESTORE.md#put-back-who-was-created-after-the-restore-point)).
`kyidentity carry-keyrings` copies people's keyrings and device records from the database before the
restore ([RESTORE.md](RESTORE.md#carry-the-keyrings-over)). For people whose device record it had to
leave out there is `kyidentity seen-heads-raise-generation`
([RESTORE.md](RESTORE.md#device-records-that-were-not-carried)). `kyidentity erase-restored-accounts` erases again
what was erased after the restore point
([RESTORE.md](RESTORE.md#erase-again-what-was-erased-since-the-restore-point)). `kyidentity list-app-keys` writes a
check list of the people who have a key for one app
([RESTORE.md](RESTORE.md#list-an-apps-keys)).

On PostgreSQL replicas, `kyidentity accept-replica-config` records a deliberate change to a
shared setting once every replica has it; see
[Shared configuration](#shared-configuration).

---
