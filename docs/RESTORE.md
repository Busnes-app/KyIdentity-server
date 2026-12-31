# Restoring KyIdentity from a capsule

This is the procedure for bringing a KyIdentity back from a `.kycap` backup after the original
is gone. It needs three things, held by three different parties by design:

| Thing | Who has it |
|---|---|
| The capsule (`.kycap`) | KyRecovery, or the local backup directory, or a downloaded copy |
| k custodian cards | The custodians from the suite ceremony (k is usually 2 of 3) |
| A machine to restore on | You |

Nobody can do this alone. KyRecovery cannot open a capsule. One custodian cannot. The server
that made the backup never could. That is the point, and it is also why you should run this
procedure once as a drill before you ever need it.

The `docker compose` commands below use the base file alone, which runs the published
image. Source install: confirm the `COMPOSE_FILE` line in `.env` contains `docker-compose.build.yml`
before the first command; extra overlays beside it, such as `docker-compose.lan-dns.yml`, are
fine (the "Start the Server" step in `README.md` adds it). Check: `grep '^COMPOSE_FILE=' .env | grep -q
docker-compose.build.yml && echo ok`. Otherwise a restore silently pulls a different binary than
the one you built and are running.
Published install: never restore onto a floating `:latest`; the step before the restore
command pins and verifies a digest.

## What a capsule holds

Everything a fresh KyIdentity needs to be the old one:

| Path in the capsule | What it is |
|---|---|
| `data/kyidentity.db` | The whole directory: users, sessions, OAuth clients, MFA state, audit log, settings |
| `data/jwt_rs256.key` | The RSA signing key. Without it every issued token and every OIDC client breaks |
| `data/encryption.key` | 32 bytes. Every TOTP secret, paired-system token and the mail relay settings are encrypted under keys derived from it, and the record of mailbox addresses that stay unavailable is keyed by it. A capsule from before row-bound encryption is re-encrypted at the first start; the server refuses to start if any of its secrets does not decrypt under this key |
| `data/secret.key` | 32 bytes. Signs sessions and CSRF tokens |
| `data/recovery.pub` | The suite recovery public key, so the restored server comes back pinned (present when the backup was paired) |
| `data/push-vapid-private.key` | The UnifiedPush VAPID key, so the restored server keeps its push identity (present once the server has started with UnifiedPush support) |
| `data/push-relay-<transport>-<host>.key` | The API keys this server registered with the FCM/APNs push relays. The relay ties each phone's push token to the key that first sent to it, so a server restored on another address without them reaches no paired phone (present once the server has registered; a capsule from before them restores a server that registers again) Since the keys moved into the database the capsule carries them there, sealed under the encryption key; the file appears only for a key supplied by `PUSH_RELAY_KEY`/`APNS_RELAY_KEY` or left by an older version, and seeds a database that has none |
| `config/kyidentity.json` | Issuer URL, port, TTLs, app name. For your reference when re-deploying; nothing reads it |

The restored directory is the live directory in the clear. Treat it like the running server's
`/data`.

Capsules created before this release contain `data/kysignon.db` and `config/kysignon.json`; the
server still picks up those legacy filenames through the fallback in `internal/config/config.go`.

## Before you start

> **A restore can erase people's phones.** It signs everyone out and tells every app so. An app
> that doesn't know the reason `sign_in_again` yet
> ([Integration requirements](INTEGRATIONS.md#integration-requirements)) takes that for a
> revoked session, and its phone app erases its copy of the person's data. What is on the app's
> server stays, and the phone loads it again after the next sign-in; what the phone had not sent
> yet is lost. Before you start the restored server, ask people to open their apps and let them
> finish sending, or accept the loss. A drill that never starts the server tells no app.

- **Pick the capsule and its digest.** In the KyRecovery dashboard, open Capsules, find the
  newest one for service `KySignOn` that is not flagged corrupt, and note its `capsule_id`,
  `created_at` and `digest`. Download it with an operator session
  (`GET /api/capsules/{id}/download`), or use the copy of the same capsule in the local
  backup directory, `<APP_NAME>-<capsule-id>.kycap`: the bytes are identical, so the digest
  matches either. The restore refuses to run without that digest. The suite recovery public
  key is not secret, so anyone who can write the backup directory, or the download on its
  way to you, can seal a capsule of their own (their administrator, their keys) that the
  custodian shares open just as well. KyRecovery's digest is recorded from an authenticated
  deposit by this server, which is what tells the two apart.
  For a capsule written by `kyidentity export-capsule`, the digest is the one it printed;
  record it somewhere other than beside the file. For one downloaded from the admin
  Backup page, the page shows the digest after the download (also sent as the
  `X-Capsule-Digest` response header and kept in that download's
  `admin.backup_capsule_export` audit event); copy it and keep it with the file.
- **Use this release or newer for `restore`.** A database over 64 MiB is sealed as
  ordered parts (`data/kyidentity.db.part000`, …) that `restore` joins back into
  `data/kyidentity.db`; an older `kyidentity restore` leaves the parts unjoined.
- **Gather k custodians.** Each card carries one share, a single line beginning `ky2-`. They
  type or paste it themselves; do not collect the shares in a file, a chat, or an email. Two
  shares in one place is the suite key in one place.
- **Prepare an empty directory** on a machine you trust, ideally the one that will run the
  restored server. The restore refuses a directory that is not empty.

## Step 1: open the capsule

With the binary (from a release, or `go build ./cmd/kyidentity`):

```bash
kyidentity restore -capsule cap-KySignOn-XXXXXXXX.kycap -to ./restored -expect-digest <digest>
```

The digest is checked before any share is read, so a planted capsule fails before a
custodian types anything, and the restore opens a private copy of the checked bytes, so the
file cannot be swapped between the check and the open.

For a published-image install, and always on a fresh recovery machine, pin the commit you
intend to run (normally the one that made the backup, or the current tip) to a digest you have
verified before it reads a single share (`gh` must be logged in). Name the commit yourself.
Tags are movable, `:<commit sha>` included, so the chain also checks that the attestation records
your commit as its source: the guarantee is the commit you named, not whatever the tag points at. The
chain stops at the first failure and renames a same-directory staging file over `.env` only
if the filtered copy was written in full, so your secrets are never truncated. The pin persists
in `.env` after the drill: see the README's upgrade note for moving off it. Images built before 2026-09-16 can no longer be verified by name: the owner they were attested under is not held by this project, so do not point `--repo` or `--cert-identity` at it. Pin a commit built after that date, or build that commit from source with `docker-compose.build.yml`.

```bash
sha=<full commit sha you intend to run, e.g. $(git rev-parse origin/master)>
d=$(docker buildx imagetools inspect ghcr.io/busnes-app/kyidentity-server:$sha --format '{{.Manifest.Digest}}') \
  && gh attestation verify "oci://ghcr.io/busnes-app/kyidentity-server@$d" --repo Busnes-app/KyIdentity-server \
       --cert-identity https://github.com/Busnes-app/KyIdentity-server/.github/workflows/ci.yml@refs/heads/master \
  && [ "$(gh attestation verify "oci://ghcr.io/busnes-app/kyidentity-server@$d" --repo Busnes-app/KyIdentity-server \
       --cert-identity https://github.com/Busnes-app/KyIdentity-server/.github/workflows/ci.yml@refs/heads/master \
       --format json --jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit')" = "$sha" ] \
  && (umask 077; t=$(mktemp ./.env.XXXXXX) && touch .env && { grep -v '^KYIDENTITY_IMAGE=' .env || [ $? -eq 1 ]; } > "$t" \
      && echo "KYIDENTITY_IMAGE=ghcr.io/busnes-app/kyidentity-server@$d" >> "$t" && mv "$t" .env) \
  && grep -qxF "KYIDENTITY_IMAGE=ghcr.io/busnes-app/kyidentity-server@$d" .env
```

To pin a release instead, name its version. Verify the version tag, not `:stable`: `:stable`
moves, so resolve the version it should be and verify that
(`gh release view --repo Busnes-app/KyIdentity-server --json tagName --jq .tagName` prints the newest).
The attestation must come from `release-image.yml` at that tag and record the commit the tag
points to.

```bash
v=<release version you intend to run, e.g. 0.4.3>
sha=$(gh api repos/Busnes-app/KyIdentity-server/commits/refs/tags/v$v --jq .sha) \
  && d=$(docker buildx imagetools inspect ghcr.io/busnes-app/kyidentity-server:$v --format '{{.Manifest.Digest}}') \
  && gh attestation verify "oci://ghcr.io/busnes-app/kyidentity-server@$d" --repo Busnes-app/KyIdentity-server \
       --cert-identity https://github.com/Busnes-app/KyIdentity-server/.github/workflows/release-image.yml@refs/tags/v$v \
  && [ "$(gh attestation verify "oci://ghcr.io/busnes-app/kyidentity-server@$d" --repo Busnes-app/KyIdentity-server \
       --cert-identity https://github.com/Busnes-app/KyIdentity-server/.github/workflows/release-image.yml@refs/tags/v$v \
       --format json --jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit')" = "$sha" ] \
  && (umask 077; t=$(mktemp ./.env.XXXXXX) && touch .env && { grep -v '^KYIDENTITY_IMAGE=' .env || [ $? -eq 1 ]; } > "$t" \
      && echo "KYIDENTITY_IMAGE=ghcr.io/busnes-app/kyidentity-server@$d" >> "$t" && mv "$t" .env) \
  && grep -qxF "KYIDENTITY_IMAGE=ghcr.io/busnes-app/kyidentity-server@$d" .env
```

Then, in the same shell (the check compares against `$d`), refuse to go on unless the image in
effect is exactly that digest. A source install passes on its `kyidentity-server:local` build instead,
since `docker-compose.build.yml` wins over the pin, which is what a source install wants. The
two refusal messages are distinct on purpose: a broken invocation is not an unpinned image.

```bash
imgs=$(docker compose config --images) || { echo 'refusing: compose could not resolve the image'; false; }
printf '%s\n' "$imgs" | grep -qxF "ghcr.io/busnes-app/kyidentity-server@$d" || printf '%s\n' "$imgs" | grep -qxF 'kyidentity-server:local' \
  || { echo "refusing: image in effect is '$imgs', not the digest verified above"; false; }
```

With Docker Compose, from the repository directory, mount the capsule and an empty target
directory into a one-off container. Create the target yourself at mode 700 and run the
container as your own user, so the extraction can write into it and what comes out is owned
by you, not by root and not by the image's user. The image's entrypoint is the binary, so the
subcommand goes straight after the service name; `--no-deps` keeps the real server down:

```bash
mkdir -m 700 restored
docker compose run --rm --no-deps --user "$(id -u):$(id -g)" \
  -v "$PWD/cap-KySignOn-XXXXXXXX.kycap:/in.kycap:ro" \
  -v "$PWD/restored:/restored" \
  kyidentity-server restore -capsule /in.kycap -to /restored -expect-digest <digest>
```

The bare binary needs none of this: it creates a missing target itself at mode 700.

The command prompts:

```
Paste the custodian shares, one per line, then press Ctrl-D:
```

Each custodian enters their share on its own line. After the k-th, press Ctrl-D. Shares are
read from stdin only, never from the command line, because argv is world-readable and lands
in shell history.

Only for a rehearsal with synthetic test shares, never with real cards, stdin can be a file.
Delete it afterwards; a file holding k shares is the suite key in a file.

```bash
kyidentity restore -capsule cap-KySignOn-XXXXXXXX.kycap -to ./restored -expect-digest <digest> < test-shares.txt
```

On success it prints the authenticated manifest:

```
Restored 5 files from capsule cap-KySignOn-1788564568139109864
  service:      KySignOn (v1.0.0)
  created:      2026-09-04T23:29:28Z
  recovery key: 886ff52c...
  payload hash: 8a053985...
```

**Check it against KyRecovery's record.** The digest check has already proved these are the
bytes this server deposited, and the decrypt that they were sealed to the suite key. The
capsule ID and `created` should match the record you noted; if they do not, you copied the
digest of a different capsule than you meant, most likely an older one.

**No digest.** A server that only ever wrote to its local backup directory, with no record
of a digest kept elsewhere, has nothing that proves where its capsules came from. Then, and
only then, `-accept-unauthenticated-capsule` replaces `-expect-digest`: it restores whatever
the file holds, warns on stderr, and the `system.restored` audit row records
`"authenticated": false`. Use it only on a file whose custody you can vouch for yourself,
because whoever could write it chose the restored server's administrators and keys. Hashing
the file yourself and passing that as `-expect-digest` proves nothing more than this flag does.

Failures you may see, and what they mean:

| Message | Meaning |
|---|---|
| `-expect-digest is required` | Pass the digest from the deposit record. See "No digest" above if there is none |
| `capsule digest is X, the deposit record says Y` | The file is not the capsule that was deposited: a different capsule, a damaged download, or one someone planted. Do not work around this; fetch the capsule again from KyRecovery |
| `capsule is for service "KySignOn", this instance is "X"` | You passed `-service` or set `KYIDENTITY_APP_NAME` to something else. Only override `-service` if the backup was made under a different app name |
| `shamir: fewer shares than the threshold requires` | Fewer than k valid lines were read. Check for a missed line or a truncated paste |
| `restore target directory is not empty` | Use an empty directory. The restore never overwrites |
| a decrypt or integrity error | Wrong shares (from a different ceremony), a share mistyped, or a damaged file. Re-download and retry with the custodians |

Restoring into Postgres (`KYIDENTITY_DATABASE_URL` or `_FILE` set): the same command loads
the database into Postgres and applies the restored state there; add `-replace-database` to
overwrite a database that holds rows. See [RUNNING.md](RUNNING.md#restoring-into-postgres). Stop every
replica first. The restore removes the replica configuration record; start one replica, which
records this environment's settings, and check that it serves before starting the rest. A
replica configured differently then refuses to start and names the setting
([RUNNING.md](RUNNING.md#shared-configuration)).
Step 3's empty-volume rule then applies to the keys only.

## Step 2: check what came out

```bash
find restored -type f -printf '%m %p\n'
```

Expect five or six files, all mode `600`, under `restored/data` and `restored/config`.
`cat restored/config/kyidentity.json` shows the issuer URL and port the old server ran with.

## Step 3: put it in service

The server reads keys from `/data` files unless the same keys are given by environment.
Choose one form and be consistent.

**Docker Compose (the normal deployment).** The data volume must be empty before the copy,
for the same reason Step 1 demands an empty directory. A capsule carries `kyidentity.db` but
never its `-wal` and `-shm` sidecars; a write-ahead log left over from the old database
would be replayed into the restored one at first open, mixing two databases. Any other
leftover file the capsule does not overwrite would survive too.

The server image has no shell, so the file steps below run in a digest-pinned Alpine helper
that mounts the service's volumes. `on_data` creates the (stopped) service container if
`down` removed it, so the helper always finds the `kysignon_data` volume the service uses:

```bash
helper=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
on_data() { docker compose create --no-recreate kyidentity-server >/dev/null &&
  docker run --rm --volumes-from "$(docker compose ps -aq kyidentity-server)" "$@"; }
docker compose down
on_data "$helper" sh -c 'ls -A /data | wc -l'
```

That must print `0`. If it does not, the old volume still holds data, and you keep a copy
of it before anything else: it holds every change made after the capsule was sealed, and it
is the only record Step 5 can walk. Create the destination yourself, mode 700, so the daemon
does not create it world-readable; run the copy as root, as the copy-in below does, because
the image's user cannot write a directory it does not own (the helper runs as root):

```bash
mkdir -m 700 old-data
on_data -v "$PWD/old-data:/out" "$helper" sh -c 'cp -a /data/. /out/ && ls -A /out | wc -l'
```

The count it prints must equal the count from the `/data` check above, and the command must
exit 0. `old-data/` is now the old live directory in the clear, with the same keys the
capsule holds; it is removed in "Afterwards", not before Step 5 is done.

Only with the copy confirmed, remove the volume. This is irreversible:

```bash
docker compose down -v
on_data "$helper" sh -c 'ls -A /data | wc -l'
```

With `0` confirmed, copy the restored files in and start:

```bash
on_data -v "$PWD/restored/data:/from:ro" "$helper" \
  sh -c 'cp -a /from/. /data/ && chown -R 100:101 /data && chmod 600 /data/*'
docker compose up -d
```

The helper mounts the same `kysignon_data` volume the service uses, so the copy lands where
the server will read it, owned by the image's user (uid 100, gid 101). Keep
`KYIDENTITY_ISSUER_URL` identical to the old deployment, from `config/kyidentity.json`: the RSA
key, every OIDC client and every passkey are bound to it.

The restored `encryption.key` and `secret.key` files are the keys; the file form is the one
to use. If the old deployment supplied `KYIDENTITY_SECRET_KEY` or `KYIDENTITY_ENCRYPTION_KEY` by
environment instead, the environment wins when both are present, so either remove those
variables so the files are read, or keep supplying the same values from wherever the old
deployment kept them. Never print a key to a terminal or type one on a command line: it lands
in scrollback, session recordings and shell history. If you must produce the hex form, write
it straight into the compose project's `.env` with `umask 077` and nothing else on stdout.

**Bare binary.** Point `KYIDENTITY_DATA_DIR` at `restored/data`, set `KYIDENTITY_ISSUER_URL` as
before, and start.

## Step 4: prove it

1. Open the issuer URL and sign in with an existing admin account and its second factor.
   TOTP working proves `encryption.key` is right. A passkey working proves the issuer URL is
   right.
2. Open Disaster recovery. If the backup was paired, the recovery key shows as pinned with
   the same key ID as before. The pairing token is in the database, so the restored server can
   deposit again without re-pairing; click Back up now to prove it. Scheduled deposits are
   off after a restore, so a test copy, or a copy started while the original still runs,
   never deposits on its own. Once this server is the one in service, set the Schedule again. If the screen says the
   key is missing, `data/recovery.pub` did not come across, and the database's sealed copy
   of it is used only when `KYIDENTITY_RECOVERY_KEY_ID` names the key; set that, or re-pair, which is refused unless KyRecovery hands back the same key.
3. Have one downstream application sign in through KyIdentity. That proves the RSA key.
4. Check the audit log: the last events before the restore are there, followed by your
   sign-in.

## If PostgreSQL was restored with its own tools

A point-in-time restore, a snapshot or a loaded dump brings back old sessions, links and queued
updates without KyIdentity being told. One command does then what a start does after
`kyidentity restore`: it ends sessions and pending links, holds the connectors, holds the customer
organisations of a multi-tenant install, and numbers the lists for the apps anew.

Either way the apps are told with `ky_restored` that a restore ended these sign-ins
([INTEGRATIONS.md](INTEGRATIONS.md), Back-channel logout). Each app is also told once for every person to
end all their sessions, so sign-ins made after the restore point end too. See
[Everybody is signed out of the apps](#everybody-is-signed-out-of-the-apps).

**Close every other session of the database first.** Beside one the apps can't be told that it was a
restore, so browsers delete their keys, and KyMessages messages that aren't in the key backup yet can
be lost. Sessions of every login count: a server, a connection pooler's, monitoring, an open `psql`.
`fence-restored-database` refuses beside them before it writes anything, and names them. `kyidentity
restore` doesn't refuse: it warns before it reads the shares, so stop it there and close them. This
lists them, itself left out:

```sql
SELECT pid, usename, application_name FROM pg_stat_activity
WHERE datname = current_database() AND usesysid IS NOT NULL AND pid <> pg_backend_pid();
```

Running `fence-restored-database` a second time doesn't add `ky_restored`. Only a new restore does, as
long as no server was started since: restore the database again, close the sessions, and run the command
with `--again`; or run `kyidentity restore` again with `-replace-database` and a new empty directory.

<a id="mail-that-waited-in-the-backup"></a>
**Mail that waited in the backup isn't sent** where system mail goes through
`KYIDENTITY_HOSTED_SMTP_FILE` with `KYIDENTITY_HOSTED_SMTP_DKIM_FILE`, because it may have gone out
since. That covers codes and links, alert mails, held notices, and new-device and deletion notices;
only a deletion reminder that is still to come stays. `carry-keyrings` brings the new-device notices
that the old database still owed. Run `kyidentity restore` and `fence-restored-database` with the mail
settings of the servers in their environment, or they can't tell. The audit entry of the restore says
how many messages were ended.

**Start no server, above all none of an older release, until the command is done.** It doesn't look for
other sessions again once it has begun to write the restore. Afterwards only this release or a newer one may run on that database.
With SQLite the command can't see other sessions at all.

1. Stop every KyIdentity server, restore the database, and leave the servers stopped. Pause monitoring
   and close the pooler's sessions. If you can, give this command and the ones below PostgreSQL's own
   address, not a connection pooler's: a pooler keeps the command's own sessions open for its idle
   time, and they count as others.
2. Look at what the command would do. It changes nothing in the database and ends with an error. If it
   names other sessions, close them and look again before you go on.
   Like every command it may create a missing key file when it loads the configuration:

   ```bash
   kyidentity fence-restored-database
   ```

3. Do it. `--confirm` takes the host name of `KYIDENTITY_ISSUER_URL`; the reason goes to the
   audit log, so put a ticket number there and no names. It has 3 to 100 characters: plain
   letters, digits, spaces and `. _ : / # -`, no comma:

   ```bash
   kyidentity fence-restored-database --confirm id.example.com --reason "restore ticket 1234"
   ```

4. Before any server starts: on a multi-tenant install
   [put back who was created after the restore point](#put-back-who-was-created-after-the-restore-point),
   and then, if the database from before the restore still exists,
   [carry people's keyrings over](#carry-the-keyrings-over) and
   [erase again](#erase-again-what-was-erased-since-the-restore-point) whoever was erased after the
   restore point.
5. Start the servers with the address still closed to everybody but administrators. Accounts that
   were deleted after the restore point, or erased and not erased again in step 4, are here again and
   can sign in, with the keyring they had. Delete them again, and do the rest of
   [What you reapply by hand](#what-you-reapply-by-hand), before you let people in. Then go on
   with the sections below, as after a capsule.

It needs the servers' full environment, and refuses when another session of the database is open
(`fence-restored-database -h` has the way out for one that can't be closed), when the configuration
isn't the one recorded in the database, and when a newer release wrote the schema. A connection
pooler keeps sessions of stopped servers for its idle time; `SELECT pg_terminate_backend(PID)` closes
one at once. Run a second time, it says that this restore was done already; after one more restore, add `--again`.

**A copy from an older release:** the command updates the schema itself before it does the rest.
Never start a server for that: it would serve the old sessions. The trial run then only says that
the schema is older. If other sessions are open once the schema is updated, the command stops there
with an error, and nothing is fenced yet. Through a connection pooler that is normal, because it keeps
the command's own sessions. Then:

1. Keep every server stopped and wait 70 seconds. If the pooler's idle time (PgBouncer:
   `server_idle_timeout`) is more than a minute, wait longer than that.
2. Look again, as in step 2 above. Find and close every session it still names; the query above lists
   them.
3. Run the same command again, without `--again` if you didn't use it before. It goes on from there
   and sets `ky_restored`.

If the command fails after it began, no server of this release starts on the database; run the
command again.

Commands such as `disable-user` and `apply-setup` don't update the schema, so run them on a copy from
an older release only afterwards: after this command, or, where none is needed, after the first start
of this release.

**A server notices most restores by itself.** PostgreSQL starts a new timeline at every restore, and
the servers note the timeline each minute. A server that starts on a new timeline, on a database
server started after the last note, refuses to run and names the command. A server that is running
at that moment goes on, opens the alert "The database looks restored", and leaves the note for the
next start. Such an alert also opens when an app has read the list of organisations further than
the database goes.

- **It can be a false alarm.** A failover to a running standby is fine, and so is a restart while a
  KyIdentity server keeps running. But when every KyIdentity server and the database were down, and
  the database came back through a promotion, it looks the same as a restore. If you are sure
  nothing was restored, accept it: `--not-a-restore`, with `--confirm` and `--reason`. It changes
  nothing else.
- **It can miss one:** a dump loaded into the same database server, a database last used by a
  release from before this check, and a managed PostgreSQL that doesn't tell its timeline (the
  server logs that at start). SQLite has no timelines either. It also misses a restore made while
  the servers kept running, to a moment after the last note one of them wrote: what the last
  minute changed is then gone, and nothing says so. So run the command after every restore
  that wasn't made with `kyidentity restore`.

**Only KyIdentity's database, on a server that keeps running for others:** a new database there, with
the dump loaded into it, stays on the same timeline. So a KyIdentity server would start on it without a
word, with the old sign-ins valid. Close that gap yourself: run this in the restored database right
after loading the dump, before you rename it or give anybody its address. It is what the fence itself
writes when it begins:

```sql
INSERT INTO system_settings (key, value) VALUES ('database_mark', '{"timeline":0,"at":0}')
ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
```

From then on every start refuses until `fence-restored-database` has finished. That holds for this
release and later ones, not for one from before this check. Never run it in the database in use, and
don't use `--not-a-restore` afterwards: that takes the mark away and fences nothing. If the dump is from
after an earlier fence on the same timeline, the command says "this restore was fenced before". Add
`--again` then.

### Everybody is signed out of the apps

This goes for `kyidentity restore` too. The restored server doesn't know who signed in after the
restore point, so it sends each app one logout for every person, which ends whatever sessions they
have there. Phones and computers keep their data and ask for a new sign-in. AI agent and bot tokens,
and computers linked to KyDrive, stay as they are for somebody the restored database knows. For
somebody put back by `put-back-records` they end.

- **Before any restore, KyCalendar must have run a release with
  [KyCalendar #490](https://github.com/Busnes-app/KyCalendar/pull/490) on every replica for 24 hours.**
- **Before any restore, every KyMessages server must run a release with
  [KyMessages #249](https://github.com/Busnes-app/KyMessages-Native/pull/249), and all older ones must be
  stopped.** It needs no waiting time. With an older one browsers delete their keys, and messages that
  aren't in the key backup yet can be lost.
- **Keep the address closed to everybody but administrators until these logouts are delivered.** One
  that arrives late also ends a session opened since. They go out when a server runs, to each app one
  after the other. This shows what is left; at the end it has no lines:

  ```sql
  SELECT client_id, count(*) FROM logout_deliveries
  WHERE sid = '' AND status <> 'delivered' GROUP BY client_id;
  ```

- Logouts for an app that is switched off, or that has no logout URI at the moment, wait for 90 days.
  They end the sessions there when it is back.
- **An app that never had a logout URI gets none.** End the sessions in that app yourself.
- **Every app with a logout URI gets the user IDs of all people, also of those who never used it.**
  Access given after the restore point isn't in this database, so it can't tell who used which app.
  Think of that if one of your apps belongs to somebody else. The IDs are random; on a multi-tenant
  install the organisation ID comes with them. No name, address or role does. An app whose
  OAuth client is disabled gets nothing while it is.

### Put back who was created after the restore point

Only for a multi-tenant install. People and organisations created after the restore point are
missing in the restored database, but not in the apps: there they keep their access and their open
sessions, and KyIdentity can't end what it doesn't know. `kyidentity put-back-records` adds them
again from lists of the apps, **closed, under the IDs they had**. The apps then hear that these
accounts are closed, and whoever turns out to belong here can be let in again with all their data.
Nothing is deleted.

PostgreSQL only. Run it after `fence-restored-database` and before `carry-keyrings`, with every
KyIdentity server stopped, also when there is no old database. This is the order of the commands,
all before the first start:

1. `fence-restored-database`
2. `put-back-records`
3. `carry-keyrings`, with an old database
4. `erase-restored-accounts`, with an old database. It has to come after 2, so that somebody
   erased since the restore point is erased again
5. `seen-heads-raise-generation`, only for [device records that were not
   carried](#device-records-that-were-not-carried)
6. `list-app-keys`

**The agreement at first setup.** A restored database has the agreements it had at the restore
point. Somebody who was invited before it and agreed after it sets up their account again, and is
asked again. For an account that `put-back-records` adds, it brings the agreement along from the
old database. The lists say nothing about agreements, so without an old database nobody gets one.
`carry-keyrings` doesn't touch them.

**The lists.** One from every app of the suite that is connected, and one from billing. Make them
after `fence-restored-database`, with a query on each app's own database that only reads. An older list
can lack somebody the app has now, so it is refused. A list is UTF-8 with one JSON object per line, each
at most 64 KiB long:

```json
{"format":"ky-app-people/1","issuer":"https://id.example.com","client":"kycalendar","at":"2026-12-31T06:40:01Z"}
{"org":"0b0e7c1c-3a55-4c0e-9d0a-0d8f4f1f7a11","active":true}
{"org":"0b0e7c1c-3a55-4c0e-9d0a-0d8f4f1f7a11","user":"5f0c4f0e-52a6-4a57-8f0a-2f1f0c0b7d42","active":true,"name":"Ada","email":"ada@example.com"}
{"end":2}
```

- `issuer` is this server's `KYIDENTITY_ISSUER_URL`, `client` the app's client ID, or `billing`.
  `end` is the number of entries. `at` is when the query began, by the clock of the app's database.
  Never enter it by hand: it is how an old list is noticed.
- An entry with `user` is a person, one without is an organisation. Both IDs are KyIdentity's, in
  lower case. `active` says whether the app lets them in now. It is `false` for somebody the app has
  paused, even if the app keeps its own directory row active, as Mail does for `org_not_active`.
- `name`, `email` and `mailbox` only where the app has them. `mailbox` is an address on this
  server's own mail domains; don't give one as `email`.
- Give everybody the app has, not only who is new. Leave out organisations the app has deleted.
- Billing's list has organisations only, with these fields instead: `billing_ref`, `home_region`,
  `plan`, `max_seats`, `storage_bytes`, `storage_per_seat_bytes`, `revision`, `holder_email`,
  `holder_name`, `closed` (billing has it as deleted), and in Unix seconds `trial_start` (the start of
  guided onboarding) and `first_payment`.

The lists hold names and addresses. Put them and the report in a directory only you can write to,
and delete them when you are done.

1. If the old database still exists, name it as in
   [Carry the keyrings over](#carry-the-keyrings-over), with `KYIDENTITY_CARRY_FROM_DATABASE_URL_FILE`.
   People and organisations then come back as they were there. It is only read.
2. Look at what it would do. It prints counts only, changes nothing in the database and ends with an
   error:

   ```bash
   kyidentity put-back-records --list kycalendar.jsonl --list kypost.jsonl --list billing.jsonl --report trial.tsv
   ```

   Every client in the list of apps needs its list, also one without a connection. If a list can't be
   had, `--without-app ID` goes on without it, also `--without-app billing`. Who is only in that app
   then stays unknown. Name a client that isn't an app of the suite the same way, such as a portal or
   a tool of your own: close people there yourself.
3. Do it:

   ```bash
   kyidentity put-back-records --list kycalendar.jsonl --list kypost.jsonl --list billing.jsonl \
     --report put-back.tsv --confirm id.example.com --reason restore-1234
   ```

It is one transaction, all or nothing, and a second run changes nothing. Nobody who is here changes,
and nobody who was deleted or erased here comes back. Every added account is disabled and pending,
without a password, second factor, role, group or administrator right, and its email counts as
unconfirmed. Every added organisation is suspended with the hold of the restore.

**The report** has a line per entry: the kind (`person`, `organisation`, or `left_out` for one that was
not added), the organisation ID, the user ID, and notes for staff:

| Note | Meaning |
|---|---|
| `may_be_erased` | there is no old database, or it has no trace of this one: it may have been erased since the restore point. **Leave it closed until staff have settled that** |
| `deleted_in_old`, `closed_in_billing` | the old database, or billing, says it was deleted. With the old database the next commands delete it again; otherwise do that yourself |
| `placeholder_username`, `placeholder_email`, `placeholder_name` | not known, or somebody else has it: enter the right one before you let this person in |
| `mailbox_left_out`, `billing_ref_left_out` | the lists contradict each other, or somebody else has it. A mailbox address is also left out if it is reserved, stays unavailable or isn't a valid one |
| `holder_from_billing` | no app knows the account holder, so a new account was made from billing's name and address |
| `holder_in_no_list` | only the old database has the account holder, who was added because the organisation needs one |
| `no_holder` | nobody knows the account holder: set one |
| `active_in:ID` | the app with this client ID let them in; special characters in the ID are percent-encoded. A hint for step 5 below, not a grant: app access never comes back by itself |
| `app_without_connection` | one of their apps gets no updates from KyIdentity. Close them there yourself |
| `in_no_list` | only the old database has this account and no app does, so it was not added |
| `erased_here`, `organisation_deleted` | the restored database has them as deleted. Close them in the app yourself if it still lets them in |
| `other_organisation` | here this person belongs to another organisation than in the app |
| `not_a_customer` | an organisation that isn't a customer's |

**When it refuses,** nothing has changed:

- *a server has started since:* as for `carry-keyrings`, also without an old database. Whom the lists
  missed can't be added any more: close them in the app yourself, or begin the restore again.
- *the lists of … are missing:* make them, or name each with `--without-app`.
- *entries don't fit the restored database:* two lists have somebody in two organisations. With
  `--report FILE` the new file `FILE.refused` names them. Find out in the apps which is right.
- *nothing tells the home region:* give it with `--home-region`. It goes for every organisation whose
  region neither billing nor the old database has.
- *other sessions:* a server, a pooler, monitoring or a `psql` uses the restored database, under any
  login. Stop every server and close them, also if `fence-restored-database` went on beside them.
- *not newer than the fence:* that list was made too early, or in the same second. Make all of them
  again. *Later than the clock:* the clocks of the two database servers are more than 5 minutes
  apart. Set them right first.
- *line N:* the list isn't whole or has a field this format doesn't have. Make it again.

**Check it before you let anybody in.** Apart from the logouts, the apps hear nothing while their connections are held. So do
this after the connections are open again and the last Resync has run
([What you reapply by hand](#what-you-reapply-by-hand), 7 and 9). Make new lists, and count what is
still open:

```bash
kyidentity put-back-records --check --list kycalendar.jsonl --list kypost.jsonl --list billing.jsonl
```

It changes nothing and servers may run. It refuses lists from before the last run that put somebody back,
or from before the last update about these people that an app confirmed: make them again. It ends with an error while an app knows somebody who is
unknown here, has a person as active who is closed, deleted or without access to it here, has an
organisation as active that isn't or has the app switched off here, or hasn't confirmed an update.
An app that is switched off here for everybody isn't counted: nobody can sign in to it.
Close in the app yourself whom no update reaches.

`Staff organisation, active in the app but not told to this app, so not counted: "ID"` means that the
app with this client ID has the Staff organisation from its own setting, while it was never switched
on or off for Staff here. No update names Staff to that app, so the line stays and isn't an error.
People in Staff are still counted if the app lets them in without access here. If Staff should have
the app, switch it on. If not, look in the app at what it does with that organisation.

**Letting somebody in again.** They come back with the same ID, so with what the apps kept for them.

1. **Check first who the person is, before you open the organisation,** and do it for everybody in it
   whom you mean to let in, the account holder first. Do it in a way that doesn't depend on the
   lists: with the contact that billing has, then with the account holder. An address in an app's
   list is no proof. Whoever controls it gets the account and its data.
2. Decide about everybody else of the organisation too, before you open it. Where public links are
   switched on in KyNotes, a link that a person had shared opens again together with the
   organisation, though the person stays closed. It ends by itself, 30 days after it was made at the
   latest. Only the person can end it sooner.
3. Open the organisation, as step 4 of [the multi-tenant steps](#multi-tenant-restore-reconcile-organisations-before-reopening)
   says. Links can't be sent before.
4. In *Edit user*, confirm the email you have checked or enter the right one. Until then no link is
   sent to it, also when billing or the person asks for one.
5. Give back app access by hand, and groups and roles, **before** the person can sign in. Where an app
   isn't for everybody, look at `active_in` in the report. Once the person is active, an app without
   that access hears that it has ended, and devices erase what they hold of it.
6. Send an activation link. The person chooses a new password and sets up the second factor again.

What the apps do with these accounts was run with KyMessages, KyCalendar and KyPost. For KyNotes,
KyDrive and KyVault it was only read in their code. Look at those three with a person of your own
first.

Without `carry-keyrings` they get new keys, and what the apps sealed for them with the old keys stays
closed. An organisation that has more people than seats lets nobody else in until there is room; one
whose seat limit nothing told has the limit 0 until billing sends it. A trial counts from the date
billing gave.

### Carry the keyrings over

The apps seal what they keep with keys from people's keyrings. A keyring made or changed after the
restore point isn't in the restored database. That person would get new keys at the next sign-in,
and what the apps sealed since would stay closed. `kyidentity carry-keyrings` copies the keyrings
from the database as it was before the restore. So keep that database until this is done, or restore
into a new one beside it.

It copies people's **device records** too ([SEEN-HEADS.md](SEEN-HEADS.md)). By such a record a
person's KyDrive devices notice when a server shows them an older state than they have seen, and they
refuse it then. A restored record is an older state. So without the carry the devices that saw the
later one refuse to open that person's encrypted files until a check on the device has been done again.

Both must be PostgreSQL. Run it after `fence-restored-database`, on a multi-tenant install also after
`put-back-records`, and before any server starts, with the servers' full environment and with the release that last ran on the old database. No server may
use the old database any more. The command only reads it, and locks its account and keyring tables
until it is done, so no server can change them. Use the role that owns the tables.

1. Name the old database. The address holds a password, so a file only you can read is better:

   ```bash
   export KYIDENTITY_CARRY_FROM_DATABASE_URL_FILE=/run/secrets/old-database-url
   ```

2. Look at what it would do. It prints counts only, changes nothing in the database and ends with an
   error:

   ```bash
   kyidentity carry-keyrings --at-risk at-risk.tsv --erase-again erase-again-trial.tsv
   ```

   Each option writes a new file that only you can read. Put them in a directory only you can write
   to, and delete them when you are done.

   - `--at-risk`: the organisation, user and client ID of every app key the restored database lacks
     or has another version of, and what becomes of it: `carried`, `client_left_out` or `no_account`.
     A line without a client is an account that is here again, with or without a keyring.
     `erase_again`: it was erased since; the next section erases it again. `delete_again`: the old
     database has no trace of it, or not of its deletion. Look at it before you let people in, and
     delete it if it shouldn't be there. A reason that begins with `record_` names somebody whose
     device record is [not carried](#device-records-that-were-not-carried).
   - `--erase-again`: what was erased since, for
     [the next section](#erase-again-what-was-erased-since-the-restore-point).

3. Do it:

   ```bash
   kyidentity carry-keyrings --at-risk at-risk-done.tsv --erase-again erase-again.tsv --confirm id.example.com --reason restore-1234
   ```

4. If it says so, go on with the next section before you start a server.
5. If it ends with *not complete: device records were left out*, everything else is carried. Go on
   under [Device records that were not carried](#device-records-that-were-not-carried).

**Who is carried:** everybody with a keyring in the old database who has the same account in both:
same organisation, same ID, same time of creation. They get the whole keyring as it was last: the
key versions, the trusted browsers, the passkeys for the keyring and the Emergency Kit. What they
had revoked stays revoked. Mails about a new browser or passkey that were still to be sent come
along too. Somebody erased since the restore point is left out. Transfers to a new browser that were
under way are not carried; start them again. It is one transaction, all or nothing, and a second run
changes nothing.

**Whose device record is carried:** everybody with one in the old database who has the same account in
both, with or without a keyring. The whole record goes over, or nothing of it: key, generation, logs
and devices. It has to pass these checks first: every entry has this server's receipt for its place, no
entry is missing in the middle, and the restored record is an earlier state of it.

**Deletions that still wait for their date are carried too:** whoever was deleted since the restore
point is deleted in the restored database as well, with the keyring and with the dates of the
deletion. A date that has passed meanwhile stays as it is, and the servers erase the account after
they start. This also holds for people an earlier release deleted, whose data the apps keep until a
date: that date is carried, and if you restore such an account it comes back disabled. In
multi-tenant mode an organisation opens only after its reconciliation, and then
leaves at least 7 days before it erases anybody. If the deleted person was the account holder at the
restore point, the later account holder takes over first. A deletion that was cancelled since is not
cancelled here: `--erase-again` names the person (`cancelled`), and you restore the account.

**When it refuses,** nothing has changed:

- *a server has started since:* somebody may have new keys already, and the command won't choose
  between two keyrings. Don't use `fence-restored-database --again` to get past this. Restore
  once more, fence, and carry before the first start.
- *still writing to the old database,* or *other sessions:* a server still runs. Stop it. *Other
  sessions* counts only those of the database role this command itself uses. It doesn't notice one of
  another role, such as `postgres`: look for those with the query
  [above](#if-postgresql-was-restored-with-its-own-tools), in both databases.
- *no OAuth client:* somebody who would be carried has a key for an app that was added after the
  restore point. If you don't want it back, leave its
  keys out with `--without-client ID`. If you do, restore to a later moment: a client made anew
  gets another ID.
- *the schema of an older release:* the old database was last used by an older release than this
  one. Restore once more and run both commands with that release; update afterwards.
- *may not lock the tables:* use the role that owns them.
- *entries don't fit the restored database:* somebody belongs to another organisation here
  (`other_organisation`), or the later account holder has no active account here
  (`no_new_holder`). With `--erase-again FILE` the new file `FILE.refused` names them. Restore to
  another moment.
- *every administrator was deleted later:* nobody could sign in as one. Restore to another moment.
- *may not read every row:* the database role is subject to row-level security. Use the role that
  owns the tables.

**When it says that it is not known whether the keyrings were carried,** the connection broke at the
very end and the restored database couldn't be asked. Start no server. Run the same command again,
with other files: if they were carried, it finds them "already the same" and changes
nothing. The first file stays.

**When it says that the last change may be missing,** the carry is done, but the lock on the
old database was lost just before the end. Start no server. Make sure that none uses the old
database, and run the command again: it carries what is still different.

**What still doesn't open afterwards:**

- What people sealed whose account or organisation was created after the restore point, unless
  [`put-back-records`](#put-back-who-was-created-after-the-restore-point) added them before. Creating
  one by hand gives a new ID, and the keyring belongs to the old one.
- What an app sealed whose client was left out.
- Anything, if `KYIDENTITY_ISSUER_URL` changed: keyrings are bound to it, so the command refuses.

Everybody has to sign in again, with the password and second factor they had at the restore point.
A trusted browser still opens the keyring, and so does the newest Emergency Kit. A kit that was
replaced doesn't.

### Device records that were not carried

`carry-keyrings` ends with *not complete: device records were left out* if somebody's record failed a
check. That person keeps the restored record, unchanged. Everybody else is carried. The `--at-risk`
file has a line for each, without a client:

| Reason | What it means |
|---|---|
| `record_older` | The restored record is ahead of the old database's. Is it the right old database? |
| `record_forked` | The two went different ways after a common start, or never had one |
| `record_other_key` | Another record key, without the change of generation that belongs to it |
| `record_not_in_old` | Only the restored database has a record |
| `record_broken` | It doesn't fit together: an entry is missing or changed, or a receipt isn't this server's |
| `record_no_account` | No account here. `put-back-records` before the carry adds it |
| `record_other_account` | The same ID, but another account |

Each of them means that one of the two databases was changed by something else than KyIdentity, or that
they don't belong together. Find out which before you go on. `record_no_account` is the exception: it
is normal for somebody created after the restore point.

**What a carry from an old database that somebody tampered with can and can't do.** The receipts and
the chain of entries prove that this server accepted every entry in its place, and that none is missing
in the middle. Without this server's encryption key nobody can add an entry the server never accepted.
They don't prove that the end is there: somebody who can write to the old database can cut off the
newest entries. Nor do they prove that the generation, the record key or the devices' positions are
right, or that a log begun since the restore point is this person's own. So a record can also be made
to look as if its owner had reset it, or had begun a new log and no device needed the older ones any
more. KyIdentity deletes entries in both cases, and the carry then deletes them in the restored
database too, **also entries from before the restore point**. The backup still has those. The carry
refuses such a record only where it contradicts itself or the restored one, for example a reset
without a higher generation. It can't notice the rest. The devices still check on their own what they
get, against what they have seen themselves: one that saw more than was carried refuses. And such a database can keep the carry from ending, with more rows than there is memory for or
with IDs that don't fit in a list. Then nothing is changed.

**If the old database is lost, or you don't trust it, don't carry from it.** Then the way is the check
on the devices: each person confirms again on a device what the state of their encrypted files is.

**Raise the generation** only for people whose record was not carried. After the restore their record
can have a lower generation than their devices have seen, if the record key was changed or reset since
the restore point. Such a device refuses the record, and the check on the device doesn't help while the
generation is too low. `kyidentity seen-heads-raise-generation` sets it to at least the number you
give. It never lowers one, and it changes no key, no entry and no device's position.

```bash
kyidentity seen-heads-raise-generation --to 1000 --from at-risk-done.tsv
kyidentity seen-heads-raise-generation --to 1000 --from at-risk-done.tsv --confirm id.example.com --reason restore-1234
```

The first only counts and ends with an error. The second is written to the audit log, with the counts
and without names. PostgreSQL only, with every server stopped and the servers' full environment, on a
database that `fence-restored-database` has fenced. `--user ID`, once per person, names people
yourself.

- **When:** after the carry, for the people it left out. If the old database is lost or not trusted, with
  `--all`; then there is no carry. It may also be later, with the servers stopped again, if somebody's
  device still refuses.
- **When not:** for anybody whose record was carried, since theirs is right already. The command refuses
  `--all` after a carry, as long as the carry is in the audit log. That log is kept for
  `KYIDENTITY_AUDIT_RETENTION`, 180 days if not set, so later name the people yourself. Never before the carry: a raised record looks newer than the old database's,
  and the carry leaves it out as `record_older`.
- **Which number:** higher than any change of the record key can have reached. A person's generation
  goes up by one with each, so 1000 is enough the first time. After another restore take a higher
  one, such as 2000. The step can be large, but not without limit: the command says what the most is.
- **A device that has seen a still higher generation** goes on refusing. Run the command again with a
  higher number.
- **It doesn't replace the check.** The raise only makes the check possible again. The devices still
  ask for it.

### Erase again what was erased since the restore point

Somebody whose account was erased after the restore point has it again in the restored database, and
so has an organisation. `kyidentity erase-restored-accounts` erases them again, by the list that
`carry-keyrings --erase-again` wrote. **Without an old database nobody can know who was erased.**
Then this command is of no use: restore to a later moment, if there is one.

PostgreSQL only. Run it after `carry-keyrings` and before any server starts, with the servers' full
environment. It also erases again who was put back by `put-back-records` and had been erased since.
Nothing undoes it.

1. Look at what it would do. It prints counts only, changes nothing and ends with an error:

   ```bash
   kyidentity erase-restored-accounts --from erase-again.tsv
   ```

2. Do it:

   ```bash
   kyidentity erase-restored-accounts --from erase-again.tsv --confirm id.example.com --reason restore-1234
   ```

3. If an app checks its keys, [list them](#list-an-apps-keys) now. Then start KyIdentity.

It is the usual erasure: the note that the account was erased is written, and apps are told once the
servers run, also those that had read further than the restore point. It is one transaction, all or
nothing, and a second run changes nothing.

The list has the issuer, the restore it belongs to, the highest numbers the apps can have heard, a
check value of the encryption key, one line per entry and an `end` line with their number. Don't
change it. A list from an earlier release, or one written with another `KYIDENTITY_ENCRYPTION_KEY`,
is refused: run `carry-keyrings` with `--erase-again` once more, with the right key. The entries, with the
organisation ID and then the user ID or time:

| Entry | What happens |
|---|---|
| `end_org` | the organisation is erased with everybody in it |
| `holder` | this person is made the account holder, because the one from the restore point is erased |
| `erase` | the account is erased |
| `erased_only` | the account never was here; the note of its erasure is copied, with its time |
| `org_waits` | nothing: the organisation was waiting for its erasure on this date. **Set the date again** |
| `org_missing` | nothing: the restored database doesn't have the organisation, so the notes of its erased people can't be copied. Tell the apps' operators |
| `cancelled` | nothing: the person's deletion was cancelled since. Restore the account if that still holds |

**When it refuses,** nothing has changed:

- *not a whole list,* *another server,* *another restore:* run `carry-keyrings --erase-again` again
  with a new file, on this restored database.
- *a server has started since:* restore once more, fence, carry, and erase before the first start.
- *entries don't fit the restored database:* the new file `FILE.refused` names them, with the reason:
  `no_account`, `other_organisation`, `no_organisation`, `has_account`, `no_new_holder` (the later
  account holder has no active account here), `not_held` (somebody opened the organisation already) or
  `not_due` (its account holder set a later date). For `no_new_holder` restore to another moment.
- *apps have heard of higher numbers:* the clock of the database server is behind. Set it right,
  then restore and fence once more.
- *no administrator would be left:* restore to another moment.

Delete the lists afterwards; they name erased people.

### List an app's keys

An app that seals data with keys from people's keyrings can check, before it starts after a
restore, that no key it needs is missing. `kyidentity list-app-keys` writes the list for that. Run it
after `fence-restored-database`, `carry-keyrings` and `erase-restored-accounts`, with every KyIdentity server stopped and the
servers' full environment. It works on SQLite and PostgreSQL, only reads the database and doesn't
care whether the database was fenced. SQLite may make its `-shm` file next to the database while it
reads; the data stays as it was:

```bash
kyidentity list-app-keys --client CLIENT_ID --out app-keys.tsv
```

The file must be new and only you can read it. Write the list into a directory only you can write to.
It holds IDs and no key. It is UTF-8, with tabs
between the fields:

- First line: `ky-app-keys/1`, the issuer, the client ID and the time in UTC.
- One line per person: organisation ID, user ID, version of the key and state.
- Last line: `end` and the number of lines for people.

| State | Version | Meaning |
|---|---|---|
| `live` | of the key | the person has a key for this app |
| `revoked` | of the key | the key was revoked; nothing is sealed in it any more |
| `erased` | 0 | the account was erased |
| `deleted` | 0 | the account was deleted, without an erasure so far |

- An account goes by its key alone, also while its deletion waits for the date. **An account without a
  key for this app is not in the list,** so an app that expects one finds it missing.
- `erased` and `deleted` name everybody without an account, in every organisation, whether they ever
  had a key for this app or not. Read them as "no key expected".
- Accounts of the default organisation that were deleted before schema version 69 are not known and
  not in the list.

The list is complete only if the command ends without an error and the file has its last line. After
an error it removes the file. It refuses a client ID it doesn't know, a file that exists, and on
PostgreSQL other sessions of the same role. Put the file in a directory only you can write to, and
delete it when you are done with it.

**If the app misses a key, keep the app and KyIdentity stopped.** Don't start KyIdentity to repair it:
whoever signs in without their key gets a new one. The next list then shows that person as `live`,
though the new key doesn't open the old data. One cause is an account that `carry-keyrings` listed as
`erase_again`: [erase it again](#erase-again-what-was-erased-since-the-restore-point) and make a new
list. Another is one listed as `delete_again`.

## Multi-tenant restore: reconcile organisations before reopening

Multi-tenant mode remains test-only (`kye2e`); release builds still refuse it.
Stop every KyIdentity replica **and every relying app** before a whole-install restore.
Keep customer traffic closed throughout reconciliation. A capsule cannot establish
which organisations or subjects were cancelled or erased after it was taken.

Before you start, know four things:

- **The server's clock must be right.** Versions sent to the apps after a restore, and the
  revisions of the organisation, erased-subject and mail domain lists, start from the current time. With a
  clock that is behind, an app can take a new update or entry for an old one. Going back to a
  KyIdentity release from before the renumbering of those lists has the same effect.
- **Apps catch up on their own** (step 2). There is no position to reset in any app.
- **Somebody erased after the capsule is here again,** waiting or even active. Never restore such an
  account: the apps deleted its data and refuse its ID for good. Delete it if it is active, then
  *Erase now*. No account is erased by itself in the first 7 days after a restore.
- **An organisation created after the capsule is unknown to the restored server,** until
  [`put-back-records`](#put-back-who-was-created-after-the-restore-point) adds it with the ID it had,
  before the first start. Creating
  it by hand gives it a new ID. Its data in the apps stays under the old one. Compare billing's
  list with the restored one, and keep the apps' data of a missing organisation: missing
  doesn't mean deleted. The apps' storage reports name such organisations, and the staff
  organisation page lists them. An app that hasn't reported since the restore, or
  that stores nothing for one, can't name it, so billing's list decides.

KyPost's mail of somebody deleted after the capsule may stay until this is settled.
[Erasure orders](SUITE-DIRECTORY.md#post-apisuitepurge-orders) are signed only for what the
restored server knows: an order that names an account or an organisation newer than the capsule,
or an erasure recorded after it, is refused with a `purge_refused` alert, and nothing is erased.
Step 1 below records the later erasures and deletions again. For an account created after the
capsule, `put-back-records` has to add it first. Keep a refusal open that names an account nothing
added.

A restore holds every customer organisation that isn't deleted. An active one becomes
`suspended` with `status_reason: restore_reconciliation`; an existing suspension, deletion
schedule or erasure request stays as it is, beside the hold. Deleted tombstones and the
platform/staff organisation are unchanged. While the hold lasts, nothing in the organisation
is deleted or ended by a date from the capsule, and no app is told to erase anything.
Storage reports retain their bytes and sequence numbers, but their grant headroom is
cleared. Snapshot-era billing idempotency answers are removed and queued platform events
are failed; fresh `org.restore_reconciliation_required` events and per-org audit rows name
all customer organisations, including deleted ones.

Nobody in a restored customer organisation can sign in before step 4, not even to export. That
includes an organisation whose plan was paused or whose deletion was scheduled in the capsule:
it keeps that state, but its members' export stays closed, and the apps read it without
`export`.

1. Reconcile the restored directory against **live billing and erasure records**, including
   changes after the capsule: items 1 to 6 of [What you reapply by hand](#what-you-reapply-by-hand), in
   that order. Items 7 and 9 need the apps running and come after step 2, item 8 is step 4, and
   item 10 comes after it. Reapply cancellations, erasures, limits, entitlements and
   membership removals before admitting any restored customer. A restore cannot recover
   a post-capsule erasure record; replay it from the authoritative external record.
2. Start each app and let it read its lists once. The restore numbers every organisation,
   erased subject and mail domain above what an app has read, so the next read lists all of
   them again, and new ones after them. In the app you then see each customer organisation as
   suspended until step 4. An app that still shows one as active hasn't read the list: check
   its connection to KyIdentity, and keep customer traffic closed until it has.
   An organisation that `put-back-records` added is in the list too. One the restored server
   doesn't know is not, and an app keeps what
   it had for it, also its access and open sessions: close it in the app yourself, end its
   sessions there, and keep its data. Do this before step 4. If an app gives you no way to do
   that, keep the app closed to customers until the organisation's access and sessions there
   have ended.
   KyDrive reads its group list from the beginning by itself.
3. Apps report current storage with sequences above the retained values. A stale sequence
   is still refused; an equal-sequence replay cannot recover cleared headroom. Allow up
   to the old grant TTL (15 minutes) to pass before reopening writes.
4. Staff settle each organisation on the staff organisation page, which lists what is still
   held. Take billing's own report beside it: KyIdentity shows the plan, the status in the
   backup and the last sign-in in the activity log, and knows nothing newer. Select the
   organisation, open **Organisation seats, storage, restore hold and block** and choose, each with a
   step-up and an entry in the activity log:
   - **Open**, for one that only the restore closes. Also for one that the backup has as unpaid
     or due for deletion, if billing shows it as paid now: billing may have opened it between
     the backup and the restore, and won't do so again. That takes the deletion back.
   - **Keep closed** because of an open payment, abuse or your own decision. One that was
     suspended for abuse or by your own decision before the restore can only stay closed here;
     lift the block afterwards on the same page. An open payment never replaces abuse.
   - **End the hold, keep the deletion**, for one that was scheduled for deletion. It is the only
     choice when the account holder confirmed the deletion.

   Until then every changing platform call for it answers
   `409 restore_reconciliation_required` and changes nothing, so a saved request from before
   the restore can't open, close or delete one. Dates that passed since the capsule, such as a
   deletion date, the end of an account or of an app access, count again from there: they fall
   at least 7 days after the hold ends. Then let billing bring plan and limits up to date.
   Sessions and invitations cleared by the restore stay cleared; users sign in again and
   pending members need fresh invitations. Keep cancelled or unconfirmed organisations closed,
   and retain the audit and billing reconciliation evidence.

## Step 5: decide what to trust

The restore proves the service works. It does not make the restored state current or safe.
Everything comes back as of the capsule's `created_at`: users, passwords, MFA enrolments,
OAuth clients, paired systems, sessions, and `secret.key`. Anything you revoked or changed
after that moment is undone, and a session cookie minted before the capsule still validates
against the restored server.

1. Revoke sessions. This is a sign-out like any other, so phone apps erase their copy of the
   data. The admin UI's control is per account: the row action on each user in
   Users, repeated for every user in the list. After hardware loss that is enough. After a
   suspected compromise it is not; rotating `secret.key` (step 3) is what invalidates every
   session and CSRF token at once, including any the list does not show you.
2. Walk the old audit log in `old-data/kyidentity.db` from `created_at` to the moment the old
   server was lost (the restored server's log stops at `created_at`), and re-apply
   what happened after the capsule, in the order of
   [What you reapply by hand](#what-you-reapply-by-hand).
3. If the reason for the restore was a suspected compromise rather than hardware loss, treat
   the restored keys as exposed and rotate the two that can be rotated. A restore from before
   a compromise brings the attacker's access back with the service unless you do this.

   **Never rotate `encryption.key`.** Every TOTP secret, every paired-system token and the
   KyRecovery pairing token are encrypted under it. Remove it and every user's second factor
   and the pairing are gone for good, on a server you just recovered. It sits beside the two
   files below; leave it there.

   File form (the default). Stop the service, remove the signing key and the secret key with
   Step 3's `helper` and `on_data` (define them again in a new shell), and start; both are
   regenerated on start when missing:

   ```bash
   docker compose down
   on_data "$helper" sh -c 'rm /data/jwt_rs256.key /data/secret.key && ls -A /data'
   docker compose up -d
   docker compose logs kyidentity-server | head -20
   ```

   The listing must still show `encryption.key` and `kyidentity.db`. Environment form: if
   `KYIDENTITY_SECRET_KEY` is set, replace its value with `openssl rand -hex 32` written
   straight into `.env`, not echoed, then `docker compose up -d`; the RSA key is always a file.

   What this does: every session and CSRF token is invalid, so everyone signs in again;
   every access and ID token ever issued is invalid; OIDC clients pick up the new signing key
   from the JWKS endpoint on their next fetch, and any that cache it will reject tokens until
   they do. TOTP keeps working, passkeys keep working, and Disaster recovery still shows the
   key pinned. Then re-issue each OAuth client's secret from OAuth clients, and have every
   admin re-enrol their factors. Confirm with a Back up now so the recovered server has a
   capsule that reflects the rotation.

### What you reapply by hand

Nothing in the capsule knows what happened after it was taken. Sources are the old audit log
and, on a multi-tenant install, billing's and the erasure records. The order matters: what
closes access comes first, and the apps hear of it before anybody is let in again.

1. **Leaked or revoked credentials:** revoke inbound SCIM tokens again, and rotate again the
   connector credentials and OAuth client secrets that were rotated. Delete the OAuth clients
   and paired systems that had been deleted.
2. **Erasures:** delete each account and organisation again that was erased or deleted after
   the capsule. The apps have deleted their data already; without this, step 9 can create the
   accounts there again.
   - **Single-tenant install:** *Delete*, then *Erase now*.
   - **Member of a customer organisation:** a staff administrator selects the organisation and
     uses *Delete*, also while the restore holds it. That closes the account at once. It is erased
     30 days later, though not while the organisation is held or suspended, and at the earliest
     7 days after it is open again. *Erase now* is refused to staff there.
   - **Its account holder:** *Delete* is refused (`409 account_holder`). That account goes with
     the organisation.
   - **Customer organisation:** never open it. Step 8 says how it gets its deletion date again.
3. **Cancellations, suspensions and deletion dates** of organisations, and lower seat and
   storage limits.
4. **People:** disable the accounts that were disabled, take away the app access, groups, roles
   and administrator rights that were taken away, and repeat MFA resets and forced password
   changes. Use the admin pages: the platform's member calls are refused while the
   organisation is held.
5. **Mail domains** (hosted): end each domain again that an organisation had removed. A staff
   administrator can do that while the organisation is held, on **System > Email domains** or
   through the API: find the domain's `id` and `state` in the staff list, `GET /api/admin/custom-domains?domain=<domain>`, then call
   `POST /api/admin/custom-domains/{id}/end` with that `state` and a `case_reference`. The
   reference is a ticket number of at most 40 characters with at least one digit
   ([Custom email domains](SUITE-DIRECTORY.md#custom-email-domains-hosted-only)).
   Domains added after the capsule are gone here; the organisation adds and proves them again.
6. **People and organisations created after the capsule** are unknown, except those that
   [`put-back-records`](#put-back-who-was-created-after-the-restore-point) added on a multi-tenant
   install: check each person, and let them in as that section says. That includes a new person in an
   organisation that is known here. As long as they are unknown, their open sessions in the apps go
   on, and an app may extend them with each use: end those in the app yourself. Creating anybody by
   hand gives them a new ID, and their data in the apps stays under the old one, so settle first what
   happens to it.
7. **Connectors:** bring each one out of its hold, as
   [Reconciling after a restore](RUNBOOKS.md#reconciling-after-a-restore) says.
8. **Organisations** (multi-tenant): settle each one, as step 4 above says. One that was
   deleted after the capsule is settled as `suspended` with the reason `operator`, then gets a
   deletion date with `schedule-deletion` and is deleted when that has passed.
9. **Then run Resync on every connector.** It sends each account's state again with a version
   above any the app has seen, so nothing from after the capsule stays in the apps unnoticed.
10. **Account holders** (multi-tenant): one that changed after the capsule is the earlier one again.
    Compare with billing before you open the organisation. Only billing's call
    `PATCH /platform/v1/orgs/{id}` with `account_holder_user_id` changes it, and while the
    organisation is held that is refused (`409 restore_reconciliation_required`). So do it right after
    step 4 above, before customer traffic is open again. `erase-restored-accounts` puts the later
    one in only if the earlier one was erased.

## Afterwards

- Delete the `restored/` directory once the server runs from its own copy, and `old-data/`
  once Step 5 is done. Both are the live directory in the clear, keys included. Files in
  `old-data/` are root-owned after the copy, so `sudo rm -rf old-data`.
- The custodians' cards are unchanged; a restore does not consume them. If a card was
  exposed during the restore (read aloud, photographed, pasted anywhere shared), that is a
  key compromise for the whole suite, not for one server: run a new ceremony.
- Make a backup from the restored server so the newest capsule reflects the recovery.

## Drill it

Run Steps 1 and 2 against the latest capsule on a scratch machine once a quarter, with the
real custodians and their real cards, and then delete the output. The in-app drill proves the
capsule format restores; only this proves the cards do.
