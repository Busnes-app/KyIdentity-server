# Key Steward, design

Date: 2026-11-28, amended the same day with the owner's answers to questions 1-15 and the
web trust decision, and on 29 Nov with the signed "require KyVerify" policy. **Status:
approved by the owner, 28 Nov 2026; amended by the owner, 29 Nov 2026.** Nothing here is
built.

The **Key Steward** is one key per Enterprise install that can open the end-to-end encrypted
data of every member on it: KyDrive vaults, KyPost mailboxes, KyMessages rooms and KyNotes
notebooks. It is how an Enterprise organisation recovers the data of a member who lost every
device, or hands a leaver's data to a successor. In KyDrive it is the vault spec's escrow
key (kydrive `docs/superpowers/specs/2026-11-22-e2e-vault-design.md:375-397`) under a new
name. **Members can always see it:** every vault, mailbox, room and notebook on an install
with a steward shows an "Enterprise steward" entry that cannot be hidden.

Line references are to these `origin/<default>` heads. A prefix names the repo.

| Prefix | Repo, branch, head |
|---|---|
| (none) | KyIdentity-server `master` `202b8eb` |
| `kydrive:` | kydrive-server `master` `40440c6` |
| `kypost:` | KyPost-Server `main` `f58c13d0`; `kypost#772:` is PR #772's head `d9a3c625` (open, not merged) |
| `kymsg:` | KyMessages-Native `main` `28436ad` (the E2E client and server; KyMessage-Server has no E2E design) |
| `kynotes:` | KyNotes-server `master` `4b35c93` |

"Unproven" marks a claim this note did not check in code or by running it.

## Decided (owner, 28 Nov)

From the brief:

1. The Key Steward exists **only on Enterprise deployments**, never on the shared install
   (kydrive `docs/superpowers/specs/2026-11-28-whole-drive-e2e-decisions.md:30`, D12 at
   `:56-66`).
2. **KyIdentity owns the steward's public key. Each app enforces wraps to it.**
3. A leaver's KyDrive files are handed over only by a member re-wrapping keys or through the
   Key Steward (decisions `:32`, D14). The server handover is gone from `master` (commit
   `b0ab00a`).
4. "We say E2E and mean it" (decisions `:15`). The steward's private key never reaches any
   server, KyIdentity included.

The owner's answers to questions 1-15:

| Q | Answer | Where it lands |
|---|---|---|
| 1. Enterprise marker | (b) single-tenant plus the opt-in `KYIDENTITY_KEY_STEWARD=on`. | §3 |
| 2. Export protection | (b) the file is age-encrypted to a passphrase the admin picks; text and QR come in plain and passphrase-encrypted forms. | §2 |
| 3. Who may use it | (b) any administrator, with step-up, and the member's own client shows the access in their history. | §9 |
| 4. After a retire or a suspected leak | (b) a `retire` or an unchained replacement marks every vault, notebook, room and mailbox "rotate on next open". | §10 |
| 5. Which apps | **Changed:** design all four now, KyDrive, KyPost, KyMessages and KyNotes. The steward can open members' mail, chat and notes, and it is **always visible** to members. | §4-§8 |
| 6. Where the key is made | **Changed:** inside the signed Ky browser extension, from the KyIdentity admin pane. Not the KyDrive desktop app, not the KyIdentity server, never in code a server serves. | §2 |
| 7. Step-up on the access device | (a) a web step-up grant to the device that does the access. | §9 |
| 8. KyPost mailboxes on v4 | (a) the steward has only a v6 certificate. A v4 mailbox gets no steward copy until it moves to v6. The gap is shown: an admin list of uncovered mailboxes with the reason "v4 key", and "not yet covered (v4 key)" in the member's mailbox. Coverage starts with the move to v6, in the P6 job; back-fill follows Q12. | §6 |
| 9. KyPost outbound mail | (a) stored copies only (incoming, Sent, drafts), never outbound deliveries. | §6 |
| 10. KyMessages model | (b) each sender device seals each Megolm session to the steward. Every room lists a visible steward entry. | §7 |
| 11. KyMessages calls | (a) no call keys. The call screen shows the steward entry and says the steward can't join or hear calls. | §7 |
| 12. Data from before a steward | (a) back-fill, with the notice "the Enterprise steward can now read this, including earlier history" on each target. | §5-§8 |
| 13. Access scope | (a) one grant covers one target, or every target of one leaver, for one successor. Each target gets its own access record. | §9 |
| 14. KyDrive access before the extension | (a) none. No steward use before the extension ships. | §2 |
| 15. Hidden access records | (a) one steward access log per install: a gap-free, steward-signed chain in KyIdentity. The extension appends the entry before it re-wraps anything, each app refuses a grant KyIdentity doesn't hold, and members' clients check the chain and both heads. KyIdentity and an app server together can still show a stale tail; that stays a stated risk. | §9 |

**Web trust (owner, 28 Nov, amended 29 Nov):** the signed extension's page-code checks cover
**KyPost, KyMessages and KyNotes web as well as KyDrive**, under the same rule as KyDrive
decision 13 (decisions D13). The extension is optional by default:

- **Without it**, the web apps still open encrypted content, with a clear, persistent
  notice: "Code not verified: you're trusting Zentri's server for this page."
- **With it**, the notice turns to verified.
- **Enterprise policy** can require it. The policy is a `policy` statement signed by the
  steward key ("Keys and statements"), so a server can't forge or drop it. That org's web
  apps refuse encrypted content without the extension, and members' clients (the extension
  and the native apps) wrap no keys to a browser device that isn't the extension (§10).
- **Steward use always requires the extension.**

§3, §9, §10 and the build plan follow this rule.

> **Amended 29 Nov (owner).** This replaces the 28 Nov rule that encrypted content opens
> only with the extension. The extension is now **KyVerify**, designed in
> `Busnes-app/kyverify` `docs/specs/2026-11-29-kyverify-design.md`. Why: making it
> mandatory for everyone causes churn. Steward use is unchanged: it always needs the
> extension (§2, §9).
>
> **Amended 29 Nov (owner).** "Require KyVerify" is fully enforced at launch. It is a new
> steward statement, action `policy`, signed by the steward key. Members' clients refuse to
> wrap keys to browser devices that aren't KyVerify. This changes the statement format
> ("Keys and statements"), §1, §3, §10 and the build plan. The design is §5 of the KyVerify
> spec. "The extension" and "the Ky browser extension" in this spec mean KyVerify.

## What changes from the vault spec

The vault spec was written before the vault code. `master` differs in ways this design
follows:

- A vault record carries the whole signed membership state, with each member's wrap inside
  it (`kydrive:internal/vault/record.go:33-51`). There are no separate `drive_vault_members`
  or `drive_vault_escrow` tables. So the steward's wrap goes **inside the signed state**
  too.
- Only a `manager` may sign a record (`kydrive:internal/vault/record.go:143-146`). The vault
  spec let every member add, remove and rotate.
- There is no `escrowable` or `personal`/`shared` marker in `create` yet.
- The whole drive becomes E2E (decisions `:6`), so on an Enterprise install the steward
  covers all of a member's files, personal ones included. That is what decision 3 needs.
- The vault spec has the desktop app make the escrow key (`:377`). Owner Q6 moves that to the
  extension (§2). The vault spec should now say so (follow-up).

## Keys and statements

One steward is a **bundle** of public keys, one per protocol the four apps use, all made
together in the extension (§2):

| Key | Shape | Used by |
|---|---|---|
| `recipient` | age hybrid recipient, ML-KEM-768 + X25519 (`kydrive:internal/vault/record.go:65-71`) | KyDrive |
| `xwing` | X-Wing public key, ky-primitives `xwing` (KEM 0x647A) | KyMessages, KyNotes |
| `openpgp_v6` | OpenPGP v6 certificate: ML-DSA-65+Ed25519 primary, ML-KEM-768+X25519 (ID 35) subkey, KyPost's profile (`kypost:docs/superpowers/specs/2026-11-25-pqc-openpgp-v6-design.md:56-60`) | KyPost |
| `signing` | ky-primitives `hybridsig`, ML-DSA-65 + Ed25519 | statements, KyDrive `steward-access`, KyNotes envelopes, every access record |

There is no v4 certificate (owner Q8 (a)).

age's hybrid recipient is HPKE with `MLKEM768X25519`, which is X-Wing (filippo.io/age
v1.3.2 `pq.go:36`). If its raw public key is byte-identical to ky-primitives' `xwing`
encoding, `recipient` and `xwing` can be one key under different HPKE info labels.
Unproven; the build checks it with a vector, and until then they are two keys.

The **fingerprint** is computed over the whole bundle the way `vault.Key.Fingerprint` is
(`kydrive:internal/vault/recovery.go:27-30`: SHA-256 digest of the canonical JSON), so every
client and server computes one value one way, and one fingerprint covers all four apps.

Every change to the steward is a **steward statement**: canonical JSON, signed with
hybridsig under its own domain `ky-key-steward-v1`.

| Field | Meaning |
|---|---|
| `issuer` | The KyIdentity issuer URL. A statement made for one install is refused on another. |
| `serial` | 1, 2, 3 … with no gaps. |
| `action` | `register`, `rotate`, `retire` or `policy`. |
| `keys` | The public bundle above (`register`, `rotate`). |
| `fingerprint` | Its fingerprint. For `policy`, the current steward's fingerprint. |
| `previous` | The fingerprint of the steward this replaces (`rotate`, `retire`). |
| `created` | Time, informational. |
| `signature` | By the statement's own `signing` key (proof of possession). For `policy` and `retire`, by the current steward's `signing` key. |
| `previous_signature` | `rotate` only: by the previous steward's signing key. |
| `policy` | `policy` only: `{"require_kyverify": bool, "require_unlock_passphrase": bool}`. Both fields are required, and unknown fields are refused. |

The statements form a chain. A client that pinned serial 3 can check serials 4, 5 … up to
the current one with no human involved, as long as each `rotate` is signed by the key
before it. Nothing in a statement names an app: one steward, many apps.

**The policy (amended 29 Nov).** The effective policy is the `policy` field of the newest
`policy` statement in the verified chain. With no `policy` statement, both fields are
`false`. A `rotate` or a `retire` keeps it, so it can be loosened only by a new `policy`
statement, which needs the steward key. Only the steward key signs one, so no server can
forge it. To drop it a server would have to serve the chain cut off before it. Clients keep
the highest serial and statement hash they have seen and refuse a chain that ends lower, and
compare KyIdentity's head with the app's (§10). `require_kyverify` is enforced in §3 and
§10. `require_unlock_passphrase` makes the extension's optional unlock passphrase required.

## 1. What KyIdentity owns

KyIdentity registers, rotates, retires and publishes statements. It never makes a key,
never holds a private one, and serves no code that does. It checks each statement before
storing it: the signature, `issuer` equal to its own, the next `serial`, the bundle's
shapes, and for `rotate` the previous key's signature.

It reuses what it already has:

- **Admin route and step-up.** A new pane under Administration › Suite settings, beside
  the suite email domains and default theme (`internal/api/server.go:392-394`,
  `web/src/components/AdminSuiteSettings.tsx`). The routes go in the same admin route table
  with `permAdmin` and step-up on (the `stepUp` column, `internal/api/permissions.go:92`;
  the grant is single-use, `internal/api/stepup.go:40-57`):
  - `GET /api/admin/key-steward`: the chain and the current fingerprint.
  - `POST /api/admin/key-steward`: body is one public statement, `register`, `rotate`,
    `retire` or `policy`. For `policy`, KyIdentity also checks that the signer is the current
    steward and the policy's shape.
- **The pane hands off to the extension.** The pane is page code KyIdentity serves, so it
  touches only public material. Its "Create steward key" button asks the Ky extension to
  open its own steward page. The extension makes and exports the key there (§2) and hands
  the page back only the signed public statement, which the page posts. This follows the
  extension spec's rule that a server page gets only coarse results (kydrive
  `docs/superpowers/specs/2026-11-28-vault-browser-extension.md`, "Trust boundary"). With no
  extension, the pane says the extension is required and does nothing else.
- **Audit.** Same pattern as the suite settings: `audit.Prepare` before the write, the row
  committed in the same transaction, `Committed()` after
  (`internal/api/suite_settings_handlers.go:118-123`, `internal/audit/audit.go:114`). Actions
  `admin.key_steward_registered`, `…_rotated`, `…_retired` and `…_policy_set`, with serial
  and fingerprints in the details, and for `policy` both values. A refused statement is audited as `failure` with the reason.
- **Storage.** A new table `key_stewards(serial PK, fingerprint, statement, registered_at,
  registered_by)` in a new migration on both backends (AGENTS.md "Database backends"). It
  is a platform table, not org-owned, and goes in the tenancy classification test
  (`internal/store/tenancy_test.go`). A table, not a `system_settings` key, because clients
  need the whole chain. A second table holds the access log (§9).
- **Publishing.** Two copies, so a client can compare two servers:
  - `GET /api/suite/key-steward` for suite apps, with the suite directory's client
    authentication, rate limits and `no-store` (`docs/SUITE-DIRECTORY.md:11-16`,
    `internal/api/server.go:239-245`). It returns `{"chain": [...]}`, or
    `404 {"error":"no_steward"}`. Each read is audited like `suite.peer.issue`
    (`internal/api/suite_handlers.go:216`).
  - `GET /api/key-steward`, public, like `GET /api/appearance`
    (`internal/api/server.go:268`). Clients read it straight from KyIdentity. Public keys
    are not secret; the cost is that anyone can see the install has a steward.
  - A client for both goes in `ky-primitives/suitedir`, the way KyDrive reads peers today
    (`kydrive:internal/api/kypost.go:174`). Every app server uses it; none keeps its own
    copy of the rules.

KyIdentity has no "signed suite config" mechanism today: suite answers are authenticated by
client credentials, and suite webhooks by `ky-primitives/syncauth` (`docs/SUITE-DIRECTORY.md:84-87`).
Neither stops KyIdentity itself from lying, so the statement carries its own signatures
instead, and clients pin (§10).

## 2. Where the private key lives

- **Generated inside the signed Ky browser extension**, started from the KyIdentity admin
  pane (owner Q6). This is the extension the owner approved for KyDrive (decisions `:31`,
  D13 at `:67-117`; the extension spec). It carries the crypto, checks its own packaged code
  against a signed release manifest, and keeps keys away from server pages.
- **The extension does not exist yet.** The extension spec is a draft with open gates
  ("Gates before enabling browser decryption"). The steward can't be built before it, so it
  is the first item of the build plan. Two additions it needs: KyPost's OpenPGP v6 code
  (the gopenpgp WebAssembly build KyPost already chose, `kypost:docs/superpowers/specs/2026-11-25-pqc-openpgp-v6-design.md:12-17`)
  and ky-primitives' `xwing` and `hybridsig` (the `cmd/pqwasm` build KyMessages and KyNotes
  already use, `kymsg:docs/superpowers/specs/2026-11-22-e2ee-design.md:363-365`,
  `kynotes:docs/PQC.md:3-8`).
- The extension makes the whole bundle in its own page, shows the fingerprint, then
  exports the private key **once** (owner Q2 (b)):
  - a file, age-encrypted to a passphrase the admin picks (age scrypt recipient);
  - text and QR, passphrase-encrypted the same way.
  It exports only seeds, so the text and QR stay short (unproven: exact length, and
  whether one QR holds the OpenPGP seeds as well).
- **Amended 29 Nov 2026 (owner D14, hostile review M13): every export form is
  passphrase-wrapped by default.** The plain text and plain QR are not offered by default:
  the seed opens every covered user's data outside any server-logged grant, so a photo of a
  plain QR or a pasted plain text is a full compromise. A plain form, if kept at all, sits
  behind an explicit "export unprotected" choice that names that risk, and the extension
  never shows it first. Import accepts the wrapped forms and asks for the passphrase.
- It writes the **public** statement, signed by the new key, and hands it to the admin
  pane (§1).
- **It keeps no copy.** The private key is not written to extension storage. To rotate,
  retire or use the steward, the admin imports the file (or scans the QR) into the
  extension's steward page, which holds it in memory for that one operation and drops it.
- **Never uploaded**, to KyIdentity, any app, or anywhere else. No route in any server
  accepts a field that could carry it. Each server gets a test that its handlers refuse the
  seed formats.

**Access also runs in the extension**, for all four apps. Reasons: the key is made and
imported there, so it is never typed into a second program; it is the one signed artifact
that holds the crypto of all four apps; and KyPost, KyMessages and KyNotes have no signed
desktop app to do it in. **No steward use before the extension ships** (owner Q14 (a)), KyDrive
included: the KyDrive desktop app never imports the steward key.

## 3. Enterprise-only enforcement at every layer

**How KyIdentity tells Enterprise from shared today: it can't, except by tenancy mode.**
There is no licence, edition or plan flag on an install. A search of `internal` and `cmd`
for `licen[cs]e` and `edition` finds nothing. `orgs.kind` holds only `default`,
`customer` and `staff`; `enterprise` is refused by name (`internal/store/customer_kind_test.go:18`).
Enterprise is defined as "a dedicated install in single-tenant mode"
(`docs/superpowers/specs/2026-11-19-tenancy-design.md:1351-1357`), and every other paid plan
is an org on the shared, multi-tenant install (`:37-41`). So **single-tenant is exactly the
security line**: the steward must never exist where the operator is the only administrator.

**Decided marker (owner Q1):** `KYIDENTITY_KEY_STEWARD=on`, off by default. With it off,
the steward routes answer `404`. With `KYIDENTITY_TENANCY=multi` it refuses to start. It is
a deliberate switch, not a licence.

**Every app refuses a steward in multi-tenant mode**, as KyDrive does:

| Layer | Rule | Where it hooks in |
|---|---|---|
| KyIdentity config | `KYIDENTITY_KEY_STEWARD=on` with `KYIDENTITY_TENANCY=multi` refuses to start. | `internal/config/config.go:346-360` |
| KyIdentity startup | A multi-tenant start refuses if `key_stewards` has any row. The recorded mode can't change (`cmd/kyidentity/replica.go:66-73`), so this is a second layer for a database copied by hand. | `checkTenancy`, `cmd/kyidentity/replica.go:66` |
| KyIdentity routes | Every steward route answers `404` in multi-tenant mode, admin and suite alike, like the routes listed as off for multi-tenant (`docs/superpowers/specs/2026-11-19-tenancy-design.md:1348-1349`). | the route table, `internal/api/server.go:392` |
| KyIdentity store | An insert into `key_stewards` or `key_steward_access_log` raises when `system_settings.tenancy_mode='multi'`, by trigger. Same predicate as `orgEnrollmentEnabled` (`internal/store/org_enrollment.go:13`). | new migration |
| Each app's config | In multi-tenant mode the app never reads `/api/suite/key-steward`. | `kydrive:internal/config/config.go:263-267`, `kypost:backend/internal/config/config.go:140-144`, `kymsg:internal/config/config.go:129`, `kynotes:internal/config/config.go:374-378` |
| Each app's store | In multi-tenant mode the app refuses every steward artefact: a KyDrive record with a steward wrap or a `steward-access` change; a KyPost replacement whose PKESKs name a steward; a KyMessages steward session copy; a KyNotes steward envelope. A multi-tenant start refuses if the app's cached steward table has a row. | §4-§8 |
| Clients and the extension | Refuse a steward for an account whose ID token has an `org_id` claim, which only multi-tenant tokens carry (tenancy D4, `docs/superpowers/specs/2026-11-19-tenancy-design.md:53`). Also refuse it for any origin on the built-in list of hosted-service origins. | the extension and each app's clients |
| Public images | Multi-tenant is off in every release build: `multiTenantBuild = false` (`internal/config/gate_release.go:5-7`, `kydrive:internal/config/gate_release.go:5-8`, and the same gate in each app, e.g. `kypost:backend/internal/config/config.go:142`). The steward has no default key and `KYIDENTITY_KEY_STEWARD` defaults off, so it stays off until an admin turns it on and registers one. | unchanged |

The server rows stop mistakes and a single compromised server. They cannot stop the
hosted service's own operator, who runs every server there and could change any of them.
Against that operator, only the signed extension's and native clients' built-in list of
hosted origins holds. The `org_id` check also comes from a token that operator issues.
Under the web trust decision as amended on 29 Nov, a member's browser **with** the
extension holds the keys and the list. Without the extension, a served page can hold a key
and ignore the list, so that member trusts the server. The signed policy can require the
extension, and then members' clients wrap nothing to such a page's device (§10). What the extension still can't see is in §10, "Web pages".

Tests: each row gets a test that fails with its check removed.

## 4. Common shape in every app

Each app does the same four things, in its own format:

1. **Learn the steward.** The app server reads the chain from `GET /api/suite/key-steward`
   at start and every 10 minutes, verifies it (signatures, issuer equal to its configured
   KyIdentity issuer, serials, the previous key's signature on each `rotate`), and caches it
   in a one-table store. It serves the chain to its clients. If KyIdentity cannot be
   reached, it keeps the cached chain. It never drops back to "no steward" because a fetch
   failed. Only a verified `retire` stops enforcement. Clients also read the public copy
   from KyIdentity and check it against their pin (§10).
2. **Wrap to it.** Clients (or, for KyPost's incoming mail, the sealing server) add the
   steward as one more recipient of each key or message the app already encrypts to its
   members.
3. **Refuse without it.** The server refuses a new key generation that has no steward copy
   naming the current fingerprint (`409 steward_wrap_required`). It can check that the copy
   is present, not that it opens: "honest-client only", as the vault spec says
   (`kydrive:docs/superpowers/specs/2026-11-22-e2e-vault-design.md:435-436`).
4. **Show it.** Every vault, mailbox, room and notebook lists **"Enterprise steward"** with
   its fingerprint, in the same place it lists members or recipients. Members cannot remove
   or hide the entry. Clients show it from the pinned chain, not from a server flag, so a
   server can't hide it either. Each app's access record (§9) appears in the member's own
   history. A target the steward does not cover yet says "not yet covered" with the reason,
   never "covered", and the app's admin screen lists every such target. When back-fill
   reaches a target (owner Q12 (a)), it shows "The Enterprise steward can now read this,
   including earlier history".

KyNotes already uses "key steward" for an owner or admin member who shares keys
(`kynotes:docs/superpowers/specs/2026-10-07-team-keys-design.md:91-95`). To keep the two
apart, the product copy says "Enterprise steward" everywhere, and KyNotes code uses
`enterprise_steward`. KyNotes' existing term is not renamed.

## 5. KyDrive

**The signed state.** `vault.State` (`kydrive:internal/vault/record.go:33-39`) gets one
optional field, `steward`, `{fingerprint, wrap}`. It holds the current generation wrapped to
the steward's `recipient`. Because it is inside the state, the manager's signature covers it
(`kydrive:internal/vault/record.go:83-93`). The server cannot add, swap or remove a steward
wrap without breaking the record. The current generation reaches every older one through
`previous` (vault spec `:157-158`), so one wrap opens the vault's whole history.

**Server checks**, in `CommitVaultRecord` (`kydrive:internal/drive/vault.go:116-222`), when
a steward is registered:

- A `create`, and every record that makes a new generation (`remove`, `role`, `rekey`,
  `rotate`: every change but `add`, `kydrive:internal/vault/record.go:180`), must carry
  `steward` with the current fingerprint and a non-empty wrap.
- A record that keeps the generation (`add`) must keep `steward` unchanged.
- With no active steward (none ever registered, or the newest statement is a verified
  `retire`), a record that makes a new generation must have `steward` absent, because the
  old wrap would not open the new generation anyway. An `add` keeps `steward` unchanged,
  retired wrap included, so retirement never blocks adding a member.

**Back-fill.** A new change, `steward`, which a manager signs, sets, replaces or (after a
verified `retire`) clears `state.steward` and keeps the generation. A manager's client sends
it when it opens a vault whose head has no steward wrap, or one for an older fingerprint
(owner Q12 (a)). One wrap of the current generation opens the whole history, so the vault
then shows the back-fill notice (§4). A vault whose managers never open it stays without a
wrap and shows "not yet covered". KyDrive's admin screen lists such
vaults by ID and head only, never by name (vault spec `:383-385`). The `steward` change is a
new case in `VerifyRecord`'s switch (`kydrive:internal/vault/record.go:150-176`), beside
the merged `rekey` (`:165-169`).

**Steward access** (§9 for the shared flow). The extension, as the admin's linked device,
calls `POST /api/vaults/{id}/steward-access` with the grant. KyDrive spends the grant and
returns the vault's records: the log and wraps, not file ciphertext. It is the only route
that gives a non-member anything of a vault. Vault routes take signed device requests
(`kydrive:internal/api/vault.go:66-73`), and the extension links as a device (extension
spec, "Device link and editing", step 1). The extension verifies the log and the witness
checkpoint, opens the steward wrap, wraps the vault key to the successor and commits a
**`steward-access`** record (the vault spec's `escrow-access`, renamed). That record:

- is signed by the steward's `signing` key, not by a member;
- names the steward fingerprint in `signer`;
- adds exactly one member, the successor, as `manager`, and keeps the generation.

`VerifyRecord` takes the steward's pinned key for this one change only, and checks that
`before.State.steward.fingerprint` names it. Audit: `vault.steward_access`, the same `event`
call as every record (`kydrive:internal/drive/vault.go:220`). From then on the successor
reads through the ordinary member routes, and moves or keeps a leaver's files as an
ordinary manager. That is the handover of decision 3.

**Visible marker.** The vault's member list shows "Enterprise steward" whenever
`state.steward` is set, from the signed state.

## 6. KyPost

**What KyPost encrypts today.** Mail is OpenPGP. The browser holds the private key
(`kypost:docs/E2E_PGP.md:12-17`). Stored mail KyPost controls on both ends uses the
account's v6 certificate once every device reads v6, the v4 one until then
(`kypost#772:backend/internal/processor/incoming_seal.go:23-40`). There are three places a
stored copy is made:

| Copy | Made by | Code |
|---|---|---|
| Incoming mail | The server, at import, because mail arrives in plaintext over SMTP (`kypost:docs/E2E_PGP.md:413-414`) | today opt-in replacement, `kypost:backend/internal/processor/incoming_encryption.go:137`; PR #772 makes it mandatory at import, `kypost#772:backend/internal/processor/incoming_seal.go:48-100` |
| Sent copy | The sender's browser | `kypost:frontend/src/lib/pgpClient.ts:512-528` |
| Drafts and sealed state | The browser | `kypost:frontend/src/lib/pgpClient.ts:539-562` |

`pgpmail.EncryptStoredMIME` takes one public key (`kypost:backend/internal/pgpmail/mime.go:143`)
and the stored replacement is "encrypted solely to the user's public key"
(`kypost:docs/E2E_PGP.md:383-384`).

**The steward as an extra recipient of stored copies.**

- `EncryptStoredMIME` and `sealTo` take a list of keys: the user's v6 key and the
  steward's v6 certificate. RFC 9580 forbids mixing v6 and v3 PKESKs in one message, and
  KyPost already refuses to (`kypost:frontend/src/lib/pgpClient.ts:444`; v6 spec `:124`).
- **v4 mailboxes are not covered** (owner Q8 (a)). The steward has only a v6 certificate, so
  a mailbox still sealed to v4 gets no steward copy, and the server expects the user's key
  alone for it. The gap is shown, never hidden:
  - KyPost's admin screen, and the KyIdentity steward pane, list every mailbox the steward
    does not cover, with the reason "v4 key". KyIdentity reads that list from KyPost over
    the suite client channel (the route is a build detail).
  - The member's mailbox shows the steward entry as "not yet covered (v4 key)", never as
    covered.
  - Coverage starts when the mailbox moves to v6: the P6 job that re-encrypts stored mail to
    v6 adds the steward in the same pass, and from then on every new copy carries it.
- **Incoming sealing.** `IncomingSeal` adds the steward when one is active. If PR #772 is not
  merged when this is built, the same change goes into `incoming_encryption.go`. The server
  sees the plaintext at arrival in any case, so adding the steward here gives it nothing new.
- **Client v6 sends.** The Sent copy and drafts add the steward. The client (the extension
  on the web, §10) takes the steward certificate from its pinned chain, never from a KyPost
  answer alone, the same reason it derives the user's own key locally
  (`pgpClient.ts:503-507`).
- **Outbound deliveries never carry the steward** (owner Q9 (a)). The Sent copy holds the
  same content, and an outside recipient would see a PKESK for an unknown key.
- **The server's check.** KyPost already accepts a client re-encryption only if its PKESKs
  name exactly the expected key (v6 spec `:286`). That rule becomes "the account's current
  key plus the current steward", and the same rule applies to Sent and draft APPENDs from
  KyPost clients. The server reads PKESK key IDs without decrypting (v6 spec `:280`).

**Mail sealed before a steward existed.** It stays readable only by the user until it is
re-encrypted. KyPost already has the mechanism: the P6 client job that re-encrypts stored
mail to v6 (v6 spec `:276-297`). With a steward, the same job also re-encrypts any stored
message whose PKESKs lack the current steward, on any unlocked client, compare-and-swap on
the old ciphertext. Mail on accounts that never turned incoming encryption on is plaintext
on the server and out of scope (v6 spec `:295-296`). Back-fill is decided (owner Q12 (a)):
when the job has re-encrypted a mailbox, it shows the back-fill notice (§4).

**Visible marker.** Security › Encryption and the mailbox header show "Enterprise steward
can read this mailbox", with the fingerprint, or "not yet covered (v4 key)" for a v4
mailbox. Each message's details list its recipients from
the PKESKs, and the steward appears there by name.

**Steward access.** The admin grants access for one mailbox to one successor (§9). The
extension fetches the requested messages' ciphertext through a grant-bound route, opens each
session key with the steward's OpenPGP key, and re-encrypts the message to the successor's v6
certificate. It uploads those copies into a folder in the successor's mailbox named after the
source mailbox. It never sends the leaver's mail anywhere else. A system message in the source
mailbox records the access (§9). Whether the route copies all mail or a date range is a
build detail; it is all mail here.

## 7. KyMessages

**What KyMessages encrypts today.** Rooms are Olm + Megolm through vodozemac
(`kymsg:docs/superpowers/specs/2026-11-22-e2ee-design.md:14-17`). A sender's device makes a
Megolm session and sends its key over Olm to every trusted device of every member, through
a server mailbox kept 30 days (`:456-459`). Since E7, each room key is also sealed to the
recipient device's X-Wing key inside Olm (`:357-365`). Sessions rotate when a member leaves
or is removed, when a member's device is removed, after 100 messages or after 7 days
(`:460-462`). Each user's key backup holds every Megolm session, `xwing.Seal`ed to the
user's backup key (`:232-240`). Calls (E6) are not built: the plan is a call key sent over
Olm, rotated when a participant leaves (`:540-542`, `:721-723`).

**Steward-sealed session copies** (owner Q10 (b)). Each sender device seals each new Megolm
session, exported at its first index, to the steward's `xwing` key and uploads it beside the
room, the same construction as the key backup. Sealing needs only the public key, so nothing
has to stay online for an offline steward key, and the server can refuse an `e2ee_room_v1`
message whose `session_id` has no steward copy (`kymsg:internal/api/e2ee_messages.go:62-67`;
the envelope carries `session_id`, `:46-47`). Every room's member list shows an "Enterprise
steward" entry drawn from the pinned chain.

**In detail.**

- **The copy.** `xwing.Seal` to the steward's `xwing` key, info `kymessages.steward.v1`, AAD
  Fields(tenant, room ID, sender curve25519 key, session ID, first index), the same fields as
  the backup (`:234-235`). Anyone can seal to a public key, so the copy is signed by the
  sender device's vodozemac Ed25519 key over those fields (unproven: that the wasm wrapper
  exposes device signing for this). The extension later checks the device against the
  sender's master-key cross-signature, as a restore checks backup entries (`:236-240`).
- **Store.** A new table `e2ee_steward_sessions(tenant, room, session_id, sender_key,
  fingerprint, sealed, signature)`, one row per session, kept as long as the room's messages
  are. Routes: `PUT /api/v1/rooms/{id}/steward-sessions` (a member device, for its own
  sessions), and the grant-bound read in §9.
- **Rotation.** Every new session gets its own copy, so rotation on leave, removal, device
  removal, 100 messages or 7 days needs nothing more. A removed member's sessions keep their
  copies: the steward's purpose is to read history.
- **Calls** (owner Q11 (a)). The steward gets no call keys. No call media is stored, so a call
  key would open nothing later unless someone also recorded the encrypted frames. The call
  screen shows the steward entry and says the steward can't join or hear calls.
- **Back-fill** (owner Q12 (a)). A device seals a steward copy of each session it already
  holds, in its store or its key backup, that has none. When it has done so for a room, the
  room shows the back-fill notice (§4).
- **Bots** seal their sessions like any device.
- **Steward access.** The admin grants access for one room, or every room of one leaver, to
  one successor (§9). The extension reads the steward copies, checks each signature, and
  re-seals each session to the successor's key backup key (`:232-235`), so the successor's
  client restores and reads the history like its own backup. The successor joins the room
  only if a room admin adds them; access gives history, not membership.

## 8. KyNotes

**KyNotes has an E2E design, built.** Each notebook (container) has a content key `CK` per
generation, wrapped in an envelope per member identity
(`kynotes:docs/superpowers/specs/2026-10-07-team-keys-design.md:72-78`). Envelope v4 is
`xwing.Seal(CK)` signed by the sender's HybridSig key, bound to container, generation,
recipient and sender (`kynotes:docs/PQC.md:47-55`). Generations are minted through
`POST /api/v1/containers/{id}/key-rotations` (`kynotes:internal/httpapi/teamkeys_routes.go:213`)
and member envelopes written through `PUT /api/v1/containers/{id}/envelopes`
(`kynotes:internal/httpapi/device_routes.go:137`). An owner's or admin member's client runs a
sweep that wraps keys to members who lack one (team-keys `:91-95`). Removal bumps the
generation, forward only (`:101-105`). Administrators hold no membership in teams they create
(`:83`). So the steward design is not "pending KyNotes E2E"; it goes onto this model.

**The steward as an extra envelope recipient.**

- **The envelope.** A steward envelope is envelope v4 with the recipient field set to the
  reserved ID `enterprise_steward:<fingerprint>` instead of a device ID, sealed to the
  steward's `xwing` key, signed by the member client that makes it. It goes in a new table
  `steward_envelopes(container, generation, fingerprint, envelope)`, not `key_envelopes`,
  whose `device_id` is a foreign key to `devices` (team-keys `:14`).
- **Server check.** With an active steward, `key-rotations` refuses a new generation whose
  body has no steward envelope for the current fingerprint.
- **Back-fill.** The existing sweep adds one step: when the current generation has no steward
  envelope, it writes one, and it writes one for each older generation the client holds a key
  for (owner Q12 (a)), then shows the back-fill notice (§4). A notebook whose owners never open
  it stays without one and shows "not yet covered", and the KyNotes admin screen lists such
  notebooks by ID only.
- **Rotation and removal** need nothing more: each new generation gets a steward envelope in
  the same `key-rotations` call.
- **Steward access.** The admin adds the successor to the notebook with the existing admin add,
  which creates a membership with no keys (team-keys `:99`). Then, with the grant (§9), the
  extension reads the steward envelopes, opens each generation's `CK`, and writes ordinary
  envelopes to the successor's identity, signed by the steward's `signing` key. The
  successor's client accepts envelopes only from itself, a current owner or admin, or an
  already pinned sender (team-keys `:167`). This adds one rule: (d) the pinned Enterprise
  steward (§10), for any generation.
- **Visible marker.** The notebook's sharing panel lists "Enterprise steward" whenever a
  steward is active, from the pinned chain.

## 9. Steward access, the shared flow

Owner Q3 (b), Q7 (a) and Q13 (a). It takes two server events per app, and both are audited:

1. **Request.** In the app's web client, any administrator with a fresh step-up asks for
   steward access to one vault, mailbox, room or notebook, or to everything of one leaver,
   for one named successor (themselves or another account). One grant never spans two
   leavers or two successors. KyDrive's step-up is tied to a browser session (`kydrive:internal/api/step_up.go:12`, `:27-36`), and SSO accounts confirm
   through KyIdentity (`:47`). Device approval already works this way
   (`kydrive:internal/api/devices.go:28`). The request creates a one-time grant bound to the
   admin's linked **extension** device, the target and the successor, valid for 5 minutes.
   Audit: `<app>.steward_access_requested` (actor, target ID, successor; no names).
2. **Fetch and commit.** The extension, signing as a device, spends the grant at the app's
   steward-access route, which returns only the steward copies and the metadata to check
   them, never anything the steward copies don't open. The extension opens them locally,
   re-wraps to the successor as §5-§8 describe, and commits. Audit: `<app>.steward_access`.

**The member sees it** (Q3 (b)). Each target a grant opens gets its own access record, a
leaver-wide grant included (Q13 (a)). Each app writes an access record the member's own client
shows in their history, in words: "The Enterprise steward opened this … for <successor>, at
<time>, requested by <admin>."

- KyDrive: the `steward-access` record is in the signed vault log, so a server can't drop it.
- KyNotes: the steward-signed envelopes to the successor are the record; the client shows
  them as a steward access.
- KyPost and KyMessages: a system entry in the mailbox or room, signed by the steward's
  `signing` key over (app, target, successor, grant ID, time). The server stores and serves
  it.

**The steward access log** (owner Q15 (a)). The in-target records above can be withheld by a
KyPost or KyMessages server: a client can verify an entry it is shown, not notice one it isn't.
Every real access runs in the extension, because only it can open a steward copy, so the
extension logs each access first, in one chain per install that a server can't skip:

- **Entry.** Canonical JSON signed with the steward's `signing` key under the domain
  `ky-key-steward-access-v1`, over (`issuer`, `serial`, `previous` = SHA-256 of the previous
  entry, app, target ID, successor account ID, grant ID, time). Serials start at 1 and have no
  gaps. IDs only, never names.
- **KyIdentity holds the chain.** A table `key_steward_access_log(serial PK, entry_hash,
  entry, appended_at, appended_by)` on both backends, a platform table like `key_stewards`.
  `POST /api/admin/key-steward/access-log` (`permAdmin`, step-up) takes one entry and stores
  it only if the signature is the current steward's, `issuer` is its own, `serial` is the head
  plus one and `previous` is the head's hash; otherwise `409`, and the extension re-reads the
  head and signs again. Audit: `admin.key_steward_access_logged`. Reads:
  `GET /api/suite/key-steward/access-log` for app servers, and
  `GET /api/key-steward/access-log` for any signed-in account on the install (not public: the
  entries show who was opened, by ID). Both return the whole chain.
- **Order.** The extension appends the entry to KyIdentity, then hands the same entry to the
  app with the grant, then re-wraps. It re-wraps nothing if the append fails.
- **Each app refuses a grant KyIdentity doesn't hold.** The app's steward-access route reads
  the entry for that grant ID from KyIdentity's suite route, checks it is byte-equal to the one
  the extension sent, signed by the current steward and naming this app, target and successor,
  and only then spends the grant. If KyIdentity can't be reached, the route refuses. The app
  keeps its copy of every entry and serves its own copy of the chain to members.
- **Members' clients check it.** A client reads the chain from KyIdentity and from the app,
  verifies each signature and `previous` link and that serials have no gaps, checks that both
  heads match, keeps the highest serial and hash it has seen and refuses to go back below it,
  and shows every entry that names one of its targets. A gap, a broken link, a head lower than
  the one kept, or two heads that differ is a loud warning.
- **All four apps** write to the one log. KyDrive and KyNotes keep their in-target records too.

What it closes: an app server alone can no longer hide an access, since the member's client
compares its head with KyIdentity's, and KyIdentity alone can't either, since the app holds a
copy. The admin's audit row is still written in each app and in KyIdentity.

**Residual: a stale tail.** KyIdentity and an app server working together can show a member
the same older head and leave off the newest entries. The client can't tell a frozen tail from
"no access since", only refuse a head lower than one it has already seen. This is a stated
risk. Key transparency (§10) is the later step that would close it.

The server cannot see the local unwrap. The grant, the route call and the commit are what it
audits.

## 10. Key authenticity

The threat (vault spec `:399-412`): a server hands out a steward key it controls, and
receives every key wrapped to it. Here KyIdentity or any app server could try.

- **First trust is never taken from a server.** Every app copies its chain from KyIdentity,
  so servers agreeing proves nothing: a compromised KyIdentity makes them all serve the same
  attacker-made steward. A client pins a steward fingerprint only from a source independent
  of the servers:
  - **Managed pin:** `steward_fingerprint` in the extension's and each native app's managed
    configuration (browser enterprise policy, MDM, or a config file IT deploys). The client
    refuses any other steward from first contact on. The config formats are unproven here.
  - **Out-of-band check:** without a managed pin, the client shows the served fingerprint and
    wraps nothing to it until the user confirms it against the one the steward holder gives
    them directly (scanning the QR from the holder's extension page, or comparing the words).
    The extension shows it when it makes the key.

  Until a fingerprint is pinned, the client cannot meet its server's steward rule, so it
  makes no new key generations and says why. The servers still have to agree with the pin: a
  mismatch is a warning and nothing is wrapped. On an Enterprise install every server and
  the steward belong to the same customer, so this protects against a compromised server,
  not against the customer's own admin. That is intended: the admin holds the steward.
- **Web pages.** Closed by the extension, apart from what it still can't see. With the
  extension, the four web apps open encrypted content and wrap to the steward under KyDrive
  decision 13's rule. The extension carries the crypto, the keys and the pin. It checks its
  code against the signed release manifest. It gives a server page only coarse results
  (extension spec, "Trust boundary" and "Release verification"). What the extension still
  can't see: the live server page's own code (Chrome and Edge Manifest V3
  can't hash the bytes a page ran, extension spec), so anything shown or typed in a server
  page instead of an extension page is outside the boundary; and the metadata each server
  holds (who, when, sizes), plus, for KyPost, each incoming message at arrival over SMTP.
  - **Without the extension** (amended 29 Nov), the web apps still decrypt, with the "Code
    not verified" notice. A served page's steward pin is then only as good as the server
    that served it.
  - **Enterprise policy** can require the extension (amended 29 Nov). The policy is a
    steward-signed `policy` statement ("Keys and statements"). Every device record carries a
    `kind` (`native`, `kyverify` or `page`), signed by the account key that approved the
    link. With `require_kyverify` on, the extension and the native apps refuse to approve a
    `page` device's link, and wrap nothing to a browser device whose signed kind isn't
    `kyverify`: no KyDrive vault keys, KyPost private key, KyMessages session keys or
    KyNotes envelopes. App servers also refuse to register a `page` device, which stops
    honest mistakes only. A managed `steward_fingerprint` covers browsers with managed
    config.
  - **What the policy leaves open:** a hostile page that imitates the extension's link flow
    and gets the user to approve it; an account whose first device was made in a hostile
    page (the member key authenticity gap, vault spec `:399-412`); and a stale tail on first
    contact, as for the access log (§9).
  - **Steward use always runs in the extension.**
- **Pinned for good.** After first sight a client accepts a new steward only through a
  `rotate` signed by the pinned key. A new `register` that is not chained to it, which is what
  a lost-key replacement looks like, is a loud warning, and nothing is wrapped to it until the
  user confirms the new fingerprint.
- **Per target.** KyDrive's steward wrap sits inside the manager-signed state, so a server
  cannot swap the steward for one vault without the client seeing it. In the other three apps
  the client checks each steward copy's recipient against its pin before sealing.
- **Retire and replacement** (owner Q4 (b)). A `retire` signed by the steward stops new
  wraps. A server could forge a missing steward, but that only stops new wraps, so it costs
  recoverability, never confidentiality. A `retire` or an unchained replacement also marks
  every target "rotate on next open":
  - KyDrive: a manager's client sends a `rotate` record on next open.
  - KyNotes: an owner's or admin member's client mints a new generation on next open.
  - KyMessages: every sender device starts new Megolm sessions at once (cheap; sessions
    already rotate weekly).
  - KyPost: there is no key to rotate. Mail already stored stays readable to the old steward
    key until the P6 job re-encrypts it without the old steward's PKESK. It does that on next
    unlock.

  Retiring does not make old copies useless: whoever holds the old private key can still open
  everything it was given before rotation. Clients show "steward retired" and when.

Key transparency for the steward chain and its access log is a later step, as it is for
member keys (vault spec `:412`).

## 11. Questions for the owner

None open. Questions 1-15 are answered (top).

## Build plan

1. **The Ky browser extension** (dependency; it does not exist). The steward page: bundle
   generation, the passphrase-encrypted export, import for one operation, statement signing,
   access for the four apps, the managed and out-of-band pins. It needs the extension spec's
   gates first, plus gopenpgp WebAssembly and ky-primitives `xwing`/`hybridsig` in the package.
   **Page checks for KyPost, KyMessages and KyNotes web** (web trust decision), under the
   same rule as KyDrive: each app's signed releases publish the hashes of its web scripts;
   the release manifest records them; encrypted content in each app opens only in an
   extension-owned page, with the extension spec's gates repeated per app. With the
   extension, KyPost's browser private key (`kypost:docs/E2E_PGP.md:12-17`) and the
   KyMessages and KyNotes web keys live in it. Without it, those web apps still decrypt and
   show the "Code not verified" notice, unless the signed policy requires the extension
   (amended 29 Nov).
2. **ky-primitives:** the statement type and its checks (`policy` included), the effective
   policy, the device `kind` check, the bundle fingerprint, the access
   log entry and chain checks, and the `suitedir` client for the chain and the log, so every
   server and client shares one implementation.
3. **KyIdentity:** the `key_stewards` table, admin and suite routes, `KYIDENTITY_KEY_STEWARD`
   and every multi-tenant refusal, audit, the admin pane's hand-off to the extension, the
   pane's list of mailboxes KyPost reports as not covered ("v4 key"), and the access log: the
   `key_steward_access_log` table, the append route and both read routes (§9).
4. **KyDrive server:** the cache, `state.steward` checks, the `steward` and `steward-access`
   changes, the grant and route, the multi-tenant refusals, audit, and the list of vaults
   without a wrap. Desktop and extension clients wrap and back-fill.
5. **KyPost:** multi-key `EncryptStoredMIME`/`sealTo`, the client Sent and draft steward
   copy, the PKESK check, the P6 extension (v6 move adds the steward, back-fill), the
   uncovered-mailbox list and "not yet covered (v4 key)" marker, the grant and route, the
   visible marker.
6. **KyMessages:** `e2ee_steward_sessions`, the per-session copy and its check in
   `messageEncoding`, back-fill of held sessions, the grant and route, the visible entry and
   the call screen's "can't join or hear calls" line.
7. **KyNotes:** `steward_envelopes`, the `key-rotations` check, the sweep step, envelope rule
   (d), the grant, the visible entry.

In steps 4-7 each app's steward-access route also checks the grant's log entry against
KyIdentity and keeps a copy, and its member clients check the log (§9).

Steps 4-7 each need step 2 and step 3. None of them ships before step 1.

Each security rule gets a test that fails without it. These are easy to get wrong:

- **Bootstrap:** every server serves the same valid, self-consistent attacker-made chain. An
  unpinned client must wrap nothing until a managed or out-of-band pin matches it.
- **Retirement:** after a verified `retire`, a KyDrive `add` that keeps the retired wrap is
  accepted, a generation-changing record without `steward` is accepted, and one that still
  carries the retired fingerprint is refused.
- **Multi-tenant:** in each app, every steward artefact in §3's store row is refused in
  multi-tenant mode.
- **KyPost:** a stored copy whose PKESKs name the user's v6 key but not the active steward is
  refused, and so is one that names a different steward; a v4 mailbox is listed as not
  covered and never shown as covered.
- **KyMessages:** a message under a session with no steward copy is refused; a steward copy
  with a bad sender signature is skipped at access.
- **KyNotes:** a `key-rotations` body without the steward envelope is refused; a successor's
  client accepts a steward-signed envelope only from the pinned steward.
- **Access log:** KyIdentity refuses an entry with a skipped serial, a wrong `previous`, a
  foreign `issuer` or a non-steward signature; each app's steward-access route refuses a grant
  whose entry KyIdentity doesn't hold, holds a different version of, or can't be reached for;
  a member's client warns on a gap, a broken link, a head below the one it kept, or KyIdentity
  and app heads that differ.
- **No private key:** no handler in any server accepts the steward seed formats.
- **Signed policy:** KyIdentity refuses a `policy` statement not signed by the current
  steward, or with an unknown field; a client refuses a chain that ends below the highest
  serial it has seen; with `require_kyverify` on, the extension and each native app wrap
  nothing to a `page` device or one with no signed kind.
- **Web pages:** in each of the four web apps, a substituted page script gets no plaintext or
  key operation from the extension (the extension spec's substituted-page gate, per app).
