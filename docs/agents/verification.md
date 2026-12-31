## Verification

- Both push Worker packages override `ws` to 8.23.4 for GHSA-37g9-w4hg-h9qr, GHSA-w7p6-25gg-jppr and GHSA-25qv-j4h4-x525 while Miniflare pins an affected version. Keep the override until the upstream pin is patched.

- `TestSuiteConditionalPolls` checks authenticated empty incremental [suite polls](../SUITE-DIRECTORY.md#conditional-incremental-polls), including changes and restore resets. PostgreSQL worker probes skip the writer only on a negative due check; `TestPostgresIdleWorkersSkipWriterLock` checks all six claim paths.

- Merge gate `go` requires every application CI job in `.github/workflows/ci.yml` to succeed on pull requests and merge-queue candidates.

- Hosted reserved-name claims are checked in their write transactions; single-tenant and unchanged claims bypass the policy. For suite admission, staff exceptions, or the read-only inventory, see [Reserved names](../SUITE-DIRECTORY.md#reserved-name-admission-hosted-only). `TestReserved*` covers the versioned corpus, HTTP write paths, neutral refusals, rate limits, and exception scope and rollback on both database backends.
- `internal/api/suite_handlers_test.go` pins launcher launch URLs (`TestLauncherLaunchURLResolution`) and covers suite-directory auth failures, per-user filtering, peer allowlist/refusals, the shared derived secret and per-client rate limiting; `TestLauncherNameAndAudience` proves a hidden card still authorizes. `internal/store/launcher_test.go` and `TestSetupLauncherNameAndAudience` cover the columns' migration and the apply-setup flags.
- Launcher search filters the arranged view only; never persist filtered results. Saved layouts, group order, hidden apps, custom icons and access-request controls remain available. `web/src/launcherLayout.test.ts` checks search leaves preferences and ordering unchanged.

- `internal/sync/notes_native_test.go` is the opt-in real KyNotes directory sender.
  Precompile its race test binary and run the receiver as documented in KyNotes
  `docs/SSO.md`. It uses native account/client/role setup and a receipt-owned suite connector
  attached to the same OIDC app, plus native access hooks and worker delivery;
  the receiver proves API separation and retained data
  across ordinary and administrator offboarding/reassignment. The external test package
  serves production password/CSRF, authorization, token, discovery and JWKS handlers.
  Actual native role loss proves the token ceiling before directory delivery, then delivered
  role loss/restoration revokes old sessions. Protected fixture credential rendezvous does
  not qualify installer secret transfer, MFA enrollment or mixed-use handover delivery.
- `cmd/kyidentity/setup_stage_test.go` qualifies preparation, immutable intent, generated
  password authentication, partial-publication resume, read-only noncreation, input/storage
  refusal, missing/changed credentials and ordinary-apply receipt enforcement. These local
  tests do not prove cross-target credential delivery or owner handover.
  `internal/store/installer_preparation_test.go` proves receipt/audit rollback, drift refusal,
  idempotent inspection and absence of account creation.
- Installer setup regressions cover atomic rollback on conflicts/audit failure, ownership refusal, password preservation, explicit per-app roles and management-only access, mapping/policy drift refusal, protected input files and credential-free reports.
- `TestSetupAmendmentAddsClientAndScopesExport`, `TestSetupAmendmentRefusals` and
  `internal/store/installer_amendment_test.go` cover amendment preparation, scoped export,
  no-op reruns, unchanged parent check, and refusal of missing/drifted parents, existing
  clients, account/group blocks, foreign groups and changed intent, with no partial writes.
- `TestSetupLaunchURL` and `TestSetInstallerLaunchURL` cover `--launch-url`: refusal before
  the setup is applied, of a client it does not own and of a non-HTTPS URL; writing only an
  empty link, once, with one audit; setup `--check` still passing afterwards.
- `TestSetupClientExportScopeAndReadOnly` verifies scoped native export, applied ownership,
  credential/issuer/flag refusal, repeatable bytes and unchanged audits. It does not prove
  installer cross-target delivery or downstream setup.
- `internal/sync/installer_setup_test.go` verifies setup-owned app/connector linkage through
  the native worker and a disposable TLS SCIM receiver: exact roles, unassigned exclusion,
  assignment removal/expiry, account disable/deletion and retained remote identities. This
  proves delivery composition, not a resident third-party bridge or downstream revocation.
- `internal/sync/installer_multi_connector_test.go` verifies setup-owned connector token/app
  isolation, app-only assignment loss, global disablement through both held connectors,
  retained remote mappings and per-connector acknowledgments after dispatcher recreation.
  Ordinary identities stay outside the management-only connector; unassigned global
  administrators stay outside every connector. Its TLS SCIM resource fixtures
  do not qualify downstream native sessions, a database reopen or multi-product deployment.
- `internal/oauth/installer_setup_test.go` verifies setup-created assignments through native
  PKCE code exchange, signed ID tokens and UserInfo, including denied ordinary/management
  and unassigned access. This is not downstream browser or product-administrator acceptance.
- CI runs Go formatting, build, vet, vulnerability scanning, and race-enabled tests (`go-default` and all `postgres-*` legs with `-race`; `go-strong-key` runs the full `GODEBUG=fips140=on` and `TZ=America/New_York` suite without duplicating `-race`). Non-`internal/auth` test packages lower `auth.DefaultParams` in `TestMain` while `internal/auth` tests production 64 MiB Argon2id parameters; isolated unit/API/store tests use `t.Parallel()`, cached test RSA keys, and `store.NewTest` (template copy with `synchronous=OFF` on SQLite; single-transaction schema creation and bounded test pools on Postgres). SCIM fixtures cover remote IDs, lost responses, malformed/ambiguous lookup pages, throttling, token isolation, legacy review, and mapping durability; API tests cover step-up and secret redaction.
- `ClaimDueSyncEvents` refreshes only `roles` on unfenced app-backed user profiles, including legacy queued MFA resets, from current app assignments before a new attempt. Keep event ID/type/revision and other profile fields intact; never rewrite held uncertain attempts or change their recovery contract. `TestClaimRefreshesLegacyQueuedAppRoles` and `TestLegacyRoleRefreshPreservesUncertainAttempt` pin this boundary. `TestLegacyQueuedWebhookRoles` proves schema-less legacy profiles and MFA resets honor explicit arrays during conversion, including empty arrays and assigned app roles; absent arrays retain the unmapped singular-role compatibility path.
- App-role regressions cover global administrators with no definitions or assignments, final-role deletion, explicit SCIM empty arrays, signed-webhook active/inactive delivery (access loss, resync, repair and disablement) and preserved separate legacy token claims. KyMessages, KyPulse and ky-server-base administrators require explicit per-app `admin`; assign before receiver upgrades and follow `docs/UPGRADES-AND-RECOVERY.md` for source/receiver resync and verification.
- App-access regression tests cover sole-grant group deletion revoking tokens and codes, and enabled/disabled previews with unfiltered loss counts and strict API boolean validation.
- CI builds, audits, and tests the web app, and rejects stale committed `web/dist` assets.
- CI audits and typechecks both push Workers and runs their shared and provider behavior tests,
  including the lockfile-native FCM key-floor regression. Keep real RSA-2041/2047 refusal,
  RSA-2048/3072 signed-token controls and retained cached-token behavior.
- The runtime image is distroless static (no shell, `apk` or `wget`), running as 100:101, the uid/gid of the former Alpine `kyidentity` system user that existing volumes and ky-kubernetes (`runAsUser` 100) use. It runs no external program. `/data`, `/css` and `/fonts` are made in a builder stage and copied with `--chown=100:101`; their contents stay root-owned. Health checks (image `HEALTHCHECK`, Compose, CI) run `/usr/local/bin/kyidentity healthcheck` (`cmd/kyidentity/healthcheck.go`: `/readyz` on `KYIDENTITY_LISTEN_HOST`, or 127.0.0.1 when that is empty or a wildcard, at `KYIDENTITY_PORT`; 4 s, non-200 fails; on the hosted `hostedCommands` list). Docs that need a shell on the data volume use the digest-pinned Alpine helper. Builder stages run on `$BUILDPLATFORM` and cross-compile for `$TARGETARCH`.
- CI builds the production image, probes `/readyz` (`kyidentity healthcheck` in the container), verifies public HTTP issuers fail closed, and runs `scripts/check-postgres-cutover.sh` (SQLite volume, `docker stop`, `migrate-to-postgres` from a read-only volume into a digest-pinned PostgreSQL 18 on an `--internal` network, repeat refused, start on PostgreSQL, cleanup), with the relays empty.
- On a push to `master` that passes every job, `publish` pushes the exact image the Docker check ran against (handed over as an artifact, no rebuild) to `ghcr.io/busnes-app/kyidentity-server:<commit sha>`, attests it and verifies the attestation pinned to this workflow on `master`; `promote` then moves `:latest` to that digest, only at the tip of `master`, and asserts the tag resolves to the attested digest. `docker-compose.yml` names the published image and never builds; source installs add `docker-compose.build.yml` to the `COMPOSE_FILE` chain in `.env` (overlay tags `kyidentity-server:local`) so every compose command, recovery docs included, uses the local build.
- The version has one source: `internal/appversion/VERSION` (`X.Y.Z`, the release line; `web/package.json` has no version). Go code calls `appversion.String()`; a release image build sets the tag's full version through `-ldflags -X …/internal/appversion.release`, so images report `X.Y.Z` or `X.Y.Z.N` and source builds report the line.
- Publishing a GitHub release `vX.Y.Z` or `vX.Y.Z.N` runs `release-image.yml` (a dispatch on a published release's tag runs it too). It refuses a malformed tag, a tag whose `X.Y.Z` disagrees with `internal/appversion/VERSION`, and any commit on which a ci.yml job in its `REQUIRED` list (`go`, `web`, `relay`, `docker`, `postgres` and `samba-ad`) did not pass. It then builds `:X.Y.Z[.N]` with provenance and SBOM, attests and verifies it (identity `release-image.yml@refs/tags/<tag>`), and moves `:stable` to that digest only for the highest non-prerelease. It never moves `:latest`; `master` CI owns that. A job added to ci.yml must be added to `REQUIRED` too.
- `dependency-release.yml` runs daily at 22:07 UTC: if Dependabot commits landed on `master` since the newest release on the current line and the push CI run on `master`'s tip succeeded, it publishes the next `vX.Y.Z.N` (one per day however many PRs merged) and dispatches `release-image.yml` on it, since a `GITHUB_TOKEN` release raises no release event. Run by hand, it releases `master` without the Dependabot condition. It waits while the line in `VERSION` has no `vX.Y.Z` release: bump `VERSION` and publish `vX.Y.Z` by hand for a new line.

# DOX framework
