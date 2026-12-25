Changed

- **After a restore, apps read their lists again by themselves (hosted; no schema change).** The
  lists of organisations, erased accounts and mail domains number their entries, and an app asks
  for what came after the last number it has. A restore now gives every restored entry a new
  number above all earlier ones, so an app gets all of them, and everything that follows. No
  position has to be reset in any app. `/api/suite/orgs` answers `409 org_resync_required` only
  to an app that sends an outdated `restore_generation`. A directory that was restored with an older release
  isn't renumbered. [RESTORE.md](docs/RESTORE.md#what-you-reapply-by-hand) lists what an operator
  reapplies by hand after a restore, and in which order.
