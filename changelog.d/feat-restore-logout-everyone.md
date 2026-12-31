Changed

- **A restore signs everybody out of every app (no schema change).** After `kyidentity restore` or `fence-restored-database`, each app gets one logout for every person, so sign-ins made after the restore point end too. Phones and computers keep their data and ask for a new sign-in. KyCalendar must run a release with KyCalendar #490 for 24 hours before a restore, and customers should stay out until the logouts are delivered. Steps: `docs/RESTORE.md`, "Everybody is signed out of the apps". An app of your own has to take a logout token with `sub` and no `sid`: `docs/INTEGRATIONS.md`.
