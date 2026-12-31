Added

- **Bring back who was created after the restore point (schema 91).** After a PostgreSQL restore of a multi-tenant install, `kyidentity put-back-records` adds the people and organisations that only the apps still know, from lists of the apps and billing. They come back closed and with the IDs they had, so the apps close them too, and staff can let them in again with their data. `--check` counts what is still open afterwards. Steps: `docs/RESTORE.md`.
