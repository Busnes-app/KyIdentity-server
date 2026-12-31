Fixed

- **Two faults in the steps after a PostgreSQL restore (no schema change).** `kyidentity carry-keyrings` refused every multi-tenant database, because it took the notes `fence-restored-database` makes for each organisation for later use of the database. And after updating the schema of an older backup, `fence-restored-database` now stops if other sessions are open, so that they can be closed before the apps are told about the restore. Through a connection pooler that is normal: wait until it has closed idle sessions, then run the command again. Steps: `docs/RESTORE.md`.
