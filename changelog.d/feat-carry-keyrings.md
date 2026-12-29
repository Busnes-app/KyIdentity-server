Added

- **Carry people's keyrings into a restored PostgreSQL database (no schema change).** After a restore with PostgreSQL's own tools, `kyidentity carry-keyrings` copies the keyrings from the database before the restore, so what the apps sealed since the restore point still opens. Run it after `fence-restored-database` and before any server starts; without `--confirm` it only counts. Steps, refusals and what still doesn't open: `docs/RESTORE.md`.
