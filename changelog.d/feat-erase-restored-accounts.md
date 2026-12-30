Added

- **Erase again what was erased after a restore point (no schema change).** After a restore with PostgreSQL's own tools, `kyidentity carry-keyrings` now also carries deletions that still wait for their date, and writes a list of what was erased since. `kyidentity erase-restored-accounts` erases those accounts and organisations again before any server starts. `carry-keyrings` also no longer refuses a multi-tenant database because of the notes the fence itself makes. Steps and refusals: `docs/RESTORE.md`.
