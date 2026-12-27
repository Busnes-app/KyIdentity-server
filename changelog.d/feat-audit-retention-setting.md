Added

- **The audit trail's retention period is a setting (no schema change).** `KYIDENTITY_AUDIT_RETENTION` sets how long audit events, resolved alerts and finished alert mails are kept. The default stays 180 days (`4320h`) and the minimum is `24h`. A shorter period deletes the older events for good at the next start. Servers that share a PostgreSQL database need the same value; `docs/RUNNING.md` explains how to change it.
