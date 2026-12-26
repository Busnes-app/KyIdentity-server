Added

- **An organisation's own mail domain gets three lasting DKIM records (schema version 72).** For hosted servers with custom domains turned on. KyPost names the records, reports each one's state in a new format, and the person who holds the plan can ask for new signing keys after confirming it is them. Reports in the earlier format are refused and never count as ready. Update KyPost before turning custom domains on. Nothing changes while they are off, or on a server with one organisation.
