Fixed

- **Database limits hold behind PgBouncer too (PostgreSQL; no schema change).** KyIdentity sent its
  time limits for lock waits (5 s) and idle transactions (30 s), and the read-only mode of its read
  pool, with the start of a connection. PgBouncer drops what it is told to ignore there, so a server
  behind it ran without them. They are now set by a statement on every new connection. A write that
  waits longer than 5 s for a lock behind PgBouncer now answers `503`, as it does without one.
