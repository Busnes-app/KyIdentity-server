Added

- **Staff block an organisation for abuse on the staff page, and lift the block (multi-tenant).**
  A block ends every sign-in at once, a running export included. Nothing is deleted, a scheduled
  deletion keeps its date, and the plan stays as it is. It needs a kind of abuse and a short
  reason, which only staff can read; the activity log has the kind alone. Lifting it opens the
  organisation, keeps it closed for an open payment, or leaves a scheduled deletion running with
  its export open again, for at least 7 days unless the account holder asked for the deletion.
  Each step needs a fresh second factor.
