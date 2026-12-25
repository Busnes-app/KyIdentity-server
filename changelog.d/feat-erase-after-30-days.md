Before you update

- **A deleted account can be restored for 30 days (schema version 70; changed behaviour).** Deleting
  an account ends its access at once, as before, but the account is erased only 30 days later.
  Users → status "Deleted" lists these accounts with their day, and offers Restore and "Erase now".
  Until then the username and email stay taken. On the hosted platform every app then deletes the
  person's data, and the billing service can list, restore and erase removed members. Data of people
  deleted there before this version stays until the operator sets
  [`KYIDENTITY_ERASE_EARLIER_DELETIONS=true`](docs/ACCOUNTS-AND-ACCESS.md#deleting-an-account). On a
  self-hosted server KyDrive then deletes the person's files and KyCalendar their personal calendars,
  as they did at once until now; Mail, Notes and Chat keep the closed account. Stop every old
  server before the first new one starts: an old one would still delete at once.
