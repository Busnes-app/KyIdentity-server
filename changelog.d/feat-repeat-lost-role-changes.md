Added

- **Apps hear again of a role or a login that ended (database version 84).** KyDrive, KyCalendar and KyMessages get a logout that asks to sign in again up to twice more within two days, in case they lost it. For KyPost and KyNotes, `resync-system --removed-only` also repeats account updates of people who lost a role. Nobody's present login ends because of it. See [Logout reasons](docs/INTEGRATIONS.md) and [Repeating removals on a timer](docs/INSTALLER-SETUP.md#repeating-removals-on-a-timer).
