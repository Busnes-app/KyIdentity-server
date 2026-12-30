Added

- **A check list for restores.** `kyidentity list-app-keys` writes which people have a key for one app, and which have none any more because their account was deleted or erased. An app can use it after a restore to check that no key it needs is missing. The command only reads the database, and the list holds no key.
