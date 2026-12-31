Fixed

- **`erase-restored-accounts` loads the encryption key (no schema change).** The command stopped, and changed nothing, when an account it had to erase had a mailbox address. It now erases the account and keeps the address unavailable to everybody else, as the server does. The list of `carry-keyrings --erase-again` now has a check value of the key, and another key is refused. Write a list from an earlier release again with that command.
