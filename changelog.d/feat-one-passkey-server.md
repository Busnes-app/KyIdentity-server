Added

- **One passkey for sign-in and data, server part (hosted; schema version 88; off).** With `KYIDENTITY_DATA_PASSKEYS_ENABLED=true` a sign-in passkey can also open its holder's keyring, so that a new phone needs one confirmation instead of several. The pages do not use it yet, so leave it off. Also with it off, KyIdentity now checks a trusted browser again at the moment it hands over an app's key. See [Data passkeys](docs/KEYRING.md#data-passkeys).
