Security

- **A mail when a browser or passkey is added to the keyring (schema version 87).** KyIdentity now writes to a person when a browser becomes trusted or a passkey can open their encrypted data, with the steps to remove it. If their sign-in email is a mailbox on the same server, the verified recovery email gets the mail too; without a recovery email, only the mailbox does. A mail that cannot be sent is tried again for 30 days. Adding the browser or passkey never waits for the mail server.
