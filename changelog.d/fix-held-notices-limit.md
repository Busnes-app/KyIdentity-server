Changed

- **"Resync directory" deletes deleted people in suite apps again (no schema change; changed behaviour).** A resync, and Retry on one person, told a suite app of somebody whose account is gone as "inactive". They now say "deleted", as the first time, so an app restored from an older backup removes them again and gives their username back. **On a self-hosted install this takes the person's files in KyDrive and their personal calendars**; the button says so and asks first. Everybody who still has an account, also a disabled one, is only paused or disabled as before, and generic SCIM and Active Directory targets never delete anything. In a KyPost recovery, a deletion or an MFA reset that was on its way while the evidence was signed is sent once more with a higher number.
- **Removals reach an app before new and changed accounts (no schema change).** An update waits until the app has answered the removals queued before it once, so a username that a removal frees can go to its new holder in the same resync. If the app still says that a name is taken while a removal is not delivered, the update is tried again instead of being given up at once.
- **An app's answer is kept while the database is busy (no schema change).** On a slow server, another writer could hold the database so long that KyIdentity lost the answer to a directory update. It now waits up to 30 seconds longer to record it. Before, later updates for that person at a generic SCIM or Active Directory target could then wait for an administrator.
- **Sign-in endpoints say when the database doesn't answer (no schema change).** The code
  exchange, `/oauth/userinfo` and `/oauth/revoke` now answer `503` with `Retry-After` in that
  case, as the token refresh already did. Before, they answered as if the code or the token were
  no longer good, and an app could end a session that was fine. Apps repeat the same request.
  Signing in with a phone's key does the same instead of calling the assertion invalid; the
  phone signs a new one.
  The limit on checking a hosted mail domain now counts for each organisation.
- **Messages that wait for a settled email are kept 30 days at most (self-hosted; no schema change).** KyIdentity holds back a notice while the email of the person it is for is unsettled. One that waited longer than 30 days is now deleted.
