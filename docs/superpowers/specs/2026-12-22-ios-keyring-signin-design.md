# Krotri Account sign-in on iPhone and iPad

**Status:** Approved by the owner on 22 Dec 2026, after the first security reviews (section 10). Added on 23 Dec 2026, after the pull request's security review: step 10's revocation record, leaving marker and crash table. The owner approved that addition on 23 Dec 2026 (01:26 UTC). The `proof` in section 4 was added later on 23 Dec 2026, after the review of KyPost-Server #1002. Built so far: the key confirmation in KyPost-Server #1002. The real-iPhone checks in section 7 come first and can still stop it.
**Request (owner, 22 Dec 2026):** write the iPhone sign-in design; security review, then owner approval, before any code.
**Builds on:** [Wave 3 Android](2026-12-10-keyring-wave3-native-design.md) ("W3"), [`docs/KEYRING.md`](../../KEYRING.md), [fast mobile re-sign-in](2026-12-11-fast-mobile-signin-design.md). Their wire formats, lifetimes and owner decisions stay unchanged. This spec lists only what differs on iOS.

**Baselines read:** KyIdentity-server `5eb396d7`, KyPost-Server `89b143df`, KyPost-for-Android `bcbcd290`, KyPost-for-Mac `97761cc` (PR #127, iOS 26.0 minimum). Anything not checked in code or on a device is marked **unverified**.

## Summary

1. The user taps **Sign in with Krotri** in Krotri Mail. iOS opens a sign-in sheet at `id.krotri.app`.
2. The page signs the user in, unwraps Mail's key and seals it to a one-time key made by the app.
3. The page goes to `https://mail.krotri.app/auth/ios/callback`. iOS hands that address to the app that opened the sheet, and only if `mail.krotri.app` names that app.
4. The app exchanges the code at the Mail server, opens the sealed key, and unlocks the mail keys. No passphrase and no QR code.

The Mail server's existing Android routes do most of this. Mail needs an Apple callback, an association file and correct Apple device details. KyIdentity needs one registered address and **no code change**.

## Scope

- **In:** Krotri Mail on iPhone and iPad (`org.kysecurity.mail`), KyPost-Server, hosted Krotri only. The pattern is meant to be reused by Drive, Notes, Chat and Calendar; each needs its own server check.
- **Unchanged:** self-hosted sign-in, including the App Group handoff with Krotri Auth, QR pairing and the `KR-` review path. All new routes return 404 outside hosted multi-tenant mode.
- **Out:** Krotri Auth (it holds no data keys and never receives the root key), Vault (on hold), Mac (section 9), and the hosted encrypted address book client, which iOS does not have yet and needs before hosted Mail ships (**unverified** whether other gaps exist).

## 1. Why the callback must be `https`

A phone that already trusts `id.krotri.app` unlocks keys without asking. A hostile app could start its own sign-in with its own one-time key. The only thing stopping it is that it cannot receive the callback. Any app can claim a custom scheme such as `kypost://`, so a custom scheme must never be registered for a client that receives keys.

iOS uses `ASWebAuthenticationSession` with `.https(host:path:)` (iOS 17.4 or later). iOS checks the app against the domain's association file before the session can use that host.

The association file lists the app under **`webcredentials` only, never `applinks`**. The callback then reaches the app only as the result of a session the app itself started. No other app or web page can push a callback into Mail, so W3's exported-activity denial-of-service case does not arise.

### Simulator results (22 Dec 2026, iOS 27.3, throwaway apps and a local page)

| Check | Result |
|---|---|
| App not associated with the host asks for its `https` callback | **Refused** by iOS: "is not associated with domain … using the `webcredentials` service type" |
| App with its own scheme, page goes to an `https` address instead | App received **nothing**; the page loaded inside the sheet |
| 1,629-character fragment on a **custom-scheme** callback | Arrived byte for byte (SHA-256 match) |
| Automatic `location.replace`, no tap | Callback delivered |
| Non-extractable HKDF key saved in one app's sheet, used from another app's sheet | **Worked** (IndexedDB and cookie shared) |
| The same between Safari and a sheet, both directions | **Not shared**, neither IndexedDB nor cookie |
| `navigator.storage.persist()` in Safari and in a sheet | `false` every time |

Not proven: the fragment on a real `https` callback, real association-file checking, and all of this on a physical iPhone. Apple's header says the session can use "their existing logged-in session from Safari", which the simulator contradicts, so a real iPhone decides it. This design works either way (section 3).

## 2. Flow

Same as W3 section 2.3, with these iOS rules.

1. **Origin is compiled in.** `https://mail.krotri.app` with issuer `https://id.krotri.app`; staging builds use only the staging pair. For these origins the app never offers another sign-in method, whatever the server's public config says.
2. **One-time secrets, memory only:** an X-Wing seed (`XWingCrypto.generateSeed`) and a 32-byte PKCE verifier, both from the system generator. The sheet belongs to the running app, so if iOS ends the app the attempt ends too. Nothing is written to disk, unlike Android.
3. **Start:** `POST /api/auth/native/oidc/start {platform: "ios", keyring_pk, code_challenge, code_challenge_method}`.
4. **Check `authorize_url`** before opening it: exact issuer origin; exactly one each of `state`, `client_id`, `redirect_uri`, `keyring_pk`, `code_challenge`, `code_challenge_method` and `nonce`; each equal to the expected value; no `prompt=none`. Refuse user info, a fragment, a port, a path other than `/oauth/authorize`, and malformed percent-encoding. Look for duplicates in the raw query, before decoding. Remember `nonce`.
5. **Open the sheet** with `prefersEphemeralWebBrowserSession = false` and callback `.https(host: "mail.krotri.app", path: "/auth/ios/callback")`. The anchor is the app's window, not a screen the app lock removes.
6. **On callback,** compare scheme, host, port, path and `state` again, because `ASWebAuthenticationSession` matches loosely. Refuse duplicate parameters. Parse `kh`, `kh_pk`, `kh_kv` and `kh_rv` strictly, as KEYRING.md requires. Never log, store or pass on the URL.
7. **App lock.** If the app is locked, awaiting its startup wipe check, or behind an abandoned wipe, hold the callback in memory unread until that clears. This is the rule `KyIdentitySignOnCoordinator.appIsGated` already applies. The whole attempt expires after 18 minutes. A code lives 60 seconds, so a slow unlock often ends in "Try again"; the second try needs no approval because the sheet is trusted by then. Locking does not cancel the attempt, because leaving to approve in Krotri Auth can lock Mail.
   **One attempt, one number.** Only one attempt runs at a time and it holds the coordinator's current `epoch`. Wipe, failed-unlock reset, unpair, sign-out, account change, turning on Hostile Location Protection and Cancel all raise `epoch` and erase the secrets, **before their own first wait** (unpair raises it only after a network call today). Today only `.kyPostSessionReset` does; the others must be added. Check `epoch` and the lock after every wait and immediately before the exchange, the claim and each write. A lock that arrives later in the attempt pauses it in the same way. Stale work writes no pairing, key or journal, and unpairs the device if the exchange already created one. Device enrollment by QR writes the same vault from another actor, so it cannot run during a sign-in, nor a sign-in during it.
8. **Exchange** at `POST /api/auth/native/oidc/exchange` with `platform: "ios"`, then claim the binding once with the setup token, **even when the page returned no key**: the binding is the proof of which account signed in. Never send the sealed key to the server. A claim works once and is spent even if a later check fails, so any failure from here on ends the attempt and needs a new sign-in. No key is opened, kept or used before every check in step 9 passes.
9. **Check and open.** Compare the binding's issuer, client, redirect address, code, nonce and public key with the app's own values, and require a non-empty organisation and user. Check every length, the version byte, `kh_kv` and `kh_rv` before opening. Build the canonical transcript `H` and open the packet with `info = "kyidentity/keyring-handoff/2" || 0x00 || H` and **AAD `H`**.
   - `XWingCrypto.open` passes no AAD today. Add an AAD parameter; do not loosen the existing calls.
   - Write `H` by hand to the W3 rules. `JSONEncoder` and `JSONSerialization` escape `/`, which breaks every address in `H`. Strings are UTF-8 of the decoded value, with no Unicode normalisation. A lone surrogate cannot exist in a Swift `String`, so the decoder must refuse it, never replace it.
10. **Commit last, with a sign-in journal.** Refuse if this device holds another account's data.

    **The journal** is two Keychain items, written as soon as the exchange answers and before any other wait. An old sign-in may already be on the phone, so the journal covers both devices.
    - *Secrets*, written first and never changed: the new and old device secrets, protected exactly as the pairing secret is, including behind "Require unlock for notifications".
    - *State*, readable while locked and updated in place: the state, both device IDs and their end times, whether that unlock setting was on, and the new account once the binding is checked. A state that cannot be read counts as `committing`.

    | State | Meaning | If the attempt fails or the app dies |
    |---|---|---|
    | `started` | Exchange done, nothing saved | Unpair only the **new** device. The old sign-in is untouched and stays usable |
    | `committing` | Saving. `SecurePairingStore` reports no pairing | Remove the pairing, unpair both devices, keep an older key record sealed, ask for sign-in. The record must pass section 3 again |
    | `saved` | Sign-in stands | Finish unpairing the old device |

    Do all network calls, checks and Face ID prompts in `started`. Then, on the main actor with **no wait in between**: check `epoch` and the lock; set `committing`; save the pairing with its account (issuer, organisation, user, client); save the key record (section 4), unless the stored one is kept or there is no key; set `saved`. Wipe, unpair, lock and account change also run on the main actor, so none can land in between. Any failed write uses the `committing` row.

    **Recovery** runs after unlock, and before any sign-in or enrollment. For each device to unpair, success or any verified `401` finishes it; only network errors, `429` and `5xx` are tried again. Then delete the journal. If the unlock setting was on, turn it on again before the next pairing's secret is saved.

    **Leaving: the revocation record.** Wipe, failed-unlock reset, unpair and account change must remove this phone at the server too, even if the network is down or the app dies. Otherwise a device secret copied earlier stays valid, and the phone can no longer cancel it. So for each device they leave behind (the paired one, and both in a journal):

    1. On the main actor with no wait in between: write the **leaving marker**, then a revocation record, then delete the keys, pairing and journal. Then delete cached mail and the rest (before the pairing if the marker could not be written), and remove the marker last, only when every deletion worked. The record is one Keychain item per device: device ID, device secret, server origin and an end time, nothing else. It is `WhenUnlockedThisDeviceOnly` and has no Face ID check, so an erased app can still use it.
    2. Send the unpair (`POST /api/notifications/native/deregister`). Delete the record only on success, on a verified `401` (`device_revoked`, `session_expired` or invalid credentials), or at its end time. Anything else keeps it.
    3. Try again at launch, when the app becomes active and when the network returns, waiting longer each time and honouring `Retry-After`.

    - **An interrupted erase finishes first, by one mechanism.** The leaving marker is the app's existing startup wipe marker (`WipeStateStore`), extended to say which erase is owed: full wipe (a failed-unlock reset is one already), unpair with the user's choice to keep contacts, or account change. There is no second marker and no second launch check. The marker says local erasure is owed; the record says the server is owed.
      - The existing launch check runs before any key, pairing or mail can be read, a push handled, journal recovery run or a sign-in started. It now asks for the marker **or** a revocation record for a device that still has a pairing or journal here. The record covers a marker that could not be written. A record for any other device erases nothing, so an old one cannot touch a new sign-in.
      - A yes runs the whole erase again from the start. Every step is safe to repeat, and the first one writes any missing record for the devices still here. It always removes the journal too, so an interrupted sign-in is not resumed.
      - A record alone, a damaged marker or an unknown kind means a full wipe, never less. That can remove contacts the person chose to keep.
      - After three failed runs the app stays locked and names what is left, as the wipe does today. A full wipe's sweep keeps revocation records.
      - An account change finishes this before the new pairing is saved.
    - **End time:** the `hardExpiresAt` the exchange returned, saved with the pairing and in the journal state. The server refuses the device from then on. A pairing without a saved one gets 30 days from writing the record; the server's own limit comes no later, and its `401` ends the record.
    - **Nothing else uses it.** It is never read as a pairing, and it is sent only to the compiled-in origin it names. A new sign-in, a second wipe or a second account leaves it in place.
    - **A secret behind "Require unlock for notifications"** cannot be read without Face ID or the passcode, for example after a failed-unlock reset. Then that one gated item stays instead, marked for removal in an ungated item with its device ID, server and end time. The app asks "Finish removing this phone" and unpairs after the check. Until then it follows the same rules.
    - **If the record cannot be written,** erasing goes ahead anyway: local erasure never waits for the server. The app tries once with the secret in memory, and on failure says to remove the phone on the website.
    - The app says "Erased. Still telling the server to remove this phone." until the record is gone, never plain success.

    **What the next launch does,** by where the app died. In rows 1 to 7 nothing opens until the erase is done.

    | # | Died after | Still here | Next launch |
    |---|---|---|---|
    | 0 | The request, before the marker | Everything | Opens as before. Nothing was erased and nothing said so; the person asks again |
    | 1 | Marker | Everything | Writes the records, erases all, then tells the server |
    | 2 | Marker and one of two records | Everything | Writes the missing record, then as 1 |
    | 3 | All records | Everything | Erases all, then tells the server |
    | 4 | Keys deleted | Pairing, journal, mail | As 3 |
    | 5 | Pairing deleted | Journal, mail | As 3. The records already hold both secrets |
    | 6 | Journal deleted | Cached mail and the rest | As 3, on the marker alone |
    | 7 | Everything deleted | Marker, records | Runs the erase again on nothing, removes the marker, then tells the server |
    | 8 | Marker removed | Records | Opens signed out. Tells the server. A new sign-in may start at once |
    | 9 | The server removed the device, answer lost | Records | Tells it again, gets `401`, deletes the record |
    | 10 | Answer received, record not deleted | Records | As 9 |
    | 11 | One of two devices done | The other's record | Tells the server about that one only |

    - **Marker not written:** rows 3 to 5 still hold, because the record matches the pairing or journal. If the app then dies between deleting those and the cached mail, nothing says mail is still owed. So when the marker cannot be written, cached mail is deleted **before** the pairing and journal, which keeps the match until it is gone. That deletion waits, so the raised `epoch` must refuse all other work meanwhile.
    - **Record not written:** rows 1 to 7 hold on the marker. The device stays valid at the server until the website, the idle limit or the hard limit ends it, and the app says so.
    - **Neither written:** the erase still runs. If the app dies partway, the next launch finds whatever is left and does not know; the person must ask again. The app says at once that it could not save its progress.
    - **Gated secret:** the marked gated item counts as the record in every row. Rows 8 to 11 wait for Face ID or the passcode.
    - **Phone not unlocked since it started:** the Keychain is closed, which is not a damaged marker. Nothing opens and nothing is erased until it can be read.

    **What an erased phone still holds:** only those records, which also show that it was signed in to Krotri Mail. Someone who gets into the unlocked phone's Keychain could act as that device until the server removes it. They could fetch mail as the server stores it, but not open encrypted mail, because the keys are gone. Without the record the same secret would be valid for just as long, with no way for the phone to cancel it. Removing the phone on the website ends it at once.

    A journal that cannot be deleted is reported. If the app dies before the journal is written, the server keeps an unused device until it expires after 14 idle days. It holds no keys and does not affect mail (section 4).

    **Remember whose data is here.** Whenever the pairing goes but mail or keys stay (recovery), keep the account identity, copied from the saved pairing and never from an unfinished attempt. If it is missing, treat the next account as different. Today a missing pairing means "no previous account", so a second person signing in could see the first person's cached mail. A different account must finish `AccountTeardown` first.

**Errors.** Cancel returns quietly to the sign-in screen. `code_expired`, `flow_not_found`, an expired attempt or a failed open shows "Sign-in didn't finish. Try again." and starts over with new secrets. There is no fallback to a weaker method.

## 3. The sheet is a browser the user must trust once

KyIdentity keeps a trusted browser's key in that browser's IndexedDB. On the simulator the sheet has its own storage, shared by every app that opens one, and separate from Safari. If a real iPhone behaves the same:

- The **first** Krotri app on an iPhone asks for approval once: six matching digits on a trusted browser, a keyring passkey, or the Emergency Kit. Every later Krotri app on that iPhone reuses it with no prompt.
- Approving from Safari on the same iPhone means leaving Mail during the five-minute request. iOS may suspend the sheet. This must be tested; if it fails, the page must say to use another device or the Emergency Kit.

**Safari's storage clean-up.** Safari deletes a site's stored data after seven days of browser use without a visit. `persist()` was refused in every test. If the sheet follows that rule, the trust is often gone by the 30-day sign-in, and asking for approval every month is not acceptable. So:

- **Signing in again keeps the key already on the device.** If the page returns a code without a key, Mail keeps its stored key only when **all** of these hold:
  1. The claimed binding's issuer, organisation, user and client equal those sealed inside the stored record, read after Face ID or passcode. Never decide from the visible header or saved settings.
  2. That key opens the server's current `wrappedPrivateKey`. The key version is part of that seal, so a rotated key fails.
  3. The opened keyring matches the server's fingerprint.

  Until all three pass, Mail stays locked. A mismatched account is refused and the new pairing undone. A key that no longer opens leads to the locked screen and a full sign-in. A network failure keeps the old record and tries again; it is never treated as a pass.
- A code without a key on a device with **no** matching key leads to the locked screen, never to a passphrase and never to creating a new key.
- KyIdentity's page still offers unlocking first. The session-only mode in the fast re-sign-in spec would skip that page; it isn't built, and this design does not depend on it.

## 4. Storing keys on the device

- The mail keyring (`wrappedPrivateKey`, prefix `keyring/1:`, purpose `mail-keyring`) comes from `GET /api/pgp/bootstrap` with the new device credential. Mail opens it with the app key. The content is one of two forms, and a non-empty `publicKeyV6` in the reply means the first (not `v6Ready`, which is about the user's other devices):
  - `kypost-pgp-keyring-v2` JSON: validate with `parsePgpKeyring` against the fingerprint the server reports.
  - An armored v4 private key, when setup in the browser stopped halfway: do not store it. Show "Finish setting up Krotri Mail in your browser".
- The opened mail keyring and the 32-byte app key go into the existing `EnrollmentVault` as **one record**. The vault holds a single Keychain item, so a second record would overwrite the first; one record also keeps the two keys from ever disagreeing. It seals with X-Wing under a Secure Enclave ML-KEM-768 key, for this device only, passcode required, and Face ID or passcode on each open. A new record kind (3) uses the vault's existing `material` bytes, so the outer format and its atomic replace stay as they are. The material is one JSON object: `v` = 1, `issuer`, `org_id`, `user_id`, `client_id`, `keyring_version`, `key_version`, `app_key` (32 bytes, base64) and `mail_keyring`. Unknown `v`, missing or extra fields, or a wrong key length means unreadable, which shows the locked screen. The clear header carries the fingerprint, a non-zero generation and `envelopeVersion` 6. Kinds 1 and 2 still open unchanged. Every reader of record kinds must learn kind 3: the parser and `acknowledgement` (which drop the generation and return nothing for unknown kinds today), `enrollmentReportFor`, and `DeviceVaultOpener`, which must take out `mail_keyring`. Device enrollment by QR refuses while a kind 3 record exists, because it would overwrite the app key. The App Store does not install older versions over newer ones, so there is no downgrade path.
- **Every way out already goes through one deletion**, `EnrollmentVault.destroyReportingFailures()`: unpair and account change (`AccountTeardown`), security wipe, failed-unlock reset and turning on Hostile Location Protection. Using the same record means all of them cover the app key. The confirmed `device_revoked` below is new and goes through it too. Each also clears the unlocked copy in `EnrollmentSession`. A failed deletion is reported, never shown as success.
- **With Hostile Location Protection on,** Mail stores no key and says so, as device enrollment does today.
- Locking the app erases the unlocked copies of both keys.
- No key goes into an App Group, a shared Keychain group, iCloud Keychain or a backup.
- **Losing access** follows W3 section 4: sign-out, an account change or a confirmed `device_revoked` wipes everything. Confirmed means that two different routes, both asked again, answer it. Everything else deletes nothing: the app hides mail and contacts, stops its requests, and keeps mail, keys, credential and unsent work.
  - `session_expired`, or a `401` without a code from both routes: asks for a new sign-in.
  - `403 org_not_active`: says the organization is not active, and asks again later.
  - Offline, `429`, `5xx` or a reply that is not the server's: changes nothing.

  *Corrected 23 December 2026.* This said that any other verified `401` deletes the app key, the opened keyring and the credential. A `401` without a code cannot be told from an ended session or a fault on the way, and the owner's rule is that an expired session, an outage or a suspended organization never erases. KyPost-Server `docs/CLIENTS-AND-PUSH.md` and the Android app keep everything too.
- Signed-in devices last 14 days idle and 30 days at most, as on Android.

**Telling the server the phone has the keys.** Today a phone counts as holding the keys only when it confirms an envelope the server delivered through device enrollment. A phone signed in this way never gets one, so it could never confirm. That would do two things, with no warning:

- The server encrypts new mail to the post-quantum (v6) key only while **every** paired phone has confirmed (`PGPV6Ready`). One such sign-in would move the whole account's new mail to the older key.
- That phone's encrypted sends would be refused with `reenrollmentRequired`.

Android uses the same server routes and has the same gap. The new rule:

- The exchange stores a **native sign-in flag** on the device, kept across later updates. SSO fields cannot be used for this, because QR-paired hosted phones carry them too. Only flagged devices follow this rule; all others keep today's.
- After saving the keys, the app sends `POST /api/pgp/device/enrollment-state` with `encryptionEnrolled: true`, `envelopeVersion: 6`, the keyring's `materialGeneration`, the account's `fingerprint` (not `fingerprintV6`), `openpgp: ["v4","v6","rfc9980"]` and `proof`. It sends it again when the keys change, and retries on failure.
- **`proof` is required.** It is an armored detached signature by the account's v6 key over these UTF-8 bytes, with no newline at the end:

  ```text
  kypost-signin-keys/v1\n<deviceId>\n<materialGeneration>\n<fingerprint, upper case>
  ```

  `fingerprint` is the same v4 fingerprint as in the request. A missing or wrong proof gets the usual 409 and changes nothing. The app makes the proof while the keyring is open and stores it beside the record, so a repeated report needs no key and no prompt. The contract is KyPost-Server `docs/E2E_PGP.md`, "Phones that signed in natively".
- **Fixed test vector:** KyPost-Server `testdata/signin-keys-proof.json`. The server and the app both test it, so neither can change the signed bytes alone. The signing key is the public test key `testdata/openpgp-v6/v6-pqc`; the signature is in that file.

  | Field | Value |
  |---|---|
  | `deviceId` | `0f8c2b64-5d1e-4a37-9c02-7b6e3f41d8a5` |
  | `materialGeneration` | `3` |
  | `fingerprint` | `242C87753F8721FF347FC8903B3F77503BFA1B97` |
- For a flagged device the server records and confirms in one update, only if the generation and fingerprint are current, the keyring is version 2 and the stored copy is `keyring/1:`. Bootstrap records nothing: recording a delivery clears the confirmation, so every app start would undo it.
- `PGPV6Ready` skips a flagged device that is expired or has not confirmed (`EncryptionEnrolled` is false, which also covers "I hold no keys"). Otherwise a phone left on the locked screen would hold the account on the older key for up to 30 days. Such a phone still cannot send encrypted mail until it confirms.
- A flagged device confirmed at an **older** generation still counts. After a key change, new mail uses the older key until that phone is next opened. That is today's rule for every phone.

A confirmation also opens that phone's encrypted sends (`/api/mail/send-pgp`). Every other phone first needs a delivery from the owner's browser. A phone signed in this way has none, so without `proof` a stolen device credential could open its sends. Before Android uses this, check that every released hosted version reads v6.

**No key on the account yet.** The OpenPGP bridge in Mail for Apple cannot create the v4 and v6 keys. The first version says "Finish setting up Krotri Mail in your browser" with a link that opens in Safari. It never uploads or replaces a key. Creating keys on the iPhone is a separate change (owner decision 1).

**Built differently (Mail for Apple, 23 Dec 2026).** Where this differs from the text above, this is what the app does:

- Cached mail is always deleted before the pairing, not only when the marker could not be written.
- Unpair and account change share one kind of owed erase.
- There is no sign-in journal. The new phone's removal record means "started", the unpair marker means "saving", and the old phone's record means "saved". So if the app dies while it saves a **repeat** sign-in, the phone comes back signed out, with cached mail and the key gone and the contacts kept. The table above kept the old key. The coordinator accepted this on 23 December 2026 under the owner's rule that an expired sign-in never erases, because the signature and the keys verified by QR are kept for the same person. The owner has been told. Where the phone cannot tell whose they are, they go. That is not the normal case after an app update: every save names their owner before it starts, also for data from a build that recorded none.
  - Nothing the person wrote is lost by it. Unsent contact changes and deletes, the signature and the keys verified by QR exist only on the phone; they stay, and only the same person finds the last two again. Another account's sign-in, or a pairing by QR, erases those two first.
  - Mail has no outbox and saves no drafts on the phone. A message still being written is lost whenever the app dies, with or without a sign-in. If saving fails while the app keeps running, an open message stays open and can be sent after signing in again.
  - One exception: if the phone could not open its database and is running without it, unsent contact changes in that file are erased with it, as they are by an unpair.
- Enrollment by QR code is kept apart from a sign-in in the vault: it refuses to write over sign-in keys, and stops when a key is erased meanwhile.
- A key that is kept is stored again, because the proof names the phone.
- A network failure while checking a kept key ends the attempt and leaves the old sign-in as it was.
- The sheet has a window of its own, so the app's window stays free to show the lock screen.
- The app sends the proof right after signing in.

## 5. Server changes

### KyPost-Server

| Change | Detail |
|---|---|
| `platform` on start and exchange | Missing means Android. `ios` selects `/auth/ios/callback`. Any other value is refused with 400. The server picks the callback from `platform` before sealing or opening the flow, and never accepts an address from the app. The seal already binds that address, so a flow started for one platform fails on the other with `flow_not_found`. An older server refuses the unknown field with 400 |
| Device record | Exchange hard-codes `Platform: "android"` and `Transport: "fcm"`. Without a change an iPhone would be listed as Android and get no notifications. Use `ios` and `apns` |
| Key confirmation | A native sign-in flag, set by the exchange; one-step confirmation for flagged iPhones, with `proof`; `PGPV6Ready` skips flagged devices that are expired, unconfirmed or without keys (section 4). SQLite and PostgreSQL. Android phones get the flag too, but confirm only what a browser delivered |
| `GET /.well-known/apple-app-site-association` | 200, `application/json`, no redirect: `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail"]}}`. Built from an allow-list of our app IDs, with no `applinks` section. A staging host lists only the staging app ID |
| `GET /auth/ios/callback` | The Android fallback page: strict CSP, `no-store`, clears the fragment, says to return to the app. Never reads the code |
| Readiness | A separate Apple switch (`KY_APPLE_APP_IDS`). `nativeAppLinksReady()` guards six places today. Association files and callbacks check their own platform; start and exchange check the platform in the request. Setup-token sign-in (`withNativeSetupAuth`) and the encrypted address book (`contact_book.go`) serve both, so they need **either** platform ready. An iPhone-only server must work, and neither setting may switch the other's sign-in on |

Rate limits, single use, revocation fences, the setup token and its three routes stay as they are.

### KyIdentity

Register `https://mail.staging.krotri.app/auth/ios/callback` on the staging `kypost` client. Add the production address only after the staging tests in section 7 pass. Before that, confirm that no client able to receive a key has a custom-scheme redirect.

`isNativeAppLinkRedirectURI` matches only the Android path, so `/auth/ios/callback` uses the ordinary web return with no extra tap. That is deliberate and is what the simulator test exercised: Android needed the tap because its browsers held back automatic returns. If iOS does not catch the address, the Mail server's fallback page above loads instead.

### Mail app

Add the `webcredentials:mail.krotri.app` entitlement. Staging needs its own app ID and entitlement, never the production one. The entitlement also lets iOS offer saved `mail.krotri.app` passwords in the app; hosted Mail has none.

## 6. Risks

| Risk | Answer |
|---|---|
| Another app starts a sign-in to collect Mail's key | iOS refuses it the callback in the simulator (section 1). Production registration waits for the same result on a real iPhone. No custom scheme is ever registered |
| A fake app shows its own web view of the sign-in page | Its storage is separate, so it holds no trust. If it persuades the user to sign in and approve it or type the Emergency Kit, it can read that key. The same is true of any fake browser; approval text must keep saying "only a browser you just opened" |
| Someone who controls `mail.krotri.app` or its association file | Can name another app, but that app must come from a real Apple team and be installed. They could already get Mail's key by starting a web sign-in; they never get the root key or another app's key |
| `id.krotri.app` serves hostile code | Can steal keys at the next unlock. Unchanged from KEYRING.md |
| Forged callback into Mail | No `applinks`, plus the `state` check |
| Two Krotri apps on one phone | The sheet shares the trusted browser, not app keys. Each app receives only its own |
| Screenshots or the app switcher | The Emergency Kit may be typed into the sheet. **Unverified** whether Mail's privacy cover hides the sheet; test it |
| A phone is wiped or unpaired while offline | A revocation record stays until the server removes the device, refuses it, or its 30-day limit passes (step 10). An uninstalled app cannot retry; the 14-day idle and 30-day limits, or the website, end it |
| A phone claims to hold keys it does not | Refused without `proof`, which only a holder of the account's v6 key can make (section 4) |
| Jailbroken or unlocked-and-compromised phone | Not defended, as on Android |

## 7. Tests

**Before any app code** (staging, physical iPhone, the oldest supported iOS and the current one):

1. Association file accepted; `https` callback returns the full fragment.
2. An app missing from the file is refused.
3. Whether the sheet shares storage with Safari and with a second Krotri app, across restarts.
4. Whether the trust survives eight days of Safari use without a visit.
5. Leaving for Krotri Auth to approve, and for Safari to approve, then returning.

Save the results (iOS version, device, log or screenshot) with the pull request. If test 1 or 2 fails, stop: this design does not hold.

**Automated:** the shared key vectors, including the awkward-character and lone-surrogate cases, in Swift. A wrong AAD, one changed byte, or a changed binding field must each fail. Every `authorize_url` and callback check has its own refusal test. Server tests cover key confirmation (flagged, QR-paired, expired, unconfirmed, older generation, half-finished keys, repeated app starts), crossed platforms, each readiness switch alone, the Apple device record, single-tenant 404 and the exact association file. App tests cover callback while locked, wipe during sign-in, second account, sign-in without a key both with and without a stored key, and each `401` kind.

**Interruption tests, required to merge:** make each network call and each write able to fail or pause. At every one, inject a wipe, unpair, account change, lock and second attempt, and restart the app after each write. Repeat for signing in again on the same account, and for a different person signing in after a crash. Then check that no key, pairing, journal, device or other person's mail is left that should not be; a revocation record may be. Test that every deletion route above removes record kind 3, and that an older-format record still opens.

**Revocation tests, required to merge.** For wipe, failed-unlock reset, unpair and account change, each with one paired device and with a journal holding two:

- Fail the unpair with no network, a timeout, `429`, `500` and `503`; end the app; restart it; restore the network. Both devices must be revoked at the server and both records gone.
- End the app at every row of the step 10 table, in particular right after the record is written, and start it again offline. Check what the table says happens. The pairing, keys, journal and cached mail must be gone before mail can open, a push is handled or a sign-in starts. No device may be left without either a record or a confirmed removal.
- With the marker write failing, the record alone must finish the erase, cached mail included. With the record write failing, the marker alone must, and the app must name the device left at the server. With both failing, the app says it could not save its progress. An unpair that keeps contacts still keeps them after a restart. With a deletion failing every time, the app stays blocked and never says it is erased.
- A record left from an old device erases nothing of a new sign-in.
- Success, each `401` kind and the end time each delete the record. Nothing else does, including a second wipe and a new sign-in.
- The record holds only its four fields, goes only to its own origin and never counts as a pairing.
- With the gated secret unreadable, the item stays gated and the unpair runs after the next check. With the record write failing, the phone is still erased and says so.

Each guard needs a revert proof, as in W3 section 10.2.

**End to end on staging:** create mail keys on the web, sign in on an iPhone, read and send encrypted mail with no passphrase. Check that new mail still uses the v6 key once the iPhone has confirmed, and after an old sign-in expires. Then revoke the device and check everything is wiped.

## 8. Build order

1. Device checks above, using a small test app and a staging association file.
2. KyPost-Server change.
3. Staging registration.
4. Mail sign-in, key storage and locked screen.
5. Staging end to end, then production registration.

Each step is its own pull request. Hosted Mail is not offered in the App Store build until step 5 passes.

## 9. Mac

The same callback type exists from macOS 14.4, but a Mac may use the default browser rather than Safari, and that browser would handle the key page. Mail for Mac needs its own short section and tests. Until then it keeps today's sign-in.

## Owner decisions

All three recommendations were approved on 22 Dec 2026.

1. **New accounts on iPhone.** Approved: the first version opens existing mail keys and sends new users to the browser once to create them. Not chosen: wait until the iPhone can create keys itself.
2. **One approval per iPhone.** If a real iPhone keeps the sheet separate from Safari, accept one approval for the first Krotri app on each iPhone. Approved.
3. **Signing in again without a key.** Accept keeping the key already on the device when the same account signs in again (section 3). Approved; otherwise many people would need an approval every month.

## 10. Review record

Two parts of draft 1 were reviewed by `gpt-6-luna` (Daybreak security) on 22 Dec 2026. Both reported that their view of the source was cut short, so they are not a full audit.

| Part | Score | Verdict | Main changes made |
|---|---|---|---|
| A. Servers and callback | 7/10 | Build with edits | Exact account match before keeping a key; strict `platform`; readiness per platform; real-iPhone gate |
| B. App, storage and tests | 4/10 | Rework | One attempt number checked at every step; proof before keeping a key; one record and named deletion routes; exact encoding; interruption tests |

The same reviewer then checked draft 2: **5/10, rework**, raising the two-save gap, the undefined record format and the spent claim. Two more attempts with that reviewer stopped before giving a verdict.

A fresh Claude reviewer then checked draft 3's changed parts against the code: **6/10, build with edits**. It confirmed the no-wait save and the key confirmation gap, and found that draft 3's recovery and confirmation rules did not work as written. Draft 4 adds the journal, the kept account identity, the native sign-in flag, the exact confirmation, and the other readers of record kinds. It then scored draft 4 **7.5/10, build with edits**, called the server half sound, and gave six exact fixes for the journal and recovery. All six are applied here; this final text has not been scored again. Each build step gets its own review.

The pull request's security review (`gpt-6-sol`, 23 Dec 2026) found that wipe, unpair and account change deleted the journal before the server knew, so a phone that failed to unpair could never try again. The revocation record in step 10 and its tests answer this. Its second pass found that an erase cut off after the record was written would finish at the server but not on the phone; the leaving marker answers that, as one mechanism with the app's existing startup wipe check. The unreadable gated secret was found while writing it.

Not taken:

- **Cancel when the app locks (B).** Leaving to approve can lock Mail. The callback is held unread instead.
- **Recognise the iOS address in KyIdentity (A).** The fallback page belongs to the Mail server.

Our own check of the code added the single-record rule, the half-finished key form, duplicate devices, claiming the binding without a key, the address book's readiness check, the 60-second code and the missing key confirmation, which no reviewer found.
