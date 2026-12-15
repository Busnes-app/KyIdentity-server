# Everyday tasks

## Account lifecycle

Create the person in the central directory, assign only the required applications/groups and verify delivery at each downstream product. For offboarding, deactivate access and inspect downstream synchronization results; do not infer completion from one successful sign-in or one queued delivery.

## MFA

Configure TOTP, supported WebAuthn passkeys or KyAuth push approvals according to the account policy. Save single-use recovery codes securely. Approve only your own sign-in and match the number displayed by the browser. Revoke a lost device from Devices.

## Set up and recover your suite keyring

In **Settings → Suite keyring**, choose **Set up keyring**. Print or download the
Suite Emergency Kit, store it somewhere you can reach without the trusted
browser, and re-enter its recovery key to finish. An Emergency Kit unlocks suite
keys after you sign in. Keep your MFA recovery codes separately so you can
recover your sign-in as well.

If you administer hosted Calendar, sign in with MFA and open Calendar. With
Calendar access and the `kycalendar.admin` role, you can set up your keyring
on the handoff page and return to **Settings → Suite keyring** to manage it.
The same Emergency Kit recovers your Calendar signing key access.

To link a new browser, sign in there and choose **Ask another browser** in the
keyring, then keep that tab open. On a browser your keyring already trusts, open
the account page and sign in: a prompt appears, or open **Settings → Suite
keyring** and choose **Review** on the request. Both browsers show the same
six-digit number. If they match, choose **Approve** and confirm your identity;
if not, choose **Deny**. Approve only a browser you are holding and just asked to
unlock. A trusted browser can review three requests in ten minutes. If every trusted browser is lost,
sign in and choose **Use an Emergency Kit**. A compatible WebAuthn PRF passkey
can also unlock the keyring if one was registered beforehand.

Revoke lost browsers or keyring passkeys from the list of trusted methods.
When you rotate the Emergency Kit, confirm the replacement before discarding
the old copy.

## Application access

Maintain explicit product administrator roles where required. Global identity administration does not imply access to all product data. Use the suite launcher to open assigned apps and verify ordinary and administrator access separately.

## HR provisioning

Where the generic HR integration is configured, KyIdentity stages the source UID, obtains the confirmed work address from KyPost, then creates the SSO account. A vendor-specific HR connector requires its own qualification; the generic workflow is not evidence of Workday compatibility.
