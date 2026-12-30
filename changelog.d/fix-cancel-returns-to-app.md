Fixed

- **"Cancel sign-in" returns to the app.** The sign-in page used to stay open and the app never learned that the person had cancelled. The browser now goes back to the app's registered callback with `error=access_denied` and the app's `state`; a phone app also gets a button in case it does not open by itself. If the sign-in request has expired, the person stays with KyIdentity, as before.
