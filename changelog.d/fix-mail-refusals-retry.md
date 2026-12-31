Fixed

- **System mail through your own SMTP server** (hosted): a `5xx` answer that begins with `5.7.`, a refusal by policy, no longer ends the message. It waits and is tried again, for as long as after a `4xx`. The sign-up page says at once when nobody can tell whether a code was sent, and `kyidentity_mail_oldest_waiting_seconds` counts held notices before their first attempt.
