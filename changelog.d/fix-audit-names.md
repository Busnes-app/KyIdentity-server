Before you update

- **The audit log names people by ID only (schema version 70).** Giving or taking an app or an
  app role, and choosing who gets alert mails, still wrote usernames into the event. They no
  longer do, and the upgrade takes usernames, device names and mail addresses out of older
  events. The events themselves stay. Alerts about people and connector credentials from
  before the upgrade, open ones too, get a general text that points to the audit log. The
  audit log page shows the username an account has now above the event's target; exports
  carry the IDs. Stop every old server before the first new one starts: an old one
  would still write names.
