Changed

- **Mails sent through Twilio Email have a proper layout (no schema change).** Verification codes,
  account links, recovery and notices arrived as unstyled text in one long line. They now wrap, show
  the code large, and turn links to this server into a button and a clickable address, in light and
  dark mail programs. Other addresses stay plain text. The plain-text part and mail sent through
  SMTP are unchanged.
