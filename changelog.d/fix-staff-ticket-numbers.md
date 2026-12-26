Before you update

- **Staff exceptions take a ticket number only (hosted; schema version 71; changed behaviour).** Granting
  a reserved name or a lookalike domain, and ending a domain binding, no longer ask for a
  reason. [`case_reference`](docs/SUITE-DIRECTORY.md#case-references) is at most 40 letters,
  digits, `-`, `#` or `/` with at least one digit, and other text is refused. The explanation
  belongs in the ticket. The upgrade removes what staff typed from older audit events, and
  replaces the source address in older alerts about failed sign-ins. An alert mail that could
  not be sent now stores the mail server's code instead of its answer; the upgrade clears the
  stored answers.
