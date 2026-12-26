Fixed

- **A slow mail relay no longer slows down sign-ins (no schema change).** Mail and texts that go out after an answer, such as reset links, activation links and sign-in codes, no longer count as database requests while they are being sent. At most eight are sent at once in each server, and 64 can be waiting. With more than that, a request for a new link changes nothing: the link sent before stays valid, and the server log says so.
