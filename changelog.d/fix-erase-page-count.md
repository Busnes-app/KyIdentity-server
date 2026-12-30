Fixed

- **"Delete everything" counts only members who can still export (hosted).** The page counted invited people who never activated their account as members with 7 days to export. It now leaves them out, says "up to 7 days", because a member's own end date can come earlier, and says so when only invited people are left. When the organisation is deleted has not changed. `GET /api/user/erase` has a new field, `waits`. The mail with the deletion code now says what happens to the account holder and to the other members.
