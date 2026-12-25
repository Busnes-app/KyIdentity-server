package store

import "database/sql"

// hostedVault keeps the sign-in address as the username: an account's keys there belong to it.
const hostedVault = "kyvault"

// appUsernameSQL is the username that apps know the user u of the org o by. A customer
// organisation's member signs in with an address that can be private, and it is their username
// too (addPendingMember). Colleagues see usernames in the apps, so an app is told the mailbox
// address instead. A member without one is "member-" and the first 8 characters of their ID, or
// the whole ID if an older account's begins the same, as usernames are unique in the apps. No
// address looks like that, and mailbox addresses are unique (mailboxInUseTx), so no two members
// have the same. Every other org's users keep their username.
const appUsernameSQL = `CASE WHEN o.kind<>'` + customerKind + `' THEN CAST(u.username AS TEXT)
 WHEN u.mailbox_address IS NOT NULL THEN u.mailbox_address
 WHEN EXISTS(SELECT 1 FROM users v WHERE v.id>=substr(u.id,1,8) AND v.id<substr(u.id,1,8)||'~' AND (v.created_at<u.created_at OR v.created_at=u.created_at AND v.id<u.id)) THEN 'member-'||u.id
 ELSE 'member-'||substr(u.id,1,8) END`

// appUsernamesTx returns the username each of users has for the client clientID, by ID.
func appUsernamesTx(tx *sql.Tx, clientID string, users []string) (map[string]string, error) {
	name := appUsernameSQL
	if clientID == hostedVault {
		name = `CAST(u.username AS TEXT)`
	}
	match, ids := inListSQL(`u.id`, users)
	found, err := scanPairs(tx.Query(`SELECT u.id,`+name+` FROM users u JOIN orgs o ON o.id=u.org_id WHERE `+match, ids))
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(found))
	for _, f := range found {
		names[f.systemID] = f.resourceID
	}
	return names, nil
}
