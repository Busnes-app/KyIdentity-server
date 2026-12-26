package store

import (
	"database/sql"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Staff account names (hosted only): every account with administrator rights in the staff
// org has a user name that starts with StaffNamePrefix, and no customer's name does.
const (
	StaffNamePrefix = "adm_"
	staffNameRule   = "staff:adm_"
)

// ErrStaffName refuses administrator rights for a staff account whose user name does not
// start with StaffNamePrefix, and a name without it for an account that has them.
const ErrStaffName = InputError("An account with administrator rights needs a user name that starts with " + StaffNamePrefix)

// IsStaffName reports whether a user name may hold administrator rights in the staff org.
func IsStaffName(username string) bool {
	return len(username) > len(StaffNamePrefix) && strings.EqualFold(username[:len(StaffNamePrefix)], StaffNamePrefix)
}

// staffLetters is what r looks like in terms of the staff prefix's letters: some of "adrn",
// with m as "rn" (as the confusables table writes it), or "" if it looks like none of them. A
// capital and its small letter can look like different letters (Greek capital and small mu), and what the
// table names can be a capital again, so r is read both as it is and by the table's word for it.
func staffLetters(r rune) string {
	if r == '4' {
		return "a"
	}
	for _, look := range []string{string(r), confusables[r]} {
		for range 2 {
			var b strings.Builder
			for _, r := range norm.NFD.String(norm.NFKC.String(cases.Fold().String(look))) {
				if same, ok := smallCapitals[r]; ok {
					b.WriteString(same)
				} else if same, ok := confusables[r]; ok {
					b.WriteString(same)
				} else if !ignorables[r] && !unicode.Is(unicode.Mn, r) {
					b.WriteRune(r)
				}
			}
			look = b.String()
		}
		if look != "" && strings.Trim(look, "adrn") == "" {
			return look
		}
	}
	return ""
}

// smallCapitals are letters the confusables table keeps apart from the ordinary small ones.
var smallCapitals = map[rune]string{'\u1d00': "a", '\u1d05': "d", '\u0280': "r", '\u0274': "n", '\u028d': "rn"}

// lowLines are a space with a line under it, which NFKC also makes of U+2017.
var lowLines = strings.NewReplacer(" \u0332", "_", " \u0333", "_")

const blankBraille = '\u2800' // looks like a space and is none

// looksLikeStaffName reports whether value starts with StaffNamePrefix or a form that looks
// the same: other capitals, look-alike letters, invisible characters. In a free text (freeText)
// only an underscore or its look-alikes follow the letters, because ADM is an ordinary company
// name and title ("ADM-Bau", "ADM GmbH", "Adm. Smith"); in a user name or an address on a
// hosted domain any separator does. reservedKeys drops separators, so it can't tell "adm_iral" from "admiral".
func looksLikeStaffName(value string, freeText bool) bool {
	const letters = "adrn"
	seen := ""
	for _, r := range norm.NFD.String(lowLines.Replace(norm.NFKC.String(value))) {
		if seen == letters {
			same := confusables[r]
			switch {
			case unicode.Is(unicode.Pc, r), same == "_", strings.ContainsRune("\u02cd\u2581\u0332\u0333", r):
				return true
			case ignorables[r], unicode.Is(unicode.Mn, r), freeText && r == blankBraille:
				continue
			}
			return !freeText && (unicode.IsSpace(r) || unicode.Is(unicode.Dash, r) || r == '.' || r == blankBraille || same == "-" || same == ".")
		}
		if ignorables[r] || unicode.Is(unicode.Mn, r) || r == blankBraille || seen == "" && unicode.IsSpace(r) {
			continue
		}
		same := staffLetters(r)
		if same == "" || !strings.HasPrefix(letters, seen+same) {
			return false
		}
		seen += same
	}
	return false
}

// staffNameClaimed reports whether a customer's claim looks like a staff account's name. An
// address is one on a hosted domain; local is the part before the "@".
func staffNameClaimed(c NameClaim, local string) bool {
	switch c.Field {
	case nameOrg, nameDisplay, nameSender, nameGuest:
		return looksLikeStaffName(c.Value, true)
	case nameUsername:
		return looksLikeStaffName(c.Value, false)
	}
	return looksLikeStaffName(local, false)
}

func isStaffOrgTx(tx *sql.Tx, org string) (staff bool, err error) {
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE id=? AND kind='staff')`, org).Scan(&staff)
	return staff, err
}

// adminAppRoleSQL is true for a role r that administers its app: flagged so, or named *.admin.
const adminAppRoleSQL = `(r.administrator OR lower(r.name) LIKE '%.admin')`

// adminRightsSQL is true for a user u with administrator rights here, also delegated ones.
const adminRightsSQL = `(u.role='admin' OR EXISTS(SELECT 1 FROM admin_delegations d WHERE d.user_id=u.id))`

// staffRightsSQL is true for a user u with administrator rights here or in an app.
const staffRightsSQL = `(` + adminRightsSQL + `
 OR EXISTS(SELECT 1 FROM app_role_user_assignments a JOIN app_roles r ON r.id=a.role_id WHERE a.user_id=u.id AND ` + adminAppRoleSQL + `)
 OR EXISTS(SELECT 1 FROM app_role_group_assignments a JOIN app_roles r ON r.id=a.role_id JOIN live_group_memberships m ON m.group_id=a.group_id
  WHERE m.user_id=u.id AND ` + adminAppRoleSQL + `))`

// HasAdminRights reports whether one of the org's accounts has administrator rights here, or
// with apps also in an app, directly or through a group.
func (o *OrgStore) HasAdminRights(userID string, apps bool) (bool, error) {
	return hasAdminRights(o.s.db, o.org, userID, apps)
}

func hasAdminRights(q interface {
	QueryRow(string, ...any) *sql.Row
}, org, userID string, apps bool) (has bool, err error) {
	rights := adminRightsSQL
	if apps {
		rights = staffRightsSQL
	}
	err = q.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u WHERE u.org_id=? AND u.id=? AND `+rights+`)`, org, userID).Scan(&has)
	return has, err
}

// checkStaffNamesTx is ErrStaffName if one of the users is a staff account with administrator
// rights and another name. Call it after the change that gives rights or a name, for exactly
// the accounts it gave them to: accounts that have both already keep working, and taking
// rights away, disabling and deleting are never refused.
func checkStaffNamesTx(tx *sql.Tx, org string, users ...string) error {
	if len(users) == 0 {
		return nil
	}
	if staff, err := isStaffOrgTx(tx, org); err != nil || !staff {
		return err
	}
	theirs, ids := inListSQL(`u.id`, users)
	names, err := scanStrings(tx.Query(`SELECT u.username FROM users u WHERE u.org_id=? AND `+theirs+` AND `+staffRightsSQL, org, ids))
	if err != nil {
		return err
	}
	if slices.ContainsFunc(names, func(name string) bool { return !IsStaffName(name) }) {
		return ErrStaffName
	}
	return nil
}

// appRoleGivenTx runs after users got the role. If it administers its app, their names are
// checked and links handed out for them end; another role needs neither.
func appRoleGivenTx(tx *sql.Tx, org, roleID string, users ...string) error {
	var admin bool
	if err := tx.QueryRow(`SELECT `+adminAppRoleSQL+` FROM app_roles r WHERE r.id=?`, roleID).Scan(&admin); err != nil || !admin {
		return err
	}
	return appAdminsAddedTx(tx, org, users)
}

// groupJoinedTx is appRoleGivenTx for users who just joined the group, or stay in it for longer.
func groupJoinedTx(tx *sql.Tx, org, groupID string, users ...string) error {
	if len(users) == 0 {
		return nil
	}
	var admin bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_role_group_assignments a JOIN app_roles r ON r.id=a.role_id
 WHERE a.group_id=? AND `+adminAppRoleSQL+`)`, groupID).Scan(&admin); err != nil || !admin {
		return err
	}
	return appAdminsAddedTx(tx, org, users)
}

func appAdminsAddedTx(tx *sql.Tx, org string, users []string) error {
	if err := checkStaffNamesTx(tx, org, users...); err != nil {
		return err
	}
	return expireHandedLinksTx(tx, users)
}

// expireHandedLinksTx ends the open activation and reset links of users who now administer an
// app: helpdesk may no longer recover them (permRecovery), also not with a link from before. A
// mailed link stays, only the person has it.
func expireHandedLinksTx(tx *sql.Tx, users []string) error {
	theirs, ids := inListSQL(`user_id`, users)
	return expireAccountTokensTx(tx, time.Now().UTC(), `delivery='manual' AND `+theirs, ids)
}

// staffNameKept is how long nobody else can take a staff name an account was renamed from or
// deleted with: people still know it as that person's.
const staffNameKept = 180 * 24 * time.Hour

// staffNameEntry is a staff name's value in retired_mailbox_addresses (retiredHash).
func staffNameEntry(username string) string { return " staff-name:" + strings.ToLower(username) }

// moveStaffNameTx runs after a staff account got the name next in place of old ("" when it is
// new). It is ErrUserConflict, as for a taken name, while next is another account's earlier
// staff name; the account itself can take its own back. The old name is kept only if the
// account was ever activated: nobody knows a pending one by it. A name like a customer's member
// without a mailbox has in the apps (appUsernameSQL) counts as taken too, whatever the rights.
func (s *Store) moveStaffNameTx(tx *sql.Tx, org, userID, old, next string, activated bool, now time.Time) error {
	member := strings.HasPrefix(strings.ToLower(next), "member-") && !strings.Contains(next, "@")
	if strings.EqualFold(old, next) || !IsStaffName(old) && !IsStaffName(next) && !member {
		return nil
	}
	if staff, err := isStaffOrgTx(tx, org); err != nil || !staff {
		return err
	}
	if member {
		return ErrUserConflict
	}
	if activated && IsStaffName(old) {
		if err := s.retireStaffNameTx(tx, old, userID, now); err != nil {
			return err
		}
	}
	if !IsStaffName(next) {
		return nil
	}
	hash, err := s.retiredHash(tx, staffNameEntry(next), false)
	if err != nil {
		return err
	}
	var kept bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM retired_mailbox_addresses WHERE hash=? AND retired_at>? AND (user_id IS NULL OR user_id<>?))`,
		hash, now.Add(-staffNameKept).Unix(), userID).Scan(&kept); err != nil {
		return err
	}
	if kept {
		return ErrUserConflict
	}
	return nil
}

func (s *Store) retireStaffNameTx(tx *sql.Tx, username, userID string, now time.Time) error {
	hash, err := s.retiredHash(tx, staffNameEntry(username), true)
	if err != nil {
		return err
	}
	return s.retireHashTx(tx, hash, userID, now)
}

// retireStaffNamesTx keeps the staff name of userID, or of every account of org when userID is
// "", before they are deleted. An account that was never activated leaves nothing.
func (s *Store) retireStaffNamesTx(tx *sql.Tx, org, userID string, now time.Time) error {
	if staff, err := isStaffOrgTx(tx, org); err != nil || !staff {
		return err
	}
	names, err := scanStrings(tx.Query(`SELECT username FROM users WHERE org_id=? AND (?='' OR id=?) AND NOT pending ORDER BY username`, org, userID, userID))
	if err != nil {
		return err
	}
	for _, name := range names {
		if !IsStaffName(name) {
			continue
		}
		if err := s.retireStaffNameTx(tx, name, "", now); err != nil {
			return err
		}
	}
	return nil
}

// StaffNamesToChange lists the staff org's accounts that have administrator rights and a name
// from before the rule, by ID. An install without a staff org has none.
func (p *PlatformStore) StaffNamesToChange() ([]string, error) {
	return scanStrings(p.s.rdb.Query(`SELECT u.id FROM users u JOIN orgs o ON o.id=u.org_id
 WHERE o.kind='staff' AND ` + staffRightsSQL + ` AND NOT (lower(substr(u.username,1,4))='adm_' AND length(u.username)>4) ORDER BY u.id`))
}
