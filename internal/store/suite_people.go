package store

import "strings"

// SuitePerson is one entry of the suite people picker.
type SuitePerson struct {
	ID, Name, Email string
}

// SuitePeople lists the org's active everyday users who may open clientID: those whose display name
// has a word starting with q or whose username or email starts with q, or, when emails is
// set, those with exactly those addresses. Administrator accounts are never listed. At most
// limit rows, ordered by name.
//
// Colleagues know a customer organisation's member by the mailbox address, so only that is
// shown and matched there. The sign-in address or username finds nobody, as finding somebody
// would confirm a guess, and a member without a mailbox address isn't listed.
func (o *OrgStore) SuitePeople(clientID, q string, emails []string, limit int) ([]SuitePerson, error) {
	var kind string
	if err := o.s.db.QueryRow(`SELECT kind FROM orgs WHERE id=?`, o.org).Scan(&kind); err != nil {
		return nil, err
	}
	name, address, byUsername := `u.username`, `u.email`, ` OR u.username LIKE ? ESCAPE '\'`
	if kind == customerKind {
		name, address, byUsername = `u.mailbox_address`, `u.mailbox_address`, ``
	}
	match, args := address+` IN (?`+strings.Repeat(",?", max(len(emails)-1, 0))+`)`, []any{o.org, clientID}
	if emails == nil {
		p := likePrefix(q)
		match = `(u.display_name LIKE ? ESCAPE '\' OR u.display_name LIKE ? ESCAPE '\' OR ` + address + ` LIKE ? ESCAPE '\'` + byUsername + `)`
		args = append(args, p, "% "+p, p)
		if byUsername != "" {
			args = append(args, p)
		}
	} else {
		for _, e := range emails {
			if kind == customerKind {
				e = strings.ToLower(e) // as mailbox addresses are stored; email ignores case itself
			}
			args = append(args, e)
		}
	}
	rows, err := o.s.db.Query(`SELECT u.id, CASE WHEN u.display_name<>'' THEN u.display_name ELSE `+name+` END, `+address+` FROM users u
 WHERE u.org_id=? AND u.role='user' AND NOT u.pending AND `+address+`<>''
 AND EXISTS(SELECT 1 FROM effective_app_access e JOIN app_registry a ON a.id=e.app_id JOIN oauth_clients c ON c.id=a.client_id WHERE e.user_id=u.id AND c.id=? AND c.enabled)
 AND `+match+` ORDER BY lower(u.display_name), u.id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SuitePerson{}
	for rows.Next() {
		var p SuitePerson
		if err := rows.Scan(&p.ID, &p.Name, &p.Email); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
