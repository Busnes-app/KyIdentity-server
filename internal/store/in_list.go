package store

import "encoding/json"

// inListSQL holds while column is one of ids. A change for many people runs as one statement
// with it, whose text and one argument are the same for any number of them: SQLite and Postgres
// both limit how many parameters a statement may have. For one it is the plain comparison.
func inListSQL(column string, ids []string) (string, any) {
	if len(ids) == 1 {
		return column + `=?`, ids[0]
	}
	return column + ` IN (SELECT value FROM json_each(?))`, idList(ids)
}

// idList is ids as the argument of json_each(?), whose rows then have them in value.
func idList(ids []string) string {
	b, _ := json.Marshal(append([]string{}, ids...))
	return string(b)
}
