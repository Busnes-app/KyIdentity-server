package store

import (
	"maps"
	"slices"
)

// PutBackCheck is what is still open after PutBackRecords, counted from new lists of the apps.
type PutBackCheck struct {
	Unknown     int // people and organisations of the lists that aren't here
	StillActive int // people whom an app has as active though they are closed, deleted or elsewhere here, once for each app
	OrgsActive  int // held or deleted organisations that an app still has as active, once for each app
	Waiting     int // updates about people put back that no app has confirmed
}

// Done reports whether nothing is open.
func (c PutBackCheck) Done() bool { return c == PutBackCheck{} }

// CheckPutBack changes nothing, and servers may run meanwhile.
func (s *Store) CheckPutBack(lists []AppPeople, without []string) (PutBackCheck, error) {
	var check PutBackCheck
	tx, err := s.db.Begin()
	if err != nil {
		return check, err
	}
	defer tx.Rollback()
	w := &putBack{tx: tx, opt: PutBackOptions{Lists: lists, Without: without}, report: &PutBackReport{}, people: map[string]*putBackPerson{}, orgs: map[string]*putBackOrg{}}
	if err := w.plan(); err != nil {
		return check, err
	}
	check.Unknown = len(w.people) + len(w.orgs)
	marked, err := idSet(tx.Query(`SELECT id FROM users WHERE restore_hold<>''`))
	if err != nil {
		return check, err
	}
	deleted, err := idSet(tx.Query(`SELECT id FROM users WHERE erase_after IS NOT NULL OR deleted_at IS NOT NULL`))
	if err != nil {
		return check, err
	}
	for _, list := range lists {
		if list.Client == BillingList {
			continue
		}
		for _, r := range list.Rows {
			org := w.here.orgs[r.Org]
			_, gone := w.here.traces[r.User]
			at, here := w.here.orgOf[r.User]
			switch {
			case !r.Active:
			case r.User != "" && (marked[r.User] || deleted[r.User] || gone || here && at != r.Org || org.status == "deleted"):
				check.StillActive++
			case r.User == "" && (org.status == "deleted" || org.hold != "" && org.status != "active"):
				check.OrgsActive++
			}
		}
	}
	for ids := range slices.Chunk(slices.Sorted(maps.Keys(marked)), desiredStateBatch) {
		theirs, list := inListSQL(`user_id`, ids)
		n := 0
		if err := tx.QueryRow(`SELECT COUNT(*) FROM account_sync_events WHERE status<>'delivered' AND `+theirs, list).Scan(&n); err != nil {
			return check, err
		}
		check.Waiting += n
	}
	return check, nil
}
