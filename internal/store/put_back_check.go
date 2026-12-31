package store

import (
	"database/sql"
	"maps"
	"slices"
	"time"
)

// PutBackCheck is what is still open after PutBackRecords, counted from new lists of the apps.
type PutBackCheck struct {
	Unknown     int // people and organisations of the lists that aren't here
	StillActive int // people whom an app has as active though here they are closed, deleted, elsewhere or without that app, once for each app
	OrgsActive  int // organisations that an app has as active though here they aren't, or have that app off, once for each app
	Waiting     int // updates about people put back that no app has confirmed
	// NotTold are the apps that have the Staff organisation as active though it is never named to
	// them. No update can change that, so it isn't open. Each of its people whom the app lets in is.
	NotTold []string
}

// Done reports whether nothing is open.
func (c PutBackCheck) Done() bool { return c.Unknown+c.StillActive+c.OrgsActive+c.Waiting == 0 }

// CheckPutBack changes nothing, and servers may run meanwhile. It refuses lists that were made
// before the last thing that can have changed them: the fence, PutBackRecords, or an update about
// somebody put back that an app has confirmed.
func (s *Store) CheckPutBack(lists []AppPeople, without []string) (PutBackCheck, error) {
	var check PutBackCheck
	now, _, _, err := s.databaseNow()
	if err != nil {
		return check, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return check, err
	}
	defer tx.Rollback()
	fence, err := fencedAt(tx)
	if err != nil {
		return check, err
	}
	var added, confirmed sql.NullTime
	if err := tx.QueryRow(`SELECT (SELECT MAX(created_at) FROM audit_events WHERE action='system.restored_records_added'),
 (SELECT MAX(e.updated_at) FROM account_sync_events e JOIN users u ON u.id=e.user_id WHERE u.restore_hold<>'' AND e.status='delivered')`).Scan(&added, &confirmed); err != nil {
		return check, err
	}
	since, what := fence, "the fence of this restore"
	if added.Valid && added.Time.After(since) {
		since, what = added.Time, "the last run that put somebody back"
	}
	if confirmed.Valid && confirmed.Time.After(since) {
		since, what = confirmed.Time, "the last update about them that an app has confirmed"
	}
	if err := freshLists(lists, time.UnixMicro(now.At), since, what); err != nil {
		return check, err
	}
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
		// Each row is held against its own cause: a person against their own account and access, their
		// organisation against its row. So a member of a suspended organisation counts there, once,
		// unless the list lacks that row or it isn't counted (untold). An app that is off for everybody
		// is no cause of either: it lets nobody in, and an app may keep whom it pauses as active.
		own, err := idSet(tx.Query(`SELECT DISTINCT e.user_id FROM own_app_access e JOIN app_registry a ON a.id=e.app_id WHERE a.client_id=?`, list.Client))
		if err != nil {
			return check, err
		}
		open, err := idSet(tx.Query(`SELECT o.id FROM orgs o WHERE o.status='active' AND (o.all_apps OR EXISTS(SELECT 1 FROM org_apps x JOIN app_registry a ON a.id=x.app_id
 WHERE x.org_id=o.id AND x.enabled AND a.client_id=?))`, list.Client))
		if err != nil {
			return check, err
		}
		// The opposite of what /api/suite/orgs names to this app, for Staff alone. Everywhere else a missing
		// row can mean that the app was switched on after the restore point.
		untold, err := idSet(tx.Query(`SELECT o.id FROM orgs o WHERE o.kind='staff' AND o.status<>'deleted' AND NOT o.all_apps AND NOT EXISTS(SELECT 1 FROM org_apps x JOIN app_registry a ON a.id=x.app_id
 WHERE x.org_id=o.id AND a.client_id=?)`, list.Client))
		if err != nil {
			return check, err
		}
		listed := map[string]bool{}
		for _, r := range list.Rows {
			listed[r.Org] = listed[r.Org] || r.User == ""
		}
		for _, r := range list.Rows {
			org, known := w.here.orgs[r.Org]
			_, gone := w.here.traces[r.User]
			at, here := w.here.orgOf[r.User]
			switch {
			case !r.Active:
			case r.User != "" && (marked[r.User] || deleted[r.User] || gone || here && (at != r.Org || !own[r.User]) || org.status == "deleted" || known && (!listed[r.Org] || untold[r.Org]) && !open[r.Org]):
				check.StillActive++
			case r.User == "" && untold[r.Org]:
				check.NotTold = append(check.NotTold, list.Client)
			case r.User == "" && known && !open[r.Org]:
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
