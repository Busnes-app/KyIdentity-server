package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// A restored database doesn't know who and which organisations came after the restore point. The
// apps still do, and let them go on. PutBackRecords adds them again, closed, under the IDs the
// apps have, so that everything that ends an account's access works on them.

// PutBackReport counts what PutBackRecords did, never names it.
type PutBackReport struct {
	People, Orgs int // added
	Known        int // people of the lists who are here
	Erased       int // people of the lists who were deleted or erased here
	NotPutBack   int // entries of the lists that stay unknown
	NoHolder     int // added organisations without an account holder
	OldOnly      int // accounts of the old database that no list has and that aren't here
	MayBeErased  int // added records that may have been erased since the restore point
}

// PutBackLine is one entry of the list for staff. Notes are the PutBack constants below.
type PutBackLine struct {
	Kind, OrgID, UserID string
	Notes               []string
}

// mailClientID is the one app whose list gives mailbox addresses.
const mailClientID = "kypost"

// Kinds of PutBackLine.
const (
	PutBackPerson  = "person"       // added
	PutBackOrg     = "organisation" // added
	PutBackLeftOut = "left_out"     // not added, Notes say why
)

// Notes of a PutBackLine.
const (
	PutBackMayBeErased   = "may_be_erased"          // no old database, or it knows nothing of this: nothing rules out an erasure
	PutBackNoUsername    = "placeholder_username"   // unknown, disputed or taken; the same for the next four
	PutBackNoEmail       = "placeholder_email"      //
	PutBackNoName        = "placeholder_name"       //
	PutBackNoMailbox     = "mailbox_left_out"       //
	PutBackNoBillingRef  = "billing_ref_left_out"   //
	PutBackNoHolder      = "no_holder"              // staff have to set one
	PutBackHolderAdded   = "holder_from_billing"    // a new account, because no app knows the holder
	PutBackHolderFromOld = "holder_in_no_list"      // added because the organisation needs its holder
	PutBackClosed        = "closed_in_billing"      // Billing says the organisation was deleted
	PutBackWasDeleted    = "deleted_in_old"         // the old database says so
	PutBackErasedHere    = "erased_here"            // deleted or erased before the restore point
	PutBackOrgDeleted    = "organisation_deleted"   // their organisation is deleted here
	PutBackElsewhere     = "other_organisation"     // here they belong to another one
	PutBackNotCustomer   = "not_a_customer"         // an unknown organisation of another kind
	PutBackInNoList      = "in_no_list"             // only the old database has the account
	PutBackNotTold       = "app_without_connection" // one of their apps gets no updates
)

// PutBackOptions belongs to PutBackRecords.
type PutBackOptions struct {
	Lists []AppPeople
	// Without are the clients, or BillingList, whose list is missing on purpose.
	Without []string
	// Old is the database from before the restore, if there is one.
	Old *Store
	// HomeRegion is for organisations whose region nothing else tells.
	HomeRegion string
	DryRun     bool
	// Alone, if set, is asked once no server can write any more; its error undoes everything.
	Alone func() error
	// Report, if set, gets every line before the commit; its error undoes everything.
	Report func([]PutBackLine) error
}

// ErrPutBack is a refusal: the lists don't fit this database as it is now.
var ErrPutBack = errors.New("the records can't be put back")

func refusePutBack(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrPutBack}, args...)...)
}

// PutBackRecords adds the people and organisations of the lists that this restored database
// doesn't know: closed, without any way to sign in, and marked (users.restore_hold). It changes
// nobody who is here, and nobody erased here comes back. All of it or nothing, in one transaction
// with the audit row, on a fenced database that no server uses. What contradicts is a
// RefusedRows. A second run changes nothing. A trial run does the work and takes it back.
func (s *Store) PutBackRecords(audit *AuditEvent, opt PutBackOptions) (PutBackReport, error) {
	var report PutBackReport
	if !s.postgres || opt.Old != nil && !opt.Old.postgres {
		return report, refusePutBack("this is for PostgreSQL only")
	}
	for _, db := range []*Store{s, opt.Old} {
		if db == nil {
			continue
		}
		if older, err := db.SchemaIsOlder(); err != nil {
			return report, err
		} else if older {
			return report, refusePutBack("a database has the schema of an older release than this one")
		}
	}
	mark, _, _, err := s.databaseNow()
	if err != nil {
		return report, err
	}
	var old *putBackSource
	if opt.Old != nil {
		held, err := opt.Old.holdWriters()
		if err != nil {
			return report, err
		}
		defer held.Rollback()
		if old, err = opt.Old.openPutBackSource(); err != nil {
			return report, carryReadError("old", err)
		}
		defer old.tx.Rollback()
	}
	err = s.auditedTx(audit, func(tx *sql.Tx) error {
		if err := carrySession(tx); err != nil {
			return err
		}
		if opt.Alone != nil {
			if err := opt.Alone(); err != nil {
				return err
			}
		}
		if old == nil {
			err = fencedHere(tx, mark, refusePutBack)
		} else {
			// What follows with the old database needs that no server has started, so this does too.
			err = usedBefore(tx, mark, old.lastUse, refusePutBack)
		}
		if err != nil {
			return err
		}
		w := &putBack{tx: tx, now: time.Now().UTC(), old: old, opt: opt, report: &report, people: map[string]*putBackPerson{}, orgs: map[string]*putBackOrg{}}
		if err := w.plan(); err != nil {
			return err
		}
		if err := w.write(); err != nil {
			return err
		}
		if opt.Report != nil {
			if err := opt.Report(w.sortedLines()); err != nil {
				return err
			}
		}
		if opt.DryRun || report.People+report.Orgs == 0 {
			return errDryRun
		}
		return auditCounts(audit, map[string]int{"people": report.People, "organisations": report.Orgs, "known": report.Known, "erased": report.Erased,
			"notPutBack": report.NotPutBack, "noHolder": report.NoHolder, "oldOnly": report.OldOnly, "mayBeErased": report.MayBeErased})
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return report, err
}

// putBackSource is one snapshot of the old database.
type putBackSource struct {
	tx       *sql.Tx
	lastUse  time.Time
	accounts map[keyringPerson]keyringAccount
	directorySnapshot
}

func (s *Store) openPutBackSource() (*putBackSource, error) {
	tx, err := s.rdb.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	o := &putBackSource{tx: tx}
	if err = carrySession(tx); err == nil {
		if o.lastUse, err = lastUseOf(tx); err == nil {
			o.accounts, o.directorySnapshot, err = readDirectory(tx)
		}
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return o, nil
}

type putBackApp struct {
	client, id, system string
	outside            bool // a connection of another kind than the suite's
	list               *AppPeople
}

type putBackPerson struct {
	id, org string
	rows    map[string]AppPeopleRow // by client
	old     *User
	notes   []string
}

func (p *putBackPerson) note(n string) { p.notes = append(p.notes, n) }

type putBackOrg struct {
	id      string
	billing *AppPeopleRow
	apps    []string // clients that have it
	holder  string
	notes   []string
}

func (o *putBackOrg) note(n string) { o.notes = append(o.notes, n) }

type putBack struct {
	tx         *sql.Tx
	now        time.Time
	generation string
	old        *putBackSource
	opt        PutBackOptions
	report     *PutBackReport
	here       directorySnapshot
	domains    []string
	apps       map[string]putBackApp // by client
	people     map[string]*putBackPerson
	orgs       map[string]*putBackOrg
	lines      []PutBackLine
}

func (w *putBack) leftOut(org, user, why string) {
	w.report.NotPutBack++
	w.lines = append(w.lines, PutBackLine{PutBackLeftOut, org, user, []string{why}})
}

func (w *putBack) sortedLines() []PutBackLine {
	slices.SortFunc(w.lines, func(a, b PutBackLine) int {
		return strings.Compare(a.Kind+" "+a.OrgID+" "+a.UserID, b.Kind+" "+b.OrgID+" "+b.UserID)
	})
	return w.lines
}

// plan finds who is unknown here, and refuses before the first change what contradicts.
func (w *putBack) plan() error {
	if err := w.tx.QueryRow(`SELECT COALESCE((SELECT value FROM system_settings WHERE key=?),'')`, RestoreGenerationSetting).Scan(&w.generation); err != nil {
		return err
	}
	if w.generation == "" {
		return refusePutBack("no restore is noted in the database")
	}
	var err error
	if w.domains, err = suiteEmailDomains(settingsTx{w.tx}); err != nil {
		return err
	}
	if err := w.readApps(); err != nil {
		return err
	}
	if _, w.here, err = readDirectory(w.tx); err != nil {
		return carryReadError("restored", err)
	}
	var refused []RefusedRow
	leftOut, elsewhere := map[string]bool{}, map[string]bool{}
	for _, client := range slices.Sorted(maps.Keys(w.apps)) {
		list := w.apps[client].list
		if list == nil {
			continue
		}
		for _, r := range list.Rows {
			if at, known := w.here.orgOf[r.User]; r.User != "" && known {
				if !leftOut[r.User] {
					leftOut[r.User] = true
					w.report.Known++
				}
				if at != r.Org && !elsewhere[r.User] {
					elsewhere[r.User] = true
					w.leftOut(r.Org, r.User, PutBackElsewhere)
				}
				continue
			}
			if _, gone := w.here.traces[r.User]; r.User != "" && gone {
				if !leftOut[r.User] {
					leftOut[r.User] = true
					w.report.Erased++
					w.lines = append(w.lines, PutBackLine{PutBackLeftOut, r.Org, r.User, []string{PutBackErasedHere}})
				}
				continue
			}
			if r.User != "" && w.here.orgs[r.Org].status == "deleted" {
				if !leftOut[r.User] {
					leftOut[r.User] = true
					w.leftOut(r.Org, r.User, PutBackOrgDeleted)
				}
				continue
			}
			w.wantOrg(r.Org, client, r)
			if r.User == "" {
				continue
			}
			p := w.people[r.User]
			if p == nil {
				p = &putBackPerson{id: r.User, org: r.Org, rows: map[string]AppPeopleRow{}}
				w.people[r.User] = p
			}
			if p.org != r.Org {
				refused = append(refused, RefusedRow{RefusedOtherOrg, r.Org, r.User}, RefusedRow{RefusedOtherOrg, p.org, r.User})
				continue
			}
			p.rows[client] = r
		}
	}
	for id, o := range w.orgs {
		if o.billing != nil && o.billing.Closed && len(o.apps) == 0 { // no app has it
			delete(w.orgs, id)
			w.leftOut(id, "", PutBackClosed)
		}
	}
	if w.old != nil {
		rows, err := w.addFromOld()
		if err != nil {
			return carryReadError("old", err)
		}
		refused = append(refused, rows...)
	}
	slices.SortFunc(refused, func(a, b RefusedRow) int { return strings.Compare(a.UserID+a.OrgID, b.UserID+b.OrgID) })
	return refusalOf(slices.Compact(refused))
}

// readApps finds the app of each list, and refuses if one is missing.
func (w *putBack) readApps() error {
	w.apps = map[string]putBackApp{BillingList: {client: BillingList}}
	needed := map[string]bool{BillingList: true}
	var a putBackApp
	var kind, status string
	if err := eachRow(w.tx, `SELECT a.client_id,a.id,COALESCE(p.id,''),COALESCE(p.system_type,''),COALESCE(p.status,'') FROM app_registry a LEFT JOIN paired_systems p ON p.id=a.system_id
 WHERE a.client_id IS NOT NULL`, []any{&a.client, &a.id, &a.system, &kind, &status}, func() error {
		a.outside = kind == "scim" || kind == "active_directory"
		needed[a.client] = needed[a.client] || a.system != "" && !a.outside
		if status == "disabled" {
			a.system = ""
		}
		w.apps[a.client] = a
		return nil
	}); err != nil {
		return err
	}
	for i := range w.opt.Lists {
		list := &w.opt.Lists[i]
		app, known := w.apps[list.Client]
		if !known {
			return refusePutBack("no app here has the client ID %q", list.Client)
		}
		if app.outside {
			return refusePutBack("%q is not an app of the suite", list.Client)
		}
		if app.list != nil {
			return refusePutBack("there are two lists of %q", list.Client)
		}
		app.list = list
		w.apps[list.Client] = app
	}
	for _, client := range w.opt.Without {
		if app, known := w.apps[client]; !known || app.list != nil {
			return refusePutBack("%q is left out, but there is no such app or its list is there", client)
		}
		needed[client] = false
	}
	var missing []string
	for client, need := range needed {
		if need && w.apps[client].list == nil {
			missing = append(missing, client)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return refusePutBack("the lists of %s are missing", strings.Join(missing, ", "))
	}
	return nil
}

func (w *putBack) wantOrg(id, client string, r AppPeopleRow) {
	if _, known := w.here.orgs[id]; known {
		return
	}
	o := w.orgs[id]
	if o == nil {
		o = &putBackOrg{id: id}
		w.orgs[id] = o
	}
	if client == BillingList {
		o.billing = &r
	} else if !slices.Contains(o.apps, client) {
		o.apps = append(o.apps, client)
	}
}

// addFromOld takes what the old database knows about the people and organisations to add.
func (w *putBack) addFromOld() (refused []RefusedRow, err error) {
	for _, id := range slices.Sorted(maps.Keys(w.orgs)) {
		was, known := w.old.orgs[id]
		if known && was.kind != customerKind {
			delete(w.orgs, id)
			w.leftOut(id, "", PutBackNotCustomer)
			for user, p := range w.people {
				if p.org == id {
					delete(w.people, user)
					w.leftOut(id, user, PutBackNotCustomer)
				}
			}
			continue
		}
		o := w.orgs[id]
		if was.status == "deleted" {
			o.note(PutBackWasDeleted)
		}
		// The organisation needs its holder, even if no app has heard of them.
		_, here := w.here.orgOf[was.holder]
		if _, traced := w.here.traces[was.holder]; was.holder != "" && !here && !traced {
			if w.people[was.holder] == nil {
				w.people[was.holder] = &putBackPerson{id: was.holder, org: id, notes: []string{PutBackHolderFromOld}}
			}
			o.holder = was.holder
		}
	}
	for _, id := range slices.Sorted(maps.Keys(w.people)) {
		p := w.people[id]
		at := w.old.orgOf[id]
		if at == "" {
			at = w.old.traces[id].org
		}
		if at != "" && at != p.org {
			refused = append(refused, RefusedRow{RefusedOtherOrg, p.org, id})
		}
	}
	for ids := range slices.Chunk(slices.Sorted(maps.Keys(w.people)), desiredStateBatch) {
		theirs, list := inListSQL(`id`, ids)
		users, err := scanUsers(w.old.tx.Query(`SELECT `+userColumns+` FROM users WHERE `+theirs, list))
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			w.people[u.ID].old = u
		}
	}
	for person, a := range w.old.accounts {
		_, here := w.here.orgOf[person.user]
		_, traced := w.here.traces[person.user]
		if !here && !traced && !a.orgGone && w.people[person.user] == nil {
			w.report.OldOnly++
			w.lines = append(w.lines, PutBackLine{PutBackLeftOut, person.org, person.user, []string{PutBackInNoList}})
		}
	}
	return refused, nil
}

func (w *putBack) write() error {
	orgs := slices.Sorted(maps.Keys(w.orgs))
	for _, id := range orgs {
		if err := w.addOrg(w.orgs[id]); err != nil {
			return fmt.Errorf("adding an organisation: %w", err)
		}
	}
	byOrg := map[string][]*putBackPerson{}
	for _, id := range slices.Sorted(maps.Keys(w.people)) {
		p := w.people[id]
		byOrg[p.org] = append(byOrg[p.org], p)
	}
	for _, id := range orgs {
		if p := w.holderFromBilling(w.orgs[id], byOrg[id]); p != nil {
			w.people[p.id] = p
			byOrg[id] = append(byOrg[id], p)
		}
	}
	for _, org := range slices.Sorted(maps.Keys(byOrg)) {
		if err := w.addPeople(org, byOrg[org]); err != nil {
			return fmt.Errorf("adding people: %w", err)
		}
	}
	if err := w.closeInApps(); err != nil {
		return err
	}
	if err := w.logOut(); err != nil {
		return err
	}
	for _, id := range orgs {
		if err := w.finishOrg(w.orgs[id]); err != nil {
			return err
		}
	}
	return nil
}

func (w *putBack) homeRegion(o *putBackOrg) (region string, err error) {
	if w.old != nil {
		if err := w.old.tx.QueryRow(`SELECT COALESCE((SELECT home_region FROM orgs WHERE id=?),'')`, o.id).Scan(&region); err != nil {
			return "", err
		}
	}
	if region == "" && o.billing != nil {
		region = o.billing.HomeRegion
	}
	if region == "" {
		region = w.opt.HomeRegion
	}
	if region == "" {
		used, err := scanStrings(w.tx.Query(`SELECT DISTINCT home_region FROM orgs WHERE kind='` + customerKind + `' AND status<>'deleted'`))
		if err != nil {
			return "", err
		}
		if len(used) != 1 {
			return "", refusePutBack("nothing tells the home region of an organisation. Give the one for all of these")
		}
		region = used[0]
	}
	if !ValidHomeRegion(region) {
		return "", refusePutBack("a home region is not valid")
	}
	return region, nil
}

// oldOrg is what an organisation's row has besides its ID and state.
type oldOrg struct {
	name, plan, reason, blockCategory, blockNote string
	seats, bytes, perSeat, billingRevision       int64
	billingRef, requestHash                      sql.NullString
	deadline, completed, firstPayment, blockedAt sql.NullInt64
	externalUntil                                int64
	created                                      time.Time
}

func (w *putBack) addOrg(o *putBackOrg) error {
	region, err := w.homeRegion(o)
	if err != nil {
		return err
	}
	row := oldOrg{name: "Restored organisation " + o.id[:8], created: w.now}
	found := false
	if w.old != nil {
		err := w.old.tx.QueryRow(`SELECT name,plan,status_reason,block_category,block_note,max_seats,storage_bytes,storage_per_seat_bytes,billing_revision,billing_ref,create_request_hash,
 onboarding_deadline,onboarding_completed_at,first_payment_completed_at,blocked_at,external_send_until,created_at FROM orgs WHERE id=?`, o.id).
			Scan(&row.name, &row.plan, &row.reason, &row.blockCategory, &row.blockNote, &row.seats, &row.bytes, &row.perSeat, &row.billingRevision, &row.billingRef, &row.requestHash,
				&row.deadline, &row.completed, &row.firstPayment, &row.blockedAt, &row.externalUntil, &row.created)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return carryReadError("old", err)
		}
		found = err == nil
	}
	if b := o.billing; b != nil {
		if b.Closed {
			o.note(PutBackClosed)
		}
		if !found {
			row.plan, row.seats, row.bytes, row.perSeat, row.billingRevision = b.Plan, b.MaxSeats, b.StorageBytes, b.StoragePerSeatBytes, b.Revision
			row.billingRef = sql.NullString{String: b.BillingRef, Valid: b.BillingRef != ""}
			row.firstPayment = sql.NullInt64{Int64: b.FirstPayment, Valid: b.FirstPayment > 0}
			if b.TrialStart > 0 { // the trial counts from the end of the onboarding
				row.completed, row.deadline = sql.NullInt64{Int64: b.TrialStart, Valid: true}, sql.NullInt64{Int64: b.TrialStart + 1, Valid: true}
			}
		}
	}
	if !found {
		o.note(PutBackNoName)
	}
	if row.billingRef.Valid {
		var taken bool
		if err := w.tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM orgs WHERE billing_ref=?)`, row.billingRef.String).Scan(&taken); err != nil {
			return err
		}
		if taken {
			row.billingRef, row.requestHash = sql.NullString{}, sql.NullString{}
			o.note(PutBackNoBillingRef)
		}
	}
	switch row.reason {
	case "payment", "abuse", "operator":
	default:
		row.reason = restoreOrgReason
	}
	if _, err := w.tx.Exec(`INSERT INTO orgs(id,name,kind,status,status_reason,restore_hold,home_region,plan,max_seats,storage_bytes,storage_per_seat_bytes,billing_ref,create_request_hash,billing_revision,
 onboarding_deadline,onboarding_completed_at,first_payment_completed_at,block_category,block_note,blocked_at,external_send_until,revision,created_at,updated_at)
 VALUES(?,?,'`+customerKind+`','suspended',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,`+nextOrgRevisionSQL+`,?,?)`,
		o.id, row.name, row.reason, w.generation, region, row.plan, row.seats, row.bytes, row.perSeat, row.billingRef, row.requestHash, row.billingRevision,
		row.deadline, row.completed, row.firstPayment, row.blockCategory, row.blockNote, row.blockedAt, row.externalUntil, row.created, w.now); err != nil {
		return err
	}
	if _, err := w.tx.Exec(`UPDATE enrollment_policies SET required=TRUE, grace_seconds=0, revision=revision+1 WHERE scope=?`, "org:"+o.id); err != nil {
		return err
	}
	w.report.Orgs++
	return w.addOrgApps(o, found)
}

// addOrgApps turns on what the old database had on, or the apps that have the organisation.
func (w *putBack) addOrgApps(o *putBackOrg, found bool) error {
	type orgApp struct {
		client, quotas string
		enabled        bool
		mode           sql.NullString
	}
	var rows []orgApp
	if found {
		var a orgApp
		if err := eachRowOf(w.old.tx, `SELECT a.client_id,oa.quotas_json,oa.enabled,oa.access_mode FROM org_apps oa JOIN app_registry a ON a.id=oa.app_id WHERE a.client_id IS NOT NULL AND oa.org_id=? ORDER BY a.client_id`,
			[]any{o.id}, []any{&a.client, &a.quotas, &a.enabled, &a.mode}, func() error { rows = append(rows, a); return nil }); err != nil {
			return carryReadError("old", err)
		}
	} else {
		for _, client := range o.apps {
			rows = append(rows, orgApp{client: client, quotas: "{}", enabled: true})
		}
	}
	for _, a := range rows {
		app, known := w.apps[a.client]
		if !known {
			continue
		}
		if _, err := w.tx.Exec(`INSERT INTO org_apps(org_id,app_id,enabled,access_mode,quotas_json) VALUES(?,?,?,?,?)`, o.id, app.id, a.enabled, a.mode, a.quotas); err != nil {
			return err
		}
	}
	return nil
}

// holderFromBilling sets the holder of an organisation the old database doesn't tell: the one
// person with the address Billing has. If all addresses are known and none is it, no app has
// heard of the holder yet, and they are the returned new person.
func (w *putBack) holderFromBilling(o *putBackOrg, people []*putBackPerson) *putBackPerson {
	if o.holder != "" || o.billing == nil || !validMemberEmail(o.billing.HolderEmail) {
		return nil
	}
	allKnown := true
	var is []string
	for _, p := range people {
		switch w.emailOf(p) {
		case "":
			allKnown = false
		case o.billing.HolderEmail:
			is = append(is, p.id)
		}
	}
	switch {
	case len(is) == 1:
		o.holder = is[0]
	case len(is) == 0 && allKnown && !o.billing.Closed:
		p := &putBackPerson{id: uuid.NewString(), org: o.id, notes: []string{PutBackHolderAdded},
			rows: map[string]AppPeopleRow{BillingList: {Name: o.billing.HolderName, Email: o.billing.HolderEmail}}}
		o.holder = p.id
		return p
	}
	return nil
}

// agreed is the one value the lists give, or "" if there is none or they differ.
func (p *putBackPerson) agreed(field func(AppPeopleRow) string) string {
	value := ""
	for _, r := range p.rows {
		v := strings.TrimSpace(field(r))
		if v == "" {
			continue
		}
		if value != "" && !strings.EqualFold(v, value) {
			return ""
		}
		if value == "" || v < value { // the same whichever list comes first
			value = v
		}
	}
	return value
}

// emailOf is somebody's sign-in address, or "". An app may show the mailbox address instead,
// which can't receive an invitation: nobody can open the mailbox without the account.
func (w *putBack) emailOf(p *putBackPerson) string {
	if p.old != nil {
		return strings.ToLower(p.old.Email)
	}
	email := p.agreed(func(r AppPeopleRow) string { return r.Email })
	if !validMemberEmail(email) || slices.Contains(w.domains, mailboxDomain(email)) {
		return ""
	}
	return email
}

func cleanPutBackName(name string) string {
	if len(name) > 200 || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return ""
	}
	return name
}

func (w *putBack) addressTaken(address string) (taken bool, err error) {
	err = w.tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE username=? OR email=? OR mailbox_address=?)`, address, address, strings.ToLower(address)).Scan(&taken)
	return taken, err
}

// addPeople adds the closed accounts of one organisation.
func (w *putBack) addPeople(org string, people []*putBackPerson) error {
	var kind string
	var seats int64
	if err := w.tx.QueryRow(`SELECT kind,max_seats FROM orgs WHERE id=?`, org).Scan(&kind, &seats); err != nil {
		return err
	}
	if kind == customerKind {
		// An invited person takes a seat. Without room for all, some would stay unknown.
		if _, err := w.tx.Exec(`UPDATE orgs SET max_seats=max_seats+?+(SELECT COUNT(*) FROM users WHERE org_id=?) WHERE id=?`, len(people), org, org); err != nil {
			return err
		}
	}
	for _, p := range people {
		if err := w.addPerson(p, kind == customerKind); err != nil {
			return err
		}
	}
	if kind == customerKind {
		if _, err := w.tx.Exec(`UPDATE orgs SET max_seats=? WHERE id=?`, seats, org); err != nil {
			return err
		}
	}
	return w.assignApps(org, people)
}

func (w *putBack) addPerson(p *putBackPerson, customer bool) error {
	u := User{ID: p.id, Role: "user", Status: "disabled", Pending: true, CreatedAt: w.now}
	var ends any
	email := w.emailOf(p)
	username, name, mailbox := email, cleanPutBackName(p.agreed(func(r AppPeopleRow) string { return r.Name })), p.rows[mailClientID].Mailbox
	if p.old != nil {
		// Only who could be let in there is invited here; the others stay disabled.
		u.CreatedAt, u.Pending = p.old.CreatedAt, p.old.EraseAfter == nil && (p.old.Pending || p.old.Status == "active")
		username, name, mailbox = p.old.Username, p.old.DisplayName, p.old.MailboxAddress
		if p.old.EndsAt != nil {
			ends = p.old.EndsAt.Unix()
		}
	}
	for _, f := range []struct {
		value *string
		note  string
	}{{&username, PutBackNoUsername}, {&email, PutBackNoEmail}, {&mailbox, PutBackNoMailbox}} {
		if *f.value == "" {
			continue
		}
		if taken, err := w.addressTaken(*f.value); err != nil {
			return err
		} else if taken {
			*f.value = ""
			if f.value == &mailbox {
				p.note(PutBackNoMailbox)
			}
		}
	}
	if mailbox != "" && (!customer || !validMemberEmail(mailbox) || !slices.Contains(w.domains, mailboxDomain(mailbox))) {
		mailbox = ""
		p.note(PutBackNoMailbox)
	}
	if username == "" {
		username = "restored-" + p.id
		p.note(PutBackNoUsername)
	}
	if email == "" {
		email = "restored-" + p.id + "@restored.invalid"
		p.note(PutBackNoEmail)
	}
	if name == "" {
		name = "Restored account " + p.id[:8]
		p.note(PutBackNoName)
	}
	if _, err := w.tx.Exec(insertUserSQL, p.org, u.ID, username, name, email, "", u.Role, u.Status, u.Pending, false, u.CreatedAt, w.now, adminSince(u.Role, w.now)); err != nil {
		return staffOrgError(err)
	}
	// The address stays unsettled until staff have checked it: no link goes to it before that.
	if _, err := w.tx.Exec(`UPDATE users SET restore_hold=?,email_unsettled=TRUE,mailbox_address=?,ends_at=? WHERE org_id=? AND id=?`,
		w.generation, sql.NullString{String: mailbox, Valid: mailbox != ""}, ends, p.org, p.id); err != nil {
		return err
	}
	w.report.People++
	if p.old == nil && !slices.Contains(p.notes, PutBackHolderAdded) {
		if w.old != nil && w.old.traces[p.id].org != "" {
			p.note(PutBackWasDeleted) // erase-restored-accounts does it again
		} else {
			p.note(PutBackMayBeErased)
			w.report.MayBeErased++
		}
	}
	return nil
}

// assignApps gives people the apps they had, for when staff let them in again: what the old
// database says, or else the apps where they are active.
func (w *putBack) assignApps(org string, people []*putBackPerson) error {
	had := map[[2]string]sql.NullInt64{} // user and client
	for _, p := range people {
		if w.old == nil {
			for client, r := range p.rows {
				if r.Active {
					had[[2]string{p.id, client}] = sql.NullInt64{}
				}
			}
		}
	}
	if w.old != nil {
		var user, client string
		var until sql.NullInt64
		note := func() error { had[[2]string{user, client}] = until; return nil }
		for _, q := range []string{
			`SELECT e.user_id,a.client_id,NULL FROM own_app_access e JOIN app_registry a ON a.id=e.app_id JOIN users u ON u.id=e.user_id WHERE a.client_id IS NOT NULL AND u.restore_hold='' AND u.org_id=?`,
			`SELECT d.user_id,a.client_id,d.expires_at FROM app_user_assignments d JOIN app_registry a ON a.id=d.app_id JOIN users u ON u.id=d.user_id
 WHERE a.client_id IS NOT NULL AND (d.expires_at IS NULL OR d.expires_at>unixepoch()) AND u.org_id=?`} { // the second also has the end
			if err := eachRowOf(w.old.tx, q, []any{org}, []any{&user, &client, &until}, note); err != nil {
				return carryReadError("old", err)
			}
		}
	}
	added := map[string]bool{}
	for _, p := range people {
		added[p.id] = true
	}
	for key, until := range had {
		app, known := w.apps[key[1]]
		if !added[key[0]] || !known || app.id == "" {
			continue
		}
		// An app for everybody needs no assignment, and would keep it after a change of mode.
		if _, err := w.tx.Exec(`INSERT INTO app_user_assignments(app_id,user_id,expires_at) SELECT a.id,?,CAST(? AS BIGINT) FROM app_registry a LEFT JOIN org_apps oa ON oa.app_id=a.id AND oa.org_id=?
 WHERE a.id=? AND COALESCE(oa.access_mode,a.access_mode)<>'all_active_users'`, key[0], until, org, app.id); err != nil {
			return err
		}
	}
	return nil
}

// closeInApps tells every app about the people it has: inactive, because of the restore. It is
// also what keeps them in the app's later updates.
func (w *putBack) closeInApps() error {
	for _, client := range slices.Sorted(maps.Keys(w.apps)) {
		app := w.apps[client]
		var ids []string
		for id, p := range w.people {
			if _, has := p.rows[client]; !has || client == BillingList {
				continue
			}
			if app.system == "" {
				p.note(PutBackNotTold)
				continue
			}
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			if _, err := w.tx.Exec(`INSERT INTO sync_resource_state(org_id,system_id,resource_id,kind,active,provisioned,revision) VALUES(?,?,?,'user',FALSE,TRUE,0)`, w.people[id].org, app.system, id); err != nil {
				return err
			}
		}
		if err := queueUserStatesTx(w.tx, app.system, ids, false, w.now); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(w.people)) {
		p := w.people[id]
		slices.Sort(p.notes)
		p.notes = slices.Compact(p.notes)
		if err := orgAuditTx(w.tx, p.org, &AuditEvent{ActorID: cliActor, Action: "system.restored_account_added", TargetID: id, TargetType: "user"}, map[string]any{"restore": w.generation, "notes": p.notes}, w.now); err != nil {
			return err
		}
		w.lines = append(w.lines, PutBackLine{PutBackPerson, p.org, id, p.notes})
	}
	return nil
}

// logOut ends what the added people still have open at every app. The restore did so for everybody
// who was here then (restoreLogoutsTx). They are the only ones whose tokens of agents and linked
// computers end too: nobody here can look after those, and the owner may not be the person who
// is let back in.
func (w *putBack) logOut() error {
	ids := slices.Sorted(maps.Keys(w.people))
	if len(ids) == 0 {
		return nil
	}
	where, list := inListSQL(`u.id`, ids)
	if _, err := endEveryoneTx(w.tx, w.now, true, where, list); err != nil {
		return err
	}
	return queueMarkersTx(w.tx, w.now, LogoutSignInAgain, ids)
}

func (w *putBack) finishOrg(o *putBackOrg) error {
	if o.holder != "" {
		if ok, err := canHoldTx(w.tx, o.id, o.holder); err != nil {
			return err
		} else if !ok {
			o.holder = ""
		} else if err := setHolderTx(w.tx, o.id, o.holder, w.now); err != nil {
			return err
		}
	}
	if o.holder == "" {
		o.note(PutBackNoHolder)
		w.report.NoHolder++
	}
	if w.old == nil || w.old.orgs[o.id].status == "" {
		o.note(PutBackMayBeErased)
		w.report.MayBeErased++
	}
	if err := queuePlatformEventTx(w.tx, o.id, restoreOrgAction, "", "", w.now); err != nil {
		return err
	}
	slices.Sort(o.notes)
	w.lines = append(w.lines, PutBackLine{PutBackOrg, o.id, "", o.notes})
	return orgAuditTx(w.tx, o.id, &AuditEvent{ActorID: cliActor, Action: "system.restored_organisation_added", TargetID: o.id, TargetType: "org"}, map[string]any{"restore": w.generation, "notes": o.notes}, w.now)
}
