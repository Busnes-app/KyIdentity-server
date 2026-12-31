package store

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AppPeopleFormat is the format of the lists that PutBackRecords reads. A change that this code
// would misread needs another number.
const AppPeopleFormat = "ky-app-people/1"

// BillingList is the client of the billing service's list, which is no app.
const BillingList = "billing"

// maxAppPeopleLine is more than any entry needs: names, addresses and plan are short.
const maxAppPeopleLine = 64 << 10

// listClockAhead is how far the clock of an app's database may be ahead of this one's.
const listClockAhead = 5 * time.Minute

// AppPeople is who and which organisations one app holds now.
type AppPeople struct {
	Client string
	At     time.Time
	Rows   []AppPeopleRow
}

// AppPeopleRow is a person with their organisation, or an organisation if User is empty. Only an
// app that knows a name or an address gives it. The fields after Mailbox are the billing service's.
type AppPeopleRow struct {
	User    string `json:"user"`
	Org     string `json:"org"`
	Active  bool   `json:"active"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Mailbox string `json:"mailbox"`

	BillingRef          string `json:"billing_ref"`
	HomeRegion          string `json:"home_region"`
	Plan                string `json:"plan"`
	MaxSeats            int64  `json:"max_seats"`
	StorageBytes        int64  `json:"storage_bytes"`
	StoragePerSeatBytes int64  `json:"storage_per_seat_bytes"`
	Revision            int64  `json:"revision"`
	HolderEmail         string `json:"holder_email"`
	HolderName          string `json:"holder_name"`
	Closed              bool   `json:"closed"`
	TrialStart          int64  `json:"trial_start"` // of guided onboarding, in seconds
	FirstPayment        int64  `json:"first_payment"`
}

// onlyApp is r without what only the billing service may give.
func (r AppPeopleRow) onlyApp() AppPeopleRow {
	return AppPeopleRow{User: r.User, Org: r.Org, Active: r.Active, Name: r.Name, Email: r.Email, Mailbox: r.Mailbox}
}

// ReadAppPeople reads a whole list of the server issuer: a heading, one JSON object per line, and
// a last line with their number, without which a list that was cut off would look whole. An error
// names the line and never quotes it.
func ReadAppPeople(from io.Reader, issuer string) (AppPeople, error) {
	var list AppPeople
	r := bufio.NewReaderSize(from, maxAppPeopleLine)
	n := 0
	bad := func(what string) (AppPeople, error) {
		return AppPeople{}, fmt.Errorf("line %d: %s", n, what)
	}
	next := func(into any) error {
		n++
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return errors.New("the line is too long")
		}
		if err != nil {
			return errors.New("the list has no last line with its number of entries")
		}
		return strictJSON(line, into)
	}
	var head struct {
		Format string    `json:"format"`
		Issuer string    `json:"issuer"`
		Client string    `json:"client"`
		At     time.Time `json:"at"`
	}
	if err := next(&head); err != nil {
		return bad("this is not a " + AppPeopleFormat + " list: " + err.Error())
	}
	if head.Format != AppPeopleFormat || head.Client == "" || head.At.IsZero() {
		return bad("this is not a " + AppPeopleFormat + " list")
	}
	if head.Issuer != issuer {
		return bad("the list belongs to another server")
	}
	list.Client, list.At = head.Client, head.At
	seen := map[[2]string]bool{}
	for {
		var line struct {
			AppPeopleRow
			End *int `json:"end"`
		}
		if err := next(&line); err != nil {
			return bad(err.Error())
		}
		if line.End != nil {
			if _, err := r.ReadByte(); line.AppPeopleRow != (AppPeopleRow{}) || *line.End != len(list.Rows) || err != io.EOF {
				return bad("the number of entries is wrong, so the list is not whole")
			}
			return list, nil
		}
		row := line.AppPeopleRow
		row.Email, row.Mailbox, row.HolderEmail = strings.ToLower(row.Email), strings.ToLower(row.Mailbox), strings.ToLower(row.HolderEmail)
		key := [2]string{row.Org, row.User}
		switch {
		case !canonicalID(row.Org) || row.User != "" && !canonicalID(row.User):
			return bad("an ID is missing or not a UUID in lower case")
		case seen[key]:
			return bad("this entry is there twice")
		case list.Client == BillingList && row.User != "" || list.Client != BillingList && row != row.onlyApp():
			return bad("a field that this kind of list doesn't have")
		case row.MaxSeats < 0 || row.StorageBytes < 0 || row.StoragePerSeatBytes < 0 || row.Revision < 0 || row.TrialStart < 0 || row.FirstPayment < 0:
			return bad("a negative number")
		}
		seen[key] = true
		list.Rows = append(list.Rows, row)
	}
}

// freshLists refuses a list not made after since, which is when what happened: it can lack somebody
// who is in the app now, and then nothing would tell. A list gives whole seconds, so one from the
// same second may be older too, and is refused.
func freshLists(lists []AppPeople, now, since time.Time, what string) error {
	for _, l := range lists {
		at := l.At.UTC().Format(time.RFC3339)
		if !l.At.Truncate(time.Second).After(since) {
			return refusePutBack("the list of %q is from %s, not newer than %s (%s). Make new lists of every app and of billing", l.Client, at, what, since.UTC().Format(time.RFC3339))
		}
		if l.At.After(now.Add(listClockAhead)) {
			return refusePutBack("the list of %q is from %s, later than the clock of this database (%s). Set the clocks right and make it again", l.Client, at, now.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// fencedAt is when this database was fenced after its last restore.
func fencedAt(tx *sql.Tx) (time.Time, error) {
	raw, mark, err := readMark(tx, RestoreFenceSetting)
	if err == nil && raw == "" {
		err = refusePutBack("this database was never fenced after a restore, so there is nothing to put back")
	}
	return time.UnixMicro(mark.At), err
}

// strictJSON reads one object and refuses fields that into doesn't have. Its errors don't quote.
func strictJSON(line []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return errors.New("not a JSON object with the fields of this format")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("more than one JSON object")
	}
	return nil
}

func canonicalID(id string) bool {
	parsed, err := uuid.Parse(id)
	return err == nil && parsed != uuid.Nil && parsed.String() == id
}
