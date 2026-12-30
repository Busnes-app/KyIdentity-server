package store

import (
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// secondFixture is an organisation's account with a way to give it codes and links.
type secondFixture struct {
	t    *testing.T
	s    *Store
	user string
	n    int
}

func newSecondFixture(t *testing.T) (*secondFixture, func()) {
	s, cleanup := setupTestStore(t)
	f := &secondFixture{t: t, s: s, user: createTestUserNamed(t, s, "ada").ID}
	erasureOrg(t, s, "leaving", map[string]string{"kid": "active"})
	tenancyExec(t, s, `UPDATE orgs SET status='suspended' WHERE id='leaving'`)
	mustExec(t, s, `INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) VALUES(?,?,'email','contact','sealed','digest',1)`, DefaultOrgID, f.user)
	return f, cleanup
}

// send records a mail with a code or link of the given sort that works for left, and returns its
// operation and the hash of the code or link.
func (f *secondFixture) send(sort string, left time.Duration) (operation, proof string) {
	f.t.Helper()
	f.n++
	operation, proof = fmt.Sprint("op", f.n), fmt.Sprint("proof", f.n)
	until := rowTime().Add(left)
	switch sort {
	case "link":
		mustExec(f.t, f.s, `INSERT INTO account_tokens(id,user_id,kind,token_hash,delivery,recipient,expires_at,created_at) VALUES(?,?,'activation',?,'email','a@example.test',?,?)`, proof, f.user, proof, until, rowTime())
	case "verify", "reset":
		contact := "contact"
		if sort == "verify" {
			contact = ""
		}
		mustExec(f.t, f.s, `INSERT INTO recovery_proofs(id,org_id,user_id,purpose,kind,contact_id,proof,expires_at,created_at) VALUES(?,?,?,?,'email',?,?,?,?)`, proof, DefaultOrgID, f.user, sort, contact, proof, until.Unix(), rowTime().Unix())
	case "deletion":
		mustExec(f.t, f.s, `INSERT INTO termination_grants(org_id,holder_id,revision,token_hash,expires_at) SELECT id,account_holder_user_id,revision,?,? FROM orgs WHERE id='leaving'`, proof, until.Unix())
	default:
		f.t.Fatal(sort)
	}
	if err := f.s.RecordMailResult(sort, operation, &SecondMail{Proof: proof, Sealed: "sealed-" + operation}); err != nil {
		f.t.Fatal(err)
	}
	return operation, proof
}

func (f *secondFixture) finish(operation, result string) string {
	f.t.Helper()
	sealed, err := f.s.FinishMailResult(operation, result, true)
	if err != nil {
		f.t.Fatal(err)
	}
	return sealed
}

// row is what is left of an operation's second try: its state, and whether the message is there.
func (f *secondFixture) row(operation string) string {
	f.t.Helper()
	var state, proof, sealed string
	if err := f.s.db.QueryRow(`SELECT COALESCE(MAX(state),'gone'), COALESCE(MAX(proof),''), COALESCE(MAX(sealed),'') FROM mail_second_tries WHERE operation_id=?`, operation).Scan(&state, &proof, &sealed); err != nil {
		f.t.Fatal(err)
	}
	if (proof == "") != (sealed == "") {
		f.t.Errorf("%s: proof %q with text %q", operation, proof, sealed)
	}
	if sealed != "" {
		state += "+text"
	}
	return state
}

var secondSorts = []string{"link", "verify", "reset", "deletion"}

func TestSecondTryIsHandedOutOnce(t *testing.T) {
	for _, sort := range secondSorts {
		t.Run(sort, func(t *testing.T) {
			f, cleanup := newSecondFixture(t)
			defer cleanup()
			op, _ := f.send(sort, 10*time.Minute)
			if got := f.row(op); got != "+text" {
				t.Fatalf("while the result is unknown: %q", got)
			}
			if got := f.finish(op, MailUndelivered); got != "sealed-"+op {
				t.Fatalf("handed out %q", got)
			}
			if got := f.row(op); got != SecondTrying {
				t.Fatalf("after handing it out: %q", got)
			}
			if got := f.finish(op, MailUndelivered); got != "" {
				t.Fatalf("handed out again: %q", got)
			}
			if n := countRows(t, f.s, `SELECT COUNT(*) FROM recovery_sends WHERE channel='email' AND notice AND user_id='' AND dest=''`); n != 1 {
				t.Fatalf("%d mails counted for the day", n)
			}
			for _, sent := range []bool{true, false} {
				if err := f.s.FinishSecondTry(op, sent); err != nil {
					t.Fatal(err)
				}
			}
			if got := f.row(op); got != SecondSent {
				t.Fatalf("after sending: %q", got)
			}
			// Nothing that comes later changes that: no other result, and no second taker.
			if got := f.finish(op, MailDelivered); got != "" || f.row(op) != SecondSent {
				t.Fatalf("after a later result: %q, %q", got, f.row(op))
			}
			if err := f.s.recoveryWrite(func(tx *sql.Tx, now time.Time) error {
				sealed, err := takeSecondTx(tx, now, op)
				if sealed != "" {
					t.Errorf("taken again: %q", sealed)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if got := f.row(op); got != SecondSent {
				t.Fatalf("after a second taker: %q", got)
			}
			counts, err := f.s.SecondTryCounts()
			if err != nil || len(counts) != 1 || counts[[2]string{sort, SecondSent}] != 1 {
				t.Fatalf("counts %v %v", counts, err)
			}
		})
	}
}

func TestSecondTryGoesToOneServer(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	for range 5 {
		op, _ := f.send("link", 10*time.Minute)
		var mu sync.Mutex
		var got []string
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				sealed, err := f.s.FinishMailResult(op, MailUndelivered, true)
				if err != nil {
					t.Error(err)
				}
				if sealed != "" {
					mu.Lock()
					got = append(got, sealed)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if len(got) != 1 {
			t.Fatalf("handed out to %d servers", len(got))
		}
	}
}

// Only a definite "not arrived" leads to a second try; every other end deletes the message.
func TestSecondTryNeedsARefusal(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	for _, result := range []string{MailDelivered, MailUnknown} {
		op, _ := f.send("link", 10*time.Minute)
		if got := f.finish(op, result); got != "" || f.row(op) != "gone" {
			t.Errorf("%s: %q, left %q", result, got, f.row(op))
		}
		if got := f.finish(op, MailUndelivered); got != "" {
			t.Errorf("%s, then undelivered: %q", result, got)
		}
	}
	op, _ := f.send("link", 10*time.Minute)
	if sealed, err := f.s.FinishMailResult(op, MailUndelivered, false); err != nil || sealed != "" || f.row(op) != "gone" {
		t.Errorf("a server without a second way: %q %v, left %q", sealed, err, f.row(op))
	}
	if err := f.s.RecordMailResult("notice", "plain", nil); err != nil {
		t.Fatal(err)
	}
	if got := f.finish("plain", MailUndelivered); got != "" || f.row("plain") != "gone" {
		t.Errorf("a mail without a code: %q, left %q", got, f.row("plain"))
	}
}

// A code or link that is used, replaced, expired or nearly so is not sent again, and the message is
// deleted as soon as it no longer works, whether or not a result ever comes.
func TestSecondTryEndsWithItsCode(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	type change struct{ sort, name, sql string }
	past := rowTime().Add(-time.Minute)
	changes := []change{
		{"link", "used", `UPDATE account_tokens SET used_at=created_at WHERE token_hash=?`},
		{"link", "replaced", `DELETE FROM account_tokens WHERE token_hash=?`},
		{"link", "expired", `UPDATE account_tokens SET expires_at=(SELECT MIN(created_at) FROM users) WHERE token_hash=?`},
		{"verify", "used up", `UPDATE recovery_proofs SET attempts=5 WHERE proof=?`},
		{"verify", "used", `DELETE FROM recovery_proofs WHERE proof=?`},
		{"verify", "expired", fmt.Sprintf(`UPDATE recovery_proofs SET expires_at=%d WHERE proof=?`, past.Unix())},
		{"reset", "contact replaced", `UPDATE recovery_proofs SET contact_id='another' WHERE proof=?`},
		{"deletion", "used", `UPDATE termination_grants SET consumed=TRUE WHERE token_hash=?`},
		{"deletion", "replaced", `UPDATE termination_grants SET token_hash='another' WHERE token_hash=?`},
		{"deletion", "organisation changed", `UPDATE orgs SET revision=revision+1 WHERE id=(SELECT org_id FROM termination_grants WHERE token_hash=?)`},
		{"deletion", "organisation active again", `UPDATE orgs SET status='active' WHERE id=(SELECT org_id FROM termination_grants WHERE token_hash=?)`},
		{"deletion", "holder changed", `UPDATE orgs SET account_holder_user_id='leaving-kid' WHERE id=(SELECT org_id FROM termination_grants WHERE token_hash=?)`},
		{"deletion", "expired", fmt.Sprintf(`UPDATE termination_grants SET expires_at=%d WHERE token_hash=?`, past.Unix())},
	}
	for _, c := range changes {
		name := c.sort + " " + c.name
		for _, swept := range []bool{false, true} {
			mustExec(t, f.s, `DELETE FROM termination_grants`)
			mustExec(t, f.s, `UPDATE orgs SET status='suspended',account_holder_user_id='leaving-holder' WHERE id='leaving'`)
			op, proof := f.send(c.sort, 10*time.Minute)
			if err := f.s.ForgetUsedSecondMail(); err != nil {
				t.Fatal(err)
			}
			if got := f.row(op); got != "+text" {
				t.Fatalf("%s: deleted while it works: %q", name, got)
			}
			if n, err := f.s.db.Exec(c.sql, proof); err != nil {
				t.Fatalf("%s: %v", name, err)
			} else if n, _ := n.RowsAffected(); n != 1 {
				t.Fatalf("%s: changed %d rows", name, n)
			}
			if swept {
				if err := f.s.ForgetUsedSecondMail(); err != nil {
					t.Fatal(err)
				}
				if got := f.row(op); got != "" {
					t.Errorf("%s: %q after the clean-up", name, got)
				}
			}
			if got := f.finish(op, MailUndelivered); got != "" || f.row(op) != SecondSkipped {
				t.Errorf("%s: handed out %q, left %q", name, got, f.row(op))
			}
		}
	}
	for _, sort := range secondSorts {
		mustExec(t, f.s, `DELETE FROM termination_grants`)
		op, _ := f.send(sort, mailSecondLeft-5*time.Second)
		if got := f.finish(op, MailUndelivered); got != "" || f.row(op) != SecondSkipped {
			t.Errorf("%s about to expire: handed out %q, left %q", sort, got, f.row(op))
		}
	}
}

// A deletion code was mailed to the holder's address at the time. With another address it no
// longer works, so its text isn't sent there and doesn't stay.
func TestSecondTryEndsWithTheHoldersAddress(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	edit := func(change func(*User)) {
		t.Helper()
		if _, err := f.s.Org(OrgID{"leaving"}).EditUser("leaving-holder", &AuditEvent{ID: uuid.NewString(), Action: "user.updated", Outcome: "success", CreatedAt: rowTime()}, func(u *User) (bool, error) {
			change(u)
			return false, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	op, _ := f.send("deletion", 10*time.Minute)
	edit(func(u *User) { u.DisplayName = "Another Name" })
	if err := f.s.ForgetUsedSecondMail(); err != nil || f.row(op) != "+text" {
		t.Fatalf("after another change: %v, %q", err, f.row(op))
	}
	edit(func(u *User) { u.Email = "new-address@test.invalid" })
	if err := f.s.ForgetUsedSecondMail(); err != nil || f.row(op) != "" {
		t.Fatalf("after a new address: %v, %q", err, f.row(op))
	}
	if got := f.finish(op, MailUndelivered); got != "" || f.row(op) != SecondSkipped {
		t.Fatalf("handed out %q, left %q", got, f.row(op))
	}
}

func TestSecondTryKeepsToTheDaysLimit(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	mustExec(t, f.s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at)
 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) SELECT 'fill-'||i,'email','','','','',TRUE,unixepoch() FROM n`, emailDailyCap-1)
	last, _ := f.send("link", 10*time.Minute)
	over, _ := f.send("link", 10*time.Minute)
	if got := f.finish(last, MailUndelivered); got == "" {
		t.Error("refused below the limit")
	}
	if got := f.finish(over, MailUndelivered); got != "" || f.row(over) != SecondSkipped {
		t.Errorf("over the limit: %q, left %q", got, f.row(over))
	}
}

func TestSignupPageHearsOfTheSecondTry(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	op, proof := f.send("verify", 10*time.Minute)
	mustExec(t, f.s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,at,proof_id,provider_sid) VALUES('send','email',?,'d','s','p',FALSE,unixepoch(),?,?)`, f.user, proof, op)
	want := func(when, result string) {
		t.Helper()
		if got, err := f.s.SignupCodeResult(f.user); err != nil || got != result {
			t.Errorf("%s: %q %v, want %q", when, got, err, result)
		}
	}
	want("before the result", "")
	f.finish(op, MailUndelivered)
	want("while it is sent again", "")
	for state, result := range map[string]string{SecondSent: MailSentAgain, SecondFailed: MailUndelivered, SecondSkipped: MailUndelivered} {
		mustExec(t, f.s, `UPDATE mail_second_tries SET state=?`, state)
		want(state, result)
	}
}

// Nothing readable about the person, and nothing that outlives a restore or seven days.
func TestSecondTriesAreForgotten(t *testing.T) {
	s, cleanup := restoreFixture(t)
	defer cleanup()
	for _, op := range []string{"old", "new"} {
		if err := s.RecordMailResult("recovery", op, &SecondMail{Proof: "p-" + op, Sealed: "s"}); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, s, `UPDATE mail_second_tries SET stored_at=unixepoch()-7*86400-5, state='sent' WHERE operation_id='old'`)
	if err := s.DeleteOldMailResults(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM mail_second_tries`); n != 1 {
		t.Fatalf("%d rows after the daily clean-up, want the new one", n)
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM mail_second_tries`); n != 0 {
		t.Fatalf("%d rows after a restore", n)
	}
	rows, err := s.db.Query(`SELECT * FROM mail_second_tries`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if cols, err := rows.Columns(); err != nil || strings.Join(cols, " ") != "operation_id kind stored_at proof sealed state" {
		t.Fatalf("columns %v %v", cols, err)
	}
}

// A result that can't be recorded leaves the accepted send accepted, and nothing half kept.
func TestAcceptedSendStaysAcceptedWithoutAResultRow(t *testing.T) {
	f, cleanup := newSecondFixture(t)
	defer cleanup()
	mustExec(t, f.s, `INSERT INTO recovery_outbox(id,channel,user_id,dest,notice,sealed,attempted,expires_at,next_at) VALUES('send','email',?,'dest',FALSE,'sealed',TRUE,?,0)`, f.user, rowTime().Add(time.Hour).Unix())
	mustExec(t, f.s, `INSERT INTO recovery_sends(id,channel,user_id,dest,source,prefix,notice,outcome,at) VALUES('send','email',?,'dest','s','p',FALSE,'uncertain',?)`, f.user, rowTime().Unix())
	mustExec(t, f.s, `ALTER TABLE mail_results RENAME TO mail_results_away`)
	err := f.s.FinishEmailAttempt("send", "op", "recovery", false, &SecondMail{Proof: "proof", Sealed: "sealed"})
	mustExec(t, f.s, `ALTER TABLE mail_results_away RENAME TO mail_results`)
	if err != nil {
		t.Fatal(err)
	}
	var outcome string
	if err := f.s.db.QueryRow(`SELECT outcome FROM recovery_sends WHERE id='send'`).Scan(&outcome); err != nil || outcome != "accepted" {
		t.Fatalf("the send reads %q (%v)", outcome, err)
	}
	for _, table := range []string{"recovery_outbox", "mail_results", "mail_second_tries"} {
		if n := countRows(t, f.s, `SELECT COUNT(*) FROM `+table); n != 0 {
			t.Errorf("%s keeps %d rows", table, n)
		}
	}
}
