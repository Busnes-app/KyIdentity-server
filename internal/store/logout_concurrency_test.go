package store

import (
	"database/sql"
	"fmt"
	"testing"
	"time"
)

// A person's request changes their logouts in an order of its own. A claim must not wait for
// one of them while it holds another: PostgreSQL would end one of the two as a deadlock.
func TestLogoutClaimNeverWaitsForAPersonsRequest(t *testing.T) {
	requirePostgres(t)
	for _, tc := range []struct{ name, first, second string }{
		{"two interrupted attempts", `lease_until=CURRENT_TIMESTAMP - interval '1 minute', claim_token='gone', attempts=9`, `lease_until=CURRENT_TIMESTAMP - interval '1 minute', claim_token='gone', attempts=9`},
		{"an interrupted attempt and the next delivery", `lease_until=CURRENT_TIMESTAMP - interval '1 minute', claim_token='gone', attempts=9`, `attempts=0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReasonFixture(t)
			f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET `+tc.first+` WHERE client_id='app'`)
			tenancyExec(t, f.s, `UPDATE logout_deliveries SET `+tc.second+` WHERE client_id='other'`)

			// Both orders, since the claim's own is the database's choice.
			for _, order := range [][]string{{"other", "app"}, {"app", "other"}} {
				tx, err := f.s.beginSignInWrite(f.member.ID)
				f.ok(err)
				defer tx.Rollback()
				touch := func(client string) error {
					_, err := tx.Exec(`UPDATE logout_deliveries SET updated_at=updated_at WHERE user_id=? AND client_id=?`, f.member.ID, client)
					return err
				}
				f.ok(touch(order[0]))
				claimed := make(chan error, 1)
				go func() {
					_, err := f.s.Platform().ClaimLogoutDelivery(time.Minute)
					claimed <- err
				}()
				select {
				case err = <-claimed:
				case <-time.After(5 * time.Second):
					t.Errorf("the claim waits for the request (%v first)", order[0])
				}
				f.ok(err)
				f.ok(touch(order[1]))
				f.ok(tx.Commit())
				tenancyExec(t, f.s, `UPDATE logout_deliveries SET `+tc.first+` WHERE client_id='app'`)
				tenancyExec(t, f.s, `UPDATE logout_deliveries SET `+tc.second+`, next_attempt_at=created_at WHERE client_id='other'`)
			}
		})
	}
}

// A row that was passed over is taken by the next claim.
func TestPassedOverLogoutIsTakenNext(t *testing.T) {
	requirePostgres(t)
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	tx, err := f.s.beginSignInWrite(f.member.ID)
	f.ok(err)
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE logout_deliveries SET updated_at=updated_at WHERE user_id=?`, f.member.ID)
	f.ok(err)
	if d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute); err != nil || d != nil {
		t.Fatalf("while it is being changed: %+v %v", d, err)
	}
	f.ok(tx.Commit())
	if d, err := f.s.Platform().ClaimLogoutDelivery(time.Minute); err != nil || d == nil || d.Attempts != 1 {
		t.Fatalf("afterwards: %+v %v", d, err)
	}
}

// Whatever makes a delivery due again, or gives an old one up, goes by the database's clock too.
func TestLogoutsAreDueAgainByTheDatabaseClock(t *testing.T) {
	requirePostgres(t)
	f := newReasonFixture(t)
	tenancyExec(t, f.s, `DELETE FROM oidc_client_sessions WHERE client_id='other'`)
	f.ok(f.o.RevokeSession(f.member.ID, f.session, nil))
	ahead := shiftedClock(t, f.s.path, "1 hour")
	var id string
	f.ok(f.s.db.QueryRow(`SELECT id FROM logout_deliveries`).Scan(&id))
	near := func(what string, at time.Time, want time.Duration) {
		t.Helper()
		if off := time.Until(at) - want; off.Abs() > 30*time.Second {
			t.Fatalf("%s: %s, want %s", what, time.Until(at), want)
		}
	}

	if ok, err := ahead.Org(f.holder.Org()).RetryLogoutDeliveryNow(f.member.ID, id, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	d, _ := f.row(id)
	near("sent again: due", d.NextAttemptAt, time.Hour)
	near("sent again: changed", d.UpdatedAt, time.Hour)

	tenancyExec(t, f.s, `UPDATE logout_deliveries SET status='failed'`)
	f.ok(ahead.Platform().RequeueFailedLogouts())
	d, _ = f.row(id)
	near("queued again", d.NextAttemptAt, time.Hour+logoutRequeueStep)

	// A server whose clock is a day ahead doesn't take a live lease for an ended one.
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET lease_until=CURRENT_TIMESTAMP + interval '1 minute', claim_token='theirs'`)
	late := time.Now().UTC().Add(logoutWaitLimit + 24*time.Hour)
	f.ok(f.s.Platform().GiveUpOldLogouts(late))
	if countDeliveries(t, f.s, `TRUE`) != 1 {
		t.Fatal("given up while it is being sent")
	}
	f.ok(ahead.Platform().GiveUpOldLogouts(late))
	if countDeliveries(t, f.s, `TRUE`) != 0 {
		t.Fatal("kept after the lease ended")
	}
}

func manyLogouts(f *reasonFixture, n int, status string, at time.Time) {
	f.t.Helper()
	f.ok(f.s.auditedTx(nil, func(tx *sql.Tx) error {
		for i := range n {
			if _, err := tx.Exec(`INSERT INTO logout_deliveries (org_id,id,client_id,user_id,sid,status,next_attempt_at,created_at,updated_at) VALUES(?,?,'app',?,?,?,?,?,?)`,
				f.holder.orgID, fmt.Sprintf("many%05d", i), f.member.ID, fmt.Sprint("s", i), status, at, at, at); err != nil {
				return err
			}
		}
		return nil
	}))
}

// One pass takes 200 of them, so that sign-ins wait for the writer lock only briefly.
func TestFailedLogoutsAreDueAgainInBatches(t *testing.T) {
	t.Parallel()
	f := newReasonFixture(t)
	manyLogouts(f, 250, "failed", time.Now().UTC().Add(-time.Hour))
	for _, left := range []int{50, 0} {
		f.ok(f.s.Platform().RequeueFailedLogouts())
		if n := countDeliveries(t, f.s, `status='failed'`); n != left {
			t.Fatalf("%d left, want %d", n, left)
		}
	}
}

// Delivered logouts go in batches, without the writer lock, and never wait for a person's
// request that is changing one of them.
func TestDeliveredLogoutsArePrunedBesideOtherWriters(t *testing.T) {
	requirePostgres(t)
	f := newReasonFixture(t)
	old := time.Now().UTC().Add(-8 * 24 * time.Hour)
	manyLogouts(f, sweepBatchLimit+5, "delivered", old)
	tenancyExec(t, f.s, `UPDATE logout_deliveries SET reason='`+LogoutAccessRevoked+`'`) // the others stay longer
	tx, err := f.s.beginSignInWrite(f.member.ID)
	f.ok(err)
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE logout_deliveries SET status='queued' WHERE id='many00003'`)
	f.ok(err)
	before := lockAttempts()["global"]
	pruned := make(chan error, 1)
	go func() {
		pruned <- f.s.Platform().DeleteLogoutDeliveriesOlderThan(time.Now().UTC().Add(-7 * 24 * time.Hour))
	}()
	select {
	case err := <-pruned:
		f.ok(err)
	case <-time.After(20 * time.Second):
		t.Fatal("the sweep waits for the request")
	}
	if n := lockAttempts()["global"] - before; n != 0 {
		t.Fatalf("%d writer locks", n)
	}
	f.ok(tx.Commit())
	if n := countDeliveries(t, f.s, `TRUE`); n != 1 || countDeliveries(t, f.s, `id='many00003' AND status='queued'`) != 1 {
		t.Fatalf("%d left", n)
	}
}
