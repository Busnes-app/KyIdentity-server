package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func recordResult(t *testing.T, s *Store, kind, operation string, age int) {
	t.Helper()
	if err := s.RecordMailResult(kind, operation, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE mail_results SET sent_at=unixepoch()-?, next_check=unixepoch()-? WHERE operation_id=?`, age, 1, operation); err != nil {
		t.Fatal(err)
	}
}

// Each claim sets the time of the next one, so a server that stops after it loses nothing.
func TestMailResultClaimSetsTheNextCheck(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if err := s.RecordMailResult("notice", "op", nil); err != nil {
		t.Fatal(err)
	}
	if op, _, err := s.ClaimMailResult(); err != nil || op != "" {
		t.Fatalf("claimed %q right after sending: %v", op, err)
	}
	for _, tc := range []struct{ age, next int }{{20, 40}, {41, 60}, {61, 120}, {121, 300}, {301, 900}, {901, 4501}, {82700, 86300}, {83700, 86400}, {86390, 86400}, {86400, 90000}} {
		if _, err := s.db.Exec(`UPDATE mail_results SET sent_at=unixepoch()-?, next_check=unixepoch()`, tc.age); err != nil {
			t.Fatal(err)
		}
		op, age, err := s.ClaimMailResult()
		if err != nil || op != "op" || age < time.Duration(tc.age)*time.Second || age > time.Duration(tc.age+3)*time.Second {
			t.Fatalf("at %d s: %q %v %v", tc.age, op, age, err)
		}
		var next int
		if err := s.db.QueryRow(`SELECT next_check-sent_at FROM mail_results`).Scan(&next); err != nil || next < tc.next || next > tc.next+3 {
			t.Fatalf("at %d s the next check is at %d s, want %d (%v)", tc.age, next, tc.next, err)
		}
		if op, _, err := s.ClaimMailResult(); err != nil || op != "" {
			t.Fatalf("at %d s claimed twice: %q %v", tc.age, op, err)
		}
	}
	if _, err := s.FinishMailResult("op", MailUndelivered, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishMailResult("op", MailDelivered, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE mail_results SET next_check=0`); err != nil {
		t.Fatal(err)
	}
	if op, _, err := s.ClaimMailResult(); err != nil || op != "" {
		t.Fatalf("claimed a finished one: %q %v", op, err)
	}
	var result string
	if err := s.db.QueryRow(`SELECT result FROM mail_results`).Scan(&result); err != nil || result != MailUndelivered {
		t.Fatalf("the first result did not stay: %q %v", result, err)
	}
}

func TestMailResultIsClaimedByOneServer(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	const n = 40
	for i := range n {
		recordResult(t, s, "notice", fmt.Sprint("op", i), 30)
	}
	var mu sync.Mutex
	var got []string
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			// Skipping rows another one holds can end a round early, so go on until all are out.
			for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
				op, _, err := s.ClaimMailResult()
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				if op != "" {
					got = append(got, op)
				}
				done := len(got) >= n
				mu.Unlock()
				if done {
					return
				}
			}
		})
	}
	wg.Wait()
	slices.Sort(got)
	if len(got) != n || len(slices.Compact(got)) != n {
		t.Fatalf("%d claims of %d messages: %v", len(got), n, got)
	}
}

func TestMailResultCountsAndTimes(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for i, m := range []struct {
		kind, result string
		age, took    int
	}{
		{"recovery", MailUndelivered, 1000, 40}, {"recovery", MailUndelivered, 1000, 61}, {"recovery", MailDelivered, 5000, 4000},
		{"alert", MailUnknown, 80000, 100}, {"alert", "", 10, 0}, {"alert", MailDelivered, 90000, 20},
	} {
		op := fmt.Sprint("op", i)
		recordResult(t, s, m.kind, op, m.age)
		if m.result == "" {
			continue
		}
		if _, err := s.FinishMailResult(op, m.result, false); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE mail_results SET result_at=sent_at+? WHERE operation_id=?`, m.took, op); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.MailResultCounts()
	if want := map[[2]string]int{{"recovery", MailUndelivered}: 2, {"recovery", MailDelivered}: 1, {"alert", MailUnknown}: 1, {"alert", ""}: 1}; err != nil || fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Fatalf("counts %v %v, want %v", counts, err, want)
	}
	times, err := s.MailResultTimes()
	if want := map[[2]string][]int{{"recovery", MailUndelivered}: {1, 2, 2, 2, 2}, {"recovery", MailDelivered}: {0, 0, 0, 0, 0}}; err != nil || fmt.Sprint(times) != fmt.Sprint(want) {
		t.Fatalf("times %v %v, want %v", times, err, want)
	}
	recordResult(t, s, "alert", "old", 8*86400)
	if err := s.DeleteOldMailResults(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM mail_results`); n != 6 {
		t.Fatalf("%d rows left, want all but the one older than 7 days", n)
	}
}

// Who a message went to must not be in the table, not even by way of a new column.
func TestMailResultsKeepNobody(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	rows, err := s.db.Query(`SELECT * FROM mail_results`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if cols, err := rows.Columns(); err != nil || strings.Join(cols, " ") != "operation_id kind sent_at next_check result result_at wait_until" {
		t.Fatalf("columns %v %v", cols, err)
	}
}

// A restore closes the open ones as unknown: what they say is about mail from before the backup.
func TestRestoreClosesOpenMailResults(t *testing.T) {
	s, cleanup := restoreFixture(t)
	defer cleanup()
	recordResult(t, s, "recovery", "open", 60)
	recordResult(t, s, "recovery", "refused", 60)
	if _, err := s.FinishMailResult("refused", MailUndelivered, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if op, _, err := s.ClaimMailResult(); err != nil || op != "" {
		t.Fatalf("asks about %q after the restore: %v", op, err)
	}
	counts, err := s.MailResultCounts()
	if err != nil || counts[[2]string{"recovery", MailUnknown}] != 1 || counts[[2]string{"recovery", MailUndelivered}] != 1 {
		t.Fatalf("counts %v %v", counts, err)
	}
}

func TestUndeliveredMailAlertIsNeverMailed(t *testing.T) {
	s, cleanup := setupTestStore(t)
	defer cleanup()
	admin := alertAdmin(t, s, "root")
	if err := s.SetAlertSettings(AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	recordResult(t, s, "recovery", "op", 60)
	recordResult(t, s, "recovery", "op2", 60)
	if _, err := s.FinishMailResult("op2", MailUnknown, false); err != nil {
		t.Fatal(err)
	}
	evaluateLater(t, s)
	if got := openAlerts(t, s); len(got) != 0 {
		t.Fatalf("alert before a refusal: %+v", got)
	}
	if _, err := s.FinishMailResult("op", MailUndelivered, false); err != nil {
		t.Fatal(err)
	}
	evaluateLater(t, s)
	evaluate(t, s)
	a, ok := openAlerts(t, s)["mail_undelivered/install"]
	if !ok || a.Severity != "warning" || !strings.Contains(a.Summary, "not delivered: 1.") {
		t.Fatalf("alert %+v", openAlerts(t, s))
	}
	if _, err := s.db.Exec(`UPDATE mail_results SET sent_at=sent_at-86400`); err != nil {
		t.Fatal(err)
	}
	evaluateLater(t, s)
	if got := openAlerts(t, s); len(got) != 0 {
		t.Fatalf("still open a day later: %+v", got)
	}
	if n, err := s.DeliverAlerts(context.Background(), time.Now().UTC(), func(to, subject, _ string) error {
		t.Errorf("mailed %q", subject)
		return nil
	}); err != nil || n != 0 {
		t.Fatalf("mailed %d alerts: %v", n, err)
	}
}
