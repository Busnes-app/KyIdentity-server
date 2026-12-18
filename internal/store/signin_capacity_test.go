package store

import (
	"database/sql"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
)

// signInFixture is an org's worth of users who may use one confidential app.
func signInFixture(t *testing.T, users int) (*Store, []*User) {
	t.Helper()
	s, u, a := appAccessFixture(t)
	if _, err := s.db.Exec(`UPDATE oauth_clients SET client_type='confidential', client_secret_hash='x' WHERE id='client'`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAppPolicy(a.ID, "all_active_users", true, a.Revision, nil); err != nil {
		t.Fatal(err)
	}
	out := []*User{u}
	for len(out) < users {
		out = append(out, createTestUser(t, s))
	}
	return s, out
}

type signInStep struct {
	name string
	run  func() error
}

// signInSteps are the database writes of one password sign-in to an app and its first
// token refresh, in the order the handlers make them (auth_handlers.go Login,
// oauth_handlers.go Authorize and Token).
func signInSteps(s *Store, u *User, n string) []signInStep {
	now := time.Now().UTC()
	ih, bh, src := "i-"+n, "b-"+n, "192.0.2.1"
	sess := &Session{ID: "s-" + n, UserID: u.ID, SessionTokenHash: "s-" + n, ExpiresAt: now.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &now}}
	code := &AuthorizationCode{ID: "c-" + n, CodeHash: "c-" + n, ClientID: "client", UserID: u.ID, RedirectURI: "https://example.com/cb", SessionID: sess.ID, InteractionHash: ih, ExpiresAt: now.Add(time.Minute), AuthenticationEvidence: sess.AuthenticationEvidence}
	family := &RefreshFamily{JTI: "f-" + n, UserID: u.ID, ClientID: "client", SessionID: sess.ID, Scope: "openid", AuthenticationEvidence: sess.AuthenticationEvidence, Idle: time.Hour, ExpiresAt: now.Add(24 * time.Hour)}
	return []signInStep{
		{"authorization interaction create", func() error {
			return s.CreateAuthorizationInteraction(&AuthorizationInteraction{Hash: ih, BrowserHash: bh, Request: "client_id=client", ClientID: "client", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)})
		}},
		{"failure reserve", func() error { _, err := s.ReserveFailedLogin(u.ID, src); return err }},
		{"failure release", func() error { return s.ReleaseFailedLogin(u.ID, src) }},
		{"interaction password record", func() error { return s.RecordInteractionPassword(ih, bh, u.ID, now) }},
		{"session create", func() error { return s.CreateSessionForInteraction(sess, ih, bh) }},
		{"failure clear", func() error { return s.ClearFailedLogins(u.ID, src) }},
		{"audit", func() error {
			return s.RecordAuditEvent(&AuditEvent{ID: "e-" + n, ActorID: u.ID, Action: "auth.login", TargetID: u.ID, TargetType: "user", Outcome: "success", CreatedAt: now})
		}},
		{"code issue", func() error { return s.CreateAuthorizationCode(code) }},
		{"code exchange", func() error {
			ok, err := s.ConsumeAuthorizationCode(code.ID)
			if err == nil && !ok {
				err = fmt.Errorf("code %s not spent", code.ID)
			}
			return err
		}},
		{"access token issue", func() error {
			_, b, err := s.ClientAuthenticationPolicyBinding("client")
			family.Policy = b
			if err == nil {
				err = s.RecordIssuedToken(&IssuedToken{AuthorizationCodeID: code.ID, JTI: "a-" + n, UserID: u.ID, ClientID: "client", SessionID: sess.ID, FamilyJTI: family.JTI, ExpiresAt: now.Add(time.Hour)})
			}
			return err
		}},
		{"client session (sid)", func() error { _, err := s.EnsureClientSession("client", sess.ID, u.ID); return err }},
		{"refresh family create", func() error { return s.CreateRefreshFamily(family, code.ID, "r-"+n) }},
		{"refresh rotation", func() error {
			_, err := s.RotateRefreshToken("r-"+n, "client", "r2-"+n, &IssuedToken{JTI: "a2-" + n, ExpiresAt: now.Add(time.Hour)})
			return err
		}},
	}
}

func lockSeconds() map[string]float64 {
	out := map[string]float64{}
	for _, st := range pgdialect.LockWaitStats() {
		out[st.Scope] += st.Seconds
	}
	return out
}

func lockAttempts() map[string]uint64 {
	out := map[string]uint64{}
	for _, st := range pgdialect.LockWaitStats() {
		out[st.Scope] += st.Attempts
	}
	return out
}

// TestPostgresSignInWriteInventory lists the writer lock each sign-in write takes, by
// running one sign-in and reading the lock counters around each step.
func TestPostgresSignInWriteInventory(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, users := signInFixture(t, 1)
	for _, step := range signInSteps(s, users[0], "inventory") {
		before, start := lockAttempts(), time.Now()
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		took, after := time.Since(start), lockAttempts()
		scopes := []string{}
		for scope, n := range after {
			if n > before[scope] {
				scopes = append(scopes, fmt.Sprintf("%s x%d", scope, n-before[scope]))
			}
		}
		slices.Sort(scopes)
		if len(scopes) == 0 {
			scopes = []string{"none (atomic pool)"}
		}
		t.Logf("inventory | %-32s | %-40s | %6.2f ms", step.name, fmt.Sprint(scopes), float64(took.Microseconds())/1000)
	}
}

// TestPostgresSignInCapacity offers sign-ins at rising rates to three store handles (three
// replicas) on one database and reports the p95 of each rate. KY_SIGNIN_CAPACITY=1 runs
// it; it measures, it does not pass or fail on a number.
func TestPostgresSignInCapacity(t *testing.T) {
	if !OnPostgresTest() || os.Getenv("KY_SIGNIN_CAPACITY") == "" {
		t.Skip("set KY_SIGNIN_CAPACITY=1 with a PostgreSQL test database")
	}
	s, users := signInFixture(t, 200)
	stores := replicasOf(t, s, 3)
	// KYIDENTITY_DB_MAX_OPEN_CONNS=7 on the fsn1 cell: 3 write, 3 read, 1 atomic.
	w, r, a := config.PostgresPoolConfig{MaxOpen: 7}.Pools()
	for _, h := range stores {
		h.SetPoolSizesForTest(w.Open, r.Open, a.Open)
	}
	// The cell's writes cross PgBouncer and wait for a synchronous standby: hold each
	// sign-in row write 3 ms inside its transaction, as BenchmarkPostgresConcurrentStorageWrites does.
	if _, err := s.db.Exec(`CREATE FUNCTION bench_signin_delay() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_sleep(0.003); RETURN NEW; END $$;
 CREATE TRIGGER bench_signin_delay BEFORE INSERT OR UPDATE ON sessions FOR EACH ROW EXECUTE FUNCTION bench_signin_delay();
 CREATE TRIGGER bench_signin_delay BEFORE INSERT ON authorization_codes FOR EACH ROW EXECUTE FUNCTION bench_signin_delay();
 CREATE TRIGGER bench_signin_delay BEFORE INSERT ON issued_tokens FOR EACH ROW EXECUTE FUNCTION bench_signin_delay();
 CREATE TRIGGER bench_signin_delay BEFORE INSERT OR UPDATE ON authorization_interactions FOR EACH ROW EXECUTE FUNCTION bench_signin_delay()`); err != nil {
		t.Fatal(err)
	}
	// Another org-wide writer: an org lock held 20 ms every 200 ms, as a storage batch or
	// an admin edit holds one.
	stop := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			if os.Getenv("KY_SIGNIN_QUIET") != "" {
				continue
			}
			tx, err := stores[2].DefaultOrg().beginWrite()
			if err == nil {
				time.Sleep(20 * time.Millisecond)
				_ = tx.Rollback()
			}
		}
	}()
	defer func() { close(stop); bg.Wait() }()

	var seq atomic.Int64
	for _, rate := range []int{2, 4, 6, 8, 10, 15, 20, 25} {
		const window = 5 * time.Second
		total := rate * int(window/time.Second)
		lat := make([]time.Duration, total)
		var failed atomic.Int64
		var wg sync.WaitGroup
		tick := time.NewTicker(time.Second / time.Duration(rate))
		pgdialect.ResetLockWait(s.writerKey)
		waitedBefore := lockSeconds()
		for i := range total {
			<-tick.C
			wg.Add(1)
			go func() {
				defer wg.Done()
				n := seq.Add(1)
				h, u := stores[n%3], users[n%int64(len(users))]
				start := time.Now()
				for _, step := range signInSteps(h, u, strconv.FormatInt(n, 10)) {
					if err := step.run(); err != nil {
						failed.Add(1)
						t.Logf("rate %d: %s: %v", rate, step.name, err)
						break
					}
				}
				lat[i] = time.Since(start)
			}()
		}
		tick.Stop()
		wg.Wait()
		slices.Sort(lat)
		waited := lockSeconds()
		for scope := range waited {
			waited[scope] = float64(int((waited[scope]-waitedBefore[scope])*1000)) / 1000
		}
		t.Logf("capacity | %3d sign-ins/s offered | p50 %7.1f ms | p95 %7.1f ms | max %7.1f ms | errors %d | longest writer-lock wait %s | lock-wait seconds by scope %v",
			rate, ms(lat[total/2]), ms(lat[total*95/100]), ms(lat[total-1]), failed.Load(), pgdialect.MaxLockWait(s.writerKey).Round(time.Millisecond), waited)
		if lat[total*95/100] > 5*time.Second {
			break
		}
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// TestPostgresSignInsInOneOrgDoNotSerialise holds one user's sign-in write open and signs
// another user of the same org in to an app on another replica. Org-wide and global
// writers, and the same user's writers, must still wait for it.
func TestPostgresSignInsInOneOrgDoNotSerialise(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, users := signInFixture(t, 2)
	other := replicasOf(t, s, 2)[1]
	hold, err := s.beginSignInWrite(users[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	done := make(chan error, 1)
	go func() {
		for _, step := range signInSteps(other, users[0], "beside") {
			if err := step.run(); err != nil {
				done <- fmt.Errorf("%s: %w", step.name, err)
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a sign-in waited for another user's sign-in in the same org")
	}

	for _, tc := range []struct {
		name  string
		begin func() (*sql.Tx, error)
	}{
		{"same user", func() (*sql.Tx, error) { return other.beginSignInWrite(users[1].ID) }},
		{"org writer", func() (*sql.Tx, error) { return other.DefaultOrg().beginWrite() }},
		{"global writer", func() (*sql.Tx, error) { return other.db.Begin() }},
	} {
		waited := make(chan error, 1)
		go func() {
			tx, err := tc.begin()
			if err == nil {
				err = tx.Rollback()
			}
			waited <- err
		}()
		select {
		case err := <-waited:
			t.Fatalf("%s did not wait for a held sign-in write: %v", tc.name, err)
		case <-time.After(300 * time.Millisecond):
		}
		_ = hold.Rollback()
		if err := <-waited; err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if hold, err = s.beginSignInWrite(users[1].ID); err != nil {
			t.Fatal(err)
		}
	}

	// And the other way round: a held org write makes a sign-in in that org wait.
	_ = hold.Rollback()
	org, err := s.DefaultOrg().beginWrite()
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- other.RecordInteractionPassword("none", "none", users[0].ID, time.Now()) }()
	select {
	case err := <-waited:
		t.Fatalf("a sign-in write did not wait for an org writer: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	_ = org.Rollback()
	if err := <-waited; err != nil {
		t.Fatal(err)
	}
}

// TestPostgresSignOutRunsBesideOtherSignIns: ending one session (sign-out, or revoking one
// from the session list) takes only its user's key, so another user's sign-in in the org
// does not hold it up. The same user's sign-in writes, org writers and global writers still
// exclude it, so a revocation of that user or org cannot interleave with it.
func TestPostgresSignOutRunsBesideOtherSignIns(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("PostgreSQL writer locks")
	}
	s, users := signInFixture(t, 2)
	other := replicasOf(t, s, 2)[1]
	n := 0
	session := func() string {
		n++
		now := time.Now().UTC()
		sess := &Session{ID: fmt.Sprintf("out-%d", n), UserID: users[0].ID, SessionTokenHash: fmt.Sprintf("out-%d", n), ExpiresAt: now.Add(time.Hour), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &now}}
		if err := s.CreateSession(sess); err != nil {
			t.Fatal(err)
		}
		return sess.ID
	}
	signOut := func(id string) chan error {
		done := make(chan error, 1)
		go func() { done <- other.DefaultOrg().RevokeSession(users[0].ID, id, nil) }()
		return done
	}

	hold, err := s.beginSignInWrite(users[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-signOut(session()):
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a sign-out waited for another user's sign-in in the same org")
	}
	_ = hold.Rollback()

	for _, tc := range []struct {
		name  string
		begin func() (*sql.Tx, error)
	}{
		{"same user's sign-in", func() (*sql.Tx, error) { return s.beginSignInWrite(users[0].ID) }},
		{"org writer", func() (*sql.Tx, error) { return s.DefaultOrg().beginWrite() }},
		{"global writer", func() (*sql.Tx, error) { return s.db.Begin() }},
	} {
		id := session()
		hold, err := tc.begin()
		if err != nil {
			t.Fatal(err)
		}
		done := signOut(id)
		select {
		case err := <-done:
			t.Fatalf("a sign-out did not wait for a held %s: %v", tc.name, err)
		case <-time.After(300 * time.Millisecond):
		}
		_ = hold.Rollback()
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}
