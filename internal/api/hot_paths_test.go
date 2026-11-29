package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// No platform write holds the writer lock while it loads the mail sender (a read on
// another connection: with every connection waiting for the lock, that wait never ends)
// or while it sends.
func TestPlatformWritesDoNotHoldTheWriterLockAcrossMail(t *testing.T) {
	ps := newPlatformSuite(t)
	api := newPlatformAPI(ps.srv)
	var held []string
	var mu sync.Mutex
	check := func(where string) {
		busy, err := ps.db.WriterLockHeldForTest()
		if err != nil {
			t.Error(err)
		}
		if busy {
			mu.Lock()
			held = append(held, where)
			mu.Unlock()
		}
	}
	api.mailer = func() (func(to, subject, body string) error, error) {
		check("mailer()")
		return func(to, subject, body string) error {
			check("send " + subject)
			ps.mu.Lock()
			defer ps.mu.Unlock()
			ps.mail = append(ps.mail, sentMail{to, subject, body})
			return nil
		}, nil
	}
	ps.h = api.routes()

	id := ps.create("l1", "l1@example.test")["id"].(string)
	ps.holderToken(id, ps.activate("l1@example.test"))
	code, out, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members", "m1", `{"email":"m1@example.test","name":"M1"}`)
	if code != http.StatusCreated {
		t.Fatalf("add member: %d %s", code, raw)
	}
	user := out["user_id"].(string)
	if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+id+"/members/"+user+"/resend-invite", "r1", ""); code != http.StatusOK {
		t.Fatalf("resend: %d %s", code, raw)
	}
	ps.activate("m1@example.test")
	for _, c := range []struct{ method, path string }{
		{"POST", "/members/" + user + "/disable"},
		{"POST", "/members/" + user + "/enable"},
		{"DELETE", "/members/" + user},
	} {
		if code, _, raw := ps.call(ps.portal, c.method, "/platform/v1/orgs/"+id+c.path, "k"+c.path, ""); code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, raw)
		}
	}
	if len(held) != 0 {
		t.Fatalf("the writer lock was held during %v", held)
	}
}

// Onboarding in many orgs at once (create the org and activate the holder, then invite a member),
// with more flows than the pool has connections and mail that is slow to answer, finishes
// with every write answered and no long wait for the writer lock. Before KI-2 a platform
// write held the lock while it waited for a second connection: waits reached lock_timeout.
func TestConcurrentOnboardingHasNoLongLockWait(t *testing.T) {
	ps := newPlatformSuite(t)
	api := newPlatformAPI(ps.srv)
	api.mailer = func() (func(to, subject, body string) error, error) {
		// As mail.Load does: a settings read on the write pool.
		if _, err := ps.db.GetSetting("ki2-contention-probe"); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		return func(to, subject, body string) error {
			time.Sleep(50 * time.Millisecond) // the relay
			ps.mu.Lock()
			defer ps.mu.Unlock()
			ps.mail = append(ps.mail, sentMail{to, subject, body})
			return nil
		}, nil
	}
	ps.h = api.routes()
	ps.db.ResetWriterLockWait()

	// Under lock_timeout (5 s), where the failure this guards against begins; a slow -race
	// runner queues 24 short transactions for about 2 s.
	const bound = 4 * time.Second
	// Three flows per write-pool connection, and well inside the platform tokens' limits.
	// SQLite has one writer and a 5 s busy timeout, so it gets half as many under -race.
	flows := 24
	if !ps.db.Postgres() {
		flows = 12
	}
	ps.db.SetWritePoolSizeForTest(flows / 3)
	errs := make(chan string, flows*3)
	slowest := make(chan time.Duration, flows*2)
	orgs := make([]string, flows)
	// Phase 1, all flows at once: create the org, activate the holder.
	parallel(flows, func(i int) {
		ref, holder := fmt.Sprintf("c%d", i), fmt.Sprintf("c%d@example.test", i)
		began := time.Now()
		code, out, raw := ps.callHolder(ps.billing, "POST", "/platform/v1/orgs", "create-"+ref, orgBody(ref, holder, 1, ""), "")
		slowest <- time.Since(began)
		if code != http.StatusCreated {
			errs <- fmt.Sprintf("create %s: %d %s", ref, code, raw)
			return
		}
		// Activation pays an Argon2id hash; a busy slot is retried, it is not what is measured.
		for try := 0; ; try++ {
			rr := anonPostFrom(t, ps.srv, fmt.Sprintf("192.0.2.%d", 10+i%240), "/api/auth/activate", map[string]string{"token": ps.activationLinkAsync(holder), "password": "correct-horse-battery"})
			if rr.Code == http.StatusOK {
				orgs[i] = out["id"].(string)
				return
			}
			if rr.Code != http.StatusServiceUnavailable || try == 20 {
				errs <- fmt.Sprintf("activate %s: %d %s", ref, rr.Code, rr.Body.String())
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	// The portal's holder tokens (test setup, not measured).
	tokens := make([]string, flows)
	for i, org := range orgs {
		if org == "" {
			continue
		}
		u, err := ps.db.GetUserByEmail(fmt.Sprintf("c%d@example.test", i))
		if err != nil || u == nil {
			t.Fatal(err)
		}
		tokens[i], _, _ = ps.holderToken(org, u)
	}
	// Phase 2, all flows at once: invite a member.
	parallel(flows, func(i int) {
		if orgs[i] == "" {
			return
		}
		began := time.Now()
		code, _, raw := ps.callHolder(ps.portal, "POST", "/platform/v1/orgs/"+orgs[i]+"/members", fmt.Sprintf("add-c%d", i),
			fmt.Sprintf(`{"email":"m%d@example.test","name":"M%d"}`, i, i), tokens[i])
		slowest <- time.Since(began)
		if code != http.StatusCreated {
			errs <- fmt.Sprintf("add member c%d: %d %s", i, code, raw)
		}
	})
	close(errs)
	close(slowest)
	for e := range errs {
		t.Error(e)
	}
	var worst time.Duration
	for d := range slowest {
		worst = max(worst, d)
	}
	if worst > 4*bound {
		t.Errorf("slowest platform write took %s", worst)
	}
	if w := ps.db.MaxWriterLockWait(); w > bound {
		t.Errorf("a transaction waited %s for the writer lock, over %s", w, bound)
	}
	t.Logf("%d flows; slowest platform write %s; longest writer lock wait %s", flows, worst, ps.db.MaxWriterLockWait())
}

// activationLinkAsync is activationLink that answers "" instead of failing the test.
func (ps *platformSuite) activationLinkAsync(addr string) string {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := len(ps.mail) - 1; i >= 0; i-- {
		if m := ps.mail[i]; m.to == addr {
			if _, tok, ok := strings.Cut(m.body, "/activate?token="); ok {
				return strings.Fields(tok)[0]
			}
		}
	}
	return ""
}

// H3: a link that is not live is refused before the Argon2id hash, so guessing links
// spends no hash slot: with every slot taken, a dead link still gets its answer at once.
func TestDeadLinksAreRefusedBeforeTheHash(t *testing.T) {
	srv, _, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	release := sync.OnceFunc(auth.Saturate())
	defer release()
	for _, path := range []string{"/api/auth/activate", "/api/auth/password/reset"} {
		start := time.Now()
		rr := anonPost(t, srv, path, map[string]string{"token": "not-a-live-link", "password": "correct-horse-battery"})
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"error":"invalid_link"`) {
			t.Errorf("%s with a dead link while hashing is saturated: %d %s", path, rr.Code, rr.Body.String())
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s waited %s for a hash slot", path, d)
		}
	}
}

// The session's last activity is written once per twentieth of the idle limit, not on
// every request: a fresh touch is left alone, an older one is renewed.
func TestSessionTouchIsCoalesced(t *testing.T) {
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := &store.User{ID: uuid.NewString(), Username: "touch", DisplayName: "T", Email: "touch@x.test", PasswordHash: "x", Role: "user", Status: "active"}
	if err := db.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	cookie := newSession(t, db, u, time.Now().Add(time.Hour))
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	idle := db.SessionLimits().IdleTTL()
	lastActive := func(set time.Time) time.Time {
		if _, err := raw.Exec(`UPDATE sessions SET last_active_at=? WHERE user_id=?`, set.UTC(), u.ID); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/api/user/me", nil)
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
		if got, _, err := srv.middleware.authenticate(req); err != nil || got == nil {
			t.Fatalf("authenticate: %v %v", got, err)
		}
		var at time.Time
		if err := raw.QueryRow(`SELECT last_active_at FROM sessions WHERE user_id=?`, u.ID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	fresh := time.Now().Add(-idle / 40).Truncate(time.Second)
	if at := lastActive(fresh); !at.Equal(fresh) {
		t.Fatalf("a fresh session was written: %s, was %s", at, fresh)
	}
	stale := time.Now().Add(-idle / 10).Truncate(time.Second)
	if at := lastActive(stale); !at.After(stale.Add(idle / 20)) {
		t.Fatalf("an older session was not renewed: %s", at)
	}
}

// parallel runs fn(0..n-1) at once and waits for all of them.
func parallel(n int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			fn(i)
		}()
	}
	close(start)
	wg.Wait()
}
