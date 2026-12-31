package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/golang-jwt/jwt/v5"
)

// logoutClaims verifies a logout token as a relying party would: RS256 under this
// engine's key, from this issuer, with an exp.
func logoutClaims(e *Engine, token string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return e.keyManager.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(e.issuerURL), jwt.WithExpirationRequired())
	return claims, err
}

func jwtHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestLogoutTokenShapeAndSeparationFromLoginTokens(t *testing.T) {
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	u := testUser(t, db)
	testClient(t, db, "app", "public", []string{"https://app/cb"}, []string{"openid"})

	token, err := e.SignLogoutToken("app", u.ID, "sid-1", store.DefaultOrgID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if h := jwtHeader(t, token); h["typ"] != "logout+jwt" || h["alg"] != "RS256" {
		t.Fatalf("header = %v", h)
	}
	claims, err := logoutClaims(e, token)
	if err != nil {
		t.Fatal(err)
	}
	events, _ := claims["events"].(map[string]any)
	if _, ok := events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		t.Fatalf("events = %v", claims["events"])
	}
	if claims["iss"] != e.issuerURL || claims["aud"] != "app" || claims["sub"] != u.ID || claims["sid"] != "sid-1" || claims["jti"] == "" {
		t.Fatalf("claims = %v", claims)
	}
	if _, ok := claims["nonce"]; ok {
		t.Fatal("logout tokens must not carry a nonce")
	}
	if token, err = e.SignLogoutToken("app", u.ID, "", store.DefaultOrgID, store.LogoutSignInAgain, true); err != nil {
		t.Fatal(err)
	}
	if person, err := logoutClaims(e, token); err != nil {
		t.Fatal(err)
	} else if sid, ok := person["sid"]; ok || person["sub"] != u.ID || person["ky_reason"] != store.LogoutSignInAgain || person["ky_restored"] != true {
		t.Fatalf("the logout of a whole person: sid %v, claims %v", sid, person)
	}
	if reason, ok := claims["ky_reason"]; ok {
		t.Fatalf("a logout without a reason carries ky_reason %v", reason)
	}
	if restored, ok := claims["ky_restored"]; ok {
		t.Fatalf("a logout that no restore caused carries ky_restored %v", restored)
	}
	if exp, _ := claims["exp"].(float64); exp-float64(time.Now().Unix()) > 5*60 {
		t.Fatalf("logout token lives too long: %v", exp)
	}

	if _, err := e.ParseIDTokenHint(token); err == nil {
		t.Fatal("a logout token was accepted as an ID token hint")
	}
	if _, err := e.verifyAccessToken(token); err == nil {
		t.Fatal("a logout token was accepted as an access token")
	}
}

// After a restore every app gets the logout of every person, also of those who never used it. So
// it holds IDs and what the protocol asks for, and nothing else about the person.
func TestLogoutTokenOfAWholePersonHasOnlyIDs(t *testing.T) {
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	u := testUser(t, db)
	testClient(t, db, "app", "public", []string{"https://app/cb"}, []string{"openid", "profile", "email"})
	want := []string{"aud", "events", "exp", "iat", "iss", "jti", "ky_reason", "ky_restored", "sub"}
	for _, multiTenant := range []bool{false, true} {
		if multiTenant {
			e.SetMultiTenant(true)
			want = []string{"aud", "events", "exp", "iat", "iss", "jti", "ky_reason", "ky_restored", "org_id", "sub"}
		}
		token, err := e.SignLogoutToken("app", u.ID, "", store.DefaultOrgID, store.LogoutSignInAgain, true)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := logoutClaims(e, token)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(maps.Keys(claims)); !slices.Equal(got, want) {
			t.Fatalf("multi-tenant %v: claims %q, want %q", multiTenant, got, want)
		}
	}
}

func TestDiscoveryAdvertisesBackchannelLogout(t *testing.T) {
	e, _, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	cfg := e.GetOIDCConfiguration()
	if !cfg.BackchannelLogoutSupported || !cfg.BackchannelLogoutSessionSupported {
		t.Fatalf("discovery = %+v", cfg)
	}
}

type receiver struct {
	status int32
	calls  int32
	last   atomic.Value // url.Values
}

func (r *receiver) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		atomic.AddInt32(&r.calls, 1)
		if err := req.ParseForm(); err != nil {
			t.Error(err)
		}
		r.last.Store(req.PostForm)
		if ct := req.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			t.Errorf("content type %q", ct)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(int(atomic.LoadInt32(&r.status)))
	})
}

func queuedLogout(t *testing.T, e *Engine, db *store.Store, backchannel string) (*store.User, string) {
	t.Helper()
	u := testUser(t, db)
	c := testClient(t, db, "app", "public", []string{"https://app/cb"}, []string{"openid"})
	c.BackchannelLogoutURI = backchannel
	if err := db.UpdateOAuthClient(c); err != nil {
		t.Fatal(err)
	}
	sess := oauthSession(t, db, u.ID)
	sid, err := db.EnsureClientSession("app", sess, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DefaultOrg().RevokeSession(u.ID, sess, nil); err != nil {
		t.Fatal(err)
	}
	return u, sid
}

func TestBackchannelDeliveryPostsASignedLogoutTokenAndRecordsTheOutcome(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	rcv := &receiver{status: http.StatusOK}
	srv := httptest.NewServer(rcv.handler(t))
	defer srv.Close()
	u, sid := queuedLogout(t, e, db, srv.URL+"/backchannel")

	did, err := e.DeliverPendingLogout(context.Background())
	if err != nil || !did {
		t.Fatalf("deliver: %v %v", did, err)
	}
	form := rcv.last.Load().(interface{ Get(string) string })
	claims, err := logoutClaims(e, form.Get("logout_token"))
	if err != nil || claims["sid"] != sid || claims["sub"] != u.ID || claims["aud"] != "app" {
		t.Fatalf("posted token: %v %v", claims, err)
	}
	rows, _ := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
	if len(rows) != 1 || rows[0].Status != "delivered" {
		t.Fatalf("rows = %+v", rows)
	}
	if did, _ := e.DeliverPendingLogout(context.Background()); did {
		t.Fatal("nothing should remain to deliver")
	}
}

// The reason a logout was queued with is in the token the app gets.
func TestBackchannelDeliveryCarriesTheReason(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	db, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := NewEngine(db, loadTestRSAKey(t, filepath.Join(dir, "jwt.key")), "http://localhost:5867")
	rcv := &receiver{status: http.StatusOK}
	srv := httptest.NewServer(rcv.handler(t))
	defer srv.Close()
	queuedLogout(t, e, db, srv.URL+"/backchannel")
	raw, err := store.OpenRawForTest(path + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE logout_deliveries SET reason=?`, store.LogoutOrgNotActive); err != nil {
		t.Fatal(err)
	}
	if did, err := e.DeliverPendingLogout(context.Background()); err != nil || !did {
		t.Fatalf("deliver: %v %v", did, err)
	}
	claims, err := logoutClaims(e, rcv.last.Load().(interface{ Get(string) string }).Get("logout_token"))
	if err != nil || claims["ky_reason"] != "org_not_active" {
		t.Fatalf("posted token: %v %v", claims, err)
	}
}

// The token says that a restore ended the login, at every attempt, until something else did.
func TestBackchannelDeliverySaysRestored(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	db, err := store.NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := NewEngine(db, loadTestRSAKey(t, filepath.Join(dir, "jwt.key")), "http://localhost:5867")
	rcv := &receiver{status: http.StatusBadRequest}
	srv := httptest.NewServer(rcv.handler(t))
	defer srv.Close()
	raw, err := store.OpenRawForTest(path + "?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	u, _ := queuedLogout(t, e, db, srv.URL+"/backchannel")
	if _, err := raw.Exec(`DELETE FROM logout_deliveries`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE app_registry SET access_mode='all_active_users'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureClientSession("app", oauthSession(t, db, u.ID), u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	posted := func() jwt.MapClaims {
		t.Helper()
		if _, err := raw.Exec(`UPDATE logout_deliveries SET next_attempt_at='2020-01-01 00:00:00+00:00'`); err != nil {
			t.Fatal(err)
		}
		if did, err := e.DeliverPendingLogout(context.Background()); err != nil || !did {
			t.Fatalf("deliver: %v %v", did, err)
		}
		claims, err := logoutClaims(e, rcv.last.Load().(interface{ Get(string) string }).Get("logout_token"))
		if err != nil {
			t.Fatal(err)
		}
		return claims
	}
	for range 2 {
		if c := posted(); c["ky_restored"] != true || c["ky_reason"] != store.LogoutSignInAgain {
			t.Fatalf("posted token: %v", c)
		}
	}
	// The restore's logout of the whole person keeps its reason, and either could go first.
	if _, err := raw.Exec(`DELETE FROM logout_deliveries WHERE sid=''`); err != nil {
		t.Fatal(err)
	}
	if err := db.DefaultOrg().RevokeUserAccess(u.ID, nil); err != nil {
		t.Fatal(err)
	}
	c := posted()
	if _, ok := c["ky_restored"]; ok || c["ky_reason"] != store.LogoutAccessRevoked {
		t.Fatalf("token after a revocation: %v", c)
	}
}

func TestBackchannelDeliveryRetriesServerErrorsWithAFreshToken(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	rcv := &receiver{status: http.StatusInternalServerError}
	srv := httptest.NewServer(rcv.handler(t))
	defer srv.Close()
	u, _ := queuedLogout(t, e, db, srv.URL+"/backchannel")

	if did, err := e.DeliverPendingLogout(context.Background()); err != nil || !did {
		t.Fatalf("first attempt: %v %v", did, err)
	}
	first := rcv.last.Load().(interface{ Get(string) string }).Get("logout_token")
	rows, _ := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
	if rows[0].Status != "queued" || rows[0].Attempts != 1 || rows[0].LastError == "" {
		t.Fatalf("after 500: %+v", rows[0])
	}
	if _, err := db.DefaultOrg().RetryLogoutDeliveryNow(u.ID, rows[0].ID, nil); err != nil {
		t.Fatal(err)
	}
	atomic.StoreInt32(&rcv.status, http.StatusOK)
	if did, err := e.DeliverPendingLogout(context.Background()); err != nil || !did {
		t.Fatalf("second attempt: %v %v", did, err)
	}
	second := rcv.last.Load().(interface{ Get(string) string }).Get("logout_token")
	if first == second {
		t.Fatal("a retry must mint a fresh token, not replay the old one")
	}
	rows, _ = db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
	if rows[0].Status != "delivered" || rows[0].Attempts != 1 { // a manual retry counts from the start
		t.Fatalf("after retry: %+v", rows[0])
	}
}

func TestBackchannelDeliveryNeverFollowsRedirects(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	var followed int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			atomic.AddInt32(&followed, 1)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	u, _ := queuedLogout(t, e, db, srv.URL+"/backchannel")

	if _, err := e.DeliverPendingLogout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&followed) != 0 {
		t.Fatal("the delivery client followed a redirect")
	}
	rows, _ := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
	if rows[0].Status != "queued" || rows[0].LastError == "" {
		t.Fatalf("a redirect is not an acknowledgement: %+v", rows[0])
	}
}

// A receiver that accepts the connection and never answers holds one worker, not the
// queue: the healthy app queued behind two of its rows is still told promptly.
func TestATarpittedReceiverDoesNotBlockOtherApps(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	u := testUser(t, db)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	// Whether an attempt at the slow app had ended when the fast one was told. The order counts,
	// not the speed: a blocked queue gets to the fast app only after such an attempt.
	afterSlow := make(chan bool, 1)
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
		ended := err != nil || len(rows) != 3
		for _, d := range rows {
			ended = ended || d.ClientID == "slow" && d.LastError != ""
		}
		afterSlow <- ended
	}))
	defer fast.Close()

	for _, c := range []struct{ id, url string }{{"slow", slow.URL}, {"fast", fast.URL}} {
		client := testClient(t, db, c.id, "public", []string{"https://app/cb"}, []string{"openid"})
		client.BackchannelLogoutURI = c.url + "/backchannel"
		if err := db.UpdateOAuthClient(client); err != nil {
			t.Fatal(err)
		}
	}
	queue := func(clientID string) {
		sess := oauthSession(t, db, u.ID)
		if _, err := db.EnsureClientSession(clientID, sess, u.ID); err != nil {
			t.Fatal(err)
		}
		if err := db.DefaultOrg().RevokeSession(u.ID, sess, nil); err != nil {
			t.Fatal(err)
		}
	}
	queue("slow")
	queue("slow")
	queue("fast")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logoutPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { logoutPollInterval = 3 * time.Second })
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		e.StartLogoutWorker(ctx)
	}()
	deadline := time.Now().Add(time.Minute)
	for {
		rows, _ := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
		fastDone := false
		for _, r := range rows {
			fastDone = fastDone || (r.ClientID == "fast" && r.Status == "delivered")
		}
		if fastDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fast app not told while slow app tarpits: %+v", rows)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if <-afterSlow {
		t.Error("the fast app was told only after an attempt at the slow one had ended")
	}
	cancel()
	close(release)
	<-stopped
	slow.Close()
}

// Whatever an app answers, the logout is tried again. Only one that is busy or can't be reached
// gets no other logout meanwhile.
func TestBackchannelDeliveryIsTriedAgainAfterAnyRefusal(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	for _, tc := range []struct {
		status     int // 0: nothing listens
		paused     bool
		retryAfter string
		wait       time.Duration
	}{
		{0, true, "", time.Minute},
		{http.StatusTooManyRequests, true, "", time.Minute},
		{http.StatusTooManyRequests, true, "600", 10 * time.Minute},
		{http.StatusServiceUnavailable, true, "junk", time.Minute},
		{http.StatusBadGateway, true, "", time.Minute},
		{http.StatusGatewayTimeout, true, "", time.Minute},
		{http.StatusInternalServerError, true, "", time.Minute},
		{522, true, "", time.Minute}, // a proxy's own
		{http.StatusBadRequest, false, "600", time.Minute},
		{http.StatusUnauthorized, false, "", time.Minute},
		{http.StatusForbidden, false, "", time.Minute},
		{http.StatusNotFound, false, "", time.Minute},
		{http.StatusTooEarly, false, "", time.Minute},
	} {
		t.Run(strconv.Itoa(tc.status)+" "+tc.retryAfter, func(t *testing.T) {
			e, db, cleanup := setupTestOAuthEngine(t)
			defer cleanup()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", tc.retryAfter)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			if tc.status == 0 {
				srv.Close()
			}
			u, _ := queuedLogout(t, e, db, srv.URL+"/backchannel")
			sess := oauthSession(t, db, u.ID)
			if _, err := db.EnsureClientSession("app", sess, u.ID); err != nil {
				t.Fatal(err)
			}
			if err := db.DefaultOrg().RevokeSession(u.ID, sess, nil); err != nil {
				t.Fatal(err)
			}
			before := time.Now()
			for i, want := range []bool{true, !tc.paused} {
				if did, err := e.DeliverPendingLogout(context.Background()); err != nil || did != want {
					t.Fatal(i, did, err)
				}
			}
			rows, err := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
			if err != nil || len(rows) != 2 {
				t.Fatal(rows, err)
			}
			d := rows[0]
			if d.Attempts == 0 {
				d = rows[1]
			}
			if wait := d.NextAttemptAt.Sub(before); d.Status != "queued" || d.Attempts != 1 || d.LastError == "" || wait < tc.wait-time.Second || wait > tc.wait+10*time.Second {
				t.Fatalf("%+v, next in %s", d, wait)
			}
		})
	}
}

// Stopping the server lets the logouts it is sending finish: each app gets its own once, and the
// delivery says what the app answered. No other is begun: here every worker is busy at the stop
// and more are waiting.
func TestStoppingFinishesTheLogoutItIsSending(t *testing.T) {
	netguard.AllowPrivate, netguard.AllowLoopback = true, true
	t.Cleanup(func() { netguard.AllowPrivate, netguard.AllowLoopback = false, false })
	defer func(was time.Duration) { logoutPollInterval = was }(logoutPollInterval)
	logoutPollInterval = 10 * time.Millisecond
	e, db, cleanup := setupTestOAuthEngine(t)
	defer cleanup()
	const waiting = 2
	received, answer := make(chan struct{}, logoutWorkers+waiting), make(chan struct{})
	release := sync.OnceFunc(func() { close(answer) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- struct{}{}
		<-answer
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer release()
	u := testUser(t, db)
	sess := oauthSession(t, db, u.ID)
	for i := range logoutWorkers + waiting { // each app gets one logout at a time
		c := testClient(t, db, fmt.Sprintf("app%d", i), "public", []string{"https://app/cb"}, []string{"openid"})
		c.BackchannelLogoutURI = srv.URL + "/backchannel"
		if err := db.UpdateOAuthClient(c); err != nil {
			t.Fatal(err)
		}
		if _, err := db.EnsureClientSession(c.ID, sess, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.DefaultOrg().RevokeSession(u.ID, sess, nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.StartLogoutWorker(ctx) }()
	for range logoutWorkers {
		select {
		case <-received:
		case <-time.After(30 * time.Second):
			t.Fatal("a worker sent nothing")
		}
	}
	cancel()
	select {
	case <-stopped:
		t.Fatal("the worker returned without the outcome")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker did not stop")
	}
	rows, err := db.DefaultOrg().ListLogoutDeliveries(u.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, d := range rows {
		states[fmt.Sprintf("%s after %d %s", d.Status, d.Attempts, d.LastError)]++
	}
	if want := map[string]int{"delivered after 1 ": logoutWorkers, "queued after 0 ": waiting}; !maps.Equal(states, want) || len(received) != 0 {
		t.Fatalf("%v and %d more requests, want %v", states, len(received), want)
	}
}
