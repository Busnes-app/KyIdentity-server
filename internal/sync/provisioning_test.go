package sync

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"sort"
	"strconv"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/scim"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// fakeSCIM is a minimal Users+Groups server that assigns its own IDs and supports the
// externalId filter, PUT, PATCH active and DELETE, so tests observe real HTTP effects.
type fakeSCIM struct {
	mu     stdsync.Mutex
	users  map[string]scim.User
	groups map[string]scimGroup
	posts  map[string]int
	// userPosts keeps the raw body of every Users POST, keyed by externalId.
	userPosts map[string][]byte
	next      int
	// putStatus, when set, is answered to every User and Group PUT without applying it.
	putStatus int
	// userPostStatus, when set, is answered to every Users POST without creating anything.
	userPostStatus int
	// userGetDelay slows every GET of one user, without holding the lock.
	userGetDelay time.Duration
	// failPage, when set, answers 500 to that unfiltered listing page (1-based).
	failPage int
	pages    int
	// pageDelay slows every unfiltered listing page.
	pageDelay time.Duration
}

func newFakeSCIM() *fakeSCIM {
	return &fakeSCIM{users: map[string]scim.User{}, groups: map[string]scimGroup{}, posts: map[string]int{}, userPosts: map[string][]byte{}}
}

func (f *fakeSCIM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer target-token" {
		w.WriteHeader(401)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json")
	collection, id := path.Base(path.Dir(r.URL.Path)), path.Base(r.URL.Path)
	if id == "Users" || id == "Groups" {
		collection, id = id, ""
	}
	external := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("filter"), `externalId eq "`), `"`)
	switch {
	case r.Method == "GET" && id == "" && r.URL.Query().Get("filter") == "":
		// Unfiltered listing: stable order, honours startIndex/count, optionally fails a page.
		f.pages++
		if f.pages == f.failPage {
			w.WriteHeader(500)
			return
		}
		if f.pageDelay > 0 {
			f.mu.Unlock()
			time.Sleep(f.pageDelay)
			f.mu.Lock()
		}
		var all []any
		if collection == "Users" {
			ids := make([]string, 0, len(f.users))
			for id := range f.users {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				all = append(all, f.users[id])
			}
		} else {
			ids := make([]string, 0, len(f.groups))
			for id := range f.groups {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				all = append(all, f.groups[id])
			}
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		count, _ := strconv.Atoi(r.URL.Query().Get("count"))
		if start < 1 {
			start = 1
		}
		if count < 1 || count > 2 {
			count = 2 // Small pages force multi-page walks in tests.
		}
		page := []any{}
		for i := start - 1; i < len(all) && len(page) < count; i++ {
			page = append(page, all[i])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(all), "startIndex": start, "itemsPerPage": len(page), "Resources": page})
	case r.Method == "GET" && id == "" && collection == "Users":
		found := []scim.User{}
		for _, u := range f.users {
			if u.ExternalID == external {
				found = append(found, u)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(found), "startIndex": 1, "Resources": found})
	case r.Method == "GET" && id == "" && collection == "Groups":
		found := []scimGroup{}
		for _, g := range f.groups {
			if g.ExternalID == external {
				found = append(found, g)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(found), "startIndex": 1, "Resources": found})
	case r.Method == "POST" && collection == "Users" && f.userPostStatus != 0:
		w.WriteHeader(f.userPostStatus)
	case r.Method == "POST" && collection == "Users":
		var u scim.User
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &u)
		f.userPosts[u.ExternalID] = raw
		f.next++
		u.ID = "u" + strconv.Itoa(f.next)
		f.users[u.ID] = u
		f.posts["Users"]++
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(u)
	case r.Method == "POST" && collection == "Groups":
		var g scimGroup
		_ = json.NewDecoder(r.Body).Decode(&g)
		f.next++
		g.ID = "g" + strconv.Itoa(f.next)
		f.groups[g.ID] = g
		f.posts["Groups"]++
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(g)
	case collection == "Users":
		if r.Method == "GET" && f.userGetDelay > 0 {
			f.mu.Unlock()
			time.Sleep(f.userGetDelay)
			f.mu.Lock()
		}
		u, ok := f.users[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case "GET":
		case "PUT":
			if f.putStatus != 0 {
				w.WriteHeader(f.putStatus)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&u)
			u.ID = id
		case "PATCH":
			var patch struct{ Operations []scim.PatchOperation }
			_ = json.NewDecoder(r.Body).Decode(&patch)
			for _, op := range patch.Operations {
				if op.Path == "active" {
					u.Active = op.Value == true
				}
			}
		}
		f.users[id] = u
		_ = json.NewEncoder(w).Encode(u)
	case collection == "Groups":
		g, ok := f.groups[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case "PUT":
			if f.putStatus != 0 {
				w.WriteHeader(f.putStatus)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&g)
			g.ID = id
			f.groups[id] = g
		case "DELETE":
			delete(f.groups, id)
			w.WriteHeader(204)
			return
		}
		_ = json.NewEncoder(w).Encode(g)
	default:
		w.WriteHeader(400)
	}
}

func (f *fakeSCIM) userByExternal(external string) (scim.User, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.ExternalID == external {
			return u, true
		}
	}
	return scim.User{}, false
}

func (f *fakeSCIM) groupByExternal(external string) (scimGroup, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, g := range f.groups {
		if g.ExternalID == external {
			return g, true
		}
	}
	return scimGroup{}, false
}

func appRecordFor(t *testing.T, s *store.Store, systemID string) store.AppRecord {
	t.Helper()
	apps, _, err := s.ListAppRecords("", 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.SystemID == systemID {
			return a
		}
	}
	t.Fatalf("no app record for %s", systemID)
	return store.AppRecord{}
}

func drain(t *testing.T, e *Engine) {
	t.Helper()
	for i := 0; i < 5; i++ {
		if err := e.DispatchPendingEvents(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGenericSCIMFollowsAssignments(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := &store.User{ID: uuid.NewString(), Username: "other", DisplayName: "Other", Email: "other@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(other); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	group := &store.Group{ID: uuid.NewString(), Name: "staff"}
	if err := s.DefaultOrg().CreateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership(group.ID, u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "groups", group.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	created, ok := remote.userByExternal(u.ID)
	if !ok || !created.Active {
		t.Fatal("assigned user not provisioned", created, ok)
	}
	if _, ok := remote.userByExternal(other.ID); ok {
		t.Fatal("unassigned user provisioned")
	}
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if _, ok := remote.userByExternal(other.ID); ok || remote.posts["Users"] != 1 {
		t.Fatal("resync provisioned an unassigned user", ok, remote.posts)
	}
	// One of two grants goes: the account stays active.
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); !got.Active {
		t.Fatal("removing one grant deactivated the account")
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "groups", group.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); got.Active {
		t.Fatal("final removal left the account active")
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); !got.Active || remote.posts["Users"] != 1 {
		t.Fatal("regain did not reactivate the existing account", got, remote.posts)
	}
	// A deactivation for an account the target no longer holds creates nothing.
	remote.mu.Lock()
	remote.users = map[string]scim.User{}
	remote.mu.Unlock()
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if remote.posts["Users"] != 1 {
		t.Fatal("deactivation created an account", remote.posts)
	}
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

func TestGenericSCIMGroupDelivery(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ReviewSystem(sys, "scim", "", true, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.ReviewSystem(&store.PairedSystem{ID: sys.ID, SystemType: "suite_webhook"}, "suite_webhook", "", true, 0, nil); err == nil {
		t.Fatal("suite connector accepted group delivery")
	}
	sys, _ = s.GetPairedSystemByID(sys.ID)
	if !sys.GroupsEnabled {
		t.Fatal("flag not persisted")
	}
	app := appRecordFor(t, s, sys.ID)
	second := &store.User{ID: uuid.NewString(), Username: "second", DisplayName: "Second", Email: "second@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(second); err != nil {
		t.Fatal(err)
	}
	group := &store.Group{ID: uuid.NewString(), Name: "staff"}
	if err := s.DefaultOrg().CreateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership(group.ID, u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "groups", group.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	members := func() []string {
		g, ok := remote.groupByExternal(group.ID)
		if !ok {
			return nil
		}
		out := []string{}
		for _, m := range g.Members {
			out = append(out, m.Value)
		}
		return out
	}
	first, _ := remote.userByExternal(u.ID)
	if got := members(); len(got) != 1 || got[0] != first.ID {
		t.Fatal("group not delivered with its provisioned member", got, first.ID)
	}
	if err := s.DefaultOrg().SetGroupMembership(group.ID, second.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got := members(); len(got) != 2 {
		t.Fatal("new member missing after its create", got)
	}
	if err := s.DefaultOrg().SetGroupMembership(group.ID, second.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got := members(); len(got) != 1 || got[0] != first.ID {
		t.Fatal("removed member kept", got)
	}
	if got, _ := remote.userByExternal(second.ID); got.Active {
		t.Fatal("member that lost scope stayed active")
	}
	if g, _ := remote.groupByExternal(group.ID); g.DisplayName != "staff" || remote.posts["Groups"] != 1 {
		t.Fatal(g, remote.posts)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "groups", group.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if _, ok := remote.groupByExternal(group.ID); ok {
		t.Fatal("unassigned group survived at the target")
	}
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

func groupFixture(t *testing.T) (*Engine, *store.Store, *fakeSCIM, *store.Group, func()) {
	t.Helper()
	e, s, u, cleanup := setupTestSyncEngine(t)
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ReviewSystem(sys, "scim", "", true, 0, nil); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	group := &store.Group{ID: uuid.NewString(), Name: "staff"}
	if err := s.DefaultOrg().CreateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership(group.ID, u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "groups", group.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if g, ok := remote.groupByExternal(group.ID); !ok || len(g.Members) != 1 {
		t.Fatal("fixture group not delivered", g, ok)
	}
	return e, s, remote, group, func() { srv.Close(); cleanup() }
}

func TestGroupWriteRefusesForeignMapping(t *testing.T) {
	e, s, remote, group, cleanup := groupFixture(t)
	defer cleanup()
	// The target restored from backup: our stored ID now names someone else's group.
	remote.mu.Lock()
	for id, g := range remote.groups {
		g.ExternalID = "foreign"
		remote.groups[id] = g
	}
	remote.mu.Unlock()
	group.Name = "renamed"
	if err := s.DefaultOrg().UpdateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	remote.mu.Lock()
	defer remote.mu.Unlock()
	for _, g := range remote.groups {
		if g.DisplayName != "staff" || len(g.Members) != 1 {
			t.Fatal("foreign group overwritten", g)
		}
	}
	if pending, _ := s.GetPendingSyncEvents(10); len(pending) != 1 || pending[0].EventType != "group.updated" {
		t.Fatal("refused write not retained", pending)
	}
}

func TestGroupWriteRequiresCompletion(t *testing.T) {
	e, s, remote, group, cleanup := groupFixture(t)
	defer cleanup()
	remote.mu.Lock()
	remote.putStatus = http.StatusAccepted
	remote.mu.Unlock()
	group.Name = "renamed"
	if err := s.DefaultOrg().UpdateGroup(group, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if g, _ := remote.groupByExternal(group.ID); g.DisplayName != "staff" {
		t.Fatal("unapplied write changed the fake", g)
	}
	sys, _ := s.ListAllPairedSystems()
	attempts, err := s.ListSyncDeliveryAttempts(sys[0].ID)
	if err != nil || len(attempts) != 1 || attempts[0].EventType != "group.updated" {
		t.Fatal("202 did not stay fenced as uncertain", attempts, err)
	}
	if pending, _ := s.GetPendingSyncEvents(10); len(pending) != 1 {
		t.Fatal("accepted write recorded as delivered", pending)
	}
}

type suiteHit struct {
	revision int
	active   bool
	event    string
}

// newSuiteReceiver records every signed suite event per user with its meta.version, and
// answers for users it has never seen as the suite apps do: 204 to an inactive update.
// An active update gets 404, which the engine follows with a create.
func newSuiteReceiver(t *testing.T, delay time.Duration) (*httptest.Server, func() map[string][]suiteHit) {
	var mu stdsync.Mutex
	hits := map[string][]suiteHit{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body SCIMUserResource
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Meta == nil {
			t.Error("bad suite body", err)
			w.WriteHeader(400)
			return
		}
		rev, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(body.Meta.Version, "W/"), `"`))
		if err != nil {
			t.Errorf("bad version %q", body.Meta.Version)
		}
		mu.Lock()
		known := len(hits[body.ID]) > 0
		hits[body.ID] = append(hits[body.ID], suiteHit{revision: rev, active: body.Active, event: r.Header.Get("X-KySignOn-Event-Type")})
		mu.Unlock()
		time.Sleep(delay)
		if !known && r.Header.Get("X-KySignOn-Event-Type") != "user.created" {
			if body.Active {
				w.WriteHeader(404)
			} else {
				w.WriteHeader(204)
			}
			return
		}
		w.WriteHeader(200)
	}))
	return srv, func() map[string][]suiteHit {
		mu.Lock()
		defer mu.Unlock()
		out := map[string][]suiteHit{}
		for k, v := range hits {
			out[k] = append([]suiteHit(nil), v...)
		}
		return out
	}
}

func TestSuiteReceiverRevisionsAndInactiveUnknown(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	srv, hits := newSuiteReceiver(t, 0)
	defer srv.Close()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "suite", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	got := hits()[u.ID]
	checkSuiteSequence(t, got, suiteHit{0, true, "user.created"}, suiteHit{0, false, "user.updated"})
	// A receiver that never held a disabled account confirms the disable all the same.
	stranger := &store.User{ID: uuid.NewString(), Username: "stranger", DisplayName: "S", Email: "s@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(stranger); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", stranger.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	ev, err := s.ClaimDueSyncEvents(10, time.Minute)
	if err != nil || len(ev) != 1 {
		t.Fatal(ev, err)
	}
	if ok, err := s.BeginSyncDelivery(ev[0], time.Minute); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// The create is fenced when scope is lost, so the disable queues behind it; the
	// fenced create is then abandoned without ever reaching the receiver.
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", stranger.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishSyncDelivery(ev[0], "failed", "rejected", 5, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	checkSuiteSequence(t, hits()[stranger.ID], suiteHit{0, false, "user.updated"})
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

func TestConcurrentDispatchAndRestartPreserveOrdering(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	srv, hits := newSuiteReceiver(t, 20*time.Millisecond)
	defer srv.Close()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "suite", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	dispatchers := func(eng *Engine) {
		var wg stdsync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = eng.DispatchPendingEvents(context.Background())
			}()
		}
		wg.Wait()
	}
	assigned := false
	for i := 0; i < 6; i++ {
		assigned = !assigned
		if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, assigned, nil); err != nil {
			t.Fatal(err)
		}
		dispatchers(e)
	}
	// A restart dispatches whatever the previous process left queued.
	restarted := NewEngine(s, e.encryptionKey)
	for i := 0; i < 5; i++ {
		dispatchers(restarted)
	}
	got := hits()[u.ID]
	if len(got) == 0 {
		t.Fatal("nothing delivered")
	}
	for i := 1; i < len(got); i++ {
		if got[i].revision <= got[i-1].revision {
			t.Fatalf("revision went backwards: %+v", got)
		}
	}
	if got[len(got)-1].active != assigned {
		t.Fatalf("final remote state %v, desired %v: %+v", got[len(got)-1].active, assigned, got)
	}
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

// A revoked role set reaches the target as an explicit empty list: a receiver that merges
// attributes must not keep the old roles.
func TestRevokedRolesReachTheTargetAsAnEmptyList(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	role, err := s.CreateAppRole(app.ID, "operator", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(app.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); len(got.Roles) != 1 || got.Roles[0].Value != "operator" {
		t.Fatalf("role did not reach the target: %+v", got.Roles)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(app.ID, role.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	got, _ := remote.userByExternal(u.ID)
	if got.Roles == nil || len(got.Roles) != 0 {
		t.Fatalf("revocation did not reach the target as an empty list: %+v", got.Roles)
	}
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

// The create carries the role list too: a user who already holds roles is created with
// them, and one who holds none is created with an explicit empty list.
func TestCreateCarriesTheExplicitRoleList(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := &store.User{ID: uuid.NewString(), Username: "other", DisplayName: "Other", Email: "other@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(other); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	role, err := s.CreateAppRole(app.ID, "operator", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The role is held before the account exists downstream.
	if err := s.DefaultOrg().SetAppRoleAssignment(app.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{u.ID, other.ID} {
		if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	drain(t, e)
	if got, ok := remote.userByExternal(u.ID); !ok || len(got.Roles) != 1 || got.Roles[0].Value != "operator" {
		t.Fatalf("created without the held role: %+v %v", got.Roles, ok)
	}
	remote.mu.Lock()
	raw := string(remote.userPosts[other.ID])
	remote.mu.Unlock()
	if !strings.Contains(raw, `"roles":[]`) {
		t.Fatalf("create for a user without roles did not state the empty list: %s", raw)
	}
	pending, err := s.GetPendingSyncEvents(10)
	if err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

// A 202 to the user replace is not an applied profile: the revocation stays pending
// rather than being recorded as delivered.
func TestUserReplaceRequiresCompletion(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	role, err := s.CreateAppRole(app.ID, "operator", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppRoleAssignment(app.ID, role.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	remote.mu.Lock()
	remote.putStatus = http.StatusAccepted
	remote.mu.Unlock()
	if err := s.DefaultOrg().SetAppRoleAssignment(app.ID, role.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); len(got.Roles) != 1 {
		t.Fatalf("unapplied write changed the fake: %+v", got.Roles)
	}
	if pending, _ := s.GetPendingSyncEvents(10); len(pending) != 1 || pending[0].EventType != "user.updated" {
		t.Fatalf("accepted replace recorded as delivered: %+v", pending)
	}
}

// A target restored from a backup taken before an unassignment or deletion holds the
// account active again; resync deactivates it without creating or erasing anything.
func TestResyncDeactivatesAccountsARestoredTargetReadmits(t *testing.T) {
	e, s, u, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gone := &store.User{ID: uuid.NewString(), Username: "gone", DisplayName: "Gone", Email: "gone@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(gone); err != nil {
		t.Fatal(err)
	}
	app := appRecordFor(t, s, sys.ID)
	for _, id := range []string{u.ID, gone.ID} {
		if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", id, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	drain(t, e)
	if err := s.DefaultOrg().SetAppAssignment(app.ID, "users", u.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().DeleteUserAtOnceForTest(gone.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	remote.mu.Lock()
	for id, ru := range remote.users {
		if ru.Active {
			t.Fatal("removal not delivered", ru)
		}
		ru.Active = true
		remote.users[id] = ru
	}
	remote.mu.Unlock()
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	for _, id := range []string{u.ID, gone.ID} {
		if got, ok := remote.userByExternal(id); !ok || got.Active {
			t.Fatal("resync left a restored account active or erased it", id, got, ok)
		}
	}
	if remote.posts["Users"] != 2 {
		t.Fatal("resync created an account", remote.posts)
	}
}

// A target that already holds the person (installer setup, sign-in) is told of a removal
// made before KyIdentity's own create reached it, and a resync replays it; nothing is created.
func TestGenericSCIMRemovalBeforeCreate(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	u := member(t, s)
	remote := newFakeSCIM()
	srv := httptest.NewTLSServer(remote)
	defer srv.Close()
	e.httpClient = srv.Client()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "target", SystemType: "scim", CallbackURL: srv.URL + "/scim/v2", BearerToken: "target-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.users["held"] = scim.User{ID: "held", ExternalID: u.ID, UserName: u.Username, Active: true}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	setStatus(t, s, u, "disabled")
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); got.Active {
		t.Fatal("removal before create left the account active")
	}
	remote.mu.Lock()
	ru := remote.users["held"]
	ru.Active = true
	remote.users["held"] = ru
	remote.mu.Unlock()
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	if got, _ := remote.userByExternal(u.ID); got.Active || remote.posts["Users"] != 0 {
		t.Fatal("replay", got, remote.posts)
	}
	if pending, err := s.GetPendingSyncEvents(10); err != nil || len(pending) != 0 {
		t.Fatal("undelivered work remains", pending, err)
	}
}

// A suite receiver refusing the create while it starts (503: unfenced retry) still hears
// the removal, in order, and a re-enable creates the account afresh.
func TestSuiteRemovalWhileCreateRetries(t *testing.T) {
	e, s, _, cleanup := setupTestSyncEngine(t)
	defer cleanup()
	u := member(t, s)
	var mu stdsync.Mutex
	var seen []suiteHit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body SCIMUserResource
		_ = json.NewDecoder(r.Body).Decode(&body)
		rev, _ := strconv.Atoi(strings.Trim(strings.TrimPrefix(body.Meta.Version, "W/"), `"`))
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, suiteHit{revision: rev, active: body.Active, event: r.Header.Get("X-KySignOn-Event-Type")})
		if len(seen) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	sys, _, err := e.CreateSystem(&CreateSystemRequest{Name: "suite", SystemType: "suite_webhook", CallbackURL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(appRecordFor(t, s, sys.ID).ID, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.DispatchPendingEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	setStatus(t, s, u, "disabled")
	drain(t, e)
	if _, err := e.ResyncAllAccounts(sys.ID, nil); err != nil {
		t.Fatal(err)
	}
	drain(t, e)
	setStatus(t, s, u, "active")
	busyOver(t, s)
	drain(t, e)
	mu.Lock()
	defer mu.Unlock()
	// Delivery versions stay distinct through the refused create, removal, replay and
	// fresh creation.
	checkSuiteSequence(t, seen, suiteHit{0, true, "user.created"}, suiteHit{0, false, "user.updated"}, suiteHit{0, false, "user.updated"}, suiteHit{0, true, "user.created"})
}

// checkSuiteSequence compares events and activity with want, whose versions are unset:
// each version must be higher than the one before, and the first a recent time in
// milliseconds rather than a desired-state revision.
func checkSuiteSequence(t *testing.T, got []suiteHit, want ...suiteHit) {
	t.Helper()
	last := int(time.Now().Add(-time.Hour).UnixMilli())
	for i, hit := range got {
		if i >= len(want) || hit.revision <= last || hit.active != want[i].active || hit.event != want[i].event {
			t.Fatalf("suite sequence %+v", got)
		}
		last = hit.revision
	}
	if len(got) != len(want) {
		t.Fatalf("suite sequence %+v", got)
	}
}

func setStatus(t *testing.T, s *store.Store, u *store.User, status string) {
	t.Helper()
	if _, err := s.DefaultOrg().EditUser(u.ID, nil, func(next *store.User) (bool, error) { next.Status = status; return true, nil }); err != nil {
		t.Fatal(err)
	}
}

func member(t *testing.T, s *store.Store) *store.User {
	t.Helper()
	u := &store.User{ID: uuid.NewString(), Username: "pat", DisplayName: "Pat", Email: "pat@example.com", PasswordHash: "x", Role: "user", Status: "active"}
	if err := s.DefaultOrg().CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return u
}
