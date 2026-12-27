package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// SuiteHandler serves the suite directory (docs/SUITE-DIRECTORY.md) to registered apps.
type SuiteHandler struct {
	store         *store.Store
	oauthEngine   *oauth.Engine
	audit         *audit.Logger
	middleware    *MiddlewareManager
	encryptionKey []byte
	issuerURL     string
	// multiTenant scopes groups by org_id and serves /api/suite/orgs (tenancy design).
	multiTenant bool
	background  *sync.WaitGroup // work after the answer; stopping waits for it (Server.WaitResets)
	notes       chan struct{}   // the notes of Storage that may run or wait at once
	purge       purgeQueue      // PurgeOrder's slots
	// purgeKeys signs erasure orders (PurgeOrder); nil without KYIDENTITY_PURGE_KEYS_FILE.
	purgeKeys *purgeorder.Signer
}

// suitePeers are the pairs KyIdentity introduces, each as {a, b} with a < b.
var suitePeers = map[[2]string]bool{
	{"kycalendar", "kypost"}:    true,
	{"kycalendar", "kymessage"}: true,
	{"kydrive", "kypost"}:       true,
	{"kymessage", "kypost"}:     true,
	{"kypost", "kypulse"}:       true,
}

// suiteUnavailable answers a suite route whose read or write failed: 503 with Retry-After,
// as a failed session check does, never 500. App pollers keep their last state, leave their
// cursor where it was and retry.
func suiteUnavailable(w http.ResponseWriter, err error) {
	log.Printf("suite request failed: %v", err)
	w.Header().Set("Retry-After", "5")
	suiteJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
}

func suiteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Authenticate admits an enabled confidential client by HTTP Basic, limited per client
// (suiteClient).
func (h *SuiteHandler) Authenticate(next func(http.ResponseWriter, *http.Request, *store.OAuthClient)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		client, status := h.suiteClient(r)
		switch status {
		case http.StatusOK:
			next(w, r, client)
		case http.StatusUnauthorized:
			w.Header().Set("WWW-Authenticate", `Basic realm="kyidentity"`)
			suiteJSON(w, status, map[string]string{"error": "invalid_client"})
		case http.StatusTooManyRequests:
			suiteJSON(w, status, map[string]string{"error": "rate_limit_exceeded"})
		default:
			suiteUnavailable(w, errors.New("client authentication failed"))
		}
	})
}

type suiteApp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Apps lists launchable suite apps, for one user when sub is given.
func (h *SuiteHandler) Apps(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	var keys, admin map[string]bool
	var regions map[string]string
	var err error
	if q := r.URL.Query(); q.Has("sub") {
		keys, err = h.store.LauncherAppAccess(q.Get("sub"))
		if err == nil {
			admin, err = h.store.LauncherAdminClients(q.Get("sub"))
		}
		var user *store.User
		if err == nil && h.multiTenant {
			user, err = h.store.PrincipalByID(q.Get("sub"))
		}
		if err == nil && user != nil {
			// The sub's own org, from the user row.
			regions, err = orgRegionOrigins(h.store, h.multiTenant, user.Org())
		}
		if !keys["client:"+caller.ID] {
			keys = nil
		}
	} else {
		keys, err = h.store.EnabledAppKeys()
	}
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	apps, err := launcherApps(h.store, config.HostedBuild, h.issuerURL, func(key string) bool { return keys[key] }, admin, regions)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	out := []suiteApp{}
	for _, app := range apps {
		if app.Source == "client" && validateExternalURL(app.URL) == nil {
			out = append(out, suiteApp{ID: app.ID, Name: app.Name, URL: app.URL})
		}
	}
	suiteJSON(w, http.StatusOK, map[string]any{"apps": out})
}

type suitePerson struct {
	Sub   string `json:"sub"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// People searches (q) or resolves (email) the people the calling app may offer the user
// sub: active everyday users who may open the caller. Empty unless sub is such a user too.
func (h *SuiteHandler) People(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	query := r.URL.Query()
	sub, text, emails, limit := query.Get("sub"), query.Get("q"), query["email"], 10
	ok := sub != "" && query.Has("q") != (emails != nil)
	if ok && emails == nil {
		n := utf8.RuneCountInString(text)
		ok = utf8.ValidString(text) && n >= 2 && n <= 64
		if query.Has("limit") {
			var err error
			limit, err = strconv.Atoi(query.Get("limit"))
			ok = ok && err == nil && limit >= 1 && limit <= 20
		}
	} else if ok {
		limit = len(emails)
		ok = limit <= 100 && !query.Has("limit")
		for _, e := range emails {
			ok = ok && e != "" && len(e) <= 254 && utf8.ValidString(e)
		}
	}
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	out := []suitePerson{}
	user, err := h.store.PrincipalByID(sub)
	allowed := false
	if err == nil && user != nil && user.Role == "user" {
		allowed, err = h.store.ClientAccessAllowed(sub, caller.ID)
	}
	var people []store.SuitePerson
	if err == nil && allowed {
		// Only the sub's own org: the org comes from the user row, never the caller.
		people, err = h.store.Org(user.Org()).SuitePeople(caller.ID, text, emails, limit)
	}
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	for _, p := range people {
		out = append(out, suitePerson{Sub: p.ID, Name: p.Name, Email: p.Email})
	}
	suiteJSON(w, http.StatusOK, map[string]any{"people": out})
}

// suitePeerSecret is the shared secret of the pair a < b.
func suitePeerSecret(key []byte, a, b string) string {
	return base64.StdEncoding.EncodeToString(crypto.DeriveKey(key, "kyidentity:suite-peer:v1:"+a+"|"+b))
}

// Peer gives the caller its paired app's origin and their shared secret.
func (h *SuiteHandler) Peer(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	// Exact IDs: registrations differing only in case are different clients.
	a, b := caller.ID, r.URL.Query().Get("client")
	if b < a {
		a, b = b, a
	}
	if !suitePeers[[2]string{a, b}] {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "no_peer"})
		return
	}
	peer, err := h.store.GetOAuthClientByID(r.URL.Query().Get("client"))
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	origin := ""
	if peer != nil && peer.Enabled {
		origin, _ = clientRedirectOrigin(*peer)
	}
	if origin == "" || validateExternalURL(origin) != nil {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "no_peer"})
		return
	}
	body := map[string]any{"client": peer.ID, "url": origin, "secret": suitePeerSecret(h.encryptionKey, a, b)}
	if h.multiTenant {
		regions, err := h.store.ClientRegionOrigins(peer.ID)
		if err != nil {
			suiteUnavailable(w, err)
			return
		}
		if regions, _ = splitRegions(*peer, regions); len(regions) > 0 {
			// A caller uses regions[home_region] for an org, never url (suitedir Peer.URLFor).
			body["regions"] = regions
		}
	}
	h.audit.Observe("suite.peer.issue", "", "", caller.ID, "client", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"client": caller.ID, "peer": peer.ID})
	suiteJSON(w, http.StatusOK, body)
}

// Groups lists the suite groups for the calling app (docs/SUITE-DIRECTORY.md): the
// install's in single-tenant mode, else the org_id one's, or with no org_id the changed
// groups of every org the app is told about (GroupChanges).
func (h *SuiteHandler) Groups(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	org := h.store.DefaultOrg()
	q := r.URL.Query()
	if !q.Has("org_id") && (q.Has("since") || q.Has("cursor")) {
		h.GroupChanges(w, r, caller)
		return
	}
	if h.multiTenant {
		id := q.Get("org_id")
		if id == "" {
			suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		o, ok, err := h.store.SuiteOrg(caller.ID, id)
		if err != nil {
			suiteUnavailable(w, err)
			return
		}
		if !ok {
			suiteJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_org"})
			return
		}
		org = h.store.Org(o)
	}
	groups, err := org.SuiteGroupsFor(caller.ID)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	suiteJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

// GroupChanges lists, after since=<revision> or cursor=<next>, a full snapshot of each of
// the caller's suite groups that changed, across every org /api/suite/orgs tells it
// about, in revision order. Multi-tenant only.
func (h *SuiteHandler) GroupChanges(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	after, afterID, limit, ok := suitePage(r.URL.Query())
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	groups, err := h.store.Platform().SuiteGroupChanges(caller.ID, after, afterID, limit)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	body, ok := h.restoreChecked(w, r, after > 0 || afterID != "")
	if !ok {
		return
	}
	if len(groups) == 0 && (after > 0 || afterID != "") && suiteUnchanged(w, r, "groups", body) {
		return
	}
	body["groups"] = groups
	if len(groups) == limit {
		last := groups[len(groups)-1]
		body["next"] = strconv.FormatInt(last.Revision, 10) + "." + last.ID
	}
	suiteJSON(w, http.StatusOK, body)
}

// suitePage reads since=<revision> or cursor=<revision>.<id> (never both) and limit
// (1 to suiteOrgsLimit, default 100).
func suitePage(q url.Values) (after int64, afterID string, limit int, ok bool) {
	limit, ok = 100, !(q.Has("since") && q.Has("cursor"))
	var err error
	if q.Has("since") {
		after, err = strconv.ParseInt(q.Get("since"), 10, 64)
		ok = ok && err == nil && after >= 0
	}
	if q.Has("cursor") {
		rev, id, found := strings.Cut(q.Get("cursor"), ".")
		after, err = strconv.ParseInt(rev, 10, 64)
		ok = ok && found && err == nil && after >= 0 && id != "" && len(id) <= 64
		afterID = id
	}
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
		ok = ok && err == nil && limit >= 1 && limit <= suiteOrgsLimit
	}
	return after, afterID, limit, ok
}

// restoreChecked answers 409 org_resync_required to a caller that must send the present
// restore generation and doesn't, and otherwise starts the body with it. Groups ask it of
// every incremental read. A restore renumbers the organisations (raiseFeedRevisionsTx), so
// there only a caller that sends one, and so replaces its list itself, has to send the right
// one. One that sends none is served, so it goes on hearing of every change; docs/RESTORE.md has
// what the operator does. It is read after the page, so a page read before a restore is never sent as current.
func (h *SuiteHandler) restoreChecked(w http.ResponseWriter, r *http.Request, required bool) (map[string]any, bool) {
	generation, err := h.store.Platform().OrgRestoreGeneration()
	if err != nil {
		suiteUnavailable(w, err)
		return nil, false
	}
	// A restored directory requires replacing caches, including entries missing from it.
	if generation != "" && required && r.URL.Query().Get("restore_generation") != generation {
		suiteJSON(w, 409, map[string]string{"error": "org_resync_required", "restore_generation": generation})
		return nil, false
	}
	body := map[string]any{}
	if generation != "" {
		body["restore_generation"] = generation
	}
	return body, true
}

// suiteUnchanged is called only after a live, authorized incremental page is empty
// and its restore generation has been checked. It never validates a nonempty page.
func suiteUnchanged(w http.ResponseWriter, r *http.Request, feed string, body map[string]any) bool {
	generation, _ := body["restore_generation"].(string)
	tag := `"empty-` + feed + `-v1:` + base64.RawURLEncoding.EncodeToString([]byte(generation)) + `"`
	w.Header().Set("ETag", "W/"+tag)
	for _, header := range r.Header.Values("If-None-Match") {
		for value := range strings.SplitSeq(header, ",") {
			if strings.TrimPrefix(strings.TrimSpace(value), "W/") == tag {
				w.WriteHeader(http.StatusNotModified)
				return true
			}
		}
	}
	return false
}

// suiteOrgsLimit bounds one /api/suite/orgs page.
const suiteOrgsLimit = 500

// Orgs lists the orgs the calling app serves, with that app's enablement and quotas, in
// revision order (docs/SUITE-DIRECTORY.md). Multi-tenant only.
func (h *SuiteHandler) Orgs(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	after, afterID, limit, ok := suitePage(r.URL.Query())
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	orgs, err := h.store.Platform().SuiteOrgs(caller.ID, after, afterID, limit)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	if len(orgs) == 0 && after > 0 {
		if err := h.store.Platform().NoticeReadAhead(time.Now().UTC(), caller, after); err != nil {
			log.Printf("[RESTORE] checking the position of %s failed: %v", caller.ID, err)
		}
	}
	body, ok := h.restoreChecked(w, r, (after > 0 || afterID != "") && r.URL.Query().Has("restore_generation"))
	if !ok {
		return
	}
	if len(orgs) == 0 && (after > 0 || afterID != "") && suiteUnchanged(w, r, "orgs", body) {
		return
	}
	body["orgs"] = orgs
	if len(orgs) == limit {
		last := orgs[len(orgs)-1]
		body["next"] = strconv.FormatInt(last.Revision, 10) + "." + last.ID
	}
	suiteJSON(w, http.StatusOK, body)
}

// Erased lists the erased subjects of the orgs the caller is told about, after
// since=<revision>. GET /api/suite/erased (tenancy design, amendment: Delete everything).
func (h *SuiteHandler) Erased(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	q := r.URL.Query()
	var since int64
	limit, ok := 100, true
	var err error
	if q.Has("since") {
		since, err = strconv.ParseInt(q.Get("since"), 10, 64)
		ok = err == nil && since >= 0
	}
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
		ok = ok && err == nil && limit >= 1 && limit <= suiteOrgsLimit
	}
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	subjects, err := h.store.Platform().SuiteErased(caller.ID, since, limit)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	body := map[string]any{"subjects": subjects}
	if len(subjects) == limit {
		body["next"] = strconv.FormatInt(subjects[len(subjects)-1].Revision, 10)
	}
	suiteJSON(w, http.StatusOK, body)
}

// StorageRead answers the pool of the sub's org and its usage across every app, for the
// account footer. GET /api/suite/storage?sub=, multi-tenant only. The org comes from the
// user row, never the request; any sub that may not open the caller, or whose org the
// caller is not told about, answers the same 404.
func (h *SuiteHandler) StorageRead(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	notFound := func() { suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"}) }
	sub := r.URL.Query().Get("sub")
	if !h.multiTenant || sub == "" {
		notFound()
		return
	}
	user, err := h.store.PrincipalByID(sub)
	var keys map[string]bool
	if err == nil && user != nil {
		keys, err = h.store.LauncherAppAccess(sub)
	}
	var pool, used int64
	ok := false
	if err == nil && keys["client:"+caller.ID] {
		pool, used, ok, err = h.store.SuiteOrgStorage(caller.ID, user.Org())
	}
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	if !ok {
		notFound()
		return
	}
	suiteJSON(w, http.StatusOK, map[string]int64{"pool_bytes": pool, "used_bytes": used})
}

// Usage report bounds (docs/SUITE-DIRECTORY.md, "Storage pool").
const (
	suiteStorageMaxBody    = 64 << 10
	suiteStorageMaxReports = 500
)

// noteUnknownOrgs keeps, on its own goroutine, what a report says about orgs this directory
// doesn't have: it takes the writer lock, and neither the app nor its answer's timing has
// anything to do with it. A note keeps the request's database place, so few run or wait at once.
// One too many is left out: the app's next report says the same.
func (h *SuiteHandler) noteUnknownOrgs(ctx context.Context, clientID string, reports []store.StorageReport, results []store.StorageResult, now time.Time) {
	if !slices.ContainsFunc(results, func(r store.StorageResult) bool { return r.Result == "unknown_org" }) {
		return
	}
	select {
	case h.notes <- struct{}{}:
	default:
		return
	}
	h.background.Add(1)
	goDB(ctx, func() {
		defer h.background.Done()
		defer func() { <-h.notes }()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := h.store.Platform().NoteUnknownOrgs(ctx, clientID, reports, results, now); err != nil {
			log.Printf("[SUITE] noting the unknown organisations in a storage report failed: %v", err)
		}
	})
}

// Storage takes the calling app's usage per org and answers each with its headroom grant
// against the org's pool. POST /api/suite/storage, multi-tenant only. The app is the
// authenticated client, never a body field. One bad entry refuses the whole request.
func (h *SuiteHandler) Storage(w http.ResponseWriter, r *http.Request, caller *store.OAuthClient) {
	if !h.multiTenant {
		suiteJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	// Pointers: a missing or null figure is refused, never read as 0.
	var body struct {
		Reports []struct {
			OrgID     string `json:"org_id"`
			UsedBytes *int64 `json:"used_bytes"`
			Seq       *int64 `json:"seq"`
			WantBytes *int64 `json:"want_bytes"`
		} `json:"reports"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, suiteStorageMaxBody))
	dec.DisallowUnknownFields()
	// Exactly one JSON value: anything after it, or past the limit, is refused.
	ok := dec.Decode(&body) == nil && errors.Is(dec.Decode(&json.RawMessage{}), io.EOF) &&
		len(body.Reports) >= 1 && len(body.Reports) <= suiteStorageMaxReports
	seen := map[string]bool{}
	reports := make([]store.StorageReport, 0, len(body.Reports))
	for _, rep := range body.Reports {
		id, err := uuid.Parse(rep.OrgID)
		ok = ok && err == nil && id.String() == rep.OrgID && !seen[rep.OrgID] &&
			rep.UsedBytes != nil && rep.Seq != nil && rep.WantBytes != nil
		if !ok {
			break
		}
		r := store.StorageReport{OrgID: rep.OrgID, UsedBytes: *rep.UsedBytes, Seq: *rep.Seq, WantBytes: *rep.WantBytes}
		ok = r.UsedBytes >= 0 && r.UsedBytes <= store.MaxReportBytes &&
			r.WantBytes >= 0 && r.WantBytes <= store.MaxReportBytes && r.Seq >= 1
		seen[rep.OrgID] = true
		reports = append(reports, r)
	}
	if !ok {
		suiteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	now := time.Now().UTC()
	results, err := h.store.Platform().ReportStorage(r.Context(), caller.ID, reports, now)
	if err != nil {
		suiteUnavailable(w, err)
		return
	}
	h.noteUnknownOrgs(r.Context(), caller.ID, reports, results, now)
	suiteJSON(w, http.StatusOK, map[string]any{"results": results})
}
