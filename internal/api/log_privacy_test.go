package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestLogPrivacyCanaryEndToEnd proves zero raw IP, User-Agent, email, username, group
// name, or device name appears in audit_events, alerts, sessions, device_codes, or
// captured stdout/stderr logs, while verifying ephemeral iphash tokens and live
// actorUsername resolution (including "<deleted>" fallback).
func TestLogPrivacyCanaryEndToEnd(t *testing.T) {
	const (
		canaryIP            = "203.0.113.42"
		canaryUA            = "CanaryUA/9.9-SecretBrowser"
		canaryAdmin         = "canary_admin_99"
		canaryAdminEmail    = "canary-admin-99@test.invalid"
		canaryUser          = "canary_user_99"
		canaryUserEmail     = "canary-pii-99@test.invalid"
		canaryGroup         = "CanarySecretGroup99"
		canaryGroupDesc     = "CanaryGroupDesc99"
		canaryDevice        = "CanaryPhoneDevice99"
		canaryUnknown       = "canary_unknown_99@test.invalid"
		canaryRedirectHost  = "unregistered.canary.invalid"
		canaryRedirectToken = "CanaryRedirectSecret99"
	)

	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()

	hasher := iphash.New()
	defer hasher.Close()
	db.SetIPHasher(hasher)

	var auditStdout, auditStderr, runtimeLog syncBuffer
	srv.audit.SetOutputs(&auditStdout, &auditStderr)
	prevLogOut := log.Writer()
	log.SetOutput(&runtimeLog)
	defer log.SetOutput(prevLogOut)

	// Lower login failure threshold so 3 unknown failures open an alert.
	if err := db.SetAlertSettings(store.AlertSettings{LoginFailureThreshold: 3, LoginFailureWindowSeconds: 600}, nil); err != nil {
		t.Fatal(err)
	}

	admin := &store.User{
		ID: uuid.NewString(), Username: canaryAdmin, DisplayName: "Canary Admin",
		Email: canaryAdminEmail, PasswordHash: "hash", Role: "admin", Status: "active",
	}
	if err := db.DefaultOrg().CreateUser(admin); err != nil {
		t.Fatal(err)
	}

	// 1. Session creation with raw IP and UA must persist "" in sessions.
	now := time.Now().UTC()
	adminSess := &store.Session{
		ID: uuid.NewString(), UserID: admin.ID, SessionTokenHash: "canary-admin-tok-hash",
		IPAddress: canaryIP, UserAgent: canaryUA, ExpiresAt: now.Add(time.Hour),
		AuthenticationEvidence: store.AuthenticationEvidence{PrimaryAuthenticatedAt: &now, FactorAuthenticatedAt: &now, FactorMethod: "totp"},
	}
	if err := db.CreateSession(adminSess); err != nil {
		t.Fatal(err)
	}
	adminCookie := newSession(t, db, admin, now.Add(time.Hour))

	// Also verify device_codes strips raw IP and UA.
	if err := db.CreateWorkstationApp(&store.OAuthClient{
		ID: "canary-ws", ClientName: "Canary WS", ClientType: "public",
		RedirectURIsJSON: `["https://ws.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWorkstationApp("canary-ws", store.WorkstationSettings{DeviceGrant: true, DeviceCodeTTL: 600}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateDeviceCode(&store.DeviceCode{
		ID: uuid.NewString(), ClientID: "canary-ws", DeviceCodeHash: "canary-dc-hash", UserCodeHash: "canary-uc-hash",
		Scope: "openid", IPAddress: canaryIP, UserAgent: canaryUA, Interval: 5, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path, body, cookie string, withStepUp bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = canaryIP + ":54321"
		req.Header.Set("User-Agent", canaryUA)
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			csrf := srv.middleware.IssueCSRFToken(cookie)
			req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
			req.AddCookie(&http.Cookie{Name: "kyidentity_csrf", Value: csrf})
			req.Header.Set("X-CSRF-Token", csrf)
			if withStepUp {
				req.Header.Set(StepUpHeader, mintStepUp(t, srv, cookie, method+" "+path))
			}
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}

	// 2. Create canary user via admin API.
	createResp := doReq("POST", "/api/admin/users",
		`{"username":"`+canaryUser+`","displayName":"Canary User","email":"`+canaryUserEmail+`","role":"user"}`,
		adminCookie, true)
	if createResp.Code != http.StatusOK {
		t.Fatalf("create user: %d %s", createResp.Code, createResp.Body.String())
	}
	var created struct {
		User store.User `json:"user"`
	}
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	targetID := created.User.ID

	// Promote user to admin (raises privilege_change alert) and trigger step-up denial.
	doReq("PUT", "/api/admin/users/"+targetID, `{"role":"admin"}`, adminCookie, false) // step-up denied!
	updateResp := doReq("PUT", "/api/admin/users/"+targetID, `{"role":"admin"}`, adminCookie, true)
	if updateResp.Code != http.StatusOK {
		t.Fatalf("update user: %d %s", updateResp.Code, updateResp.Body.String())
	}

	// 3. Create group, add member, delete group.
	grpResp := doReq("POST", "/api/admin/groups",
		`{"name":"`+canaryGroup+`","description":"`+canaryGroupDesc+`"}`, adminCookie, true)
	if grpResp.Code != http.StatusOK {
		t.Fatalf("create group: %d %s", grpResp.Code, grpResp.Body.String())
	}
	var grp struct {
		Group store.Group `json:"group"`
	}
	if err := json.Unmarshal(grpResp.Body.Bytes(), &grp); err != nil {
		t.Fatal(err)
	}
	if r := doReq("PUT", "/api/admin/groups/"+grp.Group.ID+"/members/"+targetID, `{}`, adminCookie, true); r.Code != http.StatusOK {
		t.Fatalf("add group member: %d %s", r.Code, r.Body.String())
	}
	if r := doReq("DELETE", "/api/admin/groups/"+grp.Group.ID, "", adminCookie, true); r.Code != http.StatusOK {
		t.Fatalf("delete group: %d %s", r.Code, r.Body.String())
	}

	// 4. Register native device with canaryDevice name.
	pairResp := doReq("POST", "/api/user/devices/pairing-token", `{"signOn":false}`, adminCookie, true)
	if pairResp.Code != http.StatusOK {
		t.Fatalf("pairing token: %d %s", pairResp.Code, pairResp.Body.String())
	}
	var paired struct {
		PairingToken string `json:"pairingToken"`
	}
	if err := json.Unmarshal(pairResp.Body.Bytes(), &paired); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	regBody, _ := json.Marshal(map[string]any{
		"pairingToken":     paired.PairingToken,
		"deviceName":       canaryDevice,
		"deviceIdentifier": "canary-dev-id-99",
		"platform":         "android",
		"pushToken":        "canary-fcm-token-99",
		"pushTransport":    "fcm",
		"publicKey":        base64.StdEncoding.EncodeToString(pubDER),
	})
	if r := doReq("POST", "/api/notifications/native/register", string(regBody), "", false); r.Code != http.StatusOK {
		t.Fatalf("register device: %d %s", r.Code, r.Body.String())
	}

	// 5. Repeated failed logins for unknown user from canaryIP -> hashed IP in audit + alert.
	for range 3 {
		srv.audit.Observe("auth.login", "", canaryUnknown, "", "user", canaryIP, canaryUA, "failure", map[string]any{"reason": "user_not_found"})
	}
	// Record an audit event acted by targetID, then delete targetID so we can check "<deleted>" resolution.
	if err := srv.audit.Record("user.session_revoked", targetID, canaryUser, targetID, "user", canaryIP, canaryUA, "success", nil); err != nil {
		t.Fatal(err)
	}
	if r := doReq("DELETE", "/api/admin/users/"+targetID, "", adminCookie, true); r.Code != http.StatusOK {
		t.Fatalf("delete user: %d %s", r.Code, r.Body.String())
	}

	// Rejected OAuth redirect_uri carrying a secret token must never persist the caller URI.
	canaryRedirectURI := "https://" + canaryRedirectHost + "/cb?token=" + canaryRedirectToken
	if r := doReq("GET", "/oauth/authorize?client_id=canary-ws&response_type=code&redirect_uri="+url.QueryEscape(canaryRedirectURI), "", adminCookie, false); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "invalid_redirect_uri") {
		t.Fatalf("rejected redirect_uri: got %d %s", r.Code, r.Body.String())
	}

	if err := db.EvaluateAlerts(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// 6. Inspect raw DB tables for ANY canary leakage.
	canaries := []string{
		canaryIP, canaryUA, canaryAdmin, canaryAdminEmail, canaryUser,
		canaryUserEmail, canaryGroup, canaryGroupDesc, canaryDevice, canaryUnknown,
		canaryRedirectHost, canaryRedirectToken,
	}
	raw, err := store.OpenRawForTest(srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	// Check audit_events raw columns.
	rows, err := raw.Query(`SELECT id, COALESCE(actor_id,''), COALESCE(actor_username,''), action, COALESCE(target_id,''), COALESCE(target_type,''), ip_address, user_agent, outcome, COALESCE(details_json,'') FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	wantIPHash := hasher.Hash(canaryIP)
	var sawHashedFailure, sawRedirectDenial bool
	for rows.Next() {
		var id, actorID, actorUsername, action, targetID, targetType, ipAddr, ua, outcome, details string
		if err := rows.Scan(&id, &actorID, &actorUsername, &action, &targetID, &targetType, &ipAddr, &ua, &outcome, &details); err != nil {
			t.Fatal(err)
		}
		if actorUsername != "" {
			t.Errorf("audit_events %s (%s) persisted actor_username=%q", id, action, actorUsername)
		}
		if ua != "" {
			t.Errorf("audit_events %s (%s) persisted user_agent=%q", id, action, ua)
		}
		if outcome == "success" && ipAddr != "" {
			t.Errorf("audit_events %s (%s) success row persisted ip_address=%q", id, action, ipAddr)
		}
		if outcome != "success" && ipAddr != "" {
			if !store.IsIPHashToken(ipAddr) {
				t.Errorf("audit_events %s (%s) non-success row has non-hash ip_address=%q", id, action, ipAddr)
			}
			if ipAddr == wantIPHash {
				sawHashedFailure = true
			}
		}
		if action == "oauth.authorize" && outcome == "denied" && strings.Contains(details, `"reason":"redirect_uri_not_registered"`) && strings.Contains(details, `"clientId":"canary-ws"`) {
			sawRedirectDenial = true
		}
		joined := actorID + " " + actorUsername + " " + targetID + " " + ipAddr + " " + ua + " " + details
		for _, c := range canaries {
			if strings.Contains(joined, c) {
				t.Errorf("audit_events %s (%s) leaked canary %q: %s", id, action, c, joined)
			}
		}
	}
	rows.Close()
	if !sawHashedFailure {
		t.Fatalf("expected failure/denied audit row with ip_address=%q", wantIPHash)
	}
	if !sawRedirectDenial {
		t.Fatalf("expected oauth.authorize denied audit row for redirect_uri_not_registered")
	}

	// Check alerts raw columns.
	alertRows, err := raw.Query(`SELECT id, rule, key, title, summary, COALESCE(acknowledged_by,'') FROM alerts`)
	if err != nil {
		t.Fatal(err)
	}
	var sawHashedAlert bool
	for alertRows.Next() {
		var id, rule, key, title, summary, ackBy string
		if err := alertRows.Scan(&id, &rule, &key, &title, &summary, &ackBy); err != nil {
			t.Fatal(err)
		}
		if rule == "login_failures" && key == wantIPHash {
			sawHashedAlert = true
		}
		joined := key + " " + title + " " + summary + " " + ackBy
		for _, c := range canaries {
			if strings.Contains(joined, c) {
				t.Errorf("alerts %s (%s) leaked canary %q: %s", id, rule, c, joined)
			}
		}
	}
	alertRows.Close()
	if !sawHashedAlert {
		t.Fatalf("expected login_failures alert keyed by iphash %q", wantIPHash)
	}

	// Check sessions and device_codes raw columns.
	for _, tbl := range []string{"sessions", "device_codes"} {
		var bad int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM ` + tbl + ` WHERE ip_address<>'' OR user_agent<>''`).Scan(&bad); err != nil {
			t.Fatal(err)
		}
		if bad != 0 {
			t.Errorf("%s has %d rows with non-empty ip_address or user_agent", tbl, bad)
		}
	}

	// Check captured console audit stdout, stderr, and runtime log output.
	allLogs := auditStdout.String() + "\n" + auditStderr.String() + "\n" + runtimeLog.String()
	for _, c := range canaries {
		if strings.Contains(allLogs, c) {
			t.Errorf("captured stdout/stderr logs leaked canary %q:\n%s", c, allLogs)
		}
	}
	if !strings.Contains(auditStderr.String(), `"ipHash":"`+wantIPHash+`"`) {
		t.Errorf("expected stderr failure/denied audit mirror to include ipHash %q, got:\n%s", wantIPHash, auditStderr.String())
	}

	// 7. Verify GET /api/admin/audit-events resolves live actorUsername and "<deleted>".
	listResp := doReq("GET", "/api/admin/audit-events?limit=100", "", adminCookie, false)
	if listResp.Code != http.StatusOK {
		t.Fatalf("list audit events: %d %s", listResp.Code, listResp.Body.String())
	}
	var listed struct {
		AuditEvents []store.AuditEvent `json:"auditEvents"`
	}
	if err := json.Unmarshal(listResp.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	var sawLiveAdmin, sawDeletedActor bool
	for _, ev := range listed.AuditEvents {
		if ev.ActorID == admin.ID && ev.ActorUsername == canaryAdmin {
			sawLiveAdmin = true
		}
		if ev.ActorID == targetID && ev.ActorUsername == "<deleted>" {
			sawDeletedActor = true
		}
	}
	if !sawLiveAdmin {
		t.Errorf("GET /api/admin/audit-events did not resolve live actorUsername %q for %s", canaryAdmin, admin.ID)
	}
	if !sawDeletedActor {
		t.Errorf("GET /api/admin/audit-events did not resolve <deleted> for deleted actor %s", targetID)
	}

	// 8. Verify iphash.Hasher.Close() stops producing tokens.
	hasher.Close()
	if got := hasher.Hash(canaryIP); got != "" {
		t.Fatalf("closed iphash.Hasher still returned %q", got)
	}
}

// TestLogPrivacyASTGuard statically checks every non-test Go file in cmd/ and internal/
// for forbidden PII/IP log fields and raw IP/UA/username log arguments.
func TestLogPrivacyASTGuard(t *testing.T) {
	t.Parallel()
	forbiddenFields := map[string]bool{
		"ip": true, "remote_ip": true, "client_ip": true, "ipAddress": true, "ip_address": true,
		"user_agent": true, "userAgent": true, "email": true, "username": true,
		"actorUsername": true, "actor_username": true, "sender": true, "recipient": true,
		"subject": true, "body": true, "snippet": true, "password": true, "secret": true,
		"token": true, "device_secret": true, "csrf_token": true,
	}
	forbiddenAuditEntryFields := map[string]bool{
		"ActorUsername": true, "IPAddress": true, "UserAgent": true, "Details": true,
	}

	repoRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal"} {
		root := filepath.Join(repoRoot, dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, path)
			ast.Inspect(file, func(n ast.Node) bool {
				// 1. Guard audit.LogEntry against reintroducing PII fields.
				if rel == filepath.Join("internal", "audit", "audit.go") {
					if ts, ok := n.(*ast.TypeSpec); ok && ts.Name.Name == "LogEntry" {
						if st, ok := ts.Type.(*ast.StructType); ok {
							for _, f := range st.Fields.List {
								for _, name := range f.Names {
									if forbiddenAuditEntryFields[name.Name] {
										t.Errorf("%s: audit.LogEntry must not contain forbidden field %s", fset.Position(f.Pos()), name.Name)
									}
								}
							}
						}
					}
				}

				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				// 2. Check slog.* / logger.* structured key-value calls.
				if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "slog" || id.Name == "logger") {
					switch sel.Sel.Name {
					case "Debug", "Info", "Warn", "Error", "DebugContext", "InfoContext", "WarnContext", "ErrorContext":
						start := 1
						if strings.HasSuffix(sel.Sel.Name, "Context") {
							start = 2
						}
						for i := start; i < len(call.Args); i += 2 {
							if lit, ok := call.Args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								if key, err := strconv.Unquote(lit.Value); err == nil && forbiddenFields[key] {
									t.Errorf("%s: forbidden structured log field %q", fset.Position(lit.Pos()), key)
								}
							}
						}
					}
				}
				// 3. Check standard log.Print* / log.Fatal* calls for raw IP/UA/PII expressions.
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "log" {
					switch sel.Sel.Name {
					case "Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln":
						for _, arg := range call.Args {
							ast.Inspect(arg, func(inner ast.Node) bool {
								if s, ok := inner.(*ast.SelectorExpr); ok {
									switch s.Sel.Name {
									case "ClientIP", "UserAgent", "Email", "Username", "DisplayName":
										t.Errorf("%s: log.%s must not log %s", fset.Position(s.Pos()), sel.Sel.Name, s.Sel.Name)
									}
								}
								return true
							})
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
