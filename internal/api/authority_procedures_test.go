package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

// promoteAsAnOlderRelease changes the account's rights the way a release before the
// authority version does: a plain write that ends nothing.
func promoteAsAnOlderRelease(t *testing.T, srv *Server, userID string) {
	t.Helper()
	writeAsAnOlderRelease(t, srv, `UPDATE users SET role='admin' WHERE id=?`, userID)
}

func writeAsAnOlderRelease(t *testing.T, srv *Server, query string, args ...any) {
	t.Helper()
	raw := rawWriter(t, srv)
	defer raw.Close()
	if _, err := raw.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// rawWriter opens the database as another process would, waiting for the server's own
// writes (background mail and housekeeping) on SQLite instead of failing busy.
func rawWriter(t *testing.T, srv *Server) *sql.DB {
	t.Helper()
	raw, err := store.OpenRawForTest(srv.cfg.DBPath + "?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// stampless makes every sign-in handle the server stores look like one an older replica
// made: without the version of its first proof. The returned func stops it.
func stampless(t *testing.T, srv *Server) (stop func()) {
	t.Helper()
	raw := rawWriter(t, srv)
	defer raw.Close()
	handles := [][2]string{{"opaque_logins", "authority"}, {"mfa_tokens", "proven_authority"}, {"webauthn_challenges", "authority"}}
	exec := func(q string) {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	for _, h := range handles {
		table, column := h[0], h[1]
		if store.OnPostgresTest() {
			exec(`CREATE FUNCTION stampless_` + table + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.` + column + ` := ''; RETURN NEW; END $$`)
			exec(`CREATE TRIGGER stampless_` + table + ` BEFORE INSERT ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION stampless_` + table + `()`)
			continue
		}
		exec(`CREATE TRIGGER stampless_` + table + ` AFTER INSERT ON ` + table + ` BEGIN UPDATE ` + table + ` SET ` + column + `='' WHERE rowid=NEW.rowid; END`)
	}
	return func() {
		t.Helper()
		for _, h := range handles {
			q := `DROP TRIGGER stampless_` + h[0]
			if store.OnPostgresTest() {
				q += ` ON ` + h[0]
			}
			writeAsAnOlderRelease(t, srv, q)
		}
	}
}

// refusedAcrossTheChange: the finish answers sign_in_again (409) and starts no session.
func refusedAcrossTheChange(t *testing.T, rr *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"error":"sign_in_again"`) || sessionCookie(rr) != nil {
		t.Fatalf("%s across a change of rights: %d %s", what, rr.Code, rr.Body.String())
	}
}

// Every sign-in that takes more than one request records the authority version with its
// first proof and compares it at the finish, so a change of rights between the two (here
// written the way an older release writes it) means signing in again.
// Procedures that run inside a session are refused by the session check itself.
func TestEveryProcedureComparesTheVersionOfItsFirstProof(t *testing.T) {
	t.Parallel()
	everyProcedureAcrossAChange(t, func(*testing.T, *Server) func() { return func() {} })
}

// A sign-in whose first step an older replica took carries no version. It counts as version
// 0, as its session would, so the same change refuses it in every procedure.
func TestEveryProcedureStartedOnAnOlderReplicaIsRefusedAfterAChange(t *testing.T) {
	t.Parallel()
	everyProcedureAcrossAChange(t, stampless)
}

// Before any change, version 0 is the account's version: a sign-in an older replica started
// finishes here as usual, so a rolling update interrupts nobody.
func TestASignInStartedOnAnOlderReplicaFinishes(t *testing.T) {
	t.Parallel()
	t.Run("password, then a code", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		stampless(t, f.srv)
		if rr := login(t, f.srv, f.user.Username, f.pass); rr.Code != http.StatusOK || sessionCookie(rr) == nil {
			t.Fatalf("password: %d %s", rr.Code, rr.Body.String())
		}
		secret := enrolTOTP(t, f)
		token := passwordLogin(t, f.srv, f.user.Username, f.pass)
		if rr := anonPost(t, f.srv, "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": token, "code": testTOTPCode(t, secret)}); rr.Code != http.StatusOK || sessionCookie(rr) == nil {
			t.Fatalf("totp/verify: %d %s", rr.Code, rr.Body.String())
		}
	})
	t.Run("legacy password and mailed code", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		verifyEmail(t, f.srv, f.user)
		next := mailedCodes(t, f.srv)
		openLegacyWindow(t, f.srv)
		stampless(t, f.srv)
		upgrade, w := codeStep(t, f.srv, "198.51.100.4", f.user.Username, f.pass)
		if upgrade == "" {
			t.Fatalf("no code step: %d %s", w.Code, w.Body)
		}
		code := regexp.MustCompile(`\b\d{8}\b`).FindString(next().body)
		if rr := anonPostFrom(t, f.srv, "198.51.100.4", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code}); rr.Code != http.StatusOK || sessionCookie(rr) == nil {
			t.Fatalf("legacy/verify: %d %s", rr.Code, rr.Body.String())
		}
	})
}

// everyProcedureAcrossAChange runs each procedure with a change of rights between its first
// proof and its finish. handles prepares the server before the first proof and returns what
// restores it for a later sign-in.
func everyProcedureAcrossAChange(t *testing.T, handles func(*testing.T, *Server) func()) {

	t.Run("password", func(t *testing.T) {
		t.Parallel()
		srv, db, _, _, _, cleanup := setupTestServer(t)
		defer cleanup()
		u := newUser(t, db, "user")
		restore := handles(t, srv)
		rr := opaqueSignIn(t, srv, u.Username, "correct-horse-battery", "", func(path string, body any) *httptest.ResponseRecorder {
			if path == "/api/auth/opaque/login/finish" {
				promoteAsAnOlderRelease(t, srv, u.ID)
			}
			return anonPost(t, srv, path, body)
		})
		refusedAcrossTheChange(t, rr, "login/finish")
		restore()
		if rr := login(t, srv, u.Username, "correct-horse-battery"); rr.Code != http.StatusOK || sessionCookie(rr) == nil {
			t.Fatalf("the next sign-in: %d %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("totp after the password", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		secret := enrolTOTP(t, f)
		handles(t, f.srv)
		token := passwordLogin(t, f.srv, f.user.Username, f.pass)
		promoteAsAnOlderRelease(t, f.srv, f.user.ID)
		refusedAcrossTheChange(t, anonPost(t, f.srv, "/api/auth/mfa/totp/verify", map[string]string{"mfaToken": token, "code": testTOTPCode(t, secret)}), "totp/verify")
	})

	t.Run("recovery code after the password", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		enrolTOTP(t, f)
		codes, err := f.srv.mfaEngine.GenerateRecoveryCodes(f.user.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		handles(t, f.srv)
		token := passwordLogin(t, f.srv, f.user.Username, f.pass)
		promoteAsAnOlderRelease(t, f.srv, f.user.ID)
		refusedAcrossTheChange(t, anonPost(t, f.srv, "/api/auth/mfa/recovery/verify", map[string]string{"mfaToken": token, "code": codes[0]}), "recovery/verify")
	})

	t.Run("passkey after the password", func(t *testing.T) {
		t.Parallel()
		srv, db, _, _, _, cleanup := setupTestServer(t)
		defer cleanup()
		u := newUser(t, db, "user")
		key := newTestAuthenticator(t, "cHJvY2VkdXJlLXBhc3NrZXk")
		enrolPasskey(t, db, u.ID, key)
		handles(t, srv)
		token := passwordLogin(t, srv, u.Username, "correct-horse-battery")
		fields := assertionFields(t, srv, token, key, true)
		promoteAsAnOlderRelease(t, srv, u.ID)
		refusedAcrossTheChange(t, anonPost(t, srv, "/api/auth/mfa/webauthn/verify", fields), "webauthn/verify")
	})

	t.Run("push after the password", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newPushFixture(t)
		defer cleanup()
		handles(t, f.server)
		token, challengeID := f.login(t)
		ch, err := f.store.GetMFAChallenge(challengeID)
		if err != nil || ch == nil {
			t.Fatal(err)
		}
		if rr := f.respondTo(t, ch, f.deviceID, f.sign(t, ch, true, ch.MatchDigits)); rr.Code != http.StatusOK {
			t.Fatalf("approve: %d %s", rr.Code, rr.Body.String())
		}
		promoteAsAnOlderRelease(t, f.server, f.user.ID)
		refusedAcrossTheChange(t, f.post(t, "/api/auth/mfa/push/finish", map[string]string{"mfaToken": token, "challengeId": challengeID}), "push/finish")
	})

	t.Run("legacy password", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		openLegacyWindow(t, f.srv)
		handles(t, f.srv)
		// Between login/start and legacy/finish.
		handle, opened, salt := legacyStart(t, f.srv, "198.51.100.2", f.user.Username, f.pass)
		if opened || salt == nil {
			t.Fatal("not a legacy sign-in")
		}
		rawSalt, err := opaqueB64.DecodeString(salt.Salt)
		if err != nil {
			t.Fatal(err)
		}
		h := argon2.IDKey([]byte(f.pass), rawSalt, salt.Time, salt.MemoryKiB, uint8(salt.Threads), 32)
		promoteAsAnOlderRelease(t, f.srv, f.user.ID)
		var rr *httptest.ResponseRecorder
		_, _ = testOpaque.Register([]byte(f.pass), func(req []byte) ([]byte, error) {
			rr = anonPostFrom(t, f.srv, "198.51.100.2", "/api/auth/opaque/legacy/finish", map[string]string{"handle": handle, "h": opaqueB64.EncodeToString(h), "registrationRequest": opaqueB64.EncodeToString(req)})
			return nil, errStopExchange
		})
		refusedAcrossTheChange(t, rr, "legacy/finish")
		assertNotUpgraded(t, f.srv, f.user.ID, "after the refused finish")
	})

	t.Run("legacy upgrade and mailed code", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		verifyEmail(t, f.srv, f.user)
		next := mailedCodes(t, f.srv)
		openLegacyWindow(t, f.srv)
		restore := handles(t, f.srv)
		// Between legacy/finish and legacy/upgrade.
		raw := rawWriter(t, f.srv)
		defer raw.Close()
		rr := legacySignInThen(t, f.srv, "198.51.100.3", f.user.Username, f.pass, func() {
			promoteAsAnOlderRelease(t, f.srv, f.user.ID)
		})
		refusedAcrossTheChange(t, rr, "legacy/upgrade")
		assertNotUpgraded(t, f.srv, f.user.ID, "after the refused upgrade")
		// Between legacy/upgrade (the mailed code) and legacy/verify. The account's version
		// has moved, so only a stamped sign-in reaches the mailed code.
		restore()
		upgrade, w := codeStep(t, f.srv, "198.51.100.3", f.user.Username, f.pass)
		if upgrade == "" {
			t.Fatalf("no code step: %d %s", w.Code, w.Body)
		}
		code := regexp.MustCompile(`\b\d{8}\b`).FindString(next().body)
		if _, err := raw.Exec(`UPDATE users SET role='user' WHERE id=?`, f.user.ID); err != nil {
			t.Fatal(err)
		}
		refusedAcrossTheChange(t, anonPostFrom(t, f.srv, "198.51.100.3", "/api/auth/opaque/legacy/verify", map[string]string{"upgrade": upgrade, "code": code}), "legacy/verify")
		assertNotUpgraded(t, f.srv, f.user.ID, "after the refused code")
	})

	t.Run("hosted passkey", func(t *testing.T) {
		t.Parallel()
		ps := newPlatformSuite(t)
		ps.noMail = true
		const address = "procedure@mail.example.test"
		grant, err := crypto.GenerateRandomHex(32)
		if err != nil {
			t.Fatal(err)
		}
		body := orgBody("procedure", address, 1, fmt.Sprintf(`,"holder_mailbox_address":%q,"passkey_grant_hash":%q`, address, crypto.HashSHA256(grant)))
		status, org, output := ps.call(ps.billing, "POST", "/platform/v1/orgs/passkey", "procedure", body)
		orgID, _ := org["id"].(string)
		if status != http.StatusCreated || orgID == "" {
			t.Fatalf("passkey create: %d %s", status, output)
		}
		const route = "/api/auth/hosted-passkey/"
		a := newTestAuthenticator(t, "cHJvY2VkdXJlLWhvc3RlZA")
		rec := anonPost(t, ps.srv, route+"enroll/begin", map[string]string{"grant": grant})
		var started beginRegistrationResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &started) != nil {
			t.Fatalf("registration begin: %d %s", rec.Code, rec.Body)
		}
		if rec := anonPost(t, ps.srv, route+"enroll/finish", map[string]string{
			"grant": grant, "credentialId": a.credID, "attestationObject": a.attestationObject(t, started.RPID, 0x41|0x04),
			"clientDataJSON": b64(a.clientData(t, "webauthn.create", started.Challenge, ps.srv.cfg.Origin)),
		}); rec.Code != http.StatusOK {
			t.Fatalf("registration finish: %d %s", rec.Code, rec.Body)
		}
		assertion := func() map[string]string {
			rec := anonPost(t, ps.srv, route+"login/begin", map[string]string{"address": address})
			var login beginLoginResponse
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &login) != nil {
				t.Fatalf("login begin: %d %s", rec.Code, rec.Body)
			}
			a.signCount++
			data := a.authData(login.RPID, 0x01|0x04)
			client := a.clientData(t, "webauthn.get", login.Challenge, ps.srv.cfg.Origin)
			return map[string]string{"address": address, "userHandle": started.UserHandle, "credentialId": a.credID,
				"authenticatorData": b64(data), "clientDataJSON": b64(client), "signature": a.sign(t, data, client)}
		}
		// Creating the org raised its holder; an older replica's challenge counts as version 0.
		writeAsAnOlderRelease(t, ps.srv, `DELETE FROM user_authority`)
		restore := handles(t, ps.srv)
		begun := assertion()
		restore()
		holder, err := ps.db.GetUserByEmail(address)
		if err != nil || holder == nil {
			t.Fatal(err)
		}
		// A customer org has no administrators: the change is the account holder moving to
		// another member and back.
		other := &store.User{ID: uuid.NewString(), Username: "procedure-other", Email: "procedure-other@example.test", Role: "user", Status: "active"}
		if err := ps.db.Org(holder.Org()).CreateUser(other); err != nil {
			t.Fatal(err)
		}
		writeAsAnOlderRelease(t, ps.srv, `UPDATE orgs SET account_holder_user_id=? WHERE id=?`, other.ID, orgID)
		writeAsAnOlderRelease(t, ps.srv, `UPDATE orgs SET account_holder_user_id=? WHERE id=?`, holder.ID, orgID)
		refusedAcrossTheChange(t, anonPost(t, ps.srv, route+"login/finish", begun), "hosted-passkey/login/finish")
		if rec := anonPost(t, ps.srv, route+"login/finish", assertion()); rec.Code != http.StatusOK || sessionCookie(rec) == nil {
			t.Fatalf("the next sign-in: %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("step-up", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		// Between step-up/start and step-up: the session itself is refused.
		rr, _ := legacyPassword(t, f.srv, "/api/auth/step-up", map[string]string{"password": f.pass, "operation": "PUT /api/admin/users/{id}"}, func(path string, body any) *httptest.ResponseRecorder {
			if path == "/api/auth/step-up" {
				promoteAsAnOlderRelease(t, f.srv, f.user.ID)
			}
			return f.post(t, path, body, "")
		})
		if rr.Code != http.StatusUnauthorized || strings.Contains(rr.Body.String(), "stepUpToken") {
			t.Fatalf("step-up across a change of rights: %d %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("enrollment", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newStepUpFixture(t)
		defer cleanup()
		challenge, _ := covBeginRegistration(t, f)
		grant := mintStepUp(t, f.srv, f.cookie.Value, covPasskeyOp)
		promoteAsAnOlderRelease(t, f.srv, f.user.ID)
		a := newTestAuthenticator(t, "cHJvY2VkdXJlLWVucm9s")
		if rr := f.post(t, "/api/user/passkeys/register/finish", covRegistrationBody(t, a, challenge, "k"), grant); rr.Code != http.StatusUnauthorized {
			t.Fatalf("passkey enrolment across a change of rights: %d %s", rr.Code, rr.Body.String())
		}
		if list, err := f.store.ListUserWebAuthnCredentials(f.user.ID); err != nil || len(list) != 0 {
			t.Fatalf("%d passkeys enrolled (%v)", len(list), err)
		}
	})

	t.Run("device code and refresh", func(t *testing.T) {
		t.Parallel()
		f, done := newWSFixture(t)
		defer done()
		// Between the browser's approval and the device's redemption.
		u, cookie := f.assignedUser()
		device, userCode := f.start()
		if rr := f.decide(cookie, userCode, true); rr.Code != http.StatusOK {
			t.Fatalf("approve: %d %s", rr.Code, rr.Body.String())
		}
		promoteAsAnOlderRelease(t, f.srv, u.ID)
		if status, body := f.poll(f.clientID, device); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("an approval given before the change: %d %v", status, body)
		}
		if n := f.workstationSessions(u.ID); n != 0 {
			t.Fatalf("%d workstation sessions after the refused redemption", n)
		}
		// A refresh token minted before the change.
		v, cookie := f.assignedUser()
		refresh, _ := f.login(cookie)["refresh_token"].(string)
		if refresh == "" {
			t.Fatal("no refresh token")
		}
		promoteAsAnOlderRelease(t, f.srv, v.ID)
		if status, body := f.refresh(refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("a refresh token minted before the change: %d %v", status, body)
		}
	})

	t.Run("mac code exchange", func(t *testing.T) {
		t.Parallel()
		f, done := newWSFixture(t)
		defer done()
		f.macSignIn = true
		f.settings(true, 300, 604800)
		u, cookie := f.assignedUser()
		verifier := strings.Repeat("v", 64)
		req := httptest.NewRequest("GET", "/oauth/authorize?"+xcredsAuthorize(f.clientID, verifier).Encode(), nil)
		req.AddCookie(&http.Cookie{Name: "kyidentity_session", Value: cookie})
		rr := httptest.NewRecorder()
		f.srv.httpServer.Handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusFound {
			t.Fatalf("authorize: %d %s", rr.Code, rr.Body.String())
		}
		code := xcredsCode(t, rr.Header().Get("Location"))
		promoteAsAnOlderRelease(t, f.srv, u.ID)
		if status, body := f.exchange(code, verifier); status == http.StatusOK || body["access_token"] != nil {
			t.Fatalf("a code issued before the change: %d %v", status, body)
		}
		if n := f.workstationSessions(u.ID); n != 0 {
			t.Fatalf("%d workstation sessions after the refused exchange", n)
		}
	})
}

// A session opened before a role change an older replica wrote is refused on its next
// request; a sign-in after the change works.
func TestOlderReplicaChangeNeedsANewSignIn(t *testing.T) {
	t.Parallel()
	srv, db, _, _, _, cleanup := setupTestServer(t)
	defer cleanup()
	u := newUser(t, db, "user")
	before := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if rr := call(t, srv, before, "GET", "/api/auth/me"); rr.Code != http.StatusOK {
		t.Fatalf("before the change: %d", rr.Code)
	}
	promoteAsAnOlderRelease(t, srv, u.ID)
	for _, path := range []string{"/api/admin/users", "/api/auth/me"} {
		if rr := call(t, srv, before, "GET", path); rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s with a session from before the promotion: %d %s", path, rr.Code, rr.Body.String())
		}
	}
	after := newSession(t, db, u, time.Now().UTC().Add(time.Hour))
	if rr := call(t, srv, after, "GET", "/api/admin/users"); rr.Code != http.StatusOK {
		t.Fatalf("a session after the promotion: %d %s", rr.Code, rr.Body.String())
	}
}
