package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// dataPasskeyFixture is a member with a keyring, two sign-in passkeys and the app "notes",
// whose passkey "own" opens the keyring.
type dataPasskeyFixture struct {
	t           *testing.T
	s           *Store
	o           *OrgStore
	u           *User
	p           KeyringSession // signed in with a password
	ring        string
	device      KeyringWrapper
	own, other  *WebAuthnCredential
	linked      KeyringWrapper
	browserHash string
}

func testPasskey(t *testing.T, s *Store, user string) *WebAuthnCredential {
	t.Helper()
	c := &WebAuthnCredential{ID: uuid.NewString(), UserID: user, CredentialID: uuid.NewString(), PublicKeySPKI: "spki", Name: "Key"}
	if err := s.CreateWebAuthnCredential(c, nil); err != nil {
		t.Fatal(err)
	}
	return c
}

// opensWith is a wrapper for credential c with a capability of its own.
func opensWith(c *WebAuthnCredential) KeyringWrapper {
	w := keyringTestWrapper("prf")
	w.SignInCredential, w.CredentialID = c.ID, c.CredentialID
	w.CapabilityHash = strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
	return w
}

func newDataPasskeyFixture(t *testing.T) *dataPasskeyFixture {
	t.Helper()
	s, u := newStoreWithUser(t, "user")
	f := &dataPasskeyFixture{t: t, s: s, o: s.DefaultOrg(), u: u, ring: uuid.NewString(),
		device: keyringTestWrapper("device"), browserHash: strings.Repeat("b", 64)}
	f.p = keyringTestSession(t, s, u.ID)
	if err := f.o.InitializeKeyring(f.p, f.ring, f.device, keyringTestWrapper("recovery"), keyringTestGrant(t, s, f.p, "init"), nil); err != nil {
		t.Fatal(err)
	}
	f.own, f.other = testPasskey(t, s, u.ID), testPasskey(t, s, u.ID)
	f.linked = opensWith(f.own)
	if err := f.confirm(f.p, f.own, f.linked); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOAuthClient(&OAuthClient{ID: "notes", ClientName: "Notes", ClientType: "public", RedirectURIsJSON: `["https://notes.test/cb"]`,
		AllowedScopesJSON: `["openid"]`, Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	var app string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='notes'`).Scan(&app); err != nil {
		t.Fatal(err)
	}
	if err := f.o.SetAppAssignment(app, "users", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	return f
}

// grant is one that a second step other than a passkey proved.
func (f *dataPasskeyFixture) grant(p KeyringSession) KeyringGrant {
	f.t.Helper()
	g := keyringTestGrant(f.t, f.s, p, uuid.NewString())
	mustExec(f.t, f.s, `UPDATE step_up_tokens SET factor_method='totp' WHERE token_hash=?`, g.Hash)
	return g
}

// provedBy is a grant whose step-up was made with passkey c.
func (f *dataPasskeyFixture) provedBy(p KeyringSession, c *WebAuthnCredential) KeyringGrant {
	f.t.Helper()
	g := keyringTestGrant(f.t, f.s, p, uuid.NewString())
	mustExec(f.t, f.s, `UPDATE step_up_tokens SET factor_method='webauthn', proved_by=? WHERE token_hash=?`, c.ID, g.Hash)
	return g
}

func (f *dataPasskeyFixture) confirm(p KeyringSession, c *WebAuthnCredential, w KeyringWrapper) error {
	return f.o.ConfirmDataPasskey(p, f.ring, w, nil, f.browserHash, f.provedBy(p, c), nil)
}

// signIn starts a session, as with passkey c when it is not nil.
func (f *dataPasskeyFixture) signIn(c *WebAuthnCredential, verified bool, browser string) (KeyringSession, *Session) {
	f.t.Helper()
	at := time.Now().UTC()
	sess := &Session{ID: uuid.NewString(), UserID: f.u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: at.Add(time.Hour), PasskeyBrowser: browser,
		AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if c != nil {
		sess.PasskeyID, sess.PasskeyUserVerified = c.ID, verified
	}
	if err := f.s.CreateSession(sess); err != nil {
		f.t.Fatal(err)
	}
	return KeyringSession{UserID: f.u.ID, SessionID: sess.ID}, sess
}

// renew signs in again in p's browser, which keeps the session's ID.
func (f *dataPasskeyFixture) renew(p KeyringSession, c *WebAuthnCredential) {
	f.t.Helper()
	at, hash := time.Now().UTC(), uuid.NewString()
	if err := f.s.CreateAuthorizationInteraction(&AuthorizationInteraction{Hash: hash, BrowserHash: "browser", UserID: f.u.ID, OriginalSessionID: p.SessionID,
		ClientID: "notes", CreatedAt: at, ExpiresAt: at.Add(time.Minute), Request: "client_id=notes"}); err != nil {
		f.t.Fatal(err)
	}
	at = time.Now().UTC()
	sess := &Session{ID: uuid.NewString(), UserID: f.u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: at.Add(time.Hour),
		AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}}
	if c != nil {
		sess.PasskeyID, sess.PasskeyUserVerified = c.ID, true
	}
	if err := f.s.CreateSessionForInteraction(sess, hash, "browser"); err != nil {
		f.t.Fatal(err)
	}
	if n := count(f.t, f.s, `SELECT count(*) FROM sessions WHERE id=? AND session_token_hash=?`, p.SessionID, sess.SessionTokenHash); n != 1 {
		f.t.Fatal("the session was not renewed in place")
	}
}

func (f *dataPasskeyFixture) proof(p KeyringSession, ev KeyringEvidence) KeyringProof {
	f.t.Helper()
	proof, err := f.o.KeyringDeliveryEvidence(p, ev, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return proof
}

func (f *dataPasskeyFixture) wrappers(w KeyringWrapper) int {
	return count(f.t, f.s, `SELECT count(*) FROM keyring_wrappers WHERE id=?`, w.ID)
}

func (f *dataPasskeyFixture) provision(p KeyringSession, ev KeyringEvidence) error {
	return f.o.ProvisionKeyringAppKey(p, f.ring, "notes", strings.Repeat("K", 80), ev, nil, nil)
}

// code writes an authorization code for a handoff whose evidence held a moment ago.
func (f *dataPasskeyFixture) code(p KeyringSession, claim KeyringClaim) (KeyringClaim, error) {
	at := time.Now().UTC()
	c := &AuthorizationCode{ID: uuid.NewString(), CodeHash: uuid.NewString(), ClientID: "notes", UserID: p.UserID, RedirectURI: "https://notes.test/cb",
		SessionID: p.SessionID, ExpiresAt: at.Add(time.Minute), AuthenticationEvidence: AuthenticationEvidence{PrimaryAuthenticatedAt: &at}, Keyring: claim}
	err := f.s.CreateAuthorizationCode(c)
	return c.Keyring, err
}

// The link takes the account's own passkey, named by both of its IDs.
func TestDataPasskeyLinksOnlyTheAccountsOwnPasskey(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	colleague := createTestUserNamed(t, f.s, "colleague")
	stranger := testOrgUser(t, testOrg(t, f.s, "customer"), "user")
	missing := &WebAuthnCredential{ID: uuid.NewString(), CredentialID: uuid.NewString()}
	mismatched := *f.other
	mismatched.CredentialID = f.own.CredentialID
	for name, c := range map[string]*WebAuthnCredential{"a colleague's": testPasskey(t, f.s, colleague.ID), "another organisation's": testPasskey(t, f.s, stranger.ID),
		"a missing": missing, "a mismatched": &mismatched} {
		w := opensWith(c)
		if err := f.confirm(f.p, c, w); !errors.Is(err, ErrKeyringConflict) || f.wrappers(w) != 0 {
			t.Errorf("%s passkey was linked: %v", name, err)
		}
	}
	if n := count(t, f.s, `SELECT count(*) FROM webauthn_credentials WHERE sign_in_alone`); n != 1 {
		t.Errorf("%d passkeys may sign in alone, want the linked one", n)
	}
	if again := opensWith(f.own); !errors.Is(f.confirm(f.p, f.own, again), ErrKeyringConflict) || f.wrappers(again) != 0 {
		t.Error("one passkey got two wrappers")
	}
	// What the database itself holds: no capability without a link, no link on another kind.
	for name, set := range map[string]string{"a capability without a link": `capability_hash='` + strings.Repeat("c", 64) + `'`,
		"a link without a capability": `sign_in_credential='` + f.other.ID + `'`,
		"a linked device":             `sign_in_credential='` + f.other.ID + `', capability_hash='` + strings.Repeat("c", 64) + `'`} {
		if _, err := f.s.db.Exec(`UPDATE keyring_wrappers SET `+set+` WHERE id=?`, f.device.ID); err == nil {
			t.Errorf("the database took %s", name)
		}
	}
}

// Whatever deletes the passkey deletes its wrapper, also the statement of a server that
// does not know of the link. The other way round the passkey stays and signs in only.
func TestDataPasskeyAndItsWrapperGoTogether(t *testing.T) {
	t.Parallel()
	for name, remove := range map[string]func(f *dataPasskeyFixture) error{
		"removed by its holder": func(f *dataPasskeyFixture) error {
			g := f.grant(f.p)
			audit := &AuditEvent{ID: uuid.NewString(), ActorID: f.u.ID, Action: "user.passkey_removed", Outcome: "success"}
			_, err := f.s.DeleteWebAuthnCredential(f.own.ID, f.u.ID, StepUpUse{g.Hash, f.p.SessionID, g.Operation}, audit)
			if !strings.Contains(audit.DetailsJSON, `"openedData":true`) {
				f.t.Errorf("the audit entry does not say what the passkey could open: %s", audit.DetailsJSON)
			}
			return err
		},
		"factors reset": func(f *dataPasskeyFixture) error { return f.o.ResetUserMFA(f.u.ID, nil) },
		"an older server": func(f *dataPasskeyFixture) error {
			_, err := f.s.db.Exec(`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, f.own.ID, f.u.ID)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDataPasskeyFixture(t)
			separate := keyringTestWrapper("prf")
			separate.CredentialID = "separate"
			if err := f.o.AddKeyringWrapper(f.p, f.ring, separate, f.grant(f.p), nil); err != nil {
				t.Fatal(err)
			}
			if err := remove(f); err != nil {
				t.Fatal(err)
			}
			if f.wrappers(f.linked) != 0 || f.wrappers(separate) != 1 || f.wrappers(f.device) != 1 {
				t.Fatalf("wrappers left: linked %d, separate %d, device %d", f.wrappers(f.linked), f.wrappers(separate), f.wrappers(f.device))
			}
		})
	}
	f := newDataPasskeyFixture(t)
	if err := f.o.RevokeKeyringWrapper(f.p, f.linked.ID, false, f.grant(f.p), nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT count(*) FROM webauthn_credentials WHERE id=?`, f.own.ID); n != 1 {
		t.Fatal("revoking the wrapper deleted the passkey")
	}
}

// A passkey opens the keyring only by proof of that very passkey, once.
// Without a carry a restore brings a removed passkey back with what it opens. The report says how
// many there are and how old the backup is; DropPasskeyLinks closes them all.
func TestRestoreReportsAndDropsPasskeyLinks(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	separate := keyringTestWrapper("prf")
	separate.CredentialID = "separate"
	if err := f.o.AddKeyringWrapper(f.p, f.ring, separate, f.grant(f.p), nil); err != nil {
		t.Fatal(err)
	}
	last := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	for action, at := range map[string]time.Time{"auth.login": last, "auth.logout": last.Add(-time.Minute), "system.started": last.Add(time.Minute),
		"admin.replica_config_accepted": last.Add(time.Minute)} {
		if err := f.s.auditedTx(&AuditEvent{ID: uuid.NewString(), Action: action, Outcome: "success", CreatedAt: at}, func(*sql.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // its own rows don't count as activity
		audit := fenceAudit()
		report, err := f.s.FenceRestoredDatabase(audit, true, false, true)
		if err != nil || report.PasskeyLinks != 1 || !report.LastActivity.Equal(last) || !strings.Contains(audit.DetailsJSON, `"passkeysForData":1`) {
			t.Fatalf("fence: %+v, %v, %s", report, err, audit.DetailsJSON)
		}
	}
	opens := func() KeyringProof {
		t.Helper()
		p, _ := f.signIn(f.own, true, "")
		return f.proof(p, KeyringEvidence{Passkey: f.linked.CapabilityHash})
	}
	if opens() != KeyringPasskeyProof {
		t.Fatal("the restored passkey should open data until its link goes")
	}
	audits := func() int {
		return countRows(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action='system.passkey_links_dropped'`)
	}
	drop := func(dry bool) (int, *AuditEvent, error) {
		audit := fenceAudit()
		audit.Action = "system.passkey_links_dropped"
		n, err := f.s.DropPasskeyLinks(audit, dry)
		return n, audit, err
	}
	if n, _, err := drop(true); err != nil || n != 1 || audits() != 0 || opens() != KeyringPasskeyProof {
		t.Fatalf("trial run: %d, %v", n, err)
	}
	n, audit, err := drop(false)
	if err != nil || n != 1 || audits() != 1 || !strings.Contains(audit.DetailsJSON, `"passkeysForData":1`) || !strings.Contains(audit.DetailsJSON, `"reason":"test"`) {
		t.Fatalf("drop: %d, %v, %s", n, err, audit.DetailsJSON)
	}
	if opens() != KeyringNoProof { // it signed in, though
		t.Fatal("the passkey still opens data")
	}
	if f.wrappers(f.linked) != 0 || f.wrappers(separate) != 1 || f.wrappers(f.device) != 1 ||
		countRows(t, f.s, `SELECT COUNT(*) FROM keyring_wrappers WHERE kind='recovery'`) != 1 {
		t.Fatal("not only the linked wrapper is gone")
	}
	if n, _, err := drop(false); err != nil || n != 0 {
		t.Fatalf("second run: %d, %v", n, err)
	}
	if report, err := f.s.FenceRestoredDatabase(fenceAudit(), true, true, true); err != nil || report.PasskeyLinks != 0 {
		t.Fatalf("fence afterwards: %+v, %v", report, err)
	}
}

// After a restore the operator removes one passkey by the ID in the old log, never the only way
// into an account without a password.
func TestRemoveRestoredPasskey(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	user := f.own.UserID
	left := func() int {
		return countRows(t, f.s, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id='`+user+`'`)
	}
	remove := func(id string, dry bool) (*AuditEvent, error) {
		a := &AuditEvent{ID: uuid.NewString(), ActorID: "kyidentity-cli", Action: "system.passkey_removed", TargetType: "user", Outcome: "success", CreatedAt: time.Now().UTC(), DetailsJSON: `{}`}
		return a, f.s.RemoveRestoredPasskey(id, a, dry)
	}
	audits := func() int {
		return countRows(t, f.s, `SELECT COUNT(*) FROM audit_events WHERE action='system.passkey_removed' AND target_id='`+user+`'`)
	}
	all := left()
	if all < 2 {
		t.Fatal("the fixture needs two passkeys")
	}
	if _, err := remove("nobody", false); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := remove(f.own.ID, true); err != nil || left() != all || audits() != 0 {
		t.Fatal("trial run:", err)
	}
	mustExec(t, f.s, `UPDATE users SET hosted_passkey=TRUE,password_hash='',status='disabled' WHERE id='`+user+`'`)
	if _, err := remove(f.own.ID, false); err != nil || left() != all-1 || f.wrappers(f.linked) != 0 || f.wrappers(f.device) != 1 || audits() != 1 {
		t.Fatal("removal:", err)
	}
	mustExec(t, f.s, `DELETE FROM webauthn_credentials WHERE user_id='`+user+`' AND id<>'`+f.other.ID+`'`)
	if _, err := remove(f.other.ID, false); !errors.Is(err, ErrOnlyPasskey) || left() != 1 || audits() != 1 {
		t.Fatal("the only way to sign in:", err)
	}
	mustExec(t, f.s, `UPDATE users SET password_hash='x' WHERE id='`+user+`'`)
	if _, err := remove(f.other.ID, false); err != nil || left() != 0 {
		t.Fatal("with a password:", err)
	}
}

func TestDataPasskeyConfirmation(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	w := opensWith(f.other)
	refused := func(name string, want error, assertion *PasskeyAssertion, g KeyringGrant) {
		t.Helper()
		if err := f.o.ConfirmDataPasskey(f.p, f.ring, w, assertion, f.browserHash, g, nil); !errors.Is(err, want) || f.wrappers(w) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	challenge := func(purpose, user string, life time.Duration) *PasskeyAssertion {
		t.Helper()
		c := uuid.NewString()
		if err := f.s.CreateWebAuthnChallenge(&WebAuthnChallenge{ID: c, UserID: user, Challenge: c, Purpose: purpose, ExpiresAt: time.Now().UTC().Add(life)}); err != nil {
			t.Fatal(err)
		}
		return &PasskeyAssertion{Challenge: c, SignCount: 7, BackupState: true}
	}
	refused("the step-up was made with another passkey", ErrPasskeyProof, nil, f.provedBy(f.p, f.own))
	refused("the step-up was made without a passkey", ErrPasskeyProof, nil, f.grant(f.p))
	spent := f.provedBy(f.p, f.other)
	mustExec(t, f.s, `UPDATE step_up_tokens SET used_at=? WHERE token_hash=?`, time.Now().UTC(), spent.Hash)
	refused("a spent grant", ErrKeyringStepUp, nil, spent)
	password := f.grant(f.p)
	refused("a sign-in challenge", ErrPasskeyProof, challenge("authenticate", f.u.ID, time.Minute), password)
	refused("another account's challenge", ErrPasskeyProof, challenge(DataPasskeyChallenge, createTestUserNamed(t, f.s, "colleague").ID, time.Minute), password)
	refused("an old challenge", ErrPasskeyProof, challenge(DataPasskeyChallenge, f.u.ID, -time.Minute), password)
	moved := challenge(DataPasskeyChallenge, f.u.ID, time.Minute)
	moved.StoredSignCount = 3
	refused("a counter that moved since", ErrPasskeyProof, moved, password)
	good := challenge(DataPasskeyChallenge, f.u.ID, time.Minute)
	if err := f.o.ConfirmDataPasskey(f.p, uuid.NewString(), w, good, f.browserHash, password, nil); !errors.Is(err, ErrKeyringConflict) || f.wrappers(w) != 0 {
		t.Errorf("another keyring version: %v", err)
	}
	// None of those refusals spent the challenge or the grant.
	if err := f.o.ConfirmDataPasskey(f.p, f.ring, w, good, f.browserHash, password, nil); err != nil || f.wrappers(w) != 1 {
		t.Fatalf("a proved passkey: %v", err)
	}
	if n := count(t, f.s, `SELECT count(*) FROM webauthn_credentials WHERE id=? AND sign_in_alone AND sign_count=7 AND backup_state`, f.other.ID); n != 1 {
		t.Error("the confirmation did not store what it verified")
	}
	w = opensWith(testPasskey(t, f.s, f.u.ID))
	refused("a spent challenge", ErrPasskeyProof, good, f.grant(f.p))
}

// A new passkey and its wrapper: both or neither.
func TestCreateDataPasskeyIsAllOrNothing(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	add := func(ring string, g KeyringGrant, audit *AuditEvent) (*WebAuthnCredential, error) {
		c := &WebAuthnCredential{ID: uuid.NewString(), UserID: f.u.ID, CredentialID: uuid.NewString(), PublicKeySPKI: "spki", Name: "New"}
		return c, f.o.CreateDataPasskey(f.p, c, ring, opensWith(c), f.browserHash, g, audit)
	}
	g := f.grant(f.p)
	before := [2]int{count(t, f.s, `SELECT count(*) FROM webauthn_credentials`), count(t, f.s, `SELECT count(*) FROM keyring_wrappers`)}
	for name, run := range map[string]func() error{
		"no grant":           func() error { _, err := add(f.ring, KeyringGrant{}, nil); return err },
		"an earlier keyring": func() error { _, err := add(uuid.NewString(), g, nil); return err },
		"no audit entry": func() error {
			_, err := add(f.ring, g, poisonedAudit(t, f.s, "user.passkey_enrolled", f.u.ID))
			return err
		},
	} {
		if err := run(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if after := [2]int{count(t, f.s, `SELECT count(*) FROM webauthn_credentials`), count(t, f.s, `SELECT count(*) FROM keyring_wrappers`)}; after != before {
			t.Errorf("%s: %v became %v", name, before, after)
		}
	}
	c, err := add(f.ring, g, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT count(*) FROM webauthn_credentials c JOIN keyring_wrappers w ON w.sign_in_credential=c.id WHERE c.id=? AND c.sign_in_alone`, c.ID); n != 1 {
		t.Fatal("the new passkey does not open the keyring")
	}
}

// The passkey's capability counts for its own account, in a session signed in with that
// passkey and user verification, for as long as the wrapper is there.
func TestPasskeyCapability(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	second := opensWith(f.other)
	if err := f.confirm(f.p, f.other, second); err != nil {
		t.Fatal(err)
	}
	ev := KeyringEvidence{Passkey: f.linked.CapabilityHash}
	p, _ := f.signIn(f.own, true, "")
	if got := f.proof(p, ev); got != KeyringPasskeyProof {
		t.Fatalf("the right one: %q", got)
	}
	if got := f.proof(p, KeyringEvidence{Device: f.device.DeviceHash, Passkey: "wrong"}); got != KeyringDeviceProof {
		t.Errorf("a trusted browser beside a wrong capability: %q", got)
	}
	for name, got := range map[string]KeyringProof{
		"in a password session":        f.proof(f.p, ev),
		"of the other passkey":         f.proof(p, KeyringEvidence{Passkey: second.CapabilityHash}),
		"as a trusted browser's":       f.proof(p, KeyringEvidence{Device: f.linked.CapabilityHash}),
		"a browser's as the passkey's": f.proof(p, KeyringEvidence{Passkey: f.device.DeviceHash}),
		"without user verification":    f.proof(func() KeyringSession { p, _ := f.signIn(f.own, false, ""); return p }(), ev),
		"empty":                        f.proof(p, KeyringEvidence{}),
	} {
		if got != KeyringNoProof {
			t.Errorf("a capability %s counts: %q", name, got)
		}
	}
	// A colleague who has the same words in their own session gets nothing.
	colleague := createTestUserNamed(t, f.s, "colleague")
	if got := f.proof(keyringTestSession(t, f.s, colleague.ID), ev); got != KeyringNoProof {
		t.Errorf("another account: %q", got)
	}
	// It opens nothing else: not a trusted browser's wrapper, not an approval.
	if _, err := f.o.KeyringWrapper(p, f.device.ID, f.linked.CapabilityHash); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("the capability fetched a browser's wrapper: %v", err)
	}
	if err := f.o.RevokeKeyringWrapper(f.p, f.linked.ID, false, f.grant(f.p), nil); err != nil {
		t.Fatal(err)
	}
	if got := f.proof(p, ev); got != KeyringNoProof {
		t.Errorf("after removal: %q", got)
	}
}

// oldRenewal is how a server that does not know the record renews a session.
const oldRenewal = `UPDATE sessions SET session_token_hash=?, factor_method='' WHERE id=?`

// The record belongs to one sign-in: whatever renews the session ends it.
func TestPasskeySignInRecord(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	ev := KeyringEvidence{Passkey: f.linked.CapabilityHash}
	want := func(when string, p KeyringSession, want KeyringProof) {
		t.Helper()
		if got := f.proof(p, ev); got != want {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	p, _ := f.signIn(f.own, true, "")
	f.renew(p, nil)
	want("a password after the passkey", p, KeyringNoProof)
	f.renew(p, f.own)
	want("the passkey after a password", p, KeyringPasskeyProof)
	f.renew(p, f.other)
	want("another passkey after that", p, KeyringNoProof)
	f.renew(p, f.own)
	mustExec(t, f.s, oldRenewal, uuid.NewString(), p.SessionID)
	want("an older server's renewal after the passkey", p, KeyringNoProof)
	q, _ := f.signIn(nil, false, "")
	mustExec(t, f.s, oldRenewal, uuid.NewString(), q.SessionID)
	want("an older server's renewal after a password", q, KeyringNoProof)
	f.provedBy(q, f.own)
	want("a step-up with the passkey", q, KeyringNoProof)
}

// What the browser showed is checked again where it counts, so a passkey, a wrapper or a
// sign-in that went away in between gives no key and no delivery.
func TestPasskeyEvidenceIsCheckedWhereItCounts(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(f *dataPasskeyFixture, p KeyringSession){
		"passkey removed": func(f *dataPasskeyFixture, _ KeyringSession) {
			mustExec(f.t, f.s, `DELETE FROM webauthn_credentials WHERE id=?`, f.own.ID)
		},
		"wrapper removed": func(f *dataPasskeyFixture, _ KeyringSession) {
			mustExec(f.t, f.s, `DELETE FROM keyring_wrappers WHERE id=?`, f.linked.ID)
		},
		"signed in again": func(f *dataPasskeyFixture, p KeyringSession) { f.renew(p, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDataPasskeyFixture(t)
			ev := KeyringEvidence{Passkey: f.linked.CapabilityHash}
			first, _ := f.signIn(f.own, true, "")
			if err := f.provision(first, KeyringEvidence{}); !errors.Is(err, ErrKeyringStepUp) {
				t.Fatalf("a first key without evidence: %v", err)
			}
			if err := f.provision(first, ev); err != nil {
				t.Fatal(err)
			}
			p, _ := f.signIn(f.own, true, "")
			claim, err := f.o.KeyringHandoffClaim(p, "notes", true)
			if err != nil {
				t.Fatal(err)
			}
			claim.Evidence, claim.Proof = ev, KeyringPasskeyProof
			if got, err := f.code(p, claim); err != nil || !got.Delivered || got.Proof != KeyringPasskeyProof {
				t.Fatalf("while it holds: %+v, %v", got, err)
			}
			end(f, p)
			if got, err := f.code(p, claim); err != nil || got.Delivered || got.Proof != KeyringNoProof {
				t.Errorf("a code after that: %+v, %v", got, err)
			}
			if n := count(t, f.s, `SELECT count(*) FROM authorization_codes WHERE keyring_delivered`); n != 1 {
				t.Errorf("%d codes say delivered, want the first", n)
			}
			mustExec(t, f.s, `DELETE FROM keyring_app_keys WHERE client_id='notes'`)
			if err := f.provision(p, ev); !errors.Is(err, ErrKeyringStepUp) || count(t, f.s, `SELECT count(*) FROM keyring_app_keys`) != 0 {
				t.Errorf("a first key after that: %v", err)
			}
		})
	}
}

// On PostgreSQL a renewal that is under way holds the check back until it is decided.
func TestPasskeyEvidenceWaitsForARenewal(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	for name, run := range map[string]func(f *dataPasskeyFixture, p KeyringSession, claim KeyringClaim) (bool, error){
		"first key": func(f *dataPasskeyFixture, p KeyringSession, claim KeyringClaim) (bool, error) {
			err := f.provision(p, claim.Evidence)
			if errors.Is(err, ErrKeyringStepUp) {
				return false, nil
			}
			return err == nil, err
		},
		"code": func(f *dataPasskeyFixture, p KeyringSession, claim KeyringClaim) (bool, error) {
			got, err := f.code(p, claim)
			return got.Delivered, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDataPasskeyFixture(t)
			p, _ := f.signIn(f.own, true, "")
			ev := KeyringEvidence{Passkey: f.linked.CapabilityHash}
			var claim KeyringClaim
			if name == "code" {
				if err := f.provision(p, ev); err != nil {
					t.Fatal(err)
				}
				var err error
				if claim, err = f.o.KeyringHandoffClaim(p, "notes", true); err != nil {
					t.Fatal(err)
				}
			}
			claim.Evidence, claim.Proof = ev, KeyringPasskeyProof
			// A plain connection: the store's own would hold every writer back, not this row.
			var schema string
			if err := f.s.db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
				t.Fatal(err)
			}
			plain, err := sql.Open("pgx", testDatabaseURL())
			if err != nil {
				t.Fatal(err)
			}
			defer plain.Close()
			tx, err := plain.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var renewing int
			if err := tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&renewing); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`UPDATE "`+schema+`".sessions SET session_token_hash=$1, factor_method='' WHERE id=$2`, uuid.NewString(), p.SessionID); err != nil {
				t.Fatal(err)
			}
			type result struct {
				ok  bool
				err error
			}
			done := make(chan result, 1)
			go func() { ok, err := run(f, p, claim); done <- result{ok, err} }()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				var waits int
				if err := plain.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))`, renewing).Scan(&waits); err != nil {
					t.Fatal(err)
				}
				if waits == 1 {
					break
				}
				select {
				case r := <-done:
					t.Fatalf("did not wait for the renewal: %v, %v", r.ok, r.err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("neither waits nor ends")
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if r := <-done; r.ok || r.err != nil {
				t.Fatalf("after the renewal: %v, %v", r.ok, r.err)
			}
		})
	}
}

// A grant that was spent for the handoff stands, whatever the browser shows beside it.
func TestStepUpStandsWithoutPasskeyEvidence(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	g := f.grant(f.p)
	if err := f.o.ProvisionKeyringAppKey(f.p, f.ring, "notes", strings.Repeat("K", 80), KeyringEvidence{}, &g, nil); err != nil {
		t.Fatal(err)
	}
	claim, err := f.o.KeyringHandoffClaim(f.p, "notes", true)
	if err != nil {
		t.Fatal(err)
	}
	claim.Proof = KeyringStepUpProof
	if got, err := f.code(f.p, claim); err != nil || !got.Delivered {
		t.Fatalf("%+v, %v", got, err)
	}
	mustExec(t, f.s, `UPDATE keyring_app_keys SET sealed='', key_version=key_version+1 WHERE client_id='notes'`)
	if got, err := f.code(f.p, claim); err != nil || got.Delivered {
		t.Fatalf("delivered a key that was taken away: %+v, %v", got, err)
	}
}

// The browsers in which a linked passkey signed in, one row for each and no other sign-in.
func TestPasskeyBrowserRecord(t *testing.T) {
	t.Parallel()
	f := newDataPasskeyFixture(t)
	rows := func() int { return count(t, f.s, `SELECT count(*) FROM passkey_browsers`) }
	if rows() != 1 { // the one that confirmed the passkey
		t.Fatalf("%d browsers after the confirmation", rows())
	}
	desk, laptop := strings.Repeat("d", 64), strings.Repeat("e", 64)
	for _, c := range []struct {
		name     string
		passkey  *WebAuthnCredential
		verified bool
		browser  string
		recorded bool
		want     int
	}{
		{"a password", nil, false, desk, false, 1},
		{"a passkey that opens nothing", f.other, true, desk, false, 1},
		{"no cookie", f.own, true, "", false, 1},
		{"a new browser", f.own, true, desk, true, 2},
		{"the same browser", f.own, true, desk, true, 2},
		{"as a second factor by touch", f.own, false, laptop, true, 3},
	} {
		if _, sess := f.signIn(c.passkey, c.verified, c.browser); sess.PasskeyBrowserRecorded != c.recorded || rows() != c.want {
			t.Errorf("%s: recorded %t, %d browsers, want %t and %d", c.name, sess.PasskeyBrowserRecorded, rows(), c.recorded, c.want)
		}
	}
	at := time.Now().UTC()
	failed := &Session{ID: uuid.NewString(), UserID: f.u.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: at.Add(time.Hour), PasskeyBrowser: strings.Repeat("f", 64),
		ProvenCredential: "v999", AuthenticationEvidence: AuthenticationEvidence{PasskeyID: f.own.ID, PasskeyUserVerified: true}}
	if err := f.s.CreateSession(failed); err == nil || rows() != 3 {
		t.Errorf("a refused sign-in: %v, %d browsers", err, rows())
	}
	// Forgotten after its life, not before; used again in between it stays.
	old := at.Add(-PasskeyBrowserLife - time.Hour).Unix()
	mustExec(t, f.s, `UPDATE passkey_browsers SET first_used_at=?, last_used_at=? WHERE browser_hash<>?`, old, old, desk)
	f.signIn(f.own, true, laptop)
	if err := f.s.DeleteOldPasskeyBrowsers(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.s, `SELECT count(*) FROM passkey_browsers WHERE browser_hash IN (?,?)`, desk, laptop); rows() != 2 || n != 2 {
		t.Errorf("%d browsers left, %d of the two in use", rows(), n)
	}
	mustExec(t, f.s, `DELETE FROM users WHERE id=?`, f.u.ID)
	if rows() != 0 {
		t.Error("the browsers outlived the account")
	}
}

// Migration 88 adds columns to the sessions and passkeys, which every sign-in reads.
func TestPostgresDataPasskeyMigrationDoesNotHoldUpSignIns(t *testing.T) {
	migrationDoesNotHoldUpSignIns(t, 88, "sessions", "webauthn_credentials", "keyring_wrappers")
}
