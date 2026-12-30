package sync

import (
	"bytes"
	"log"
	"net/textproto"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

func TestKeyringNoticeMail(t *testing.T) {
	at := time.Date(2026, 12, 30, 9, 5, 59, 0, time.FixedZone("", -5*3600))
	const signsOut = " This also signs you out of your other browsers and apps, and phones delete the data they keep."
	for _, tc := range []struct {
		hosted                              bool
		kind, subject, first, product, tail string
		signsOut                            string
		passwordless                        bool
	}{
		{true, "device", "A new device can now open your encrypted data", "a new device was trusted in your Krotri Account.", "Krotri Account", "Write to support@krotri.com, also if you can't sign in.", signsOut, false},
		{true, "device", "A new device can now open your encrypted data", "a new device was trusted in your Krotri Account.", "Krotri Account", "Write to support@krotri.com, also if you can't sign in.", signsOut, true},
		{true, "prf", "A new passkey can now open your encrypted data", "a new passkey was added to your Krotri Account.", "Krotri Account", "Write to support@krotri.com, also if you can't sign in.", "", false},
		{false, "device", "A new device can now open your encrypted data", "a new device was trusted in your KyIdentity account.", "KyIdentity", "Contact your administrator, also if you can't sign in.", "", false},
		{false, "prf", "A new passkey can now open your encrypted data", "a new passkey was added to your KyIdentity account.", "KyIdentity", "Contact your administrator, also if you can't sign in.", "", true},
	} {
		subject, body := keyringNoticeMail(tc.hosted, store.KeyringNotice{Kind: tc.kind, WrapperStart: "1a2b3c4d", AddedAt: at, HasPassword: !tc.passwordless})
		signOut := "change your password. This signs out every other device and app."
		if tc.passwordless {
			signOut = "remove any passkey you don't know. Then choose \"Sign out other sessions\". This signs out every other device and app."
		}
		want := "On 30 December 2026 at 14:05 UTC, " + tc.first + " It can open your encrypted data.\r\n\r\n" +
			"If this was you, you don't need to do anything.\r\n\r\nIf this wasn't you:\r\n\r\n" +
			"1. Sign in to " + tc.product + " yourself. Don't use a link from an email.\r\n" +
			"2. Open Settings → Account and " + signOut + "\r\n" +
			"3. Open Settings → Suite keyring. Under \"Trusted browsers and passkeys\", revoke the entry that starts with 1a2b3c4d." + tc.signsOut + "\r\n\r\n" +
			"Your data may already have been read, even if that entry is gone. " + tc.tail + "\r\n"
		if subject != tc.subject || body != want {
			t.Errorf("hosted %v, %s: %q\n%s\nwant\n%s", tc.hosted, tc.kind, subject, body, want)
		}
		if strings.Contains(body, "://") {
			t.Error("a link in the notice")
		}
	}
}

// noticeFixture is a member with a keyring and a recovery email, and the mails sent.
type noticeFixture struct {
	e      *Engine
	db     *store.Store
	user   *store.User
	p      store.KeyringSession
	ring   string
	answer func(to string) error
	sent   []string
}

func newNoticeFixture(t *testing.T, email string) *noticeFixture {
	t.Helper()
	e, db, _, cleanup := setupSync(t)
	t.Cleanup(cleanup)
	f := &noticeFixture{e: e, db: db, ring: uuid.NewString(), answer: func(string) error { return nil },
		user: &store.User{ID: uuid.NewString(), Username: "member", Email: email, PasswordHash: "x", Role: "user", Status: "active"}}
	if err := db.DefaultOrg().CreateUser(f.user); err != nil {
		t.Fatal(err)
	}
	raw, err := store.OpenRawForTest(syncTestDBs[db])
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	sealed, err := crypto.Seal(e.encryptionKey, "recovery_contact", "contact", []byte("reach@elsewhere.test"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO recovery_contacts(org_id,user_id,kind,id,sealed,digest,verified_at) SELECT org_id,id,'email','contact',?,'d',1 FROM users WHERE id=?`, sealed, f.user.ID); err != nil {
		t.Fatal(err)
	}
	f.p = store.KeyringSession{UserID: f.user.ID, SessionID: uuid.NewString()}
	if err := db.CreateSession(&store.Session{ID: f.p.SessionID, UserID: f.user.ID, SessionTokenHash: uuid.NewString(), ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := db.DefaultOrg().InitializeKeyring(f.p, f.ring, noticeWrapper("device"), noticeWrapper("recovery"), f.grant(t), nil); err != nil {
		t.Fatal(err)
	}
	oldSender := alertSender
	t.Cleanup(func() { alertSender = oldSender })
	alertSender = func(_ *mail.Settings, kind mail.Kind) func(string, string, string) error {
		return func(to, _, _ string) error {
			if kind != mail.Notice {
				t.Errorf("sent as %q", kind)
			}
			f.sent = append(f.sent, to)
			return f.answer(to)
		}
	}
	return f
}

func (f *noticeFixture) grant(t *testing.T) store.KeyringGrant {
	t.Helper()
	g := store.KeyringGrant{Hash: uuid.NewString(), Operation: "op"}
	if err := f.db.CreateStepUpToken(&store.StepUpToken{ID: uuid.NewString(), UserID: f.p.UserID, SessionID: f.p.SessionID, TokenHash: g.Hash, Operation: g.Operation,
		ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil); err != nil {
		t.Fatal(err)
	}
	return g
}

func (f *noticeFixture) pass(t *testing.T, at time.Time, want ...string) {
	t.Helper()
	f.sent = nil
	if err := f.e.sendKeyringNotices(t.Context(), at, &mail.Settings{}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(f.sent)
	if !slices.Equal(f.sent, want) {
		t.Fatalf("sent to %q, want %q", f.sent, want)
	}
}

func noticeWrapper(kind string) store.KeyringWrapper {
	w := store.KeyringWrapper{KeyringWrapperInfo: store.KeyringWrapperInfo{ID: uuid.NewString(), Kind: kind}, Sealed: strings.Repeat("X", 80)}
	if kind == "device" {
		w.DeviceHash = strings.Repeat("a", 64)
	}
	return w
}

// The adding never waits for the mail server, and an address that fails neither stops nor
// repeats the other. The log names no address, wrapper or person.
func TestKeyringNoticeOutlivesAFailingMailServer(t *testing.T) {
	f := newNoticeFixture(t, "member@krotri.app")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	f.answer = func(to string) error { return &textproto.Error{Code: 451, Msg: "<" + to + "> later"} }
	added := noticeWrapper("device")
	if err := f.db.DefaultOrg().AddKeyringWrapper(f.p, f.ring, added, f.grant(t), nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(time.Second)
	f.pass(t, now, "member@krotri.app", "reach@elsewhere.test")
	f.pass(t, now.Add(30*time.Second))
	f.answer = func(to string) error {
		if to == "member@krotri.app" {
			return mail.ErrEmailRefused
		}
		return nil
	}
	f.pass(t, now.Add(2*time.Minute), "member@krotri.app", "reach@elsewhere.test")
	f.answer = func(string) error { return mail.ErrEmailUncertain } // it may have gone out: never again
	f.pass(t, now.Add(time.Hour), "member@krotri.app")
	f.pass(t, now.Add(48*time.Hour))

	out := logged.String()
	if strings.Count(out, "smtp_451") != 2 {
		t.Errorf("the failures are not in the log: %q", out)
	}
	for _, private := range []string{"krotri.app", "elsewhere", f.user.ID, added.ID[:8]} {
		if strings.Contains(out, private) {
			t.Errorf("%q in the log: %s", private, out)
		}
	}
}

// The alert worker sends them, once there is a mail server.
func TestAlertPassSendsKeyringNotices(t *testing.T) {
	f := newNoticeFixture(t, "member@example.test")
	if err := f.db.DefaultOrg().AddKeyringWrapper(f.p, f.ring, noticeWrapper("device"), f.grant(t), nil); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		settings *mail.Settings
		want     int
	}{{nil, 0}, {&mail.Settings{}, 1}, {&mail.Settings{}, 1}} {
		f.e.mailSource = func() (*mail.Settings, error) { return step.settings, nil }
		f.e.runAlerts(t.Context())
		if len(f.sent) != step.want {
			t.Fatalf("sent to %q, want %d", f.sent, step.want)
		}
	}
}

// A backlog of these that eats a whole budget leaves the others theirs, and the other way round.
func TestKeyringNoticesShareTheWorker(t *testing.T) {
	f := newNoticeFixture(t, "member@example.test")
	oldBudget := alertPassBudget
	t.Cleanup(func() { alertPassBudget = oldBudget })
	alertPassBudget = 300 * time.Millisecond
	raw, err := store.OpenRawForTest(syncTestDBs[f.db])
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, first := range []string{"keyring", "held"} {
		if _, err := raw.Exec(`DELETE FROM keyring_notices; DELETE FROM held_notices`); err != nil {
			t.Fatal(err)
		}
		if err := f.db.DefaultOrg().AddKeyringWrapper(f.p, f.ring, noticeWrapper("device"), f.grant(t), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO held_notices(id,user_id,subject,body,held_at,next_attempt_at) VALUES('h',?,'Held','b',unixepoch(),0)`, f.user.ID); err != nil {
			t.Fatal(err)
		}
		var subjects []string
		alertSender = func(*mail.Settings, mail.Kind) func(string, string, string) error {
			return func(_, subject, _ string) error {
				subjects = append(subjects, subject)
				if (subject == "Held") == (first == "held") {
					time.Sleep(2 * alertPassBudget)
				}
				return nil
			}
		}
		f.e.mailSource = func() (*mail.Settings, error) { return &mail.Settings{}, nil }
		f.e.runAlerts(t.Context())
		if want := []string{"Held", "A new device can now open your encrypted data"}; !slices.Equal(subjects, want) {
			t.Errorf("%s is slow: sent %q, want %q", first, subjects, want)
		}
	}
}
