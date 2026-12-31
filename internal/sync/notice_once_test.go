package sync

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// attemptLog remembers for whom an attempt was noted before it started.
type attemptLog struct {
	*store.Store
	users []string
}

func (l *attemptLog) BeginNotice(id, user string) error {
	l.users = append(l.users, user)
	return l.Store.BeginNotice(id, user)
}

// Through the deployment's own server every queue the workers send from notes its attempts, so none
// of them repeats a message that may be out.
func TestWorkersNoteEachAttempt(t *testing.T) {
	f := newNoticeFixture(t, "member@example.test")
	alertSender = func(s *mail.Settings, kind mail.Kind) func(string, string, string) error { return s.For(kind) }
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dkim, _ := json.Marshal(map[string]string{"domain": "example.test", "selector": "ky1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	// Nothing listens on port 1.
	direct, err := mail.DeploymentSMTP(`{"host":"127.0.0.1","port":1,"security":"tls","username":"u","password":"p","from":"no-reply@example.test"}`, string(dkim), "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	attempts := &attemptLog{Store: f.db}
	f.e.SetMailSource(direct.Source(attempts, f.e.encryptionKey))
	raw, err := store.OpenRawForTest(syncTestDBs[f.db])
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var admin string
	if err := raw.QueryRow(`SELECT id FROM users WHERE role='admin'`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, c := range []struct {
		what, user string
		queue      func() error
	}{
		{"alert", admin, func() error {
			if err := f.db.SetAlertSettings(store.AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{admin}}, nil); err != nil {
				return err
			}
			return f.db.RecordAuditEvent(&store.AuditEvent{ID: uuid.NewString(), Action: "admin.scim_token_issued", TargetID: "c", TargetType: "scim_connector", Outcome: "success", CreatedAt: now})
		}},
		{"held notice", f.user.ID, func() error { return f.db.HoldNotice(f.user.ID, "Subject", "Body.", now) }},
		{"keyring notice", f.user.ID, func() error {
			if err := f.db.DefaultOrg().AddKeyringWrapper(f.p, f.ring, noticeWrapper("device"), f.grant(t), nil); err != nil {
				return err
			}
			_, err := raw.Exec(`DELETE FROM keyring_notices WHERE to_recovery`)
			return err
		}},
		{"deletion notice", f.user.ID, func() error {
			if _, err := raw.Exec(`INSERT INTO erase_notices(org_id,user_id,next_attempt_at) VALUES(?,?,?)`, store.DefaultOrgID, f.user.ID, now.Add(-time.Minute)); err != nil {
				return err
			}
			_, err := raw.Exec(`UPDATE orgs SET status='deletion_scheduled',delete_after=? WHERE id=?`, now.Add(9*24*time.Hour).Unix(), store.DefaultOrgID)
			return err
		}},
	} {
		if _, err := raw.Exec(`DELETE FROM alert_deliveries; DELETE FROM held_notices; DELETE FROM keyring_notices; DELETE FROM erase_notices`); err != nil {
			t.Fatal(err)
		}
		attempts.users = nil
		if err := c.queue(); err != nil {
			t.Fatal(fmt.Errorf("%s: %w", c.what, err))
		}
		f.e.runAlerts(t.Context())
		if err := f.e.SendEraseNotices(t.Context(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(attempts.users, []string{c.user}) {
			t.Errorf("%s: noted attempts %q, want one for %s", c.what, attempts.users, c.user)
		}
	}
}
