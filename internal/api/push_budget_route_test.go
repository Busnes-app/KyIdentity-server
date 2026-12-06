package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

type countingSender struct{ n atomic.Int32 }

func (c *countingSender) SendPush(store.NativeDevice, mfa.MFAChallengePush) error {
	c.n.Add(1)
	return nil
}

// With direct FCM configured, a step-up push spends the org's allowance like a login push:
// at the cap the challenge is still issued for the page to poll, and no push leaves.
// Without it (self-hosted, relays) nothing is capped beyond what was there before.
func TestStepUpPushSpendsTheOrgBudget(t *testing.T) {
	for _, direct := range []bool{true, false} {
		server, db, _, engine, _, cleanup := setupTestServerWith(t, func(c *config.Config) {
			if direct {
				c.FCMServiceAccount = "{}"
			}
		})
		sender := &countingSender{}
		engine.SetPushSender(sender)
		hash, err := auth.HashPassword(testPassword)
		if err != nil {
			t.Fatal(err)
		}
		user := &store.User{ID: uuid.NewString(), Username: "bob", DisplayName: "Bob", Email: "bob@example.com", PasswordHash: hash, Role: "user", Status: "active"}
		if err := db.DefaultOrg().CreateUser(user); err != nil {
			t.Fatal(err)
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err := db.UpsertNativeDevice(&store.NativeDevice{ID: uuid.NewString(), UserID: user.ID, DeviceName: "phone", DeviceIdentifier: "p1",
			PublicKey: base64.StdEncoding.EncodeToString(der), IsMFAApprover: true, Platform: "android", PushToken: "tok"}); err != nil {
			t.Fatal(err)
		}
		if err := db.SetMFAMethod(&store.MFAMethod{ID: uuid.NewString(), UserID: user.ID, MethodType: "push"}, nil); err != nil {
			t.Fatal(err)
		}
		for range pushesPerOrgHour {
			server.middleware.allowRateLimit("push_org:"+db.DefaultOrg().ID().String(), pushesPerOrgHour, pushesPerOrgHour/3600.0)
		}
		cookie := newSession(t, db, user, time.Now().UTC().Add(time.Hour))
		r := adminRequestNoStepUp(t, server, "POST", "/api/auth/step-up", cookie, `{"password":"`+testPassword+`","operation":"POST /api/user/recovery-codes","method":"push"}`)
		if c := readStepUpReply(t, r); c.MatchDigits == "" {
			t.Fatalf("direct=%v: no challenge issued: %s", direct, r.Body.String())
		}
		if want := map[bool]int32{true: 0, false: 1}[direct]; sender.n.Load() != want {
			t.Fatalf("direct=%v: %d pushes sent, want %d", direct, sender.n.Load(), want)
		}
		cleanup()
	}
}
