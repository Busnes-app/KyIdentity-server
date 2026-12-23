package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/google/uuid"
)

// approvalFlow is a push challenge waiting for approval, and the request that finishes it.
type approvalFlow struct {
	challenge *store.MFAChallenge
	finish    func() *httptest.ResponseRecorder
}

func (f *pushFixture) signInFlow(t *testing.T, _ string) approvalFlow {
	t.Helper()
	token, id := f.login(t)
	ch, err := f.store.GetMFAChallenge(id)
	if err != nil || ch == nil {
		t.Fatalf("challenge: %v", err)
	}
	return approvalFlow{ch, func() *httptest.ResponseRecorder {
		return f.post(t, "/api/auth/mfa/push/finish", map[string]string{"mfaToken": token, "challengeId": id})
	}}
}

func (f *pushFixture) stepUpFlow(t *testing.T, cookie string) approvalFlow {
	t.Helper()
	c := readStepUpReply(t, adminRequestNoStepUp(t, f.server, "POST", "/api/auth/step-up", cookie,
		`{"password":"`+testPassword+`","operation":"POST /api/user/recovery-codes","method":"push"}`))
	sess, err := f.store.GetSessionByTokenHash(crypto.HashSHA256(cookie), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := f.store.GetStepUpChallenge(crypto.HashSHA256(c.ChallengeToken), f.user.ID, sess.ID)
	if err != nil || pending == nil {
		t.Fatalf("step-up challenge: %v", err)
	}
	ch, err := f.store.GetMFAChallenge(pending.Proof)
	if err != nil || ch == nil {
		t.Fatalf("challenge: %v", err)
	}
	return approvalFlow{ch, func() *httptest.ResponseRecorder {
		return adminRequestNoStepUp(t, f.server, "POST", "/api/auth/step-up/finish", cookie, `{"challengeToken":"`+c.ChallengeToken+`"}`)
	}}
}

// removals are the ways a phone goes away.
var removals = map[string]func(*testing.T, *pushFixture, string) *httptest.ResponseRecorder{
	"by itself": func(t *testing.T, f *pushFixture, _ string) *httptest.ResponseRecorder {
		at := time.Now().UnixMilli()
		return sendRevoke(f.server, f.deviceID, revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at)))
	},
	"on the devices page": func(t *testing.T, f *pushFixture, cookie string) *httptest.ResponseRecorder {
		return adminRequest(t, f.server, "DELETE", "/api/user/devices/"+f.deviceID, cookie, "")
	},
	"as an approver": func(t *testing.T, f *pushFixture, cookie string) *httptest.ResponseRecorder {
		return adminRequest(t, f.server, "PUT", "/api/notifications/native/devices/"+f.deviceID+"/mfa", cookie, `{"isMfaApprover":false}`)
	},
}

var approvalFlows = map[string]func(*pushFixture, *testing.T, string) approvalFlow{
	"sign-in": (*pushFixture).signInFlow,
	"step-up": (*pushFixture).stepUpFlow,
}

// removed reports a removal that took effect.
func removed(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusNoContent || rec.Code == http.StatusOK
}

// An approval ends with the phone that gave it; one another phone gave stands.
func TestApprovalEndsWithThePhone(t *testing.T) {
	t.Parallel()
	for how, remove := range removals {
		for what, start := range approvalFlows {
			t.Run(what+", removed "+how, func(t *testing.T) {
				t.Parallel()
				for _, tc := range []struct {
					name  string
					other bool
				}{{"its own approval", false}, {"another phone's approval", true}} {
					f, cleanup := newPushFixture(t)
					defer cleanup()
					otherID, otherKey := pairPhone(t, f.store, f.user.ID, "phone-2")
					cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
					flow := start(f, t, cookie)
					id, key := f.deviceID, f.devKey
					if tc.other {
						id, key = otherID, otherKey
					}
					if rec := f.respondTo(t, flow.challenge, id, signPush(t, key, id, flow.challenge, testIssuerOrigin, true, flow.challenge.MatchDigits)); rec.Code != http.StatusOK {
						t.Fatalf("approval = %d %s", rec.Code, rec.Body)
					}
					if rec := remove(t, f, cookie); !removed(rec) {
						t.Fatalf("removal = %d %s", rec.Code, rec.Body)
					}
					rec := flow.finish()
					if (rec.Code == http.StatusOK) != tc.other {
						t.Fatalf("%s: finish = %d %s", tc.name, rec.Code, rec.Body)
					}
					if (sessionCookie(rec) != nil) != (tc.other && what == "sign-in") {
						t.Fatalf("%s: session cookie = %v", tc.name, sessionCookie(rec))
					}
					if tc.other {
						if rec := flow.finish(); rec.Code == http.StatusOK {
							t.Fatal("an approval was used twice")
						}
					}
				}
			})
		}
	}
}

// Whichever of approval and removal is written first, nothing finishes after the removal.
func TestApprovalAndRemovalAtTheSameTime(t *testing.T) {
	t.Parallel()
	for what, start := range approvalFlows {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			for range 6 {
				f, cleanup := newPushFixture(t)
				pairPhone(t, f.store, f.user.ID, "phone-2")
				cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
				flow := start(f, t, cookie)
				signature := f.sign(t, flow.challenge, true, flow.challenge.MatchDigits)
				at := time.Now().UnixMilli()
				body := revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))
				gate := make(chan struct{})
				var wg sync.WaitGroup
				var removal *httptest.ResponseRecorder
				wg.Go(func() { <-gate; f.respondTo(t, flow.challenge, f.deviceID, signature) })
				wg.Go(func() { <-gate; removal = sendRevoke(f.server, f.deviceID, body) })
				close(gate)
				wg.Wait()
				if !removed(removal) {
					t.Fatalf("removal = %d %s", removal.Code, removal.Body)
				}
				rec := flow.finish()
				var reply struct{ Kind string }
				_ = json.Unmarshal(rec.Body.Bytes(), &reply)
				if sessionCookie(rec) != nil || reply.Kind == "grant" || rec.Code == http.StatusOK && reply.Kind != "pending" {
					t.Fatalf("finish after the removal = %d %s", rec.Code, rec.Body)
				}
				cleanup()
			}
		})
	}
}

// An approval can be written after the removal has committed: the phone was checked before.
func TestApprovalWrittenAfterTheRemoval(t *testing.T) {
	t.Parallel()
	for what, start := range approvalFlows {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f, cleanup := newPushFixture(t)
			defer cleanup()
			pairPhone(t, f.store, f.user.ID, "phone-2")
			cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
			flow := start(f, t, cookie)
			if rec := removals["by itself"](t, f, cookie); !removed(rec) {
				t.Fatalf("removal = %d %s", rec.Code, rec.Body)
			}
			if ok, err := f.store.ApproveMFAChallenge(flow.challenge.ID, f.deviceID); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if rec := flow.finish(); rec.Code == http.StatusOK || sessionCookie(rec) != nil {
				t.Fatalf("finish = %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// During a rolling update a replica from before the column approves without naming the phone.
func TestApprovalFromAnOlderReplicaFinishesOnce(t *testing.T) {
	t.Parallel()
	for what, start := range approvalFlows {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f, cleanup := newPushFixture(t)
			defer cleanup()
			flow := start(f, t, newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour)))
			if ok, err := f.store.TransitionMFAChallengeStatus(flow.challenge.ID, "pending", "approved"); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if rec := flow.finish(); rec.Code != http.StatusOK {
				t.Fatalf("finish = %d %s", rec.Code, rec.Body)
			}
			if ok, err := f.store.UseMFAApproval(flow.challenge.ID, f.user.ID); err != nil || ok {
				t.Fatal("used twice", ok, err)
			}
		})
	}
}

// A request signed before the phone paired again removes nothing, also with the same key.
func TestDeviceRevokeFromBeforeThePairing(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	at := time.Now().UnixMilli()
	captured := revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))
	time.Sleep(5 * time.Millisecond)
	dev, err := f.store.GetNativeDevice(f.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	again := *dev
	again.ID, again.PushToken = uuid.NewString(), "token"
	if err := f.store.UpsertNativeDevice(&again); err != nil {
		t.Fatal(err)
	}
	covRefused(t, sendRevoke(f.server, f.deviceID, captured), http.StatusBadRequest, "stale_request")
	if !deviceExists(t, f.store, f.deviceID) || len(deviceDeletions(t, f.store)) != 0 {
		t.Fatal("a request from before the pairing removed the phone")
	}
	at = time.Now().UnixMilli()
	if rec := sendRevoke(f.server, f.deviceID, revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))); rec.Code != http.StatusNoContent {
		t.Fatalf("a new request = %d %s", rec.Code, rec.Body)
	}
}
