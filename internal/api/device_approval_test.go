package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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

// pairAgain pairs the fixture's phone again in place, with another key or the one it has.
func (f *pushFixture) pairAgain(t *testing.T, sameKey bool) *httptest.ResponseRecorder {
	t.Helper()
	time.Sleep(2 * time.Millisecond) // the time of a pairing is kept in milliseconds
	if !sameKey {
		if id, _ := pairPhone(t, f.store, f.user.ID, "phone-1"); id != f.deviceID {
			t.Fatal("pairing again changed the id")
		}
	} else {
		dev, err := f.store.GetNativeDevice(f.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		again := *dev
		again.ID, again.PushToken = uuid.NewString(), "token"
		if err := f.store.UpsertNativeDevice(&again); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusNoContent)
	return rec
}

// removals are the ways a pairing ends.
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
	"by pairing again": func(t *testing.T, f *pushFixture, _ string) *httptest.ResponseRecorder {
		return f.pairAgain(t, false)
	},
	"by pairing again with the same key": func(t *testing.T, f *pushFixture, _ string) *httptest.ResponseRecorder {
		return f.pairAgain(t, true)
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

// An approval ends with the pairing that gave it; one another phone gave stands.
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

// Whichever of approval and the end of the pairing is written first, nothing finishes after it.
func TestApprovalAndRemovalAtTheSameTime(t *testing.T) {
	t.Parallel()
	for what, start := range approvalFlows {
		for _, again := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, pairing again %t", what, again), func(t *testing.T) {
				t.Parallel()
				for range 6 {
					f, cleanup := newPushFixture(t)
					pairPhone(t, f.store, f.user.ID, "phone-2")
					cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
					flow := start(f, t, cookie)
					signature := f.sign(t, flow.challenge, true, flow.challenge.MatchDigits)
					at := time.Now().UnixMilli()
					body := revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))
					var removal *httptest.ResponseRecorder
					atOnce(2, func(i int) {
						if i == 0 {
							f.respondTo(t, flow.challenge, f.deviceID, signature)
						} else if again {
							removal = f.pairAgain(t, false)
						} else {
							removal = sendRevoke(f.server, f.deviceID, body)
						}
					})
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
}

// The pairing can end between the check of the signature and the write of the approval. Then
// nothing is approved, and a phone that is paired still can.
func TestApprovalWrittenAfterThePairingEnded(t *testing.T) {
	t.Parallel()
	for how, remove := range removals {
		if how == "by pairing again with the same key" {
			continue // the key that signed is the paired one
		}
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			f, cleanup := newPushFixture(t)
			defer cleanup()
			otherID, otherKey := pairPhone(t, f.store, f.user.ID, "phone-2")
			dev, err := f.store.GetNativeDevice(f.deviceID)
			if err != nil {
				t.Fatal(err)
			}
			cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
			flow := f.signInFlow(t, cookie)
			if rec := remove(t, f, cookie); !removed(rec) {
				t.Fatalf("removal = %d %s", rec.Code, rec.Body)
			}
			if ok, err := f.store.ApproveMFAChallenge(flow.challenge.ID, dev.ID, dev.PublicKey); err != nil || ok {
				t.Fatal("approved with a pairing that has ended", ok, err)
			}
			if ch, err := f.store.GetMFAChallenge(flow.challenge.ID); err != nil || ch.Status != "pending" {
				t.Fatalf("challenge %+v %v", ch, err)
			}
			if rec := f.respondTo(t, flow.challenge, otherID, signPush(t, otherKey, otherID, flow.challenge, testIssuerOrigin, true, flow.challenge.MatchDigits)); rec.Code != http.StatusOK {
				t.Fatalf("the paired phone's approval = %d %s", rec.Code, rec.Body)
			}
			if rec := flow.finish(); rec.Code != http.StatusOK {
				t.Fatalf("finish = %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// Two requests that finish on one approval at the same time: one gets the session or grant.
func TestOneApprovalFinishesOnce(t *testing.T) {
	t.Parallel()
	for what, start := range approvalFlows {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f, cleanup := newPushFixture(t)
			defer cleanup()
			flow := start(f, t, newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour)))
			if rec := f.respondTo(t, flow.challenge, f.deviceID, f.sign(t, flow.challenge, true, flow.challenge.MatchDigits)); rec.Code != http.StatusOK {
				t.Fatalf("approval = %d %s", rec.Code, rec.Body)
			}
			recs := make([]*httptest.ResponseRecorder, 2)
			atOnce(len(recs), func(i int) { recs[i] = flow.finish() })
			if (recs[0].Code == http.StatusOK) == (recs[1].Code == http.StatusOK) {
				t.Fatalf("finished: %d %s, %d %s", recs[0].Code, recs[0].Body, recs[1].Code, recs[1].Body)
			}
		})
	}
	// Without the single-use token each of them also holds: the approval itself is used once.
	t.Run("the approval alone", func(t *testing.T) {
		t.Parallel()
		f, cleanup := newPushFixture(t)
		defer cleanup()
		for range 5 {
			now := time.Now().UTC()
			ch := &store.MFAChallenge{ID: uuid.NewString(), UserID: f.user.ID, MethodType: "push", MatchDigits: "12", DecoyDigitsJSON: "[]", Status: "pending", Purpose: "step_up", ExpiresAt: now.Add(time.Minute)}
			if err := f.store.CreateMFAChallenge(ch); err != nil {
				t.Fatal(err)
			}
			if rec := f.respondTo(t, ch, f.deviceID, f.sign(t, ch, true, ch.MatchDigits)); rec.Code != http.StatusOK {
				t.Fatalf("approval = %d %s", rec.Code, rec.Body)
			}
			var used atomic.Int32
			atOnce(4, func(int) {
				ok, err := f.store.UseMFAApproval(ch.ID, f.user.ID)
				if err != nil {
					t.Error(err)
				}
				if ok {
					used.Add(1)
				}
			})
			if n := used.Load(); n != 1 {
				t.Fatalf("used %d times", n)
			}
		}
	})
}

// atOnce runs n calls of fn at the same time and waits for them.
func atOnce(n int, fn func(int)) {
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { <-gate; fn(i) })
	}
	close(gate)
	wg.Wait()
}

// During a rolling update a replica from before version 60 approves without naming the phone.
// That approval finishes nothing, whether or not the phone is still paired. The person is told
// to start again, and that sends the phone a new request, which works.
func TestApprovalFromAnOlderReplicaIsRefused(t *testing.T) {
	t.Parallel()
	refusal := map[string]string{"sign-in": "mfa_not_approved", "step-up": "push_denied"}
	for what, start := range approvalFlows {
		for _, paired := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, still paired %v", what, paired), func(t *testing.T) {
				t.Parallel()
				f, cleanup := newPushFixture(t)
				defer cleanup()
				otherID, otherKey := pairPhone(t, f.store, f.user.ID, "phone-2")
				cookie := newSession(t, f.store, f.user, time.Now().UTC().Add(time.Hour))
				flow := start(f, t, cookie)
				if ok, err := f.store.TransitionMFAChallengeStatus(flow.challenge.ID, "pending", "approved"); err != nil || !ok {
					t.Fatal(ok, err)
				}
				id, key := f.deviceID, f.devKey
				if !paired {
					id, key = otherID, otherKey
					if rec := removals["by itself"](t, f, cookie); !removed(rec) {
						t.Fatalf("removal = %d %s", rec.Code, rec.Body)
					}
				}
				rec := flow.finish()
				if rec.Code == http.StatusOK || sessionCookie(rec) != nil || !strings.Contains(rec.Body.String(), `"error":"`+refusal[what]+`"`) {
					t.Fatalf("finish = %d %s", rec.Code, rec.Body)
				}
				again := start(f, t, cookie)
				if again.challenge.ID == flow.challenge.ID {
					t.Fatal("no new request")
				}
				if rec := f.respondTo(t, again.challenge, id, signPush(t, key, id, again.challenge, testIssuerOrigin, true, again.challenge.MatchDigits)); rec.Code != http.StatusOK {
					t.Fatalf("approval = %d %s", rec.Code, rec.Body)
				}
				if rec := again.finish(); rec.Code != http.StatusOK {
					t.Fatalf("second finish = %d %s", rec.Code, rec.Body)
				}
			})
		}
	}
}

// A request signed before the phone paired again removes nothing, also with the same key.
func TestDeviceRevokeFromBeforeThePairing(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	at := time.Now().UnixMilli()
	captured := revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))
	f.pairAgain(t, true)
	covRefused(t, sendRevoke(f.server, f.deviceID, captured), http.StatusBadRequest, "stale_request")
	if !deviceExists(t, f.store, f.deviceID) || len(deviceDeletions(t, f.store)) != 0 {
		t.Fatal("a request from before the pairing removed the phone")
	}
	at = time.Now().UnixMilli()
	if rec := sendRevoke(f.server, f.deviceID, revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at))); rec.Code != http.StatusNoContent {
		t.Fatalf("a new request = %d %s", rec.Code, rec.Body)
	}
}

// A phone whose clock is slow signs, just after pairing, a time before the pairing. It stays
// paired and is told that its clock may be the reason.
func TestDeviceRevokeWithASlowClock(t *testing.T) {
	t.Parallel()
	f, cleanup := newPushFixture(t)
	defer cleanup()
	f.pairAgain(t, true)
	at := time.Now().Add(-time.Minute).UnixMilli()
	rec := sendRevoke(f.server, f.deviceID, revokeBody(at, signRevoke(t, f.devKey, testIssuerOrigin, f.deviceID, at)))
	covRefused(t, rec, http.StatusBadRequest, "stale_request")
	if !strings.Contains(rec.Body.String(), "clock is slow") {
		t.Errorf("the answer doesn't name the clock: %s", rec.Body)
	}
	if !deviceExists(t, f.store, f.deviceID) || len(deviceDeletions(t, f.store)) != 0 {
		t.Fatal("the phone was removed")
	}
}
