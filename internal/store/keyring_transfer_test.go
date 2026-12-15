package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

var (
	testTransferRequest = KeyringTransferRequest{RecipientKey: strings.Repeat("A", 1622), Commit: strings.Repeat("B", 43)}
	testTransferPacket  = KeyringTransferPacket{Sealed: strings.Repeat("C", 1559), Signature: strings.Repeat("S", 86)}
	testApproverNonce   = strings.Repeat("a", 43)
	testApproverKey     = strings.Repeat("k", 43)
	testRequesterNonce  = strings.Repeat("n", 43)
)

// transferFixture is one account with two trusted browsers, each in its own session.
type transferFixture struct {
	s                   *Store
	o                   *OrgStore
	user                *User
	version             string
	approver, other     KeyringSession
	device, otherDevice KeyringWrapper
	untrusted           KeyringSession
}

func newTransferFixture(t *testing.T) *transferFixture {
	t.Helper()
	s, u := newStoreWithUser(t, "user")
	f := &transferFixture{s: s, o: s.DefaultOrg(), user: u, version: uuid.NewString()}
	f.approver, f.other, f.untrusted = keyringTestSession(t, s, u.ID), keyringTestSession(t, s, u.ID), keyringTestSession(t, s, u.ID)
	f.device, f.otherDevice = keyringTestWrapper("device"), keyringTestWrapper("device")
	f.otherDevice.DeviceHash = strings.Repeat("b", 64)
	if err := f.o.InitializeKeyring(f.approver, f.version, f.device, keyringTestWrapper("recovery"), keyringTestGrant(t, s, f.approver, "init"), nil); err != nil {
		t.Fatal(err)
	}
	if err := f.o.AddKeyringWrapper(f.other, f.version, f.otherDevice, keyringTestGrant(t, s, f.other, "add"), nil); err != nil {
		t.Fatal(err)
	}
	return f
}

// request makes a pending transfer from a fresh requesting session.
func (f *transferFixture) request(t *testing.T) (KeyringSession, string) {
	t.Helper()
	requester, id := keyringTestSession(t, f.s, f.user.ID), uuid.NewString()
	if expiry, err := f.o.RequestKeyringTransfer(requester, f.version, id, testTransferRequest, nil); err != nil || expiry <= time.Now().Unix() {
		t.Fatalf("request: %d, %v", expiry, err)
	}
	return requester, id
}

func (f *transferFixture) approve(t *testing.T, id string) error {
	t.Helper()
	return f.o.ApproveKeyringTransfer(f.approver, id, f.device.DeviceHash, testTransferPacket, keyringTestGrant(t, f.s, f.approver, "approve "+id), nil)
}

// advance moves a fresh transfer to state through the bound approver f.approver.
func (f *transferFixture) advance(t *testing.T, state string) (KeyringSession, string) {
	t.Helper()
	requester, id := f.request(t)
	steps := []struct {
		state string
		run   func() error
	}{
		{"nonce_set", func() error {
			return f.o.SetKeyringTransferNonce(f.approver, id, f.device.DeviceHash, testApproverNonce, testApproverKey, nil)
		}},
		{"revealed", func() error { return f.o.RevealKeyringTransfer(requester, id, testRequesterNonce, nil) }},
		{"approved", func() error { return f.approve(t, id) }},
	}
	for _, step := range steps {
		if state == "pending" {
			break
		}
		if err := step.run(); err != nil {
			t.Fatalf("advance to %s: %v", step.state, err)
		}
		if step.state == state {
			break
		}
	}
	return requester, id
}

func (f *transferFixture) state(t *testing.T, requester KeyringSession, id string) string {
	t.Helper()
	out, err := f.o.KeyringTransferStatus(requester, id)
	if errors.Is(err, sql.ErrNoRows) {
		return "missing"
	} else if err != nil {
		t.Fatal(err)
	}
	return out.State
}

// Ended transfers hold no key, commitment, nonce or packet.
func (f *transferFixture) assertWiped(t *testing.T) {
	t.Helper()
	if n := countRows(t, f.s, `SELECT count(*) FROM keyring_transfers WHERE state IN ('denied','cancelled','expired')
 AND (recipient_key<>'' OR request_commit<>'' OR approver_nonce<>'' OR approver_key<>'' OR requester_nonce<>''
 OR sealed<>'' OR packet_signature<>'')`); n != 0 {
		t.Fatalf("%d ended transfers kept secrets", n)
	}
}

func TestKeyringTransferOrderingAndSingleWrites(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	o := f.o
	missing := uuid.NewString()
	if err := o.SetKeyringTransferNonce(f.approver, missing, f.device.DeviceHash, testApproverNonce, testApproverKey, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("nonce before a stored commit: %v", err)
	}
	requester, id := f.request(t)
	if err := o.RevealKeyringTransfer(requester, id, testRequesterNonce, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("reveal before nonce: %v", err)
	}
	if err := f.approve(t, id); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("approve before reveal: %v", err)
	}
	if _, err := o.KeyringTransferReveal(f.approver, id, f.device.DeviceHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reveal read before binding: %v", err)
	}
	if got, err := o.KeyringTransferStatus(requester, id); err != nil || got != (KeyringTransferStatus{State: "pending"}) {
		t.Fatalf("pending status: %+v, %v", got, err)
	}
	// The approver's own request is never in its own list; the other device sees both.
	_, ownID := func() (KeyringSession, string) {
		own := uuid.NewString()
		if _, err := o.RequestKeyringTransfer(f.approver, f.version, own, testTransferRequest, nil); err != nil {
			t.Fatal(err)
		}
		return f.approver, own
	}()
	listed := func(p KeyringSession, hash string) []string {
		t.Helper()
		out, err := o.KeyringTransfers(p, hash)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, tr := range out {
			if tr.RecipientKey != testTransferRequest.RecipientKey || tr.Commit != testTransferRequest.Commit || tr.SignedIn <= 0 || tr.ExpiresAt <= time.Now().Unix() {
				t.Fatalf("listed entry %+v", tr)
			}
			ids = append(ids, tr.ID)
		}
		return ids
	}
	if ids := listed(f.approver, f.device.DeviceHash); len(ids) != 1 || ids[0] != id {
		t.Fatalf("approver list %v includes its own session's request %s", ids, ownID)
	}
	if ids := listed(f.other, f.otherDevice.DeviceHash); len(ids) != 2 {
		t.Fatalf("other list %v", ids)
	}
	if _, err := o.KeyringTransfers(f.untrusted, ""); !errors.Is(err, ErrKeyringDenied) {
		t.Fatalf("list without a device capability: %v", err)
	}
	if _, err := o.KeyringTransfers(f.other, f.device.DeviceHash); err != nil {
		t.Fatalf("a capability is per account, not per session: %v", err)
	}
	if err := o.SetKeyringTransferNonce(f.approver, ownID, f.device.DeviceHash, testApproverNonce, testApproverKey, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("approver set the nonce on its own session's request: %v", err)
	}
	if err := o.SetKeyringTransferNonce(f.untrusted, id, "", testApproverNonce, testApproverKey, nil); !errors.Is(err, ErrKeyringDenied) {
		t.Fatalf("nonce without a trusted device: %v", err)
	}

	if err := o.SetKeyringTransferNonce(f.approver, id, f.device.DeviceHash, testApproverNonce, testApproverKey, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		s    KeyringSession
		hash string
	}{{f.approver, f.device.DeviceHash}, {f.other, f.otherDevice.DeviceHash}} {
		if err := o.SetKeyringTransferNonce(p.s, id, p.hash, strings.Repeat("x", 43), testApproverKey, nil); !errors.Is(err, ErrKeyringConflict) {
			t.Fatalf("second nonce: %v", err)
		}
	}
	if got, _ := o.KeyringTransferStatus(requester, id); got != (KeyringTransferStatus{State: "nonce_set", ApproverNonce: testApproverNonce, ApproverKey: testApproverKey}) {
		t.Fatalf("nonce status %+v", got)
	}
	if ids := listed(f.other, f.otherDevice.DeviceHash); len(ids) != 1 || ids[0] != ownID {
		t.Fatalf("bound transfer still listed: %v", ids)
	}
	if _, err := o.KeyringTransferReveal(f.approver, id, f.device.DeviceHash); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("reveal read before the reveal must wait: %v", err)
	}
	if err := o.RevealKeyringTransfer(f.approver, id, testRequesterNonce, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("approver revealed for the requester: %v", err)
	}
	if err := o.RevealKeyringTransfer(requester, id, testRequesterNonce, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.RevealKeyringTransfer(requester, id, strings.Repeat("y", 43), nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("second reveal: %v", err)
	}
	if got, err := o.KeyringTransferReveal(f.approver, id, f.device.DeviceHash); err != nil || got != testRequesterNonce {
		t.Fatalf("bound approver reveal read: %q, %v", got, err)
	}
	if _, err := o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("claim before approval: %v", err)
	}
	if err := f.approve(t, id); err != nil {
		t.Fatal(err)
	}
	if err := f.approve(t, id); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("second approval: %v", err)
	}
	if _, err := o.ClaimKeyringTransfer(f.approver, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("approver claimed the requester's packet: %v", err)
	}
	if got, err := o.ClaimKeyringTransfer(requester, id, nil); err != nil || got != testTransferPacket {
		t.Fatalf("claim: %v", err)
	}
	if _, err := o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("second claim: %v", err)
	}
	if got := f.state(t, requester, id); got != "missing" {
		t.Fatalf("claimed transfer left %s", got)
	}
}

func TestKeyringTransferBoundApprover(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	o := f.o
	requester, id := f.advance(t, "nonce_set")
	if _, err := o.KeyringTransferReveal(f.other, id, f.otherDevice.DeviceHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("another device read the binding: %v", err)
	}
	if _, err := o.KeyringTransferReveal(f.approver, id, f.otherDevice.DeviceHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the bound session with another device: %v", err)
	}
	if _, err := o.KeyringTransferReveal(f.other, id, f.device.DeviceHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the bound device from another session: %v", err)
	}
	if err := o.RevealKeyringTransfer(requester, id, testRequesterNonce, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		s    KeyringSession
		hash string
	}{{f.other, f.otherDevice.DeviceHash}, {f.approver, f.otherDevice.DeviceHash}, {f.other, f.device.DeviceHash}} {
		if _, err := o.KeyringTransferReveal(c.s, id, c.hash); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unbound reveal read: %v", err)
		}
		g := keyringTestGrant(t, f.s, c.s, "approve")
		if err := o.ApproveKeyringTransfer(c.s, id, c.hash, testTransferPacket, g, nil); !errors.Is(err, ErrKeyringConflict) {
			t.Fatalf("unbound approval: %v", err)
		}
		if _, err := o.EndKeyringTransfer(c.s, id, c.hash, nil); !errors.Is(err, ErrKeyringConflict) {
			t.Fatalf("unbound deny: %v", err)
		}
	}
	if got := f.state(t, requester, id); got != "revealed" {
		t.Fatalf("refused actors changed the transfer: %s", got)
	}

	// Two devices race for the nonce: exactly one binds, and only it reads the reveal.
	for range 3 {
		requester, id := f.request(t)
		devices := []struct {
			s    KeyringSession
			hash string
		}{{f.approver, f.device.DeviceHash}, {f.other, f.otherDevice.DeviceHash}}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i, d := range devices {
			wg.Go(func() { errs[i] = o.SetKeyringTransferNonce(d.s, id, d.hash, testApproverNonce, testApproverKey, nil) })
		}
		wg.Wait()
		winner := -1
		for i, err := range errs {
			switch {
			case err == nil && winner == -1:
				winner = i
			case errors.Is(err, ErrKeyringConflict):
			default:
				t.Fatalf("nonce race: %v", errs)
			}
		}
		if winner == -1 {
			t.Fatalf("nonce race had no winner: %v", errs)
		}
		if err := o.RevealKeyringTransfer(requester, id, testRequesterNonce, nil); err != nil {
			t.Fatal(err)
		}
		w, l := devices[winner], devices[1-winner]
		if _, err := o.KeyringTransferReveal(w.s, id, w.hash); err != nil {
			t.Fatalf("winner reveal read: %v", err)
		}
		if _, err := o.KeyringTransferReveal(l.s, id, l.hash); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("loser reveal read: %v", err)
		}
		if _, err := o.EndKeyringTransfer(requester, id, "", nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKeyringTransferDenyAuthorization(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	type actor struct {
		name string
		hash func(requester KeyringSession) (KeyringSession, string)
	}
	actors := []actor{
		{"bound or first trusted device", func(KeyringSession) (KeyringSession, string) { return f.approver, f.device.DeviceHash }},
		{"another trusted device", func(KeyringSession) (KeyringSession, string) { return f.other, f.otherDevice.DeviceHash }},
		{"untrusted session", func(KeyringSession) (KeyringSession, string) { return f.untrusted, "" }},
		{"requester", func(r KeyringSession) (KeyringSession, string) { return r, "" }},
	}
	want := map[string][]string{ // per actor, the outcome from each state
		"pending":   {"denied", "denied", "refused", "cancelled"},
		"nonce_set": {"denied", "conflict", "refused", "cancelled"},
		"revealed":  {"denied", "conflict", "refused", "cancelled"},
		"approved":  {"conflict", "conflict", "refused", "cancelled"},
	}
	for _, state := range []string{"pending", "nonce_set", "revealed", "approved"} {
		for i, a := range actors {
			requester, id := f.advance(t, state)
			p, hash := a.hash(requester)
			ended, err := f.o.EndKeyringTransfer(p, id, hash, nil)
			got := ended
			switch {
			case errors.Is(err, ErrKeyringConflict):
				got = "conflict"
			case errors.Is(err, ErrKeyringDenied):
				got = "refused"
			case err != nil:
				t.Fatal(err)
			}
			if got != want[state][i] {
				t.Fatalf("%s ending a %s transfer: %s, want %s", a.name, state, got, want[state][i])
			}
			if after := f.state(t, requester, id); err == nil && after != ended || err != nil && after != state {
				t.Fatalf("%s from %s left %s", a.name, state, after)
			}
			if err == nil {
				if _, err := f.o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
					t.Fatalf("a packet was readable after %s: %v", ended, err)
				}
			} else if _, err := f.o.EndKeyringTransfer(requester, id, "", nil); state != "approved" && err != nil {
				t.Fatal(err)
			}
			f.assertWiped(t)
			mustExec(t, f.s, `DELETE FROM keyring_transfers WHERE state='approved'`)
			mustExec(t, f.s, `DELETE FROM keyring_transfer_ledger`)
		}
	}
}

// For every state, each pair of moves that may both start from it races: exactly one
// wins and the other gets a conflict, unless the winner's state allows the other next.
// Expiry wins by ending the transfer first.
// A new browser whose step-up, claim or opening fails after approval cancels, so its
// session can ask again at once instead of waiting out the expiry.
func TestKeyringTransferRequesterCancelsApproved(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	requester, id := f.advance(t, "approved")
	if _, err := f.o.EndKeyringTransfer(f.other, id, f.otherDevice.DeviceHash, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("another session ended an approved transfer: %v", err)
	}
	if _, err := f.o.EndKeyringTransfer(f.approver, id, f.device.DeviceHash, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("the approver denied an approved transfer: %v", err)
	}
	if _, err := f.o.RequestKeyringTransfer(requester, f.version, uuid.NewString(), testTransferRequest, nil); err == nil {
		t.Fatal("a second live request from the same session")
	}
	if ended, err := f.o.EndKeyringTransfer(requester, id, "", nil); err != nil || ended != "cancelled" {
		t.Fatalf("requester cancel of an approved transfer: %q, %v", ended, err)
	}
	if got := f.state(t, requester, id); got != "cancelled" {
		t.Fatalf("state after cancel: %s", got)
	}
	f.assertWiped(t)
	if _, err := f.o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("claim after cancel: %v", err)
	}
	if _, err := f.o.RequestKeyringTransfer(requester, f.version, uuid.NewString(), testTransferRequest, nil); err != nil {
		t.Fatalf("a new request after cancelling: %v", err)
	}

	// A claimed transfer is gone: nothing is left to cancel.
	requester, id = f.advance(t, "approved")
	if _, err := f.o.ClaimKeyringTransfer(requester, id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.o.EndKeyringTransfer(requester, id, "", nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("cancel after claim: %v", err)
	}
}

func TestKeyringTransferTerminalRaces(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	moves := map[string]func(requester KeyringSession, id string) error{
		"approve": func(_ KeyringSession, id string) error { return f.approve(t, id) },
		"deny": func(_ KeyringSession, id string) error {
			_, err := f.o.EndKeyringTransfer(f.approver, id, f.device.DeviceHash, nil)
			return err
		},
		"cancel": func(r KeyringSession, id string) error { _, err := f.o.EndKeyringTransfer(r, id, "", nil); return err },
		"reveal": func(r KeyringSession, id string) error {
			return f.o.RevealKeyringTransfer(r, id, testRequesterNonce, nil)
		},
		"claim": func(r KeyringSession, id string) error { _, err := f.o.ClaimKeyringTransfer(r, id, nil); return err },
		"expiry": func(r KeyringSession, id string) error {
			if _, err := f.s.db.Exec(`UPDATE keyring_transfers SET expires_at=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), id); err != nil {
				return err
			}
			// The next transfer operation on the account performs the move; it won only
			// if the transfer is now expired.
			out, err := f.o.KeyringTransferStatus(r, id)
			if errors.Is(err, sql.ErrNoRows) || err == nil && out.State != "expired" {
				return ErrKeyringConflict
			}
			return err
		},
	}
	enabled := map[string][]string{
		"pending":   {"deny", "cancel", "expiry"},
		"nonce_set": {"deny", "cancel", "reveal", "expiry"},
		"revealed":  {"approve", "deny", "cancel", "expiry"},
		"approved":  {"claim", "cancel", "expiry"},
	}
	next := map[string]string{"reveal": "revealed", "approve": "approved"}
	for state, names := range enabled {
		for i, a := range names {
			for _, b := range names[i+1:] {
				for range 2 {
					requester, id := f.advance(t, state)
					errs := map[string]error{}
					var mu sync.Mutex
					var wg sync.WaitGroup
					for _, name := range []string{a, b} {
						wg.Go(func() {
							err := moves[name](requester, id)
							mu.Lock()
							errs[name] = err
							mu.Unlock()
						})
					}
					wg.Wait()
					after := f.state(t, requester, id)
					label := fmt.Sprintf("%s: %s vs %s -> %v, %s", state, a, b, errs, after)
					for name, err := range errs {
						if err != nil && !errors.Is(err, ErrKeyringConflict) {
							t.Fatalf("%s: %s failed: %v", label, name, err)
						}
					}
					// Both win only when one move leads to a state that allows the other
					// (reveal, then deny); otherwise exactly one wins.
					follows := func(first, second string) bool {
						return slices.Contains(enabled[next[first]], second)
					}
					if errs[a] != nil && errs[b] != nil || errs[a] == nil && errs[b] == nil && !follows(a, b) && !follows(b, a) {
						t.Fatalf("%s: not exactly one winner", label)
					}
					x := a
					if a == "expiry" {
						x = b
					}
					// With expiry in the pair, the other move wins only if it came first;
					// otherwise the transfer is expired.
					if (a == "expiry" || b == "expiry") && errs[x] != nil && after != "expired" {
						t.Fatalf("%s: the move lost but the transfer did not expire", label)
					}
					if after == "expired" || after == "denied" || after == "cancelled" {
						if _, err := f.o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
							t.Fatalf("%s: claim after the end: %v", label, err)
						}
					}
					f.assertWiped(t)
					mustExec(t, f.s, `DELETE FROM keyring_transfers`)
					mustExec(t, f.s, `DELETE FROM keyring_transfer_ledger`)
				}
			}
		}
	}
}

func TestKeyringTransferTombstonesExpiryAndThrottle(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	o := f.o
	requester, id := f.advance(t, "approved")
	mustExec(t, f.s, `UPDATE keyring_transfers SET expires_at=1 WHERE id='`+id+`'`)
	if got := f.state(t, requester, id); got != "expired" {
		t.Fatalf("expired transfer reads %s", got)
	}
	f.assertWiped(t)
	if _, err := o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("expired packet claimed: %v", err)
	}
	// A tombstone keeps nothing secret and does not hold the session's one live slot.
	if expiry, err := o.RequestKeyringTransfer(requester, f.version, uuid.NewString(), testTransferRequest, nil); err != nil || expiry == 0 {
		t.Fatalf("new request beside a tombstone: %v", err)
	}
	if _, err := o.RequestKeyringTransfer(requester, f.version, uuid.NewString(), testTransferRequest, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("second live request from one session: %v", err)
	}
	if err := f.s.DeleteExpiredKeyringTransfers(); err != nil {
		t.Fatal(err)
	}
	if got := f.state(t, requester, id); got != "missing" {
		t.Fatalf("swept tombstone reads %s", got)
	}
	if got := f.state(t, f.untrusted, uuid.NewString()); got != "missing" {
		t.Fatalf("unknown transfer reads %s", got)
	}
	r2, denied := f.advance(t, "pending")
	if _, err := o.EndKeyringTransfer(f.other, denied, f.otherDevice.DeviceHash, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.state(t, r2, denied); got != "denied" {
		t.Fatalf("denied reads %s", got)
	}
	if got := f.state(t, f.approver, denied); got != "missing" {
		t.Fatalf("another session read the tombstone: %s", got)
	}
	// Four live requests per account.
	mustExec(t, f.s, `DELETE FROM keyring_transfers`)
	mustExec(t, f.s, `DELETE FROM keyring_transfer_ledger`)
	for range 4 {
		f.request(t)
	}
	if _, err := o.RequestKeyringTransfer(keyringTestSession(t, f.s, f.user.ID), f.version, uuid.NewString(), testTransferRequest, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("fifth live request: %v", err)
	}
	// Cancelling and recreating still counts: ten creations an hour.
	mustExec(t, f.s, `DELETE FROM keyring_transfers`)
	mustExec(t, f.s, `DELETE FROM keyring_transfer_ledger`)
	spammer := keyringTestSession(t, f.s, f.user.ID)
	for i := range 11 {
		id := uuid.NewString()
		_, err := o.RequestKeyringTransfer(spammer, f.version, id, testTransferRequest, nil)
		if i == 10 {
			if !errors.Is(err, ErrKeyringLimited) {
				t.Fatalf("eleventh creation in an hour: %v", err)
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.EndKeyringTransfer(spammer, id, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, f.s, `DELETE FROM keyring_transfers`)
	if _, err := o.RequestKeyringTransfer(keyringTestSession(t, f.s, f.user.ID), f.version, uuid.NewString(), testTransferRequest, nil); !errors.Is(err, ErrKeyringLimited) {
		t.Fatalf("the ledger outlived the transfers: %v", err)
	}
	mustExec(t, f.s, fmt.Sprintf(`UPDATE keyring_transfer_ledger SET created_at=%d`, time.Now().Add(-time.Hour-time.Second).Unix()))
	if err := f.s.DeleteExpiredKeyringTransfers(); err != nil || countRows(t, f.s, `SELECT count(*) FROM keyring_transfer_ledger`) != 0 {
		t.Fatalf("hour-old ledger rows survived the sweep: %v", err)
	}
	f.request(t)
}

func TestKeyringTransferRevocationRestoreAndDeletion(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	o := f.o
	requester, id := f.advance(t, "approved")
	if err := o.RevokeKeyringWrapper(f.approver, f.device.ID, false, keyringTestGrant(t, f.s, f.approver, "revoke"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) {
		t.Fatalf("revoked device's approval survived: %v", err)
	}
	if got := f.state(t, requester, id); got != "missing" {
		t.Fatalf("revoked approval reads %s", got)
	}
	r2, _ := f.request(t)
	if err := o.RevokeSession(f.user.ID, r2.SessionID, nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, f.s, `SELECT count(*) FROM keyring_transfers`); n != 0 {
		t.Fatal("signing out the requester left its transfer")
	}
	f.request(t)
	if _, err := f.s.ApplyRestoredState(time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if countRows(t, f.s, `SELECT count(*) FROM keyring_transfers`) != 0 {
		t.Fatal("restore must delete requests")
	}
	if err := o.DeleteUserWithSyncEvents(f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"keyrings", "keyring_wrappers", "keyring_transfer_ledger"} {
		if countRows(t, f.s, `SELECT count(*) FROM `+table) != 0 {
			t.Fatalf("user deletion retained %s", table)
		}
	}
}

// expiredAudits counts the system rows recording transfer id's expiry from state.
func expiredAudits(t *testing.T, s *Store, id, state string) int {
	t.Helper()
	return countRows(t, s, `SELECT count(*) FROM audit_events WHERE org_id='`+string(DefaultOrgID)+`' AND actor_id='expiry'
 AND action='keyring.transfer_expired' AND target_type='keyring' AND target_id='`+id+`' AND details_json LIKE '%"state":"`+state+`"%'`)
}

func TestKeyringTransferExpiryIsAudited(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	// A claim after expiry gets no packet, and the failed claim does not undo the expiry.
	requester, id := f.advance(t, "approved")
	mustExec(t, f.s, `UPDATE keyring_transfers SET expires_at=1 WHERE id=?`, id)
	if sealed, err := f.o.ClaimKeyringTransfer(requester, id, nil); !errors.Is(err, ErrKeyringConflict) || sealed != (KeyringTransferPacket{}) {
		t.Fatalf("claim after expiry: %q, %v", sealed, err)
	}
	if n := countRows(t, f.s, `SELECT count(*) FROM keyring_transfers WHERE id='`+id+`' AND state='expired' AND sealed=''`); n != 1 {
		t.Fatal("an expired approved transfer left no tombstone, or kept its packet")
	}
	if expiredAudits(t, f.s, id, "approved") != 1 {
		t.Fatal("request-driven expiry wrote no audit row")
	}
	f.assertWiped(t)

	// Housekeeping, on two replicas at once: each due transfer expires exactly once,
	// audited, before any tombstone is swept. Nothing live or not yet due is removed.
	_, due := f.advance(t, "approved")
	_, notDue := f.advance(t, "nonce_set")
	r3, denied := f.request(t)
	if _, err := f.o.EndKeyringTransfer(r3, denied, "", nil); err != nil {
		t.Fatal(err)
	}
	mustExec(t, f.s, `UPDATE keyring_transfers SET expires_at=1 WHERE id=?`, due)
	for _, err := range race(replicasOf(t, f.s, 2), 2, func(_ int, s *Store) error { return s.DeleteExpiredKeyringTransfers() }) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if expiredAudits(t, f.s, due, "approved") != 1 {
		t.Fatal("housekeeping expired an approved transfer without exactly one audit row")
	}
	if n := countRows(t, f.s, `SELECT count(*) FROM keyring_transfers WHERE id IN ('`+id+`','`+due+`')`); n != 0 {
		t.Fatalf("%d tombstones past their expiry survived the sweep", n)
	}
	if n := countRows(t, f.s, `SELECT count(*) FROM keyring_transfers WHERE id IN ('`+notDue+`','`+denied+`')`); n != 2 {
		t.Fatal("housekeeping removed a transfer or tombstone before its expiry")
	}
}

// Two handles on one database stand in for two replicas.
func TestKeyringTransferThrottleUnderContention(t *testing.T) {
	t.Parallel()
	f := newTransferFixture(t)
	replicas := replicasOf(t, f.s, 2)

	// One requesting session, many concurrent requests: exactly one is live.
	requester := keyringTestSession(t, f.s, f.user.ID)
	created := 0
	for _, err := range race(replicas, 8, func(_ int, s *Store) error {
		_, err := s.DefaultOrg().RequestKeyringTransfer(requester, f.version, uuid.NewString(), testTransferRequest, nil)
		return err
	}) {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrKeyringConflict):
			t.Fatal(err)
		}
	}
	if created != 1 || countRows(t, f.s, `SELECT count(*) FROM keyring_transfers WHERE request_session='`+requester.SessionID+`'`) != 1 {
		t.Fatalf("%d concurrent requests from one session were created", created)
	}

	// Eight creations this hour, then four sessions race for the last two: the shared
	// ledger admits exactly ten.
	mustExec(t, f.s, `DELETE FROM keyring_transfers`)
	mustExec(t, f.s, `DELETE FROM keyring_transfer_ledger`)
	for range maxKeyringTransfersPerHour - 2 {
		mustExec(t, f.s, `INSERT INTO keyring_transfer_ledger(org_id,user_id,id,created_at) VALUES(?,?,?,?)`,
			string(DefaultOrgID), f.user.ID, uuid.NewString(), time.Now().Unix())
	}
	sessions := make([]KeyringSession, maxKeyringTransfers)
	for i := range sessions {
		sessions[i] = keyringTestSession(t, f.s, f.user.ID)
	}
	created = 0
	for _, err := range race(replicas, len(sessions)/len(replicas), func(i int, s *Store) error {
		_, err := s.DefaultOrg().RequestKeyringTransfer(sessions[i], f.version, uuid.NewString(), testTransferRequest, nil)
		return err
	}) {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrKeyringLimited):
			t.Fatal(err)
		}
	}
	if created != 2 || countRows(t, f.s, `SELECT count(*) FROM keyring_transfer_ledger`) != maxKeyringTransfersPerHour {
		t.Fatalf("%d of the last two creations admitted under contention", created)
	}
}
