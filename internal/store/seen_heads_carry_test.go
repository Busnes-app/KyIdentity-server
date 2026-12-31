package store

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// After a raise the record goes on: with its pinned key, or with the first append, both signed for
// the new generation and no lower one.
func TestSeenHeadsGoOnAfterARaise(t *testing.T) {
	requirePostgres(t)
	f := newSeenFixture(t)
	first := seenTestAccount(t, f.s) // has no record yet
	now := time.Now().UTC()
	f.appendN(0, 2, now)
	raise := SeenRaiseOptions{To: 1000, Users: []string{f.user.ID, first.user.ID}}
	audit := fenceAudit()
	audit.Action = "system.seen_heads_generation_raised"
	if _, err := f.s.RaiseSeenGeneration(audit, raise); !errors.Is(err, ErrSeenRaise) {
		t.Fatal("raised without a restore:", err)
	}
	if _, err := f.s.FenceRestoredDatabase(fenceAudit(), false, false, true); err != nil {
		t.Fatal(err)
	}
	if report, err := f.s.RaiseSeenGeneration(audit, raise); err != nil || report != (SeenRaiseReport{Raised: 2}) {
		t.Fatal(report, err)
	}
	at := func(generation int64) SeenVerify {
		return func(key []byte, g int64) bool { return bytes.Equal(key, accountKey) && g == generation }
	}
	for name, p := range map[string]seenFixture{"with a record": f.withNewToken(), "without one": first.withNewToken()} {
		page, err := p.org.SeenHeadsRead(p.caller(), 0, 0, now)
		if err != nil || page.RecordKey.Generation != 1000 {
			t.Fatalf("%s: %+v, %v", name, page, err)
		}
		before, link := SeenHeadsZero, SeenLink{Sequence: 1, Record: digestHex([]byte("next"))}
		if page.Head != nil {
			before, link.Sequence, link.Previous = page.Head.Hash, page.Head.Sequence+1, page.Head.Hash
		}
		for _, generation := range []int64{0, 1000} {
			_, _, err := p.org.SeenHeadsAppend(p.caller(), before, 0, link, "c2VhbGVk", SeenReserveNone, accountKey, at(generation), noSign, now)
			if (err == nil) != (generation == 1000) {
				t.Fatalf("%s: an append for generation %d: %v", name, generation, err)
			}
		}
	}
}
