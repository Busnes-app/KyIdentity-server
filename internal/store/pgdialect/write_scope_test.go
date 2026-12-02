package pgdialect

import (
	"slices"
	"testing"
)

func TestOrgLockKeysHaveCanonicalOrder(t *testing.T) {
	keys := orgLockKeys(writerLockKey, []string{"east", "west", "north"})
	reversed := orgLockKeys(writerLockKey, []string{"north", "west", "east", "west"})
	if len(keys) != 3 || !slices.IsSorted(keys) || !slices.Equal(keys, reversed) {
		t.Fatalf("lock order depended on input order or duplicates: %v, %v", keys, reversed)
	}
}

func TestUserLockKeysHaveTheirOwnNamespace(t *testing.T) {
	keys := userLockKeys(writerLockKey, []string{"user:a", "browser:b", "user:a"})
	if len(keys) != 2 || !slices.IsSorted(keys) {
		t.Fatalf("keys not sorted and distinct: %v", keys)
	}
	for _, k := range keys {
		if hi := uint32(k >> 32); hi < 0xc000_0000 || hi > 0xdfff_ffff {
			t.Fatalf("principal key %x outside its namespace", k)
		}
	}
	if org := orgLockKeys(writerLockKey, []string{"a"})[0]; org>>63 != 0 {
		t.Fatalf("org key %x left the non-negative half", org)
	}
}
