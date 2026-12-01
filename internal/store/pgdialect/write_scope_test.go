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
