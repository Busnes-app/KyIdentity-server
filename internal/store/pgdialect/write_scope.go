package pgdialect

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strconv"
)

type writeOrgsKey struct{}

// WithWriteOrgs scopes a write transaction. Without orgs the old exclusive key is used.
func WithWriteOrgs(ctx context.Context, orgs ...string) context.Context {
	return context.WithValue(ctx, writeOrgsKey{}, orgs)
}

func lockHash(writer int64, key string) uint64 {
	hash := sha256.Sum256([]byte(strconv.FormatInt(writer, 10) + ":" + key))
	return binary.BigEndian.Uint64(hash[:])
}

// RequestLockKey is in a separate part of the two-int namespace from orgs and revisions.
func RequestLockKey(writer int64, tokenID, key string) (int32, int32) {
	h := lockHash(writer, tokenID+":"+key)
	return int32(uint32(h>>32)&0x3fff_ffff | 0x8000_0000), int32(h)
}

func orgLockKeys(writer int64, orgs []string) []uint64 {
	keys := make([]uint64, 0, len(orgs))
	for _, org := range orgs {
		keys = append(keys, lockHash(writer, org)>>1)
	}
	// Sort the actual lock IDs, not the org IDs: a hash collision must not invert the order.
	slices.Sort(keys)
	return slices.Compact(keys)
}
