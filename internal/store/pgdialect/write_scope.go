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

type writeUserKey struct{}

type userScope struct {
	org  string
	keys []string
}

// WithWriteUser scopes a write to one principal's rows: the writer key and org's key in
// shared mode, then each of keys exclusively. Global and org writers still exclude it;
// writers for other principals of the same org do not. org "" takes no org key.
func WithWriteUser(ctx context.Context, org string, keys ...string) context.Context {
	return context.WithValue(ctx, writeUserKey{}, userScope{org, keys})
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

// userLockKeys are in their own part of the two-int namespace (high word 0xC... to 0xD...),
// apart from orgs (non-negative), requests (0x8... to 0xB...) and revisions (-1).
func userLockKeys(writer int64, keys []string) []uint64 {
	out := make([]uint64, 0, len(keys))
	for _, key := range keys {
		h := lockHash(writer, "principal:"+key)
		hi := uint64(uint32(h>>32)&0x1fff_ffff | 0xc000_0000)
		out = append(out, hi<<32|h&0xffff_ffff)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
