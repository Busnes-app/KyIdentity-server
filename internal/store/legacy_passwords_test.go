package store

import (
	"encoding/base64"
	"testing"
)

// The vector web/src/legacyHash.test.ts pins: the browser's H for this salt and these
// parameters must equal the hash the server stored.
func TestParseLegacyHashVector(t *testing.T) {
	salt, params, h, err := parseLegacyHash("$argon2id$v=19$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w")
	if err != nil || salt != "a3lpZGVudGl0eS1zYWx0IQ" || params != "m=65536,t=3,p=4" || base64.RawURLEncoding.EncodeToString(h) != "kZPlnVd8WYSZ74MIMu4_7By-1k-rQ07BWx3dfBnMp7w" {
		t.Fatalf("%q %q %x %v", salt, params, h, err)
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=65536,t=3,p=4$a3lp$kZPl", "$argon2id$v=16$m=65536,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w", "$argon2id$v=19$m=0,t=3,p=4$a3lpZGVudGl0eS1zYWx0IQ$kZPlnVd8WYSZ74MIMu4/7By+1k+rQ07BWx3dfBnMp7w"} {
		if _, _, _, err := parseLegacyHash(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
