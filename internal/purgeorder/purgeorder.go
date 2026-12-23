// Package purgeorder signs the orders with which a KyPost database erases the mail of a
// deleted org or an erased member (docs/SUITE-DIRECTORY.md, "Purge orders"). It holds the only
// keys that can: KyPost's servers have none, and its database pins the public halves. An order
// needs both signatures, Ed25519 and SLH-DSA-SHA2-192s (FIPS 205), over the same bytes.
package purgeorder

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// head is the first line of every order: its purpose and version, so that a signature
	// under these keys is never one of anything else.
	head = "kypost-purge-order/2\n"
	// keyLine starts every line of the key file, so that a key made for another purpose does
	// not load here.
	keyLine  = "kypost-purge-key/1"
	scheme   = slhdsa.SHA2_192s
	maxOrder = 4096 // as the database accepts
)

// Order is what KyIdentity signs. KyPost's database (sys_authorize_purge) accepts exactly
// these keys, for five minutes from IssuedAt and once for each Nonce.
type Order struct {
	Kind       string `json:"kind"` // org or member
	OrgID      string `json:"org_id"`
	Issuer     string `json:"issuer"`  // '' for an org
	Subject    string `json:"subject"` // '' for an org
	Database   string `json:"database"`
	Cell       string `json:"cell"`
	ListSHA256 string `json:"list_sha256"`
	ListCount  int    `json:"list_count"`
	Nonce      string `json:"nonce"`
	IssuedAt   int64  `json:"issued_at"`
}

// Bytes is what is signed.
func (o Order) Bytes() ([]byte, error) {
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	if len(head)+len(b) > maxOrder {
		return nil, errors.New("purge order: too long")
	}
	return append([]byte(head), b...), nil
}

// Signed is one signed order as KyPost gets it.
type Signed struct {
	Order   []byte `json:"order"`
	KeyID   int16  `json:"key_id"`
	Ed25519 []byte `json:"ed25519"`
	SLHDSA  []byte `json:"slhdsa"`
}

// Hash names the order in both products' audit logs.
func (s Signed) Hash() string {
	sum := sha256.Sum256(s.Order)
	return hex.EncodeToString(sum[:])
}

// Verify checks both signatures against the public half.
func (s Signed) Verify(pub PublicKey) bool {
	slh := slhdsa.PublicKey{ID: scheme}
	return len(pub.Ed25519) == ed25519.PublicKeySize && slh.UnmarshalBinary(pub.SLHDSA) == nil &&
		ed25519.Verify(pub.Ed25519, s.Order, s.Ed25519) && slhdsa.Verify(&slh, slhdsa.NewMessage(s.Order), s.SLHDSA, nil)
}

// PublicKey is what a cell's KyPost database pins.
type PublicKey struct {
	ID      int16
	Cell    string
	Ed25519 ed25519.PublicKey
	SLHDSA  []byte
}

// Line is the line for `kypost-server shared-v2 provision --purge-verify-keys`.
func (p PublicKey) Line() string {
	return fmt.Sprintf("%d %s %x %x", p.ID, p.Cell, []byte(p.Ed25519), p.SLHDSA)
}

type key struct {
	public PublicKey
	ed     ed25519.PrivateKey
	slh    slhdsa.PrivateKey
}

// Signer has at most one key for each cell. The zero of *Signer (nil) has none.
type Signer struct {
	keys map[string]*key
	busy chan struct{}
}

// ErrNoKey: this KyIdentity has no purge key for the cell.
var ErrNoKey = errors.New("purge order: no key for this cell")

// cellName is store.ValidHomeRegion's slug: an org's cell is its home region.
var cellName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// NewKey makes the line of a new key.
func NewKey(id int16, cell string) (line string, pub PublicKey, err error) {
	if id < 1 || !cellName.MatchString(cell) {
		return "", pub, errors.New("a purge key needs an ID from 1 to 32767 and the name of a cell")
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", pub, err
	}
	_, slh, err := slhdsa.GenerateKey(rand.Reader, scheme)
	if err != nil {
		return "", pub, err
	}
	raw, err := slh.MarshalBinary()
	if err != nil {
		return "", pub, err
	}
	line = fmt.Sprintf("%s %d %s %s %s\n", keyLine, id, cell, base64.StdEncoding.EncodeToString(ed.Seed()), base64.StdEncoding.EncodeToString(raw))
	s, err := Parse([]byte(line))
	if err != nil {
		return "", pub, err
	}
	return line, s.Public()[0], nil
}

// Load reads a key file. It must be a regular file that nobody but its owner can write and
// nobody outside its group can read.
func Load(path string) (*Signer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("expected a regular file readable only by owner or group and writable only by owner")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("expected a file of at most 64 KiB")
	}
	return Parse(raw)
}

// Parse reads the lines "kypost-purge-key/1 <key id> <cell> <base64 Ed25519 seed> <base64
// SLH-DSA-SHA2-192s private key>". No error names key material.
func Parse(raw []byte) (*Signer, error) {
	s := &Signer{keys: map[string]*key{}, busy: make(chan struct{}, 1)}
	n := 0
	for line := range strings.Lines(string(raw)) {
		n++
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("line %d: %s", n, why) }
		f := strings.Fields(line)
		if len(f) != 5 || f[0] != keyLine {
			return nil, bad("expected " + keyLine + ", a key ID, a cell and two keys")
		}
		id, err := strconv.ParseInt(f[1], 10, 16)
		if err != nil || id < 1 || !cellName.MatchString(f[2]) {
			return nil, bad("expected a key ID from 1 to 32767 and a cell")
		}
		if s.keys[f[2]] != nil {
			return nil, bad("a second key for the cell " + f[2])
		}
		seed, err := base64.StdEncoding.DecodeString(f[3])
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, bad("the Ed25519 seed is not 32 bytes of base64")
		}
		private, err := base64.StdEncoding.DecodeString(f[4])
		k := &key{ed: ed25519.NewKeyFromSeed(seed), slh: slhdsa.PrivateKey{ID: scheme}}
		if err != nil || k.slh.UnmarshalBinary(private) != nil {
			return nil, bad("the SLH-DSA-SHA2-192s private key is not 96 bytes of base64")
		}
		pub, err := k.slh.PublicKey().MarshalBinary()
		if err != nil {
			return nil, bad("the SLH-DSA-SHA2-192s private key has no public half")
		}
		k.public = PublicKey{ID: int16(id), Cell: f[2], Ed25519: k.ed.Public().(ed25519.PublicKey), SLHDSA: pub}
		s.keys[f[2]] = k
	}
	if len(s.keys) == 0 {
		return nil, errors.New("the file has no key")
	}
	return s, nil
}

// Public is the public half of every key, by cell.
func (s *Signer) Public() []PublicKey {
	if s == nil {
		return nil
	}
	var out []PublicKey
	for _, k := range s.keys {
		out = append(out, k.public)
	}
	slices.SortFunc(out, func(a, b PublicKey) int { return strings.Compare(a.Cell, b.Cell) })
	return out
}

// Has reports whether an order for this cell can be signed.
func (s *Signer) Has(cell string) bool { return s != nil && s.keys[cell] != nil }

// Sign signs o for its cell, with a new nonce and the current time. It makes one signature at
// a time, because the SLH-DSA one keeps a core busy for over a second; ctx ends the wait. The
// caller holds no transaction.
func (s *Signer) Sign(ctx context.Context, o Order) (Signed, error) {
	if !s.Has(o.Cell) {
		return Signed{}, ErrNoKey
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	case <-ctx.Done():
		return Signed{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Signed{}, err
	}
	o.Nonce, o.IssuedAt = rand.Text(), time.Now().Unix()
	raw, err := o.Bytes()
	if err != nil {
		return Signed{}, err
	}
	k := s.keys[o.Cell]
	slh, err := slhdsa.SignRandomized(&k.slh, rand.Reader, slhdsa.NewMessage(raw), nil)
	if err != nil {
		return Signed{}, err
	}
	out := Signed{Order: raw, KeyID: k.public.ID, Ed25519: ed25519.Sign(k.ed, raw), SLHDSA: slh}
	// Also a computing fault or a damaged key file must not leave here as a signature.
	if !out.Verify(k.public) {
		return Signed{}, errors.New("purge order: the signature does not verify")
	}
	return out, nil
}
