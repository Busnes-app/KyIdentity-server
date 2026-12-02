// Package opaque is the server side of OPAQUE (RFC 9807) password sign-in. The server
// never sees the password: it evaluates the OPRF on a blinded input, stores the
// client's registration record and checks the client's key-exchange MAC.
// Design: docs/superpowers/specs/2026-12-01-opaque-design.md.
package opaque

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"

	bopaque "github.com/bytemare/opaque"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
)

// Version 1 of the configuration (spec §2.1). Any change to it, the KSF or the key
// derivation is a new version with re-registration.
const Version = 1

// KSF is the client-side Argon2id setting for Version. The server never runs it; it
// tells clients which parameters to use. Salt is RFC 9807's 16 zero bytes, output 64.
var KSF = struct {
	MemoryKiB, Time, Threads uint32
}{65536, 3, 4}

var (
	// ErrInput means a message or record from the client didn't decode or validate.
	ErrInput = errors.New("opaque: malformed message")
	// ErrAuth means the client's KE3 didn't verify: wrong password, unknown account,
	// or a tampered exchange. Callers must not tell these apart.
	ErrAuth = errors.New("opaque: authentication failed")
)

// Config returns the RFC 9807 configuration for Version: ristretto255-SHA512 OPRF and
// 3DH, HKDF/HMAC/SHA-512, Argon2id, empty context.
func Config() *bopaque.Configuration { return bopaque.DefaultConfiguration() }

// Server holds one install's OPAQUE key material, derived from the encryption key.
type Server struct {
	skm        *bopaque.ServerKeyMaterial // read-only after NewServer
	publicKey  []byte
	fakeIDKey  []byte
	fakeRecord []byte
}

// NewServer derives the OPRF seed, the AKE key pair and the fake-record secrets from
// the install's encryption key (spec §3.1).
func NewServer(encKey []byte) (*Server, error) {
	if len(encKey) < 32 {
		return nil, errors.New("opaque: encryption key too short")
	}
	conf := Config()
	g := conf.AKE.Group()
	sk := g.HashToScalar(crypto.DeriveKey(encKey, "kyidentity:opaque:v1:ake-key"), []byte("kyidentity-opaque-v1-ake"))
	seed := append(crypto.DeriveKey(encKey, "kyidentity:opaque:v1:oprf-seed:0"),
		crypto.DeriveKey(encKey, "kyidentity:opaque:v1:oprf-seed:1")...) // Nh = 64
	pk := g.Base().Multiply(sk).Encode()
	skm := &bopaque.ServerKeyMaterial{PrivateKey: sk, PublicKeyBytes: pk, OPRFGlobalSeed: seed}

	s := &Server{skm: skm, publicKey: pk, fakeIDKey: crypto.DeriveKey(encKey, "kyidentity:opaque:v1:fake-id")}
	// One fake record per install (RFC 9807 §6.3.2.2): a secret, fixed client key and
	// masking key, and an all-zero envelope, so unknown accounts answer like real ones.
	fsk := g.HashToScalar(crypto.DeriveKey(encKey, "kyidentity:opaque:v1:fake-client-key"), []byte("kyidentity-opaque-v1-fake"))
	mask := append(crypto.DeriveKey(encKey, "kyidentity:opaque:v1:fake-mask:0"),
		crypto.DeriveKey(encKey, "kyidentity:opaque:v1:fake-mask:1")...)
	s.fakeRecord = append(append(g.Base().Multiply(fsk).Encode(), mask...), make([]byte, 32+64)...)
	if _, err := s.server(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) server() (*bopaque.Server, error) {
	conf := Config()
	srv, err := conf.Server()
	if err != nil {
		return nil, err
	}
	return srv, srv.SetKeyMaterial(s.skm)
}

// PublicKey is the server's static AKE public key.
func (s *Server) PublicKey() []byte { return append([]byte(nil), s.publicKey...) }

// FakeCredentialID is the credential identifier used for an unknown username, so
// repeated probes for one name see one OPRF key, as a real account would.
func (s *Server) FakeCredentialID(username string) []byte {
	m := hmac.New(sha256.New, s.fakeIDKey)
	m.Write([]byte(strings.ToLower(username)))
	return m.Sum(nil)
}

// RegistrationResponse answers a client's registration request for credentialID,
// which must be the account's stable, never-reused ID.
func (s *Server) RegistrationResponse(credentialID, request []byte) ([]byte, error) {
	srv, err := s.server()
	if err != nil {
		return nil, err
	}
	req, err := srv.Deserialize.RegistrationRequest(request)
	if err != nil {
		return nil, ErrInput
	}
	resp, err := srv.RegistrationResponse(req, credentialID, nil)
	if err != nil {
		return nil, ErrInput
	}
	return resp.Serialize(), nil
}

// CheckRecord validates a registration record before it is stored.
func (s *Server) CheckRecord(record []byte) error {
	srv, err := s.server()
	if err != nil {
		return err
	}
	if _, err := srv.Deserialize.RegistrationRecord(record); err != nil {
		return ErrInput
	}
	return nil
}

// LoginStart answers KE1. A nil record (unknown, locked or refused account) uses the
// install's fake record, and the caller passes FakeCredentialID. The returned state
// (client MAC and session key) must be kept server-side, sealed, until LoginFinish.
func (s *Server) LoginStart(credentialID, record, ke1 []byte) (ke2, state []byte, err error) {
	srv, err := s.server()
	if err != nil {
		return nil, nil, err
	}
	if record == nil {
		record = s.fakeRecord
	}
	rec, err := srv.Deserialize.RegistrationRecord(record)
	if err != nil {
		return nil, nil, ErrInput
	}
	k1, err := srv.Deserialize.KE1(ke1)
	if err != nil {
		return nil, nil, ErrInput
	}
	k2, out, err := srv.GenerateKE2(k1, &bopaque.ClientRecord{RegistrationRecord: rec, CredentialIdentifier: credentialID})
	if err != nil {
		return nil, nil, ErrInput
	}
	return k2.Serialize(), append(append([]byte(nil), out.ClientMAC...), out.SessionSecret...), nil
}

// LoginFinish checks KE3 against the state from LoginStart and returns the session key.
func (s *Server) LoginFinish(state, ke3 []byte) ([]byte, error) {
	srv, err := s.server()
	if err != nil {
		return nil, err
	}
	n := Config().MAC.Size()
	if len(state) != 2*n {
		return nil, ErrInput
	}
	k3, err := srv.Deserialize.KE3(ke3)
	if err != nil {
		return nil, ErrAuth
	}
	if err := srv.LoginFinish(k3, state[:n]); err != nil {
		return nil, ErrAuth
	}
	return append([]byte(nil), state[n:]...), nil
}
