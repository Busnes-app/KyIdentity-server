package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// An independent Go reference for KYT3 (docs/KEYRING.md "Approve a new device"). The
// server never computes these; the browsers do. Both check testdata/keyring_kyt3.json.

const kyt3VectorsFile = "testdata/keyring_kyt3.json"

func kyt3Transcript(t *testing.T, c xwingWireContext, id, recipient string) []byte {
	return wireJSON(t, append(c.prefix("transfer-sas/3"), id, recipient))
}

func kyt3Labelled(label string, transcript []byte, parts ...[]byte) []byte {
	out := append([]byte(label+"\x00"), transcript...)
	out = append(out, 0)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func kyt3Hash(label string, transcript []byte, parts ...[]byte) []byte {
	h := sha256.Sum256(kyt3Labelled(label, transcript, parts...))
	return h[:]
}

func kyt3Commit(transcript, nN []byte) []byte {
	return kyt3Hash("kyidentity/keyring-transfer/3/commit", transcript, nN)
}

// kyt3SAS returns the six digits and the index of the word that produced them.
func kyt3SAS(transcript, nN, nA, vkA []byte) (string, int) {
	h := kyt3Hash("kyidentity/keyring-transfer/3/sas", transcript, nN, nA, vkA)
	for i := 0; i < 8; i++ {
		if w := binary.BigEndian.Uint32(h[4*i:]); w < 4_294_000_000 {
			return fmt.Sprintf("%06d", w%1_000_000), i
		}
	}
	return "", -1
}

func kyt3Info(transcript, nN, nA, vkA []byte) []byte {
	return kyt3Labelled("kyidentity/keyring-transfer/3", transcript, nN, nA, vkA)
}

// kyt3PacketMessage is what the approver signs: the sealed packet under everything both
// browsers pinned.
func kyt3PacketMessage(transcript, nN, nA, vkA, sealed []byte) []byte {
	return kyt3Labelled("kyidentity/keyring-transfer/3/packet", transcript, nN, nA, vkA, sealed)
}

type kyt3Packet struct {
	SenderKey string `json:"sender_key"`
	Sealed    string `json:"sealed"`
	Signature string `json:"signature"`
}

type kyt3SASVector struct {
	Name string `json:"name"`
	NN   string `json:"n_n"`
	NA   string `json:"n_a"`
	SAS  string `json:"sas"`
	Word int    `json:"word"`
}

type kyt3Vectors struct {
	Context         xwingWireContext `json:"context"`
	ID              string           `json:"id"`
	Seed            string           `json:"seed"`
	Recipient       string           `json:"recipient"`
	Msg             string           `json:"msg"`
	NN              string           `json:"n_n"`
	NA              string           `json:"n_a"`
	VKSeed          string           `json:"vk_seed"` // the approver's Ed25519 seed
	VKA             string           `json:"vk_a"`
	TranscriptHex   string           `json:"transcript_hex"`
	Commit          string           `json:"commit"`
	SAS             string           `json:"sas"`
	GoTransfer      kyt3Packet       `json:"go_transfer"`
	BrowserTransfer *kyt3Packet      `json:"browser_transfer,omitempty"`
	SASVectors      []kyt3SASVector  `json:"sas_vectors"`
	// A relay that holds its own key X plays N to the approver (nonce n_x, committed
	// before n_a) and the approver to N (nonce n_y, chosen before n_n). Here n_y is
	// searched for so the two numbers collide: the 1-in-10^6 case the bound allows.
	Relay struct {
		Seed      string `json:"seed"`
		Recipient string `json:"recipient"`
		NX        string `json:"n_x"`
		NY        string `json:"n_y"`
		VKY       string `json:"vk_y"` // the relay's own signing key, shown to N
		SAS       string `json:"sas"`
	} `json:"relay"`
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readKYT3Vectors(t *testing.T) kyt3Vectors {
	t.Helper()
	raw, err := os.ReadFile(kyt3VectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v kyt3Vectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestKeyringKYT3Vectors(t *testing.T) {
	t.Parallel()
	v := readKYT3Vectors(t)
	transcript := kyt3Transcript(t, v.Context, v.ID, v.Recipient)
	if hex.EncodeToString(transcript) != v.TranscriptHex {
		t.Fatal("transcript disagrees")
	}
	nN, nA, vkA := unb64(t, v.NN), unb64(t, v.NA), unb64(t, v.VKA)
	if !bytes.Equal(ed25519.NewKeyFromSeed(unb64(t, v.VKSeed)).Public().(ed25519.PublicKey), vkA) || !keyringDigest(v.VKA) {
		t.Fatal("vk_seed/vk_a mismatch")
	}
	if got := b64(kyt3Commit(transcript, nN)); got != v.Commit || !keyringDigest(got) {
		t.Fatalf("commit %s, want %s", got, v.Commit)
	}
	if sas, _ := kyt3SAS(transcript, nN, nA, vkA); sas != v.SAS {
		t.Fatalf("SAS %s, want %s", sas, v.SAS)
	}
	if sas, _ := kyt3SAS(transcript, nN, nA, unb64(t, v.Relay.VKY)); sas == v.SAS {
		t.Fatal("a different vk_a left the SAS unchanged")
	}
	seen := map[string]bool{}
	for _, c := range v.SASVectors {
		sas, word := kyt3SAS(transcript, unb64(t, c.NN), unb64(t, c.NA), vkA)
		if sas != c.SAS || word != c.Word {
			t.Fatalf("%s: %s word %d, want %s word %d", c.Name, sas, word, c.SAS, c.Word)
		}
		seen[c.Name] = true
	}
	if !seen["zero-leading"] || !seen["first-word-rejected"] {
		t.Fatal("missing SAS vectors")
	}

	priv, err := xwing.FromSeed(unb64(t, v.Seed))
	if err != nil || !bytes.Equal(priv.Public().Bytes(), unb64(t, v.Recipient)) {
		t.Fatal("seed/public key mismatch")
	}
	if v.BrowserTransfer == nil {
		t.Fatal("missing browser_transfer: run the web vector writer")
	}
	info := kyt3Info(transcript, nN, nA, vkA)
	for name, p := range map[string]kyt3Packet{"go": v.GoTransfer, "browser": *v.BrowserTransfer} {
		if p.SenderKey != keyringXwingMarker || !keyringXwingPacket(p.Sealed) || keyringBase64(p.Signature, 64, 64) == nil {
			t.Fatalf("%s packet shape", name)
		}
		message := kyt3PacketMessage(transcript, nN, nA, vkA, unb64(t, p.Sealed))
		if !ed25519.Verify(vkA, message, unb64(t, p.Signature)) {
			t.Fatalf("%s packet signature", name)
		}
		if ed25519.Verify(unb64(t, v.Relay.VKY), message, unb64(t, p.Signature)) {
			t.Fatalf("%s packet signature verified under another key", name)
		}
		plain, err := xwing.Open(priv, info, transcript, unb64(t, p.Sealed))
		if err != nil || !bytes.Equal(plain, unb64(t, v.Msg)) {
			t.Fatalf("%s packet: %v", name, err)
		}
		// Any change to T, n_N, n_A or vk_A changes the HPKE info, and opening fails.
		for _, wrong := range [][2][]byte{
			{kyt3Info(transcript, nA, nA, vkA), transcript},
			{kyt3Info(transcript, nN, nN, vkA), transcript},
			{kyt3Info(transcript, nN, nA, unb64(t, v.Relay.VKY)), transcript},
			{kyt3Info(kyt3Transcript(t, v.Context, v.ID, v.Relay.Recipient), nN, nA, vkA), transcript},
			{info, kyt3Transcript(t, v.Context, v.ID, v.Relay.Recipient)},
		} {
			if _, err := xwing.Open(priv, wrong[0], wrong[1], unb64(t, p.Sealed)); err == nil {
				t.Fatalf("%s packet opened with a changed binding", name)
			}
		}
	}

	// The forced relay collision, and that any other n_y the relay could have picked
	// before n_n existed leaves the two browsers showing different numbers.
	relayed := kyt3Transcript(t, v.Context, v.ID, v.Relay.Recipient)
	approverSAS, _ := kyt3SAS(relayed, unb64(t, v.Relay.NX), nA, vkA)
	requesterSAS, _ := kyt3SAS(transcript, nN, unb64(t, v.Relay.NY), unb64(t, v.Relay.VKY))
	if approverSAS != v.Relay.SAS || requesterSAS != v.Relay.SAS {
		t.Fatalf("relay collision vector: %s vs %s", approverSAS, requesterSAS)
	}
	if other, _ := kyt3SAS(transcript, nN, unb64(t, v.NA), unb64(t, v.Relay.VKY)); other == approverSAS {
		t.Fatal("an unforced relay nonce collided")
	}
}

// TestKeyringKYT3WriteVectors regenerates the Go half of the vectors. Run it with
// KYT3_WRITE_VECTORS=1, then the web half (web/src/keyringTransfer.test.ts).
func TestKeyringKYT3WriteVectors(t *testing.T) {
	if os.Getenv("KYT3_WRITE_VECTORS") != "1" {
		t.Skip("set KYT3_WRITE_VECTORS=1 to regenerate " + kyt3VectorsFile)
	}
	var base struct {
		Context                  xwingWireContext
		ID, Seed, Recipient, Msg string
	}
	raw, err := os.ReadFile("testdata/keyring_xwing.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	label := func(s string) []byte { h := sha256.Sum256([]byte("kyt3 vector " + s)); return h[:] }
	v := kyt3Vectors{Context: base.Context, ID: base.ID, Seed: base.Seed, Recipient: base.Recipient, Msg: base.Msg}
	transcript := kyt3Transcript(t, v.Context, v.ID, v.Recipient)
	nN, nA := label("n_n"), label("n_a")
	v.NN, v.NA, v.TranscriptHex, v.Commit = b64(nN), b64(nA), hex.EncodeToString(transcript), b64(kyt3Commit(transcript, nN))
	signer := ed25519.NewKeyFromSeed(label("vk seed"))
	vkA := signer.Public().(ed25519.PublicKey)
	v.VKSeed, v.VKA = b64(label("vk seed")), b64(vkA)
	v.SAS, _ = kyt3SAS(transcript, nN, nA, vkA)
	priv, err := xwing.FromSeed(unb64(t, v.Seed))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := xwing.Seal(priv.Public(), kyt3Info(transcript, nN, nA, vkA), transcript, unb64(t, v.Msg))
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(signer, kyt3PacketMessage(transcript, nN, nA, vkA, sealed))
	v.GoTransfer = kyt3Packet{SenderKey: keyringXwingMarker, Sealed: b64(sealed), Signature: b64(signature)}
	if old, err := os.ReadFile(kyt3VectorsFile); err == nil {
		var prior kyt3Vectors
		if json.Unmarshal(old, &prior) == nil && prior.NN == v.NN && prior.NA == v.NA && prior.VKA == v.VKA && prior.Recipient == v.Recipient {
			v.BrowserTransfer = prior.BrowserTransfer
		}
	}
	search := func(name string, want func(sas string, word int) bool) kyt3SASVector {
		for i := 0; ; i++ {
			candidate := label(fmt.Sprintf("%s %d", name, i))
			if sas, word := kyt3SAS(transcript, nN, candidate, vkA); want(sas, word) {
				return kyt3SASVector{Name: name, NN: v.NN, NA: b64(candidate), SAS: sas, Word: word}
			}
		}
	}
	v.SASVectors = []kyt3SASVector{
		search("zero-leading", func(sas string, word int) bool { return sas == "000042" && word == 0 }),
		search("first-word-rejected", func(_ string, word int) bool { return word == 1 }),
	}
	relaySeed := label("relay seed")
	relay, err := xwing.FromSeed(relaySeed)
	if err != nil {
		t.Fatal(err)
	}
	v.Relay.Seed, v.Relay.Recipient, v.Relay.NX = b64(relaySeed), b64(relay.Public().Bytes()), b64(label("n_x"))
	vkY := ed25519.NewKeyFromSeed(label("relay vk seed")).Public().(ed25519.PublicKey)
	v.Relay.VKY = b64(vkY)
	relayed := kyt3Transcript(t, v.Context, v.ID, v.Relay.Recipient)
	v.Relay.SAS, _ = kyt3SAS(relayed, unb64(t, v.Relay.NX), nA, vkA)
	for i := 0; ; i++ {
		nY := label(fmt.Sprintf("n_y %d", i))
		if sas, _ := kyt3SAS(transcript, nN, nY, vkY); sas == v.Relay.SAS {
			v.Relay.NY = b64(nY)
			break
		}
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kyt3VectorsFile, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
