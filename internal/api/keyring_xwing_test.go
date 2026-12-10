package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Busnes-app/ky-primitives/xwing"
)

type xwingWireContext struct {
	Issuer string `json:"issuer"`
	Org    string `json:"org_id"`
	User   string `json:"user_id"`
	Ring   string `json:"keyring_version"`
}

func (c xwingWireContext) prefix(kind string) []any {
	return []any{"ky-keyring/1", kind, c.Issuer, c.Org, c.User, c.Ring}
}

// canonicalWireJSON matches ECMAScript JSON.stringify UTF-8 bytes (and ky-primitives/keyringhandoff
// MarshalTranscript): never escapes `/`, `&`, `<`, `>`, non-ASCII, U+2028, or U+2029, and rejects
// invalid UTF-8 / lone UTF-16 surrogates (unlike encoding/json.Marshal).
func canonicalWireJSON(fields []any) ([]byte, bool) {
	const hexChars = "0123456789abcdef"
	out := make([]byte, 0, 256)
	out = append(out, '[')
	for i, field := range fields {
		if i > 0 {
			out = append(out, ',')
		}
		switch v := field.(type) {
		case string:
			if !utf8.ValidString(v) {
				return nil, false
			}
			out = append(out, '"')
			for j := 0; j < len(v); {
				b := v[j]
				if b < utf8.RuneSelf {
					switch b {
					case '"':
						out = append(out, '\\', '"')
					case '\\':
						out = append(out, '\\', '\\')
					case '\b':
						out = append(out, '\\', 'b')
					case '\f':
						out = append(out, '\\', 'f')
					case '\n':
						out = append(out, '\\', 'n')
					case '\r':
						out = append(out, '\\', 'r')
					case '\t':
						out = append(out, '\\', 't')
					default:
						if b < 0x20 {
							out = append(out, '\\', 'u', '0', '0', hexChars[b>>4], hexChars[b&0x0f])
						} else {
							out = append(out, b)
						}
					}
					j++
					continue
				}
				_, size := utf8.DecodeRuneInString(v[j:])
				out = append(out, v[j:j+size]...)
				j += size
			}
			out = append(out, '"')
		case int:
			out = strconv.AppendInt(out, int64(v), 10)
		default:
			return nil, false
		}
	}
	out = append(out, ']')
	return out, true
}

func wireJSON(t *testing.T, fields []any) []byte {
	t.Helper()
	b, ok := canonicalWireJSON(fields)
	if !ok {
		t.Fatalf("canonicalWireJSON rejected %#v", fields)
	}
	return b
}

// These packets were sealed by the actual browser helpers through pqwasm and by
// Go xwing.Seal. Reconstruct transcripts independently of the TypeScript code.
func TestKeyringXwingWire(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/keyring_xwing.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Context                          xwingWireContext
		ID, Seed, Secret, Recipient, Msg string
		Transfer, Payload                struct {
			SenderKey string `json:"sender_key"`
			Sealed    string `json:"sealed"`
		}
		GoPayload struct {
			SenderKey string `json:"sender_key"`
			Sealed    string `json:"sealed"`
		} `json:"go_payload"`
		Handoff struct {
			Client   string
			Version  int
			Code     string
			Redirect string `json:"redirect_uri"`
			Nonce    string
		}
		NativeSpecialChars struct {
			Context   xwingWireContext `json:"context"`
			Seed      string           `json:"seed"`
			Recipient string           `json:"recipient"`
			Msg       string           `json:"msg"`
			AADHex    string           `json:"aad_hex"`
			InfoHex   string           `json:"info_hex"`
			Payload   struct {
				SenderKey string `json:"sender_key"`
				Sealed    string `json:"sealed"`
			} `json:"payload"`
			TamperedSealed string `json:"tampered_sealed"`
			Handoff        struct {
				Client   string `json:"client"`
				Version  int    `json:"version"`
				Code     string `json:"code"`
				Redirect string `json:"redirect_uri"`
				Nonce    string `json:"nonce"`
			} `json:"handoff"`
		} `json:"native_special_chars"`
		InvalidTranscripts []struct {
			Name    string `json:"name"`
			WTF8Hex string `json:"wtf8_hex"`
		} `json:"invalid_transcripts"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		t.Helper()
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	priv, err := xwing.FromSeed(decode(v.Seed))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.Public().Bytes(), decode(v.Recipient)) {
		t.Fatal("seed/public key mismatch")
	}
	transferAAD := wireJSON(t, append(v.Context.prefix("transfer-xwing/2"), v.ID, v.Recipient))
	transferInfo := append([]byte("kyidentity/keyring-transfer/2\x00"), transferAAD...)
	transferInfo = append(transferInfo, 0)
	transferInfo = append(transferInfo, decode(v.Secret)...)
	handoffAAD := wireJSON(t, append(v.Context.prefix("handoff-xwing/2"), v.Handoff.Client, v.Handoff.Version, v.Handoff.Code, v.Handoff.Redirect, v.Recipient, v.Handoff.Nonce))
	handoffInfo := append([]byte("kyidentity/keyring-handoff/2\x00"), handoffAAD...)
	for _, c := range []struct {
		name, packet string
		info, aad    []byte
	}{
		{"browser-transfer", v.Transfer.Sealed, transferInfo, transferAAD},
		{"browser-handoff", v.Payload.Sealed, handoffInfo, handoffAAD},
		{"go-handoff", v.GoPayload.Sealed, handoffInfo, handoffAAD},
	} {
		t.Run(c.name, func(t *testing.T) {
			packet := decode(c.packet)
			if !keyringXwingPacket(c.packet) {
				t.Fatal("server rejected valid packet")
			}
			plain, err := xwing.Open(priv, c.info, c.aad, packet)
			if err != nil || !bytes.Equal(plain, decode(v.Msg)) {
				t.Fatalf("wire disagreement: %v", err)
			}
			for _, field := range [][]byte{packet, c.info, c.aad} {
				for i := range field {
					field[i] ^= 1
					_, err = xwing.Open(priv, c.info, c.aad, packet)
					field[i] ^= 1
					if err == nil {
						t.Fatalf("tampering byte %d accepted", i)
					}
				}
			}
		})
	}

	t.Run("native-special-chars-canonical-transcript", func(t *testing.T) {
		ns := v.NativeSpecialChars
		nsPriv, err := xwing.FromSeed(decode(ns.Seed))
		if err != nil {
			t.Fatal(err)
		}
		nsAAD := wireJSON(t, append(ns.Context.prefix("handoff-xwing/2"), ns.Handoff.Client, ns.Handoff.Version, ns.Handoff.Code, ns.Handoff.Redirect, ns.Recipient, ns.Handoff.Nonce))
		nsInfo := append([]byte("kyidentity/keyring-handoff/2\x00"), nsAAD...)
		if got := hex.EncodeToString(nsAAD); got != ns.AADHex {
			t.Fatalf("canonical AAD mismatch:\ngot  %s\nwant %s", got, ns.AADHex)
		}
		if got := hex.EncodeToString(nsInfo); got != ns.InfoHex {
			t.Fatalf("canonical info mismatch:\ngot  %s\nwant %s", got, ns.InfoHex)
		}
		plain, err := xwing.Open(nsPriv, nsInfo, nsAAD, decode(ns.Payload.Sealed))
		if err != nil || !bytes.Equal(plain, decode(ns.Msg)) {
			t.Fatalf("native special chars open failed: %v", err)
		}
		if _, err := xwing.Open(nsPriv, nsInfo, nsAAD, decode(ns.TamperedSealed)); err == nil {
			t.Fatal("tampered native special chars packet opened")
		}
	})

	t.Run("reject-lone-surrogates", func(t *testing.T) {
		if len(v.InvalidTranscripts) == 0 {
			t.Fatal("missing invalid_transcripts")
		}
		for _, tc := range v.InvalidTranscripts {
			rawBad, err := hex.DecodeString(tc.WTF8Hex)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := canonicalWireJSON([]any{"ok", string(rawBad)}); ok {
				t.Fatalf("accepted lone surrogate %s", tc.Name)
			}
		}
	})
}

func TestKeyringXwingKeyValidation(t *testing.T) {
	t.Parallel()
	key, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(key.Public().Bytes())
	if !keyringXwingKey(public) || !keyringHandoffKey(public) {
		t.Fatal("X-Wing key refused")
	}
	legacy := testHandoffPoint(t)
	if !keyringHandoffKey(legacy) || keyringXwingKey(legacy) {
		t.Fatal("legacy suite confusion")
	}
	for _, bad := range []string{"", public[:len(public)-1], public + "A", public + "=", strings.Repeat("_", 1622), strings.Repeat("A", 1621), strings.Repeat("A", 1623)} {
		if keyringHandoffKey(bad) || keyringXwingKey(bad) {
			t.Fatal("malformed key accepted")
		}
	}
	for _, n := range []int{0, 60, 1168, 1170} {
		if keyringXwingPacket(base64.RawURLEncoding.EncodeToString(make([]byte, n))) {
			t.Fatal("wrong packet length accepted")
		}
	}
	packet := make([]byte, 1169)
	if keyringXwingPacket(base64.RawURLEncoding.EncodeToString(packet)) {
		t.Fatal("unknown version accepted")
	}
}
