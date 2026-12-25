package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// sealEmail is what billing's worker sends: the address sealed under a key derived from
// the events secret (tenancy design, "Email availability before checkout").
func sealEmail(t *testing.T, secret, addr string) string {
	t.Helper()
	const label = "kyidentity-email-availability/1"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(label))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(addr), []byte(label)))
}

// The availability check answers one boolean for a sealed address, the same as POST
// /orgs would; it is no oracle without the events secret, and leaves no address behind.
func TestPlatformEmailAvailable(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	secret := strings.Repeat("e", 40)
	check := func(token, sealed string) (int, map[string]any, string) {
		return ps.call(token, "GET", "/platform/v1/emails/"+sealed+"/available", "", "")
	}
	if code, out, _ := check(ps.billing, sealEmail(t, secret, "free@example.test")); code != 503 || out["error"] != "email_check_not_configured" {
		t.Fatalf("without the events secret: %d %v", code, out)
	}
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	org := ps.create("av", "account-holder-av@example.test")["id"].(string)
	ps.holderToken(org, ps.activate("account-holder-av@example.test"))
	if code, _, raw := ps.call(ps.portal, "POST", "/platform/v1/orgs/"+org+"/members", "m", `{"email":"kid-av@example.test","name":"K","mailbox_address":"kid@mail.example.test"}`); code != 201 {
		t.Fatalf("add: %d %s", code, raw)
	}
	for addr, want := range map[string]bool{
		"free@example.test":              true,
		"account-holder-av@example.test": false, // an activated holder
		" Kid-AV@Example.test ":          false, // a pending member, trimmed and case-folded
		"kid@mail.example.test":          false, // a mailbox address
		"other@mail.example.test":        true,
	} {
		code, out, raw := check(ps.billing, sealEmail(t, secret, addr))
		if code != 200 || out["available"] != want || len(out) != 1 {
			t.Errorf("%q: %d %s, want available %v", addr, code, raw, want)
		}
	}
	// Each answer is what POST /orgs then does.
	if code, out, _ := ps.call(ps.billing, "POST", "/platform/v1/orgs", "taken", orgBody("av2", "kid-av@example.test", 1, "")); code != 409 || out["error"] != "email_in_use" {
		t.Fatalf("create with a taken address: %d %v", code, out)
	}
	// Not an oracle without the secret: an unkeyed hash, a value sealed under another
	// secret, a tampered value and a non-address are all refused alike.
	sum := sha256.Sum256([]byte("account-holder-av@example.test"))
	good := sealEmail(t, secret, "account-holder-av@example.test")
	tampered := []byte(good)
	tampered[20] ^= 1
	if tampered[20] == '+' || tampered[20] == '/' {
		tampered[20] = 'A'
	}
	for name, v := range map[string]string{
		"plain":          base64.RawURLEncoding.EncodeToString([]byte("account-holder-av@example.test")),
		"sha256":         hex.EncodeToString(sum[:]),
		"base64 sha256":  base64.RawURLEncoding.EncodeToString(sum[:]),
		"another secret": sealEmail(t, strings.Repeat("x", 40), "account-holder-av@example.test"),
		"tampered":       string(tampered),
		"not an address": sealEmail(t, secret, "not-an-address"),
		"too long":       sealEmail(t, secret, strings.Repeat("a", 400)+"@example.test"),
	} {
		if code, out, _ := check(ps.billing, v); code != 400 || out["error"] != "invalid_request" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	// orgs:read only: the portal's token and no token are refused.
	if code, out, _ := check(ps.portal, good); code != 403 || out["error"] != "insufficient_scope" {
		t.Fatalf("members token: %d %v", code, out)
	}
	if code, _, _ := check("", good); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	// Audited with the answer only: never the address or the sealed value.
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='platform.email_checked' AND org_id IS NULL AND details_json IN ('{"available":true}','{"available":false}')`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("email_checked rows: %d %v", n, err)
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%free@%' OR details_json LIKE ? OR target_id LIKE ?`, "%"+good+"%", "%"+good+"%").Scan(&n); err != nil || n != 0 {
		t.Fatalf("audit rows naming the address or the sealed value: %d %v", n, err)
	}
}

// An address somebody left is answered byte for byte like one in use, before checkout and
// when an account asks for it, so nobody can tell the two apart.
func TestLeftAddressReadsLikeOneInUse(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	secret := strings.Repeat("e", 40)
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	org := ps.create("left", "holder-left@example.test")["id"].(string)
	ps.holderToken(org, ps.activate("holder-left@example.test"))
	members := "/platform/v1/orgs/" + org + "/members"
	for _, name := range []string{"stays", "leaves"} {
		if code, _, raw := ps.call(ps.portal, "POST", members, "add-"+name, `{"email":"`+name+`@example.test","name":"M","mailbox_address":"`+name+`@mail.example.test"}`); code != 201 {
			t.Fatalf("add %s: %d %s", name, code, raw)
		}
	}
	ps.activate("stays@example.test")
	left := ps.activate("leaves@example.test")
	if code, _, raw := ps.call(ps.portal, "DELETE", members+"/"+left.ID, "remove", ""); code != 200 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	answers := func(name string) (out []string) {
		add := func(code int, _ map[string]any, raw string) { out = append(out, fmt.Sprint(code, " ", raw)) }
		address := name + "@mail.example.test"
		add(ps.call(ps.billing, "GET", "/platform/v1/emails/"+sealEmail(t, secret, address)+"/available", "", ""))
		add(ps.call(ps.billing, "POST", "/platform/v1/orgs", "org-"+name, orgBody("org-"+name, address, 1, "")))
		add(ps.call(ps.portal, "POST", members, "mailbox-"+name, `{"email":"new@example.test","name":"N","mailbox_address":"`+address+`"}`))
		add(ps.call(ps.portal, "POST", members, "signin-"+name, `{"email":"`+address+`","name":"N"}`))
		return out
	}
	used, gone := answers("stays"), answers("leaves")
	if !slices.Equal(used, gone) {
		t.Errorf("in use %q\nleft   %q", used, gone)
	}
	if !strings.Contains(used[0], `"available":false`) || !strings.Contains(strings.Join(used[1:], ""), "409") {
		t.Errorf("answers %q", used)
	}
	raw, err := store.OpenRawForTest(ps.srv.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%leaves@%' OR EXISTS(SELECT 1 FROM retired_mailbox_addresses r WHERE details_json LIKE '%'||r.hash||'%')`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d audit rows name the address or its hash: %v", n, err)
	}
}

// The check has its own per-token bucket: 30, then 429 for that token only.
func TestPlatformEmailAvailableRateLimit(t *testing.T) {
	t.Parallel()
	ps := newPlatformSuite(t)
	freeze(ps.srv) // a slow run must not refill the bucket
	secret := strings.Repeat("e", 40)
	if err := ps.db.SetPlatformEventsSecret(secret, ps.srv.cfg.EncryptionKey, nil); err != nil {
		t.Fatal(err)
	}
	sealed := sealEmail(t, secret, "free@example.test")
	for i := range 30 {
		if code, _, raw := ps.call(ps.billing, "GET", "/platform/v1/emails/"+sealed+"/available", "", ""); code != 200 {
			t.Fatalf("check %d: %d %s", i, code, raw)
		}
	}
	if code, out, _ := ps.call(ps.billing, "GET", "/platform/v1/emails/"+sealed+"/available", "", ""); code != 429 || out["error"] != "rate_limited" {
		t.Fatalf("check 31: %d %v", code, out)
	}
	other := ps.token(store.ScopeOrgsRead)
	if code, _, _ := ps.call(other, "GET", "/platform/v1/emails/"+sealed+"/available", "", ""); code != 200 {
		t.Fatalf("another token: %d", code)
	}
}
