package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func raise(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runRaiseGeneration(args, &out, &errOut)
	return out.String(), err
}

// A deviceRecord is a person's seen-heads record. Each log is given by what its entries seal.
type deviceRecord struct {
	key        string
	generation int
	logs       []string // "abc" has three entries
	compacted  int      // so many logs, from the first
	devices    []string // "1:5:0:2" is device 1 with counter 5 and a pin in log 0 at 2; "1:5" has no pin
	forged     bool     // the last receipt is for something else
}

type recordDatabases struct {
	t             *testing.T
	restored, old *sql.DB
	oldURL        string
	publisher     *hybridsig.PrivateKey
}

// newRecordDatabases is a restored and an old database that servers have used, and the environment
// for the commands. people are in both.
func newRecordDatabases(t *testing.T, people ...string) *recordDatabases {
	t.Helper()
	restoredURL, _ := replicaEnv(t)
	oldURL, err := store.PostgresURLForTest(filepath.Join(t.TempDir(), "old"))
	if err != nil {
		t.Fatal(err)
	}
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil }
	t.Cleanup(func() { otherSessions = (*store.Store).OtherSessions })
	noStrangers(t)
	d := &recordDatabases{t: t, oldURL: oldURL}
	created := time.Now().UTC().Truncate(time.Second)
	for _, side := range []struct {
		url string
		db  **sql.DB
	}{{restoredURL, &d.restored}, {oldURL, &d.old}} {
		t.Setenv("KYIDENTITY_DATABASE_URL", side.url)
		s, err := startCheck(t)
		if err != nil {
			t.Fatal(err)
		}
		if *side.db, err = sql.Open("kypg", side.url); err != nil {
			t.Fatal(err)
		}
		db := *side.db
		t.Cleanup(func() { _ = db.Close() })
		for _, id := range people {
			if err := s.DefaultOrg().CreateUser(&store.User{ID: id, Username: id, Email: id + "@x.test", Role: "user", Status: "active"}); err != nil {
				t.Fatal(err)
			}
		}
		d.exec(db, `UPDATE users SET created_at=?`, created)
	}
	t.Setenv("KYIDENTITY_DATABASE_URL", restoredURL)
	t.Setenv(carryFromVariable+"_FILE", "")
	t.Setenv(carryFromVariable, oldURL)
	secret, err := hex.DecodeString(os.Getenv("KYIDENTITY_ENCRYPTION_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if d.publisher, err = hybridsig.FromSeeds(crypto.DeriveKey(secret, "kyidentity:seen-heads-publisher:mldsa65"),
		crypto.DeriveKey(secret, "kyidentity:seen-heads-publisher:ed25519")); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *recordDatabases) exec(db *sql.DB, q string, args ...any) {
	d.t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		d.t.Fatalf("%s: %v", q, err)
	}
}

// receipt is what the server signs for an entry (KyDrive's vault receipt).
func (d *recordDatabases) receipt(logID string, link store.SeenLink) string {
	d.t.Helper()
	text, _ := json.Marshal(struct {
		Log  string         `json:"log"`
		Link store.SeenLink `json:"link"`
	}{logID, link})
	sig, err := d.publisher.Sign("kydrive-vault-receipt-v1", text)
	if err != nil {
		d.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (d *recordDatabases) put(db *sql.DB, user string, r deviceRecord) {
	d.t.Helper()
	d.exec(db, `INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) VALUES (?,?,?,?)`,
		user, base64.StdEncoding.EncodeToString([]byte(r.key)), r.generation, len(r.logs) > 0 && r.compacted == len(r.logs))
	for i, entries := range r.logs {
		type row struct {
			link            store.SeenLink
			sealed, receipt string
		}
		var rows []row
		var logID, head string
		stored := 0
		for n, c := range entries {
			plain := []byte(strings.Repeat(string(c), 30))
			sum := sha256.Sum256(plain)
			e := row{link: store.SeenLink{Sequence: int64(n + 1), Previous: head, Record: hex.EncodeToString(sum[:])}, sealed: base64.StdEncoding.EncodeToString(plain)}
			if head = e.link.Hash(); n == 0 {
				logID = head
			}
			signed := e.link
			if r.forged && i == len(r.logs)-1 && n == len(entries)-1 {
				signed.Sequence++
			}
			e.receipt = d.receipt(logID, signed)
			stored += len(e.sealed)
			rows = append(rows, e)
		}
		compacted := i < r.compacted
		if compacted {
			rows, stored = nil, 0
		}
		d.exec(db, `INSERT INTO seen_head_logs(user_id,log_index,log_id,head_seq,head_hash,stored_bytes,compacted) VALUES (?,?,?,?,?,?,?)`, user, i, logID, len(entries), head, stored, compacted)
		for _, e := range rows {
			d.exec(db, `INSERT INTO seen_head_entries(user_id,log_index,seq,previous,record,sealed,receipt) VALUES (?,?,?,?,?,?,?)`, user, i, e.link.Sequence, e.link.Previous, e.link.Record, e.sealed, e.receipt)
		}
	}
	for _, text := range r.devices {
		var n [4]sql.NullInt64
		for i, part := range strings.Split(text, ":") {
			v, err := strconv.ParseInt(part, 10, 64)
			if err != nil {
				d.t.Fatal(err)
			}
			n[i] = sql.NullInt64{Int64: v, Valid: true}
		}
		d.exec(db, `INSERT INTO seen_head_devices(user_id,device,counter,pin_log,pin_seq,changed_ms) VALUES (?,?,?,?,?,1000)`, user, fmt.Sprintf("%032x", n[0].Int64), n[1].Int64, n[2], n[3])
	}
}

// state is everything the database has of a person's record, as text.
func (d *recordDatabases) state(db *sql.DB, user string) string {
	d.t.Helper()
	var out string
	if err := db.QueryRow(`SELECT COALESCE((SELECT row_to_json(a)::text FROM seen_head_accounts a WHERE user_id=?),'none')
 ||COALESCE((SELECT string_agg(row_to_json(l)::text,',' ORDER BY log_index) FROM seen_head_logs l WHERE user_id=?),'')
 ||COALESCE((SELECT string_agg(row_to_json(e)::text,',' ORDER BY log_index,seq) FROM seen_head_entries e WHERE user_id=?),'')
 ||COALESCE((SELECT string_agg(row_to_json(v)::text,',' ORDER BY device) FROM seen_head_devices v WHERE user_id=?),'')`, user, user, user, user).Scan(&out); err != nil {
		d.t.Fatal(err)
	}
	return out
}

func (d *recordDatabases) generation(user string) (n int) {
	d.t.Helper()
	if err := d.restored.QueryRow(`SELECT COALESCE((SELECT key_generation FROM seen_head_accounts WHERE user_id=?),0)`, user).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n
}

// The two commands with nothing but the configuration: whose device record comes along, who is left
// out and why, a second run, and the raise for those left out, before and after the first start.
func TestCarryDeviceRecordsCommand(t *testing.T) {
	const same, later = "", "later"
	cases := map[string]struct {
		restored, old *deviceRecord
		left          string // the reason, or same
	}{
		"older":     {&deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:3:0:2"}}, &deviceRecord{key: "k", logs: []string{"abc", "d"}, devices: []string{"1:4:1:1", "2:1:0:3", "3:9"}}, same},
		"no-row":    {nil, &deviceRecord{key: "k", generation: 3, logs: []string{"abc"}, devices: []string{"1:1:0:3"}}, same},
		"pinned":    {&deviceRecord{}, &deviceRecord{key: "k", logs: []string{"a"}}, same},
		"rotated":   {&deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:7:0:2"}}, &deviceRecord{key: "next", generation: 2, logs: []string{"abc"}, devices: []string{"1:8:0:3"}}, same},
		"reset":     {&deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:7:0:2"}}, &deviceRecord{key: "next", generation: 1, logs: []string{"abc"}, compacted: 1}, same},
		"after-it":  {&deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:7:0:2"}}, &deviceRecord{key: "next", generation: 1, logs: []string{"ab", "xy"}, compacted: 1, devices: []string{"1:1:1:2"}}, same},
		"compacted": {&deviceRecord{key: "k", logs: []string{"ab", "c"}, devices: []string{"1:1:0:2"}}, &deviceRecord{key: "k", logs: []string{"ab", "cd", "ef"}, compacted: 1, devices: []string{"1:2:1:1"}}, same},
		"raised":    {nil, &deviceRecord{generation: 1000}, same}, // by an earlier restore
		"waiting":   {&deviceRecord{key: "k", logs: []string{"a"}}, &deviceRecord{key: "k", logs: []string{"ab"}}, same},
		"damaged":   {&deviceRecord{key: "k", logs: []string{"abc"}}, &deviceRecord{key: "k", logs: []string{"abc"}}, same}, // an entry of the restored one

		"forked":      {&deviceRecord{key: "k", logs: []string{"abc"}}, &deviceRecord{key: "k", logs: []string{"abxd"}}, store.RecordForked},
		"other-log":   {&deviceRecord{key: "k", logs: []string{"ab"}}, &deviceRecord{key: "k", logs: []string{"xb"}}, store.RecordForked},
		"went-on":     {&deviceRecord{key: "k", logs: []string{"ab", "c"}}, &deviceRecord{key: "k", logs: []string{"abd", "c"}}, store.RecordForked},
		"behind":      {&deviceRecord{key: "k", logs: []string{"abc"}}, &deviceRecord{key: "k", logs: []string{"ab"}}, store.RecordOlder},
		"lower":       {&deviceRecord{key: "k", generation: 2, logs: []string{"a"}}, &deviceRecord{key: "k", generation: 1, logs: []string{"ab"}}, store.RecordOlder},
		"counter":     {&deviceRecord{key: "k", logs: []string{"a"}, devices: []string{"1:5:0:1"}}, &deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:4:0:2"}}, store.RecordOlder},
		"uncompacted": {&deviceRecord{key: "k", logs: []string{"a", "b"}, compacted: 1}, &deviceRecord{key: "k", logs: []string{"a", "bc"}}, store.RecordOlder},
		"other-key":   {&deviceRecord{key: "k", logs: []string{"a"}}, &deviceRecord{key: "other", logs: []string{"ab"}}, store.RecordOtherKey},
		"forged":      {nil, &deviceRecord{key: "k", logs: []string{"a", "bc"}, forged: true}, store.RecordBroken},
		"gap":         {&deviceRecord{key: "k", logs: []string{"a"}}, &deviceRecord{key: "k", logs: []string{"abcd"}}, store.RecordBroken},
		"changed":     {&deviceRecord{key: "k", logs: []string{"a"}}, &deviceRecord{key: "k", logs: []string{"abcd"}}, store.RecordBroken},
		"altered":     {&deviceRecord{key: "k", logs: []string{"abc"}}, &deviceRecord{key: "k", logs: []string{"abc"}}, store.RecordBroken}, // an entry, and nothing else
		"discarded":   {&deviceRecord{key: "k", generation: 1, logs: []string{"ab"}}, &deviceRecord{key: "k", generation: 1, logs: []string{"ab"}, compacted: 1}, store.RecordBroken},
		"no-reset":    {nil, &deviceRecord{key: "k", logs: []string{"ab"}, compacted: 1}, store.RecordBroken},
		"bad-pin":     {nil, &deviceRecord{key: "k", logs: []string{"ab"}, devices: []string{"1:1:0:3"}}, store.RecordBroken},
		"only-here":   {&deviceRecord{key: "k", logs: []string{"a"}}, nil, store.RecordNotInOld},
		"not-same":    {nil, &deviceRecord{key: "k", logs: []string{"a"}}, store.RecordOtherAccount},
	}
	people := []string{"erased", "nobody"}
	for who := range cases {
		people = append(people, who)
	}
	d := newRecordDatabases(t, people...)
	for who, c := range cases {
		if c.restored != nil {
			d.put(d.restored, who, *c.restored)
		}
		if c.old != nil {
			d.put(d.old, who, *c.old)
		}
	}
	d.put(d.restored, "erased", deviceRecord{key: "k", logs: []string{"a"}})
	d.exec(d.old, `DELETE FROM users WHERE id='erased'`)
	d.exec(d.old, `UPDATE users SET status='disabled',deleted_status='active',deleted_by='admin',deleted_at=?,erase_after=? WHERE id='waiting'`, time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix())
	d.exec(d.old, `DELETE FROM seen_head_entries WHERE user_id='gap' AND seq=3`)
	d.exec(d.old, `UPDATE seen_head_entries SET sealed=(SELECT sealed FROM seen_head_entries WHERE user_id='changed' AND seq=1) WHERE user_id='changed' AND seq=4`)
	for who, db := range map[string]*sql.DB{"altered": d.old, "damaged": d.restored} {
		d.exec(db, `UPDATE seen_head_entries SET sealed=(SELECT sealed FROM seen_head_entries WHERE user_id=? AND seq=1) WHERE user_id=? AND seq=2`, who, who)
	}
	d.exec(d.old, `UPDATE users SET created_at=created_at+interval '1 hour' WHERE id='not-same'`)
	d.exec(d.old, `INSERT INTO users SELECT (jsonb_populate_record(u,'{"id":"later","username":"later","email":"later@x.test"}')).* FROM users u WHERE id='nobody'`)
	d.put(d.old, later, deviceRecord{key: "k", logs: []string{"a"}})

	confirm := []string{"--confirm", "localhost", "--reason", "restore-31-Dec"}
	if _, err := raise(t, append(confirm, "--to", "1000", "--all")...); !refusedWith(err, "fence-restored-database") {
		t.Fatal("raised without the fence:", err)
	}
	if out, err := fence(t, confirm...); err != nil {
		t.Fatal(out, err)
	}
	before := map[string]string{}
	for _, who := range people {
		before[who] = d.state(d.restored, who)
	}
	unchanged := func(when string, who ...string) {
		t.Helper()
		for _, w := range who {
			if d.state(d.restored, w) != before[w] {
				t.Errorf("%s: the record of %s is another one", when, w)
			}
		}
	}
	list := filepath.Join(t.TempDir(), "at-risk.tsv")
	// An ID that would be a line about somebody whose record is carried.
	crafted := "x\t\t" + store.RecordNoAccount + "\n" + store.DefaultOrgID + "\tolder\t\t" + store.RecordBroken + "\n" + store.DefaultOrgID + "\tx"
	d.exec(d.old, `INSERT INTO users SELECT (jsonb_populate_record(u,jsonb_build_object('id',CAST(? AS text),'username','x','email','x@x.test'))).* FROM users u WHERE id='nobody'`, crafted)
	d.put(d.old, crafted, deviceRecord{key: "k", logs: []string{"a"}})
	if _, err := carry(t, append(confirm, "--at-risk", list)...); !refusedWith(err, "a tab or a line break") {
		t.Fatal("wrote a list with a crafted ID:", err)
	}
	unchanged("crafted ID", people...)
	d.exec(d.old, `DELETE FROM users WHERE id=?`, crafted)
	_ = os.Remove(list)
	const counts = "People with a device record in the old database: 27\n%s: %d\nAlready the same: %d\nLeft out, erased since: 0\nDevice records NOT carried: 18\n"
	out, err := carry(t, "--at-risk", list)
	if !refusedWith(err, "trial run") || !strings.Contains(out, fmt.Sprintf(counts, "To carry over", 10, 0)) {
		t.Fatalf("trial run: %q, %v", out, err)
	}
	unchanged("trial run", people...)
	want := []string{}
	for who, c := range cases {
		if c.left != same {
			want = append(want, store.DefaultOrgID+"\t"+who+"\t\t"+c.left)
		}
	}
	want = append(want, store.DefaultOrgID+"\tlater\t\t"+store.RecordNoAccount)
	listed := func(path string) (lines []string) {
		t.Helper()
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(text)) {
			if strings.Contains(line, "\t"+store.RecordPrefix) {
				lines = append(lines, strings.TrimSuffix(line, "\n"))
			}
		}
		return lines
	}
	slices.Sort(want)
	if got := listed(list); !slices.Equal(got, want) {
		t.Fatalf("the list of the trial run:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The real run does what can be done, keeps its list and doesn't end well.
	done := filepath.Join(t.TempDir(), "done.tsv")
	out, err = carry(t, append(confirm, "--at-risk", done)...)
	if !refusedWith(err, "device records were left out: 18") || strings.Contains(out, "Done.") || !strings.Contains(out, fmt.Sprintf(counts, "Carried over", 10, 0)) {
		t.Fatalf("carry: %q, %v", out, err)
	}
	if got := listed(done); !slices.Equal(got, want) {
		t.Fatalf("the list: %q", got)
	}
	carriedAll := func(when string) {
		t.Helper()
		unchanged(when, "erased", "nobody")
		for who, c := range cases {
			if c.left != same {
				unchanged(when, who)
			} else if got := d.state(d.restored, who); got != d.state(d.old, who) || got == "none" {
				t.Errorf("%s: %s doesn't have the old database's record", when, who)
			}
		}
	}
	carriedAll("carry")
	var details string
	if err := d.restored.QueryRow(`SELECT details_json FROM audit_events WHERE action='system.keyrings_carried'`).Scan(&details); err != nil || !strings.Contains(details, `"recordsCarried":10`) || !strings.Contains(details, `"recordsLeftOut":18`) {
		t.Fatalf("audit: %s, %v", details, err)
	}
	if out, err = carry(t, confirm...); !refusedWith(err, "left out: 18") || !strings.Contains(out, fmt.Sprintf(counts, "Carried over", 0, 10)) {
		t.Fatalf("second run: %q, %v", out, err)
	}
	carriedAll("second run")

	// The raise.
	refused := func(name, text string, args ...string) {
		t.Helper()
		if out, err := raise(t, args...); !refusedWith(err, text) || out != "" {
			t.Fatalf("%s: %q, %v", name, out, err)
		}
		carriedAll(name)
	}
	refused("no people", "one of --from, --user and --all", append(confirm, "--to", "1000")...)
	refused("two ways", "one of --from, --user and --all", append(confirm, "--to", "1000", "--all", "--user", "forked")...)
	refused("no generation", "needs --to", append(confirm, "--from", done)...)
	refused("no reason", "needs --reason", "--to", "1000", "--from", done, "--confirm", "localhost")
	refused("another host", "this is localhost", "--to", "1000", "--from", done, "--confirm", "id.example.test", "--reason", "restore")
	refused("everybody after a carry", "Name only the people", append(confirm, "--to", "1000", "--all")...)
	refused("too high", "too high: at most 67109864", append(confirm, "--to", "67109865", "--from", done)...)
	refused("nobody known", "none of these people", append(confirm, "--to", "1000", "--user", "nobody-at-all")...)
	refused("not a list", "not a whole list", append(confirm, "--to", "1000", "--from", os.Args[0])...)
	otherSessions = func(*store.Store, string) (int, error) { return 1, nil }
	refused("beside a server", "1 other sessions", append(confirm, "--to", "1000", "--from", done)...)
	otherSessions = func(*store.Store, string) (int, error) { return 0, nil }

	if out, err = raise(t, "--to", "1000", "--from", done); !refusedWith(err, "trial run") || !strings.Contains(out, "To raise to 1000: 17\nAt least there already: 0\n") {
		t.Fatalf("trial raise: %q, %v", out, err)
	}
	carriedAll("trial raise")
	if out, err = raise(t, append(confirm, "--to", "1000", "--from", done)...); err != nil || !strings.Contains(out, "Raised to 1000: 17\n") || !strings.Contains(out, "Done.") {
		t.Fatalf("raise: %q, %v", out, err)
	}
	for who, c := range cases {
		if c.left == same {
			unchangedFrom := d.state(d.old, who)
			if d.state(d.restored, who) != unchangedFrom {
				t.Errorf("the raise touched %s", who)
			}
			continue
		}
		now := d.state(d.restored, who)
		if d.generation(who) != 1000 {
			t.Errorf("%s has generation %d", who, d.generation(who))
		} else if from, had := strings.CutPrefix(before[who], `{"user_id"`); had && strings.Replace(now, `"key_generation":1000`, fmt.Sprintf(`"key_generation":%d`, c.restored.generation), 1) != `{"user_id"`+from {
			t.Errorf("the raise changed more than the generation of %s", who)
		}
	}
	unchanged("raise", "erased", "nobody")
	if err := d.restored.QueryRow(`SELECT details_json FROM audit_events WHERE action='system.seen_heads_generation_raised'`).Scan(&details); err != nil ||
		!strings.Contains(details, `"generation":1000`) || !strings.Contains(details, `"raised":17`) || !strings.Contains(details, "restore-31-Dec") || strings.Contains(details, "forked") {
		t.Fatalf("audit: %s, %v", details, err)
	}

	// It may show only once servers run who needs it. It never lowers.
	if _, err := startCheck(t); err != nil {
		t.Fatal(err)
	}
	if out, err = raise(t, append(confirm, "--to", "500", "--user", "forked", "--user", "nobody", "--user", "forked", "--user", "gone")...); err != nil ||
		!strings.Contains(out, "Raised to 500: 1\nAt least there already: 1\nWithout an account in this database: 1\n") {
		t.Fatalf("raise after the start: %q, %v", out, err)
	}
	if d.generation("forked") != 1000 || d.generation("nobody") != 500 {
		t.Fatal("generations", d.generation("forked"), d.generation("nobody"))
	}
}

func TestReadRecordsLeft(t *testing.T) {
	for lines, want := range map[string][]string{
		"o\ta\t\trecord_forked\no\tb\tapp\tcarried\no\tc\t\trecord_no_account\n": {"a"},
		"o\ta\t\trecord_forked\no\tb\tapp\trecord_forked\n":                      nil,
		"o\ta\t\trecord_forked\no\tb\t\trecord_unknown\n":                        nil,
		"o\ta\t\trecord_forked\no\tb\t\trecord_forked":                           nil,
		"o\ta\t\trecord_no_account\n":                                            nil,
	} {
		if got, err := readRecordsLeft(strings.NewReader(atRiskHeading + "\n" + lines)); !slices.Equal(got, want) || (err == nil) != (want != nil) {
			t.Errorf("%q: %q, %v", lines, got, err)
		}
	}
}

// Without the old database everybody is raised.
func TestRaiseGenerationOfEverybody(t *testing.T) {
	d := newRecordDatabases(t, "has", "hasnt")
	d.put(d.restored, "has", deviceRecord{key: "k", generation: 4, logs: []string{"ab"}})
	confirm := []string{"--confirm", "localhost", "--reason", "old-database-lost"}
	if out, err := fence(t, confirm...); err != nil {
		t.Fatal(out, err)
	}
	if out, err := raise(t, append(confirm, "--to", "1000", "--all")...); err != nil || !strings.Contains(out, "At least there already: 0\n") {
		t.Fatalf("%q, %v", out, err)
	}
	if d.generation("has") != 1000 || d.generation("hasnt") != 1000 {
		t.Fatal("generations", d.generation("has"), d.generation("hasnt"))
	}
	// A fence that didn't finish.
	d.exec(d.restored, `UPDATE system_settings SET value='{"timeline":0,"at":0}' WHERE key=?`, store.DatabaseMarkSetting)
	if _, err := raise(t, append(confirm, "--to", "2000", "--all")...); !refusedWith(err, "fence-restored-database") || d.generation("has") != 1000 {
		t.Fatal(err)
	}
}

// A carry that finds everything the same has still checked everybody, so nobody else needs a raise.
func TestNoRaiseOfEverybodyAfterACarryWithoutChanges(t *testing.T) {
	d := newRecordDatabases(t, "has")
	for _, db := range []*sql.DB{d.restored, d.old} {
		d.put(db, "has", deviceRecord{key: "k", generation: 4, logs: []string{"ab"}})
	}
	confirm := []string{"--confirm", "localhost", "--reason", "restore"}
	if out, err := fence(t, confirm...); err != nil {
		t.Fatal(out, err)
	}
	carries := func(want int) {
		t.Helper()
		var n int
		if err := d.restored.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action='system.keyrings_carried'`).Scan(&n); err != nil || n != want {
			t.Fatalf("%d audit rows of a carry, want %d: %v", n, want, err)
		}
	}
	if out, err := carry(t); !refusedWith(err, "trial run") {
		t.Fatal(out, err)
	}
	carries(0)
	for range 2 {
		if out, err := carry(t, confirm...); err != nil || !strings.Contains(out, "Carried over: 0\nAlready the same: 1\n") {
			t.Fatalf("%q, %v", out, err)
		}
		carries(1)
	}
	if _, err := raise(t, append(confirm, "--to", "1000", "--all")...); !refusedWith(err, "Name only the people") || d.generation("has") != 4 {
		t.Fatal(err)
	}
}

// One person's record can hold half a gigabyte: it goes over in parts.
// KYIDENTITY_TEST_RECORD_ENTRIES=250 takes one near the limit.
func TestCarryALargeDeviceRecord(t *testing.T) {
	entries := 60 // 120 MiB
	if text := os.Getenv("KYIDENTITY_TEST_RECORD_ENTRIES"); text != "" {
		var err error
		if entries, err = strconv.Atoi(text); err != nil {
			t.Fatal(err)
		}
	}
	d := newRecordDatabases(t, "large", "long-key", "long-receipt")
	// Texts no server wrote: they are not read whole.
	for who, set := range map[string]string{"long-key": `seen_head_accounts SET record_key`, "long-receipt": `seen_head_entries SET receipt`} {
		d.put(d.old, who, deviceRecord{key: "k", logs: []string{"a"}})
		d.exec(d.old, `UPDATE `+set+`=repeat('A',200000000) WHERE user_id=?`, who)
	}
	plain := make([]byte, store.SeenHeadsMaxSealed/4*3)
	_, _ = rand.Read(plain)
	sum := sha256.Sum256(plain)
	d.exec(d.old, `INSERT INTO seen_head_accounts(user_id,record_key,key_generation,new_log_required) VALUES ('large','a2V5',0,FALSE)`)
	var logID, head string
	links := make([]store.SeenLink, entries)
	for i := range links {
		links[i] = store.SeenLink{Sequence: int64(i + 1), Previous: head, Record: hex.EncodeToString(sum[:])}
		if head = links[i].Hash(); i == 0 {
			logID = head
		}
	}
	d.exec(d.old, `INSERT INTO seen_head_logs(user_id,log_index,log_id,head_seq,head_hash,stored_bytes,compacted) VALUES ('large',0,?,?,?,?,FALSE)`, logID, entries, head, entries*store.SeenHeadsMaxSealed)
	for i, l := range links {
		if i == 0 {
			d.exec(d.old, `INSERT INTO seen_head_entries(user_id,log_index,seq,previous,record,sealed,receipt) VALUES ('large',0,1,'',?,?,?)`, l.Record, base64.StdEncoding.EncodeToString(plain), d.receipt(logID, l))
			continue
		}
		d.exec(d.old, `INSERT INTO seen_head_entries(user_id,log_index,seq,previous,record,sealed,receipt) SELECT user_id,0,?,?,record,sealed,? FROM seen_head_entries WHERE user_id='large' AND seq=1`, l.Sequence, l.Previous, d.receipt(logID, l))
	}
	plain = nil
	confirm := []string{"--confirm", "localhost", "--reason", "restore-31-Dec"}
	if out, err := fence(t, confirm...); err != nil {
		t.Fatal(out, err)
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	start, peak := m.HeapAlloc, m.HeapAlloc
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc)
			}
		}
	}()
	began := time.Now()
	out, err := carry(t, confirm...)
	close(stop)
	<-stopped
	if !refusedWith(err, "left out: 2") || !strings.Contains(out, "Carried over: 1\n") {
		t.Fatalf("%q, %v", out, err)
	}
	t.Logf("%d MiB in %s, %d MiB more heap at most", entries*store.SeenHeadsMaxSealed>>20, time.Since(began).Round(time.Millisecond), (peak-start)>>20)
	if peak-start > 80<<20 {
		t.Errorf("%d MiB more heap", (peak-start)>>20)
	}
	const digest = `SELECT count(*)||' '||md5(string_agg(seq||previous||record||md5(sealed)||receipt,',' ORDER BY seq)) FROM seen_head_entries WHERE user_id='large'`
	var here, there string
	if err := d.restored.QueryRow(digest).Scan(&here); err != nil {
		t.Fatal(err)
	}
	if err := d.old.QueryRow(digest).Scan(&there); err != nil || here != there {
		t.Fatalf("%s, want %s, %v", here, there, err)
	}
}
