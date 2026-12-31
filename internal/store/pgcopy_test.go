package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// copyFixture fills s through the store's own methods, with the ephemeral credential rows
// the restore tests seed, so that most tables hold at least one row.
func copyFixture(t *testing.T, s *Store) string {
	t.Helper()
	admin := &User{ID: uuid.NewString(), Username: "Zoë-Ångström", DisplayName: "Zoë 🙂 Ångström", Email: "Zoe@Example.test",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA", Role: "admin", Status: "active"}
	if err := s.DefaultOrg().CreateUser(admin); err != nil {
		t.Fatal(err)
	}
	user := createTestUserNamed(t, s, "MixedCase.User")
	disabled := createTestUserNamed(t, s, "gone")
	disabled.Status = "disabled"
	if err := s.UpdateUserWithSyncEvents(disabled, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, name string
		enabled  bool
	}{{"client-1", "App", true}, {"client-2", "Off", false}} {
		if err := s.CreateOAuthClient(&OAuthClient{ID: c.id, ClientName: c.name, ClientType: "public", RedirectURIsJSON: `["https://app.test/cb"]`, AllowedScopesJSON: `["openid"]`, Enabled: c.enabled, BackchannelLogoutURI: "https://app.test/logout"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetClientRegionOrigins("client-1", map[string]string{"us": "https://app.test"}, &AuditEvent{ID: uuid.NewString(), Action: "admin.client_regions_changed", Outcome: "success", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	app := provisioningFixture(t, s, "hr")
	g := &Group{ID: uuid.NewString(), Name: "Staff Ünits"}
	if err := s.DefaultOrg().CreateGroup(g, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetGroupMembership(g.ID, user.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DefaultOrg().SetSuiteGroup(g.ID, true, map[string]bool{"kypost": true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "groups", g.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DefaultOrg().SetAppAssignment(app, "users", admin.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	sealed, err := crypto.Seal(key, "mfa_totp", user.ID, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMFAMethod(&MFAMethod{ID: uuid.NewString(), UserID: user.ID, MethodType: "totp", EncryptedSecret: sealed, IsPrimary: true, CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBrandingLogo("image/png", []byte{0x89, 'P', 'N', 'G', 0, 0xff, 0}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("kyrecovery_token", "v2:sealed-ish"); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: fmt.Sprintf("ev-%d", i), UserID: user.ID, SystemID: "hr", EventType: "user.updated", PayloadJSON: `{"n":` + fmt.Sprint(i) + `}`, Status: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordAuditEvent(&AuditEvent{ID: uuid.NewString(), ActorID: admin.ID, ActorUsername: admin.Username, Action: "user.created", TargetID: user.ID, TargetType: "user", IPAddress: "::1", UserAgent: "ua", Outcome: "success", DetailsJSON: `{"k":"Ü"}`, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, q := range []string{
		`INSERT INTO alerts(org_id, id,rule,key,severity,status,title,summary,count,first_seen,last_seen) VALUES('00000000-0000-0000-0000-000000000001', 'al-1','r','k','critical','open','t','d',1,?,?)`,
		`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES('al-1','u','opened','pending',?,?,?)`,
		`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES('al-1','v','opened','pending',?,?,?)`,
	} {
		args := []any{now, now, now}[:strings.Count(q, "?")]
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	role, err := s.CreateAppRole(app, "Editors", "edit things", nil)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.DefaultOrg().SetAppRoleAssignment(app, role.ID, "users", user.ID, true, nil))
	must(s.DefaultOrg().SetAppRoleAssignment(app, role.ID, "groups", g.ID, true, nil))
	must(s.DefaultOrg().SetDelegations(user.ID, Delegations{Helpdesk: true, AppOwner: []string{app}}, nil))
	must(s.CreateApplication(&Application{ID: uuid.NewString(), Name: "Wiki", URL: "https://wiki.test", IconName: "book", Enabled: false, CreatedAt: now}, nil))
	must(s.CreateLauncherIcon(&LauncherIcon{ID: uuid.NewString(), ContentType: "image/png", Data: []byte{1, 2, 3}, CreatedAt: now}, nil))
	must(s.SetLauncherPrefs(user.ID, LauncherPrefs{Layout: "tiles", Groups: []LauncherGroup{{Name: "Wörk", Apps: []string{"client:client-1"}}}, Hidden: []string{}}))
	if _, ok, err := s.AcquireLease("fixture", time.Hour); err != nil || !ok {
		t.Fatal("lease", ok, err)
	}
	if _, err := s.AllowRate("login:1.2.3.4", 5, 1, now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRelayKey("push-relay-a.key", "v2:sealed-relay-key", 0); err != nil {
		t.Fatal(err)
	}
	must(s.UpsertNativeDevice(&NativeDevice{ID: uuid.NewString(), UserID: user.ID, DeviceName: "Phone", DeviceIdentifier: "dev-1", Platform: "android", PushTransport: "fcm", AttestedLevel: "none", IsMFAApprover: true}))
	must(s.CreateWebAuthnCredential(&WebAuthnCredential{ID: uuid.NewString(), UserID: admin.ID, CredentialID: "cred-1", PublicKeySPKI: "spki", Name: "Key", BackupEligible: true}, nil))
	must(s.SaveSCIMUserLink("hr", user.ID, "remote-1"))
	if _, err := s.CreateReconcileJob("hr", "preview", admin.ID, nil); err != nil {
		t.Fatal(err)
	}
	inbound, err := s.DefaultOrg().CreateSCIMConnector("Inbound", nil)
	if err != nil {
		t.Fatal(err)
	}
	must(s.CreatePairedSystem(&PairedSystem{ID: "hr-mail", Name: "HR mail", SystemType: "kypost", CallbackURL: "https://post.test/api/sync/webhook", Status: "active"}, nil))
	writeback, err := crypto.Seal(key, SealHRWriteback, inbound.ID, []byte("hr-copy-token"))
	if err != nil {
		t.Fatal(err)
	}
	must(s.DefaultOrg().ConfigureHR(HRConnection{ConnectorID: inbound.ID, SystemID: "hr-mail", Domain: "example.test", WritebackURL: "https://hr.test/work-email", WritebackSecret: writeback}, nil))
	if _, err := s.ImportHR(inbound.ID, HRInput{SourceUID: "employee-Ä", PreferredName: "round.trip", DisplayName: "Pending hire 🙂", Active: true, SourceVersion: 7}, nil); err != nil {
		t.Fatal(err)
	}
	// Absent from a database built only up to an earlier migration (the tenancy upgrade test).
	hasAD := s.db.QueryRow(`SELECT count(*) FROM ad_connectors`).Scan(new(int)) == nil
	if hasAD {
		must(s.CreateADSystem(&PairedSystem{ID: "ad-1", Name: "Directory", SystemType: "active_directory", CallbackURL: "ldaps://dc.example.test", HMACSecretEncrypted: "sealed", Status: "active"},
			&ADConnector{BindDN: "CN=sync,DC=example,DC=test", BaseDN: "OU=KyIdentity,DC=example,DC=test", CAPEM: "pem", AgentPublicKey: "x25519:key", AgentKeyMAC: "mac", PasswordTTLMinutes: 60}, nil))
		must(s.SetADAgentToken("ad-1", "kyad_fixture", nil))
		if _, err := s.db.Exec(`INSERT INTO ad_passwords(system_id,user_id,seq,ciphertext,signature,expires_at,password_tag,delivered_seq,delivered_at) VALUES('ad-1',?,5,'ct','sig',?,'tag',4,?)`, user.ID, now.Add(time.Hour), now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO mfa_reset_requests(user_id,requested_by,created_at) VALUES(?,'staff-1',?)`, user.ID, now); err != nil {
		t.Fatal(err)
	}
	// The rest have no method that writes them outside a longer flow.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO recovery_codes(id,user_id,code_hash,used_at,created_at) VALUES('rc-1',?,'h1',NULL,?),('rc-2',?,'h2',?,?)`, []any{user.ID, now, user.ID, now, now}},
		{`INSERT INTO device_signon_jtis(jti,expires_at) VALUES('jti-x',?)`, []any{now.Add(time.Minute)}},
		{`INSERT INTO sync_delivery_attempts(org_id, system_id,user_id,token,event_id,event_type,started_at,recover_after) VALUES('00000000-0000-0000-0000-000000000001', 'hr',?,'tok','ev-0','user.updated',?,?)`, []any{user.ID, now, now}},
		{`INSERT INTO enrollment_deadlines(user_id,scope,due_at) SELECT ?, scope, 1700000000 FROM enrollment_policies LIMIT 1`, []any{user.ID}},
		{`INSERT INTO scim_connector_tokens(id,connector_id,token_hash,scope,created_at) VALUES('sct-1',?,'th','write',?)`, []any{inbound.ID, now}},
		{`INSERT INTO access_requests(id,app_id,user_id,reason,status,created_at,expires_at) VALUES('ar-1',?,?,'need it','pending',?,1900000000)`, []any{app, user.ID, now}},
		{`INSERT INTO installer_setup_resources(kind,name,setup_id,object_id,contract) VALUES('group','Ops','setup-1','obj-1','c')`, nil},
		{`INSERT INTO workstation_apps(client_id,device_grant_enabled,device_code_ttl,offline_window) VALUES('client-2',TRUE,600,0)`, nil},
		{`INSERT INTO device_codes(id,client_id,device_code_hash,user_code_hash,scope,ip_address,user_agent,interval_seconds,status,user_id,factor_method,expires_at,created_at) VALUES('dc-1','client-2','dch','uch','openid','203.0.113.9','ua',5,'approved',?,'totp',?,?)`, []any{user.ID, now.Add(time.Minute), now}},
	} {
		if _, err := s.db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql[:40], err)
		}
	}
	seedEphemeral(t, s, user.ID, "client-1")
	tenancyFixture(t, s, app)
	return user.ID
}

func copyCurrentFixture(t *testing.T, s *Store, userID string) {
	t.Helper()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE reserved_name_policy SET revision=7`, nil},
		{`UPDATE recovery_codes SET generation_id='copy-set' WHERE user_id=?`, []any{userID}},
		{`UPDATE step_up_tokens SET proved_by='copy-key' WHERE user_id=?`, []any{userID}},
		{`INSERT INTO recovery_code_confirmations (user_id,generation_id,confirmed_at) VALUES(?,'copy-set',?)`, []any{userID, time.Now().UTC()}},
		{`INSERT INTO reserved_name_rules (org_id,shared,id,value) VALUES(?,FALSE,'copy-rule','Fixture Name')`, []any{DefaultOrgID}},
		{`INSERT INTO reserved_name_exceptions (id,org_id,provisional,target,field,value_hash,rules,expires_at) VALUES('copy-grant',?,FALSE,?,'display_name','value-hash','addition:copy-rule',?)`, []any{DefaultOrgID, userID, time.Now().Add(time.Hour).Unix()}},
		{`INSERT INTO org_domains (id,org_id,domain,state,token,created_at,expires_at,checked_at,verified_at,rotation_id,rotation_at,rotation_revision,rotation_outcome,rotation_ended_at) VALUES('copy-domain',?,'copy.example.net','verified','copytoken',1700000000,1700000000,1700000100,1700000050,'copy-request',1700000060,3,'started',1700000070)`, []any{DefaultOrgID}},
		{`INSERT INTO org_domain_overrides (id,org_id,domain,rules,expires_at,binding_id) VALUES('copy-override',?,'copy.example.net','brand:meta',1700000000,'copy-domain')`, []any{DefaultOrgID}},
		{`INSERT INTO domain_dkim_labels (label,binding_id,assigned_at) VALUES('copylabel','copy-domain',1700000055)`, nil},
		{`INSERT INTO proved_domains (domain,first_proved_at) VALUES('copy.example.net',1700000050)`, nil},
		{`INSERT INTO pow_spent (salt,expires_at) VALUES('00112233445566778899aabbccddeeff',?)`, []any{time.Now().Add(time.Minute).Unix()}},
		{`INSERT INTO login_spray (name_hash,domain,seen_at) VALUES('copy-name','copy.test',?)`, []any{time.Now().Unix()}},
		{`INSERT INTO opaque_records (org_id,user_id,version,credential_version,record,created_at) VALUES(?,?,1,1,'Y29weS1yZWNvcmQ',?)`, []any{DefaultOrgID, userID, time.Now().Unix()}},
		{`INSERT INTO opaque_logins (handle_hash,user_id,account,purpose,credential_version,state,expires_at,pow_name,pow_domain,pow_source) VALUES('copy-handle',?,'copy-account','login',1,'sealed-state',?,'copy-pending','copy.test','copy-source')`, []any{userID, time.Now().Add(time.Minute).Unix()}},
		{`INSERT INTO opaque_login_failures (name_hash,domain,source,seen_at) VALUES('copy-failed','copy.test','copy-source',?)`, []any{time.Now().Unix()}},
		{`INSERT INTO login_decoys (decoy_id,source,failures,last_failure_at) VALUES('copy-decoy','iph_0123456789abcdef',1,?)`, []any{time.Now().UTC()}},
		{`INSERT INTO opaque_deferred_audits (handle_hash,body) VALUES('copy-moved','{"id":"copy-moved-event","action":"auth.login","ipAddress":"","userAgent":"","outcome":"failure","createdAt":"2026-12-01T00:00:00Z"}')`, nil},
		// The kept link stays only for somebody who could use the app if it were on.
		{`INSERT INTO app_user_assignments (app_id,user_id) SELECT id,? FROM app_registry WHERE client_id='client-2'`, []any{userID}},
		{`INSERT INTO app_session_links (sid,client_id,user_id,ended_at) VALUES('copy-kept-sid','client-2',?,1700000000)`, []any{userID}},
		{`INSERT INTO recovery_contacts (org_id,user_id,kind,id,sealed,digest,verified_at) VALUES(?,?,'email','copy-contact','sealed-contact','contact-digest',1700000000)`, []any{DefaultOrgID, userID}},
		{`INSERT INTO recovery_proofs (id,org_id,user_id,purpose,kind,contact_id,sealed,digest,proof,attempts,expires_at,created_at) VALUES('copy-proof',?,?,'reset','email','copy-contact','sealed-proof','proof-digest','proof-mac',2,?,1700000000)`, []any{DefaultOrgID, userID, time.Now().Add(time.Minute).Unix()}},
		{`INSERT INTO recovery_sends (id,channel,user_id,dest,source,prefix,notice,at) VALUES('copy-send','sms',?,'dest-digest','192.0.2.1','192.0.2.1',TRUE,?)`, []any{userID, time.Now().Unix()}},
		{`INSERT INTO mail_results (operation_id,kind,sent_at,next_check,result,result_at,wait_until) VALUES('copy-operation','recovery',1700000000,1700000020,'delivered',1700000030,1700000025)`, nil},
		{`INSERT INTO mail_second_tries (operation_id,kind,stored_at,proof,sealed,state) VALUES('copy-operation','recovery',1700000000,'copy-proof-hash','sealed-mail','')`, nil},
		{`INSERT INTO seen_head_logs (user_id,log_index,log_id,head_seq,head_hash,stored_bytes,compacted) VALUES(?,0,'copy-log',1,'copy-log',8,FALSE)`, []any{userID}},
		{`INSERT INTO seen_head_entries (user_id,log_index,seq,previous,record,sealed,receipt) VALUES(?,0,1,'','copy-record','c2VhbGVk','c2ln')`, []any{userID}},
		{`INSERT INTO seen_head_accounts (user_id,record_key,key_generation,new_log_required) VALUES(?,'a2V5',0,FALSE)`, []any{userID}},
		{`INSERT INTO seen_head_devices (user_id,device,counter,pin_log,pin_seq,changed_ms) VALUES(?,'copy-device',1,0,1,1700000000000)`, []any{userID}},
		{`INSERT INTO org_office_networks (id,org_id,prefix,family,bits,label,state,origin,created_by,attested_by,attested_at,confirmed_by,confirmed_at,created_at,verify_by,last_seen_on,revision)
 VALUES('copy-office',?,'81.2.69.0/24',4,24,'HQ','pending','staff_interim','staff-1',?,?,?,?,?,?,'2026-12-19',3)`, []any{DefaultOrgID, userID, time.Unix(1700000000, 0).UTC(), userID, time.Unix(1700000001, 0).UTC(), time.Unix(1700000000, 0).UTC(), time.Unix(1701000000, 0).UTC()}},
		{`INSERT INTO org_office_network_evidence (network_id,user_id,day) VALUES('copy-office',?,'2026-12-19')`, []any{userID}},
		{`INSERT INTO org_office_network_requests (network_id,support_ref,requested_by,staff_actor,staff_approver,holder_confirmed_at) VALUES('copy-office','TICKET-1',?,'staff-1','staff-2',?)`, []any{userID, time.Unix(1700000001, 0).UTC()}},
		{`INSERT INTO retired_mailbox_addresses (hash,retired_at,user_id) VALUES('copy-address',1700000000,?)`, []any{userID}},
		{`INSERT INTO mail_users (user_id) VALUES(?)`, []any{userID}},
		{`INSERT INTO password_resets (user_id,reset_at) VALUES(?,?)`, []any{userID, time.Unix(1700000000, 0).UTC()}},
		{`INSERT INTO logouts_given_up (id,org_id,user_id,app,deliveries,given_up_at) VALUES('copy-given-up',?,?,'client',2,?)`, []any{DefaultOrgID, userID, time.Unix(1700000000, 0).UTC()}},
		{`INSERT INTO deleted_accounts (user_id,org_id) VALUES('copy-deleted',?)`, []any{DefaultOrgID}},
		{`INSERT INTO held_notices (id,user_id,subject,body,held_at,next_attempt_at) VALUES('copy-notice',?,'Subject','Body',1700000000,1700000000)`, []any{userID}},
		{`INSERT INTO keyring_notices (id,user_id,kind,wrapper,to_recovery,email,contact_id,contact,added_at,next_attempt_at,attempts) VALUES('copy-keyring-notice',?,'device','1a2b3c4d',TRUE,'a@example.test','c','sealed',1700000000,1700000060,1)`, []any{userID}},
		{`INSERT INTO user_agreements (user_id,agreed_at,eula_version,privacy_version,refund_version) VALUES(?,1700000000,'2023-11-01','2023-11-02','2023-11-03')`, []any{userID}},
		{`INSERT INTO unknown_orgs (client_id,org_id,used_bytes,first_seen,last_seen) VALUES('client-1','copy-lost',5,1700000000,1700000100)`, nil},
		{`INSERT INTO earlier_deletions (subject,org_id,erase_after) VALUES('copy-earlier',?,1700000000)`, []any{DefaultOrgID}},
		{`INSERT INTO office_denylist (source,prefix) VALUES('aws','52.95.110.0/24')`, nil},
		{`INSERT INTO office_denylist_sources (source,fetched_at,digest) VALUES('aws',?,'copy-digest')`, []any{time.Unix(1700000000, 0).UTC()}},
		{`INSERT INTO recovery_outbox (id,channel,user_id,dest,notice,sealed,expires_at,next_at) VALUES('copy-message','email',?,'dest-digest',FALSE,'sealed-message',?,?)`, []any{userID, time.Now().Add(time.Hour).Unix(), time.Now().Unix()}},
	} {
		if _, err := s.db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	o := s.DefaultOrg()
	// The fixture's user has a second step, so a grant must have proved it.
	grant := func(p KeyringSession, op string) KeyringGrant {
		g := keyringTestGrant(t, s, p, op)
		if _, err := s.db.Exec(`UPDATE step_up_tokens SET factor_method='totp' WHERE token_hash=?`, g.Hash); err != nil {
			t.Fatal(err)
		}
		return g
	}
	sender := keyringTestSession(t, s, userID)
	recipient := keyringTestSession(t, s, userID)
	version := uuid.NewString()
	device := keyringTestWrapper("device")
	recovery := keyringTestWrapper("recovery")
	if err := o.InitializeKeyring(sender, version, device, recovery, grant(sender, "initialize"), nil); err != nil {
		t.Fatal(err)
	}
	var appID string
	if err := s.db.QueryRow(`SELECT id FROM app_registry WHERE client_id='client-1'`).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	if err := o.SetAppAssignment(appID, "users", userID, true, nil); err != nil {
		t.Fatal(err)
	}
	app := KeyringAppKey{Version: 1, Sealed: device.Sealed}
	if err := o.PutKeyringAppKey(sender, version, "client-1", app, grant(sender, "app key"), nil); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	if _, err := o.RequestKeyringTransfer(recipient, version, id, testTransferRequest, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.SetKeyringTransferNonce(sender, id, device.DeviceHash, testApproverNonce, testApproverKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.RevealKeyringTransfer(recipient, id, testRequesterNonce, nil); err != nil {
		t.Fatal(err)
	}
	if err := o.ApproveKeyringTransfer(sender, id, device.DeviceHash, testTransferPacket, grant(sender, "approve"), nil); err != nil {
		t.Fatal(err)
	}
}

// openSQLiteForTest opens a SQLite file read-only, whatever backend the suite runs on.
func openSQLiteForTest(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// dump reads every table as sorted rows of normalised values. Times compare at the
// microsecond Postgres keeps; a TEXT value compares by content whether stored as text or blob.
func dump(t *testing.T, db querier, cat catalog) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for name, tbl := range cat {
		if name == "schema_migrations" {
			continue
		}
		cols := colNames(tbl.cols)
		for i := range cols {
			cols[i] = quoteIdent(cols[i])
		}
		rows, err := db.Query(`SELECT ` + strings.Join(cols, ",") + ` FROM ` + quoteIdent(name))
		if err != nil {
			t.Fatal(err)
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		lines := []string{}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			parts := make([]string, len(vals))
			for i, v := range vals {
				switch x := v.(type) {
				case nil:
					parts[i] = "NULL"
				case time.Time:
					parts[i] = "T" + x.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
				case []byte:
					parts[i] = "S" + string(x)
				case string:
					parts[i] = "S" + x
				case bool:
					parts[i] = map[bool]string{false: "0", true: "1"}[x]
				default:
					parts[i] = fmt.Sprint(x)
				}
			}
			lines = append(lines, strings.Join(parts, "\x1f"))
		}
		rows.Close()
		slices.Sort(lines)
		out[name] = lines
	}
	return out
}

func compareDumps(t *testing.T, want, got map[string][]string) (empty []string) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if len(want[name]) == 0 {
			empty = append(empty, name)
		}
		if !slices.Equal(want[name], got[name]) {
			t.Errorf("table %s differs:\n first %q\n last  %q", name, want[name], got[name])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d tables before, %d after", len(want), len(got))
	}
	return empty
}

// testPostgres opens the test schema for path without migrating, after an import made it.
func testPostgres(t *testing.T, path string) *Store {
	t.Helper()
	s, err := newTestPostgres(testDatabaseURL(), path, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func testURL(t *testing.T, path string) string {
	t.Helper()
	u, err := PostgresURLForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func liteCatalogFor(t *testing.T, db querier, pg catalog) catalog {
	t.Helper()
	c, err := sqliteCatalog(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := matchCatalogs(c, pg); err != nil {
		t.Fatal(err)
	}
	return c
}

func pgCatalogFor(t *testing.T, s *Store) catalog {
	t.Helper()
	c, err := pgCatalog(s.db)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// SQLite -> Postgres -> SQLite and Postgres -> SQLite -> Postgres keep every row of every
// table.
func TestCopyRoundTripIsLossless(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	first, last := filepath.Join(dir, "first.db"), filepath.Join(dir, "last.db")
	lite, err := newTestSQLiteFixture(first)
	if err != nil {
		t.Fatal(err)
	}
	copyCurrentFixture(t, lite, copyFixture(t, lite))
	lite.Close()
	pgPath := filepath.Join(dir, "pg")
	if _, err := ImportSQLite(testURL(t, pgPath), first, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	pg := testPostgres(t, pgPath)
	if err := pg.SnapshotTo(last); err != nil {
		t.Fatal(err)
	}
	pgCat := pgCatalogFor(t, pg)
	a, b := openSQLiteForTest(t, first), openSQLiteForTest(t, last)
	empty := compareDumps(t, dump(t, a, liteCatalogFor(t, a, pgCat)), dump(t, b, liteCatalogFor(t, b, pgCat)))
	// Every table must hold a row, so a table the copy skipped loses data and fails above.
	if len(empty) > 0 {
		t.Errorf("the fixture leaves %v empty; give each a row", empty)
	}
	t.Logf("SQLite round trip: %d tables, every one with rows", len(pgCat)-1)

	// The other way: a store populated on Postgres, out to SQLite and into a fresh schema.
	origin, err := NewTest(filepath.Join(dir, "origin"))
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	copyCurrentFixture(t, origin, copyFixture(t, origin))
	mid := filepath.Join(dir, "mid.db")
	if err := origin.SnapshotTo(mid); err != nil {
		t.Fatal(err)
	}
	backPath := filepath.Join(dir, "back")
	if _, err := ImportSQLite(testURL(t, backPath), mid, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	back := testPostgres(t, backPath)
	empty = compareDumps(t, dump(t, origin.db, pgCatalogFor(t, origin)), dump(t, back.db, pgCatalogFor(t, back)))
	if len(empty) > 0 {
		t.Errorf("Postgres round trip: the fixture leaves %v empty", empty)
	}
}

// liteFixture writes a SQLite file holding copyFixture's rows and returns its path.
func liteFixture(t *testing.T, path string) string {
	t.Helper()
	s, err := newTestSQLiteFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	copyFixture(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// rawSQLite edits a SQLite file with foreign keys off.
func rawSQLite(t *testing.T, path string, queries ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// withOrphan copies src and adds a row Postgres refuses to the table copied last.
func withOrphan(t *testing.T, src, dest string) string {
	t.Helper()
	if err := copyFile(src, dest); err != nil {
		t.Fatal(err)
	}
	rawSQLite(t, dest, `INSERT INTO oidc_client_sessions(sid,client_id,session_id,user_id,created_at) VALUES('orphan','client-1','no-such-session','nobody','2026-01-01 00:00:00')`)
	return dest
}

func pgDump(t *testing.T, s *Store) map[string][]string {
	t.Helper()
	return dump(t, s.db, pgCatalogFor(t, s))
}

// schemaObjects counts the relations in the schema a test URL points at.
func schemaObjects(t *testing.T, rawURL string) int {
	t.Helper()
	db, err := sql.Open("kypg", rawURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pg_class WHERE relnamespace=current_schema()::regnamespace`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An export never takes the writer lock: it completes while a write transaction holds it.
func TestExportSkipsTheWriterLock(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := s.SnapshotTo(filepath.Join(t.TempDir(), "snap.db")); err != nil {
		t.Fatalf("export behind an open write: %v", err)
	}
}

// Writes committed while an export runs are in it whole or not at all: each writer
// transaction inserts a pair of rows in two tables the export copies at different times.
func TestExportIsAConsistentSnapshot(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	var stop atomic.Bool
	var next, timeouts atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				key := fmt.Sprintf("pair-%d", next.Add(1))
				err := s.inTx(func(tx *sql.Tx) error {
					if _, err := tx.Exec(`INSERT INTO leases(name,token,until_ms) VALUES(?,'x',0)`, key); err != nil {
						return err
					}
					_, err := tx.Exec(`INSERT INTO system_settings(key,value,updated_at) VALUES(?,'x',?)`, key, time.Now().UTC())
					return err
				})
				// Writers queue on the writer lock; the export never takes it (see
				// TestExportSkipsTheWriterLock). A loaded runner can stall the holder past
				// lock_timeout: a busy answer for this load, not a failure.
				var pg *pgconn.PgError
				if errors.As(err, &pg) && pg.Code == "55P03" {
					timeouts.Add(1)
				} else if err != nil {
					t.Error(err)
					return
				}
				// Pace background writers so 5 consecutive exports test concurrent commits
				// without quadratically accumulating hundreds of thousands of rows under -race.
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	defer func() { stop.Store(true); wg.Wait() }()
	read := func(db *sql.DB, q string) map[string]bool {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			out[k] = true
		}
		return out
	}
	for i := range 5 {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("snap-%d.db", i))
		before := next.Load()
		if err := s.SnapshotTo(path); err != nil {
			t.Fatal(err)
		}
		db := openSQLiteForTest(t, path)
		leases := read(db, `SELECT name FROM leases WHERE name LIKE 'pair-%'`)
		settings := read(db, `SELECT key FROM system_settings WHERE key LIKE 'pair-%'`)
		if !maps.Equal(leases, settings) {
			t.Fatalf("export %d holds half a transaction: %d lease rows, %d setting rows", i, len(leases), len(settings))
		}
		t.Logf("export %d: %d whole pairs, %d writes ran during it, %d lock timeouts so far", i, len(leases), next.Load()-before, timeouts.Load())
	}
}

// The exported file is a SQLite install: it opens without the legacy migration, finds a
// user by a case-different name and has the triggers and views of a fresh install.
func TestExportedFileIsAWorkingSQLiteInstall(t *testing.T) {
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	u := createTestUserNamed(t, s, "Mixed.Case")
	// A customer org restores through SQLite's CHECK (tenancy design, "Plans and orgs").
	org := testOrg(t, s, customerKind)
	dir := t.TempDir()
	path := filepath.Join(dir, "export.db")
	if err := s.SnapshotTo(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode %v %v, want 0600", fi.Mode().Perm(), err)
	}
	if left, _ := filepath.Glob(path + "-*"); len(left) != 0 {
		t.Fatalf("the snapshot left %v beside it", left)
	}
	runs := legacyRuns.Load()
	lite, err := newSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	if legacyRuns.Load() != runs {
		t.Fatal("opening the exported file ran the legacy migration")
	}
	var kind string
	if err := lite.db.QueryRow(`SELECT kind FROM orgs WHERE id=?`, org.org).Scan(&kind); err != nil || kind != customerKind {
		t.Fatalf("customer org in the snapshot: %q %v", kind, err)
	}
	got, err := lite.GetUserByUsername("mIXED.cASE")
	if err != nil || got == nil || got.ID != u.ID {
		t.Fatalf("user by a case-different name: %+v %v", got, err)
	}
	var versions string
	if err := lite.db.QueryRow(`SELECT group_concat(version||':'||name) FROM schema_migrations`).Scan(&versions); err != nil || versions != "1:legacy"+shipped() {
		t.Fatalf("schema_migrations %q %v", versions, err)
	}
	fresh, err := newTestSQLiteFixture(filepath.Join(dir, "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	objects := func(s *Store) string {
		var names string
		if err := s.db.QueryRow(`SELECT group_concat(type||' '||name, ', ') FROM (SELECT type, name FROM sqlite_master WHERE type IN ('trigger','view','index') ORDER BY 1, 2)`).Scan(&names); err != nil {
			t.Fatal(err)
		}
		return names
	}
	if a, b := objects(lite), objects(fresh); a != b || !strings.Contains(a, "trigger ") {
		t.Fatalf("exported file's triggers, views and indexes:\n%s\nfresh install's:\n%s", a, b)
	}
}

// An import that fails part-way leaves nothing behind, and a database holding rows is
// refused without a change.
func TestImportLeavesPostgresUnchangedOnFailure(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	src := liteFixture(t, filepath.Join(dir, "src.db"))
	bad := withOrphan(t, src, filepath.Join(dir, "bad.db"))
	url := testURL(t, filepath.Join(dir, "pg"))
	if _, err := ImportSQLite(url, bad, ImportOptions{}); err == nil || !strings.Contains(err.Error(), "oidc_client_sessions") {
		t.Fatalf("an orphan row in the last table: %v", err)
	}
	if n := schemaObjects(t, url); n != 0 {
		t.Fatalf("a failed import into a fresh database left %d relations", n)
	}
	if _, err := ImportSQLite(url, src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	pg := testPostgres(t, filepath.Join(dir, "pg"))
	before := pgDump(t, pg)

	// A file whose rows conflict with nothing: only the guard can refuse it.
	other := filepath.Join(dir, "other.db")
	o, err := newTestSQLiteFixture(other)
	if err != nil {
		t.Fatal(err)
	}
	o.Close()
	rawSQLite(t, other, `DELETE FROM enrollment_policies`, `DELETE FROM system_settings`,
		`INSERT INTO users(org_id, id,username,display_name,email,password_hash,role,status) VALUES('00000000-0000-0000-0000-000000000001', 'u-other','other','Other','other@test.invalid','x','user','active')`)
	if _, err := ImportSQLite(url, other, ImportOptions{}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("an import over rows: %v", err)
	}
	compareDumps(t, before, pgDump(t, pg))
}

// -replace-database's import replaces every row in one transaction; a failure part-way
// keeps the old rows.
func TestImportReplaceIsOneTransaction(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	src := liteFixture(t, filepath.Join(dir, "src.db"))
	small := filepath.Join(dir, "small.db")
	sm, err := newTestSQLiteFixture(small)
	if err != nil {
		t.Fatal(err)
	}
	createTestUserNamed(t, sm, "only-here")
	sm.Close()

	url := testURL(t, filepath.Join(dir, "pg"))
	if _, err := ImportSQLite(url, src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportSQLite(url, small, ImportOptions{Replace: true}); err != nil {
		t.Fatal(err)
	}
	pg := testPostgres(t, filepath.Join(dir, "pg"))
	refURL := testURL(t, filepath.Join(dir, "ref"))
	if _, err := ImportSQLite(refURL, small, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	replaced := pgDump(t, pg)
	compareDumps(t, pgDump(t, testPostgres(t, filepath.Join(dir, "ref"))), replaced)

	bad := withOrphan(t, src, filepath.Join(dir, "bad.db"))
	if _, err := ImportSQLite(url, bad, ImportOptions{Replace: true}); err == nil {
		t.Fatal("a replace with an orphan row succeeded")
	}
	compareDumps(t, replaced, pgDump(t, pg))
}

// Imported rows keep their rowid and ids; new rows are numbered after them.
func TestImportMovesIdentitiesPastImportedRows(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src.db")
	s, err := newTestSQLiteFixture(src)
	if err != nil {
		t.Fatal(err)
	}
	u := createTestUser(t, s)
	provisioningFixture(t, s, "hr")
	for i := range 4 {
		if err := s.CreateAccountSyncEvent(&AccountSyncEvent{ID: fmt.Sprintf("ev-%d", i), UserID: u.ID, SystemID: "hr", EventType: "user.updated", PayloadJSON: "{}", Status: "delivered"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if _, err := s.db.Exec(`DELETE FROM account_sync_events WHERE id='ev-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO alerts(org_id, id,rule,key,severity,status,title,summary,first_seen,last_seen) VALUES('00000000-0000-0000-0000-000000000001', 'al','r','k','warning','open','t','s',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO alert_deliveries(id,alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES(9,'al','u','opened','pending',?,?,?)`, now, now, now); err != nil {
		t.Fatal(err)
	}
	var wantRowids string
	if err := s.db.QueryRow(`SELECT group_concat(id||'@'||rowid) FROM (SELECT id, rowid FROM account_sync_events ORDER BY rowid)`).Scan(&wantRowids); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := ImportSQLite(testURL(t, filepath.Join(dir, "pg")), src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	pg := testPostgres(t, filepath.Join(dir, "pg"))
	var gotRowids string
	if err := pg.db.QueryRow(`SELECT string_agg(id||'@'||rowid, ',' ORDER BY rowid) FROM account_sync_events`).Scan(&gotRowids); err != nil {
		t.Fatal(err)
	}
	if gotRowids != wantRowids {
		t.Fatalf("rowids on Postgres %s, on SQLite %s", gotRowids, wantRowids)
	}
	if err := pg.CreateAccountSyncEvent(&AccountSyncEvent{ID: "ev-new", UserID: u.ID, SystemID: "hr", EventType: "user.updated", PayloadJSON: "{}", Status: "pending"}); err != nil {
		t.Fatal("a new event after the import:", err)
	}
	var order string
	if err := pg.db.QueryRow(`SELECT string_agg(id, ',' ORDER BY rowid) FROM account_sync_events`).Scan(&order); err != nil || order != "ev-0,ev-2,ev-3,ev-new" {
		t.Fatalf("events by rowid: %q %v", order, err)
	}
	var id int64
	if err := pg.db.QueryRow(`INSERT INTO alert_deliveries(alert_id,user_id,kind,status,next_attempt_at,created_at,updated_at) VALUES('al','v','opened','pending',?,?,?) RETURNING id`, now, now, now).Scan(&id); err != nil || id <= 9 {
		t.Fatalf("a new alert delivery got id %d (%v), want above 9", id, err)
	}
}

// dirState is every file in dir with its content hash.
func dirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	return out
}

// The import reads its file and nothing else: a versioned file is opened read-only, an
// unversioned one is brought up to date on a copy, and a newer one is refused by version.
func TestImportNeverWritesTheFile(t *testing.T) {
	requirePostgres(t)
	srcDir := t.TempDir()
	src := liteFixture(t, filepath.Join(srcDir, "kyidentity.db"))
	before := dirState(t, srcDir)
	if _, err := ImportSQLite(testURL(t, filepath.Join(t.TempDir(), "pg")), src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if after := dirState(t, srcDir); !maps.Equal(before, after) {
		t.Fatalf("the import changed the source directory: %v -> %v", before, after)
	}

	legacyDir := t.TempDir()
	legacy := filepath.Join(legacyDir, "old.db")
	s, err := newTestSQLiteFixture(legacy)
	if err != nil {
		t.Fatal(err)
	}
	u := createTestUserNamed(t, s, "Legacy.User")
	forgetSchemaVersions(t, s)
	s.Close()
	before = dirState(t, legacyDir)
	runs := legacyRuns.Load()
	pgPath := filepath.Join(t.TempDir(), "pg")
	if _, err := ImportSQLite(testURL(t, pgPath), legacy, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if legacyRuns.Load() != runs+1 {
		t.Fatal("an unversioned file was not brought up to date once")
	}
	if after := dirState(t, legacyDir); !maps.Equal(before, after) {
		t.Fatalf("the import changed the unversioned file's directory: %v -> %v", before, after)
	}
	if got, err := testPostgres(t, pgPath).GetUserByUsername("legacy.user"); err != nil || got == nil || got.ID != u.ID {
		t.Fatalf("the unversioned file's user: %+v %v", got, err)
	}

	rawSQLite(t, src, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(99,'future','2030-01-01 00:00:00')`)
	_, err = ImportSQLite(testURL(t, filepath.Join(t.TempDir(), "pg")), src, ImportOptions{})
	known := "1"
	for _, m := range migrations {
		known += fmt.Sprintf(" %d", m.version)
	}
	if err == nil || !strings.Contains(err.Error(), "["+known+" 99]") || !strings.Contains(err.Error(), "knows ["+known+"]") {
		t.Fatalf("a file at a newer schema version: %v", err)
	}
}

// A capsule taken before an upgrade is at an older schema version. The import migrates a
// copy, as a start on the file would, and leaves the file alone.
func TestImportBringsAnOlderFileUpToDate(t *testing.T) {
	requirePostgres(t)
	srcDir := t.TempDir()
	src := liteFixture(t, filepath.Join(srcDir, "kyidentity.db"))
	before := dirState(t, srcDir)
	withTestMigration(t, migration{version: nextVersion(), name: "test", up: func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE users SET display_name = 'migrated'`)
		return err
	}})
	pgPath := filepath.Join(t.TempDir(), "pg")
	res, err := ImportSQLite(testURL(t, pgPath), src, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if after := dirState(t, srcDir); !maps.Equal(before, after) {
		t.Fatalf("the import changed the older file's directory: %v -> %v", before, after)
	}
	pg := testPostgres(t, pgPath)
	var users, migrated int64
	if err := pg.db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE display_name = 'migrated') FROM users`).Scan(&users, &migrated); err != nil {
		t.Fatal(err)
	}
	if users == 0 || users != migrated || users != res.Rows["users"] {
		t.Fatalf("%d of %d users carry the migration (file had %d)", migrated, users, res.Rows["users"])
	}
	want := []int{1}
	for _, m := range migrations {
		want = append(want, m.version)
	}
	if got := fmt.Sprint(mustVersions(t, pg.db)); got != fmt.Sprint(want) {
		t.Fatalf("Postgres schema versions %s", got)
	}
}

// A connection still open when the updated copy is closed leaves the newest changes in the
// copy's log. The import reads them there.
func TestImportReadsTheLogOfAnUpdatedCopy(t *testing.T) {
	requirePostgres(t)
	src := liteFixture(t, filepath.Join(t.TempDir(), "kyidentity.db"))
	const update = `UPDATE users SET display_name = 'migrated'`
	withTestMigration(t, migration{version: nextVersion(), name: "test", up: func(tx *sql.Tx) error {
		var path string
		if err := tx.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
			return err
		}
		held, err := sql.Open("sqlite", path)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = held.Close() })
		var n int
		if err := held.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
			return err
		}
		_, err = tx.Exec(update)
		return err
	}, pgUp: func(tx *sql.Tx) error {
		_, err := tx.Exec(update)
		return err
	}})
	pgPath := filepath.Join(t.TempDir(), "pg")
	if _, err := ImportSQLite(testURL(t, pgPath), src, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	var users, migrated int64
	if err := testPostgres(t, pgPath).db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE display_name = 'migrated') FROM users`).Scan(&users, &migrated); err != nil {
		t.Fatal(err)
	}
	if users == 0 || users != migrated {
		t.Fatalf("%d of %d users carry the migration", migrated, users)
	}
}

func mustVersions(t *testing.T, q querier) []int {
	t.Helper()
	v, err := readVersions(q)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A NULL never exercises a column's conversion, so the round trip alone could miss a
// column whose two types have no mapping until a real row fills it. Every column must
// carry a value of its Postgres type to SQLite and back.
func TestEveryColumnConvertsBothWays(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	pg, err := NewTest(filepath.Join(dir, "pg"))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	lite, err := newTestSQLiteFixture(filepath.Join(dir, "lite.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	pgCat := pgCatalogFor(t, pg)
	liteCat := liteCatalogFor(t, lite.db, pgCat)
	now := time.Now().UTC()
	samples := map[string]any{"bool": true, "int8": int64(7), "text": "x", "citext": "x", "timestamptz": now, "bytea": []byte{1}}
	for name, p := range pgCat {
		for i, col := range p.cols {
			where := name + "." + col.name + " (" + liteCat[name].cols[i].typ + ", " + col.typ + ")"
			v, ok := samples[col.typ]
			if !ok {
				t.Errorf("%s: no mapping for the Postgres type", where)
				continue
			}
			inLite, err := toSQLite(v, liteCat[name].cols[i].typ)
			if err != nil {
				t.Errorf("%s: to SQLite: %v", where, err)
				continue
			}
			back, err := toPostgres(inLite, col.typ)
			if err != nil || !reflect.DeepEqual(back, v) {
				t.Errorf("%s: back to Postgres: %v %v", where, back, err)
			}
		}
	}
}

// Foreign keys that form a cycle have no insert order; the copy refuses rather than guess.
func TestFKOrderRefusesACycle(t *testing.T) {
	t.Parallel()
	order, err := fkOrder(catalog{"a": {refs: []string{"b"}}, "b": {refs: []string{"c"}}, "c": {}, "d": {refs: []string{"a"}}})
	if err != nil || strings.Join(order, ",") != "c,b,a,d" {
		t.Fatalf("order %v %v", order, err)
	}
	if _, err := fkOrder(catalog{"a": {refs: []string{"b"}}, "b": {refs: []string{"a"}}, "c": {}}); err == nil || !strings.Contains(err.Error(), "[a b]") {
		t.Fatalf("a cycle: %v", err)
	}
	if _, err := fkOrder(catalog{"a": {refs: []string{"a"}}}); err == nil {
		t.Fatal("a table referencing itself was ordered")
	}
}

// The two schemas must have the same tables and columns, and a difference is named.
func TestMatchCatalogsNamesTheDifference(t *testing.T) {
	t.Parallel()
	cols := func(names ...string) []copyColumn {
		var out []copyColumn
		for _, n := range names {
			out = append(out, copyColumn{name: n})
		}
		return out
	}
	lite := catalog{"users": {cols: cols("id", "name")}, "events": {cols: cols("id"), rowid: true}, "old": {}}
	pg := catalog{"users": {cols: cols("email", "id")}, "events": {cols: cols("id", "rowid"), identity: []string{"rowid"}}, "new": {}}
	err := matchCatalogs(lite, pg)
	if err == nil {
		t.Fatal("different schemas matched")
	}
	for _, want := range []string{"table new exists only on Postgres", "table old exists only on SQLite", "table users has columns [id name] on SQLite and [email id] on Postgres"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not say %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "events") {
		t.Errorf("the Postgres rowid identity must stand for SQLite's rowid: %v", err)
	}
}

// The export's last checks refuse a file with a dangling reference.
func TestSQLiteChecksRefuseAnOrphan(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "orphan.db")
	s, err := newTestSQLiteFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := sqliteChecks(db); err != nil {
		t.Fatal("a fresh install failed the checks:", err)
	}
	if _, err := db.Exec(`INSERT INTO sessions(id,user_id,session_token_hash,ip_address,user_agent,expires_at) VALUES('s','nobody','h','::1','ua','2030-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if err := sqliteChecks(db); err == nil || !strings.Contains(err.Error(), "sessions") {
		t.Fatalf("an orphan session: %v", err)
	}
}

// A value that does not convert stops the import, naming the table and column, never the value.
func TestImportNamesAValueThatDoesNotConvert(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	dir := t.TempDir()
	src := liteFixture(t, filepath.Join(dir, "src.db"))
	rawSQLite(t, src, `UPDATE sessions SET expires_at='sometime-secret-ish' WHERE id='sess-1'`)
	url := testURL(t, filepath.Join(dir, "pg"))
	_, err := ImportSQLite(url, src, ImportOptions{})
	if err == nil || !strings.Contains(err.Error(), "table sessions column expires_at") || strings.Contains(err.Error(), "secret-ish") {
		t.Fatalf("an unconvertible time: %v", err)
	}
	if n := schemaObjects(t, url); n != 0 {
		t.Fatalf("the failed import left %d relations", n)
	}
}

// A failed export leaves no file: the snapshot holds every secret.
func TestExportRemovesItsFileOnFailure(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	s, cleanup := setupTestStore(t)
	defer cleanup()
	if _, err := s.db.Exec(`ALTER TABLE leases ADD COLUMN extra TEXT`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	err := s.SnapshotTo(filepath.Join(dir, "snap.db"))
	if err == nil || !strings.Contains(err.Error(), "table leases has columns") {
		t.Fatalf("an export across different schemas: %v", err)
	}
	if left := dirNames(t, dir); len(left) != 0 {
		t.Fatalf("the failed export left %v", left)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// An export outlasts the pool's idle-in-transaction limit: the snapshot waits while SQLite
// writes, here for longer than a deliberately short limit.
func TestExportOutlastsTheIdleTimeout(t *testing.T) {
	t.Parallel()
	requirePostgres(t)
	path := filepath.Join(t.TempDir(), "idle")
	// Only the export runs under the limit: the setup's own transactions may pause too.
	setup, err := NewTest(path)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()
	if _, err := setup.db.Exec(`INSERT INTO audit_events(id,action,ip_address,user_agent,outcome) SELECT 'a'||g, repeat('x', 200), '', '', 'success' FROM generate_series(1, 20000) g`); err != nil {
		t.Fatal(err)
	}
	s, err := newTestPostgres(testDatabaseURL()+"&idle_in_transaction_session_timeout=100", path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SnapshotTo(filepath.Join(t.TempDir(), "snap.db")); err != nil {
		t.Fatal(err)
	}
}
