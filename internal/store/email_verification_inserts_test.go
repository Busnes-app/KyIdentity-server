package store

import (
	"testing"

	"github.com/google/uuid"
)

func TestEmailVerificationInsertConsistency(t *testing.T) {
	t.Parallel()
	s, cleanup := setupTestStore(t)
	defer cleanup()
	for _, tc := range []struct {
		name, source, want string
		verified           bool
	}{
		{"legacy timestamp", "", "email", true},
		{"installer timestamp", "installer", "installer", true},
		{"allocation timestamp", "suite_allocation", "suite_allocation", true},
		{"source without timestamp", "suite_allocation", "", false},
		{"empty pair", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, now := uuid.NewString(), rowTime()
			var verified any
			if tc.verified {
				verified = now
			}
			if _, err := s.db.Exec(`INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status,pending,email_verified_at,email_verified_source,created_at,updated_at)
 VALUES(?,?,?,?,?,'','user','active',FALSE,?,?,?,?)`, DefaultOrgID, id, id, "Member", id+"@example.test", verified, tc.source, now, now); err != nil {
				t.Fatal(err)
			}
			got, err := s.DefaultOrg().GetUserByID(id)
			if err != nil || (got.EmailVerifiedAt != nil) != tc.verified {
				t.Fatal("insert changed verification evidence", err)
			}
			if source := suiteVerificationSource(t, s, id); source != tc.want {
				t.Fatalf("source=%q want %q", source, tc.want)
			}
		})
	}
	// Exact pre-46 installer column list: the older replica knows no source field.
	id, now := uuid.NewString(), rowTime()
	if _, err := s.db.Exec(`INSERT INTO users(org_id,id,username,display_name,email,password_hash,role,status,pending,email_verified_at,created_at,updated_at,admin_since)
 VALUES(?,?,?,?,?,'','user','active',FALSE,?,?,?,NULL)`, DefaultOrgID, id, id, "Legacy installer", id+"@example.test", now, now, now); err != nil {
		t.Fatal(err)
	}
	if source := suiteVerificationSource(t, s, id); source != "email" {
		t.Fatalf("legacy installer timestamp has empty provenance: %q", source)
	}
}
