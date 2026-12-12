package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// StepUpTTL is how long a step-up grant stays valid. Long enough to scan a QR code and read
// a rotating code off an authenticator, short enough that it is not a second session token.
const StepUpTTL = 5 * time.Minute

// StepUpHeader carries the grant on the operation it authorizes.
const StepUpHeader = "X-KyIdentity-StepUp"

var errStepUpRequired = errors.New("step-up authentication required")

const stepUpOrgSeparator = "\norg="

// stepUpBoundOperation binds a step-up operation to the selected org when org is non-empty.
// validStepUpOperation rejects newlines, so a client cannot forge the org suffix.
func stepUpBoundOperation(operation, org string) string {
	op := stepUpOperation(operation)
	if org == "" {
		return op
	}
	return op + stepUpOrgSeparator + org
}

func splitStepUpOperation(bound string) (op, org string) {
	op, org, _ = strings.Cut(bound, stepUpOrgSeparator)
	return op, org
}

// requireStepUp checks the grant carried on this request without spending it. Use for
// read-only steps that should fail early rather than after the operator has done work.
func requireStepUp(s *store.Store, r *http.Request) error {
	return useStepUp(s.HasValidStepUpToken, r)
}

// consumeStepUp spends the grant carried on this request. Every mutating account-security
// operation calls this, so one re-authentication authorizes exactly one change.
func consumeStepUp(s *store.Store, r *http.Request) error {
	return useStepUp(s.ConsumeStepUpToken, r)
}

// checkFactorStepUp checks, without spending it, a grant that proved a factor in a hosted
// org (store.HasValidFactorStepUpToken): for a paged read.
func checkFactorStepUp(s *store.Store, r *http.Request) error {
	return useStepUp(s.HasValidFactorStepUpToken, r)
}

// consumeFactorStepUp spends a grant that, in a hosted org, proved a real second factor
// (store.ConsumeFactorStepUpToken).
func consumeFactorStepUp(s *store.Store, r *http.Request) error {
	return useStepUp(s.ConsumeFactorStepUpToken, r)
}

// useStepUp runs check (spend or check) on the grant this request carries for its route.
func useStepUp(check func(hash, userID, sessionID, operation string) (bool, error), r *http.Request) error {
	user := GetUserFromContext(r.Context())
	sess := GetSessionFromContext(r.Context())
	raw := r.Header.Get(StepUpHeader)
	if user == nil || sess == nil || raw == "" {
		return errStepUpRequired
	}
	ok, err := check(crypto.HashSHA256(raw), user.ID, sess.ID, stepUpBoundOperation(r.Method+" "+r.URL.Path, staffStepUpOrg(r)))
	if err != nil {
		return err
	}
	if !ok {
		return errStepUpRequired
	}
	return nil
}

// stepUpSpentKey marks a request whose own grant requireStepUp spent, for this request's
// user and session.
type stepUpSpentKey struct{}

func stepUpSpent(r *http.Request) bool {
	spent, _ := r.Context().Value(stepUpSpentKey{}).(bool)
	return spent
}

// writeStepUpError distinguishes "you need to re-authenticate" from a server fault so the UI
// can prompt instead of showing a dead end.
func writeStepUpError(w http.ResponseWriter, err error) {
	if errors.Is(err, errStepUpRequired) {
		http.Error(w, `{"error":"step_up_required","error_description":"Re-enter your password to change account security settings"}`, http.StatusForbidden)
		return
	}
	http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
}
