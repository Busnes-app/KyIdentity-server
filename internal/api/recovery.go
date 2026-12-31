package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	netmail "net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/webauthn"
	"github.com/google/uuid"
	"golang.org/x/net/idna"
)

// Verified recovery contacts and password reset for guided hosted holders (#347). Codes,
// links and tickets are random; the store keeps only keyed MACs or digests, and contacts
// and queued messages only sealed.

const (
	recoverySMSCodeTTL   = 5 * time.Minute
	recoveryEmailCodeTTL = 15 * time.Minute
	recoveryLinkTTL      = 15 * time.Minute
	recoveryTicketTTL    = 10 * time.Minute
	recoveryNoticeTTL    = 7 * 24 * time.Hour
	directNoticeTTL      = 24 * time.Hour // through the deployment's own SMTP server, as every notice there
)

// recoveryDataCopy is the #347 wording shown wherever a password is set or reset.
const recoveryDataCopy = "Resetting your password restores access to sign-in, not to encrypted data. To open your encrypted data on a new device, use a trusted device or your Emergency Kit."

func (s *Server) recoveryKey(label string) []byte {
	return crypto.DeriveKey(s.cfg.EncryptionKey, "kyidentity:recovery-"+label+"/1")
}

// recoveryDigest is the purpose-separated keyed digest used to match a contact and count
// its sends; it reveals nothing without the encryption key.
func (s *Server) recoveryDigest(kind, value string) string {
	return crypto.SignHMACSHA256(s.recoveryKey("digest"), []byte(kind+"|"+value))
}

func (s *Server) recoveryCodeMAC(id, code string) string {
	return crypto.SignHMACSHA256(s.recoveryKey("code"), []byte(id+"|"+code))
}

// codeMatches compares a six-digit code with a proof's MAC in constant time.
// openContact opens a sealed recovery contact for the store's domain recheck.
func (s *Server) openContact(id, sealed string) (string, error) {
	b, err := crypto.Open(s.cfg.EncryptionKey, "recovery_contact", id, sealed)
	return string(b), err
}

func (s *Server) codeMatches(code string) func(store.RecoveryProof) bool {
	valid := len(code) == 6 && strings.Trim(code, "0123456789") == ""
	return func(p store.RecoveryProof) bool {
		if p.Kind == "sms" {
			id := p.ID
			if p.Purpose == "reset" {
				id = p.ContactID
			}
			if !s.recoveryPhoneAllowed(id, p.Sealed) {
				return false
			}
		}
		return valid && subtle.ConstantTimeCompare([]byte(s.recoveryCodeMAC(p.ID, code)), []byte(p.Proof)) == 1
	}
}

// canonicalRecoveryEmail is a bare address with a lowercase ASCII domain, or false.
func canonicalRecoveryEmail(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	a, err := netmail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw || len(raw) > 254 {
		return "", false
	}
	at := strings.LastIndexByte(raw, '@')
	domain, err := idna.Lookup.ToASCII(strings.ToLower(raw[at+1:]))
	if err != nil || !strings.Contains(domain, ".") {
		return "", false
	}
	// Matching ignores case: providers treat local parts that way in practice.
	return strings.ToLower(raw[:at]) + "@" + domain, true
}

// NANP area codes outside the United States, plus toll-free and premium ranges. SMS is
// US only (#347 owner decision 4); US territories stay in.
var nonUSAreaCodes = strings.Fields(`204 226 236 249 250 257 263 289 306 343 354 365 367 368 382 387 403 416 418 428 431 437 438
 450 460 468 474 506 514 519 548 579 581 584 587 600 604 613 622 639 647 672 683 705 709 742 753 778 780 782 807 819 825
 867 873 879 902 905 942 242 246 264 268 284 345 441 473 649 658 664 721 758 767 784 809 829 849 868 869 876
 800 822 833 844 855 866 877 888 880 881 882 883 884 885 886 887 889 900`)

// canonicalUSPhone is a US mobile number in E.164 (+1NXXNXXXXXX), or false.
func canonicalUSPhone(raw string) (string, bool) {
	var digits []byte
	plus := false
	for i, c := range strings.TrimSpace(raw) {
		switch {
		case c >= '0' && c <= '9':
			digits = append(digits, byte(c))
		case c == '+' && i == 0:
			plus = true
		case strings.ContainsRune(" -().", c):
		default:
			return "", false
		}
	}
	n := string(digits)
	switch {
	case len(n) == 11 && n[0] == '1':
		n = n[1:]
	case plus || len(n) != 10:
		return "", false
	}
	area, exchange := n[:3], n[3:6]
	if area[0] < '2' || exchange[0] < '2' || area[1:] == "11" || exchange[1:] == "11" || area[1] == '9' || slices.Contains(nonUSAreaCodes, area) {
		return "", false
	}
	return "+1" + n, true
}

type recoveryEnvelope = mail.Envelope

// recoveryMessage seals one message for the delivery queue.
func (s *Server) recoveryMessage(kind mail.Kind, channel, to, subject, body string, expires time.Time) (store.RecoveryMessage, error) {
	return s.sealRecoveryMessage(channel, recoveryEnvelope{To: to, Subject: subject, Body: body, Kind: kind}, expires)
}

func (s *Server) sealRecoveryMessage(channel string, env recoveryEnvelope, expires time.Time) (store.RecoveryMessage, error) {
	id := uuid.NewString()
	sealed, err := mail.SealEnvelope(s.cfg.EncryptionKey, id, env)
	return store.RecoveryMessage{ID: id, Channel: channel, Dest: s.recoveryDigest(channel, env.To), Sealed: sealed, Expires: expires}, err
}

func (s *Server) deliverRecovery(ctx context.Context) {
	var sends sync.WaitGroup
	for _, channel := range []string{"email", "sms"} {
		sends.Go(func() { s.deliverRecoveryChannel(ctx, channel) })
	}
	sends.Wait()
}

// Each message is leased just before its bounded send. Failures stay queued and
// logs contain no contacts, codes or links. The channels never wait for each other.
func (s *Server) deliverRecoveryChannel(ctx context.Context, channel string) {
	if channel == "email" && s.direct != nil {
		if err := s.store.WipeEndedMail(time.Now()); err != nil {
			log.Print("recovery delivery: cannot delete the text of ended messages")
		}
	}
	for range 20 {
		if ctx.Err() != nil {
			return
		}
		msgs, err := s.store.DueRecoveryMessages(channel, 1)
		if err != nil {
			log.Print("recovery delivery: cannot read the queue")
			return
		}
		if len(msgs) == 0 {
			return
		}
		if s.sendRecovery(ctx, msgs[0]) {
			return
		}
	}
}

// recoverySMSTimeout bounds one SMS send well inside the queue's one-minute lease.
const recoverySMSTimeout = 30 * time.Second

// sendRecovery sends one leased message. It reports whether the way is down, so that nothing else
// would get through in this pass either.
func (s *Server) sendRecovery(ctx context.Context, m store.RecoveryMessage) (down bool) {
	env, err := mail.OpenEnvelope(s.cfg.EncryptionKey, m.ID, m.Sealed)
	if err != nil {
		log.Print("recovery delivery: unreadable message")
		return false
	}
	switch m.Channel {
	case "sms":
		if s.verify != nil {
			s.sendVerify(ctx, m, env)
			return false
		}
		if s.sms == nil {
			return false
		}
		if m.Notice {
			if err := s.store.ReserveRecoveryNotice(m); err != nil {
				return false
			}
		}
		sctx, cancel := context.WithTimeout(ctx, recoverySMSTimeout)
		err = s.sms.Send(sctx, env.To, env.Body)
		cancel()
	default:
		if s.direct != nil {
			return s.sendDirect(ctx, m, env)
		}
		if s.email != nil {
			s.sendEmail(ctx, m, env)
			return false
		}
		send, mailErr := s.recoveryMail()
		if mailErr != nil || send == nil {
			return false
		}
		err = send(env.To, env.Subject, env.Body)
	}
	if err != nil {
		log.Printf("recovery delivery: %s send failed", m.Channel)
		return false
	}
	if err := s.store.RecoveryMessageSent(m.ID); err != nil {
		log.Print("recovery delivery: cannot clear a sent message")
	}
	return false
}

func (s *Server) deliverRecoverySoon(r *http.Request) {
	s.onboarding.outbox.goSend(r.Context(), s.recoveryQueue)
}

// recoveryQueue sends what waits in the recovery queue. Each message takes a few short
// statements outside database admission; the outbox bounds how many run at once. A message left
// in the queue goes out with the next request that sends one or the minute's pass in Serve.
func (s *Server) recoveryQueue() *outgoing {
	return &outgoing{send: func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s.deliverRecovery(ctx)
		return nil
	}}
}

// newRecoveryTicket mints a reset ticket for the OPAQUE recovery_ticket authority.
func newRecoveryTicket() (string, store.RecoveryProof, error) {
	raw, err := crypto.GenerateRandomHex(32)
	return raw, store.RecoveryProof{ID: uuid.NewString(), Proof: crypto.HashSHA256(raw), Expires: time.Now().UTC().Add(recoveryTicketTTL)}, err
}

func (s *Server) addRecoveryRoutes(mux *http.ServeMux, preAuth func(http.Handler) http.Handler, wh *WebAuthnHandler) {
	pow := s.requirePoW
	route := func(path string, h http.Handler) {
		mux.Handle("POST /api/auth/recovery/"+path, s.middleware.RateLimit("recovery_"+strings.ReplaceAll(path, "/", "_"), 10, 0.1)(preAuth(h)))
	}
	mux.Handle("GET /api/auth/recovery/options", s.middleware.RateLimit("recovery_options", 30, 0.5)(http.HandlerFunc(s.recoveryOptions)))
	route("start", pow("forgot", "address")(evenAnswer(http.HandlerFunc(s.recoveryStart))))
	route("redeem", pow("recovery", "")(evenAnswer(http.HandlerFunc(s.recoveryRedeem))))
	route("passkey/begin", evenAnswer(http.HandlerFunc(wh.beginRecoveryPasskey)))
	route("passkey/finish", evenAnswer(http.HandlerFunc(wh.finishRecoveryPasskey)))
}

// recoveryStartMessage answers every start alike, so it never says whether the account exists
// or whether the day's texts are used up, only what to do when nothing comes.
const recoveryStartMessage = "If those details match, we'll send reset instructions. If no text or call arrives, use your recovery email or another recovery method."

// recoveryOptions says which ways to be reached this server offers, for the page to name
// them. It is the same for everybody and says nothing about an account.
func (s *Server) recoveryOptions(w http.ResponseWriter, _ *http.Request) {
	writePlatformJSON(w, http.StatusOK, map[string]any{"sms": s.recoverySMSAvailable(), "voice": s.verify != nil, "countries": guidedHandler{s: s}.countries()})
}

type recoveryStartRequest struct{ Address, Kind, Contact, Delivery string }

// recoveryStart is step 1 of a forgotten password. Every outcome reads the same, and the
// answer is written before any lookup, so it doesn't take longer for an account that exists.
func (s *Server) recoveryStart(w http.ResponseWriter, r *http.Request) {
	var req recoveryStartRequest
	if !readHostedCeremony(w, r, &req) {
		return
	}
	req.Address = strings.TrimSpace(powAccount(r, req.Address))
	if !s.onboarding.forgotTargetOpen(w, r, req.Address) {
		return
	}
	writeGroupJSON(w, map[string]any{"success": true, "message": recoveryStartMessage})
	// The source cap keys on the rotating address token (IPv6 by /64, #477), never the address.
	ip, ua, source := s.middleware.ClientIP(r), r.UserAgent(), s.middleware.rateLimitIP(r)
	s.onboarding.outbox.goSend(r.Context(), func() *outgoing {
		if !s.startRecovery(req, ip, ua, source) {
			return nil
		}
		return s.recoveryQueue()
	})
}

// startRecovery queues a message for a completed holder with that verified contact and
// reports whether it did. Anybody else whose verified sign-in email is the contact gets the
// ordinary reset link (startMemberReset): an invited member has no separate recovery contact.
func (s *Server) startRecovery(req recoveryStartRequest, ip, ua, source string) bool {
	address := strings.ToLower(req.Address)
	var to string
	var ok, blocked bool
	switch req.Kind {
	case "email":
		if to, ok = canonicalRecoveryEmail(req.Contact); ok {
			var err error
			blocked, err = s.store.RecoveryEmailBlocked(to)
			ok = err == nil
		}
	case "sms":
		to, ok = s.recoveryPhone(req.Contact)
		ok = ok && s.recoverySMSAvailable() && validRecoveryDelivery(req.Delivery) && (req.Delivery != "call" || s.recoveryCallAllowed(to))
	}
	if !ok || address == "" {
		return false
	}
	now := time.Now().UTC()
	p := store.RecoveryProof{ID: uuid.NewString(), Kind: req.Kind}
	var subject, body, code string
	if req.Kind == "email" {
		link, err := crypto.GenerateRandomHex(32)
		if err != nil {
			return false
		}
		p.Proof, p.Expires = crypto.HashSHA256(link), now.Add(recoveryLinkTTL)
		subject, body = resetMail(address, s.cfg.IssuerURL+"/recover#token="+link)
	} else {
		var err error
		code, err = crypto.GenerateRandomPIN(6)
		if err != nil {
			return false
		}
		p.Proof, p.Expires = s.recoveryCodeMAC(p.ID, code), now.Add(recoverySMSCodeTTL)
		body = "Your password reset code is " + code + ". It expires in 5 minutes. Never share it."
	}
	m, err := s.sealRecoveryMessage(req.Kind, recoveryEnvelope{To: to, Subject: subject, Body: body, Code: code, ProofID: p.ID, Kind: mail.Recovery, Proof: p.Proof}, p.Expires)
	m.Voice = req.Kind == "sms" && req.Delivery == "call"
	if err != nil {
		return false
	}
	// A contact verified before its domain became hosted gets nothing now.
	var issued bool
	if !blocked {
		issued, err = s.store.StartRecoveryReset(address, s.recoveryDigest(req.Kind, to), p, store.RecoverySend{Channel: req.Kind, Dest: m.Dest, Source: source, Country: sms.Country(to)}, m)
	}
	if err != nil {
		log.Print("recovery start: store error")
	}
	if !issued && err == nil && req.Kind == "email" {
		issued = s.startMemberReset(req.Address, to, ip, ua, source)
	}
	s.audit.Observe("auth.recovery_requested", "", "", "", "user", ip, ua, map[bool]string{true: "success", false: "denied"}[issued], map[string]any{"kind": req.Kind})
	return issued
}

// resetMail is the message with a reset link, which lives recoveryLinkTTL.
func resetMail(address, link string) (subject, body string) {
	return "Reset your password", "A password reset was requested for " + address + ". Open this link within 15 minutes to choose a new password:\r\n\r\n" +
		link + "\r\n\r\n" + recoveryDataCopy + "\r\n\r\nIf you did not ask for this, ignore this message; your password is unchanged.\r\n"
}

// startMemberReset queues the ordinary reset link for the account id names when contact is its
// own verified email, under the budgets and the delivery of every other recovery message.
func (s *Server) startMemberReset(id, contact, ip, ua, source string) bool {
	u := s.onboarding.resetAccount(id)
	if u == nil {
		return false
	}
	if own, ok := canonicalRecoveryEmail(u.Email); !ok || own != contact {
		return false
	}
	raw, err := crypto.GenerateRandomHex(32)
	if err != nil {
		return false
	}
	pending := s.audit.Prepare("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "success", map[string]any{"delivery": "email"})
	err = s.store.StartMemberReset(u.Org(), u.ID, u.Email, raw, recoveryLinkTTL, store.RecoverySend{Channel: "email", Dest: s.recoveryDigest("email", contact), Source: source},
		func(recipient string) (store.RecoveryMessage, error) {
			subject, body := resetMail(u.Username, s.onboarding.link("reset", raw))
			return s.sealRecoveryMessage("email", recoveryEnvelope{To: recipient, Subject: subject, Body: body, Kind: mail.PasswordReset, Proof: crypto.HashSHA256(raw)}, time.Now().UTC().Add(recoveryLinkTTL))
		}, pending.Row)
	if err == nil {
		pending.Committed()
		return true
	}
	reason := "not_eligible"
	switch {
	case errors.Is(err, store.ErrRecoveryBudget):
		reason = "rate_limited"
	case !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrAddressChanged) && !errors.Is(err, store.ErrEmailUnsettled):
		log.Printf("password reset for %s: %v", u.ID, err)
		reason = "error"
	}
	s.audit.Observe("auth.password_reset_requested", u.ID, u.Username, u.ID, "user", ip, ua, "denied", map[string]any{"reason": reason})
	return false
}

// recoveryRedeem trades an emailed link, or an SMS code with its address, for a reset
// ticket. Invalid, expired, used and wrong proofs share one answer.
func (s *Server) recoveryRedeem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	var req struct{ Token, Address, Code string }
	if !readHostedCeremony(w, r, &req) {
		return
	}
	raw, ticket, err := newRecoveryTicket()
	if err != nil {
		stepUpInternalError(w)
		return
	}
	var ok bool
	var proved store.RecoveryProof
	if req.Token != "" {
		ok, err = s.store.RedeemRecoveryLink(crypto.HashSHA256(req.Token), s.openContact, ticket)
	} else {
		check := s.codeMatches(req.Code)
		ok, err = s.store.RedeemRecoveryCode(strings.ToLower(strings.TrimSpace(req.Address)), func(p store.RecoveryProof) bool {
			if check(p) {
				proved = p
				return true
			}
			return false
		}, ticket)
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_proof", "That code or link is not valid. Ask for a new one.")
		return
	}
	s.onboarding.outbox.goSend(r.Context(), func() *outgoing { return s.verifiedCodeReport(proved, req.Code) })
	writeGroupJSON(w, map[string]any{"ticket": raw, "notice": recoveryDataCopy})
}

const recoveryAssertion = "recovery_assert"

func (h *WebAuthnHandler) beginRecoveryPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct{ Address string }
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.RecoveryPasskeyHolder(strings.ToLower(strings.TrimSpace(req.Address)))
	if err != nil {
		stepUpInternalError(w)
		return
	}
	var challenge string
	if u != nil {
		challenge, err = h.issueChallenge(u.ID, recoveryAssertion)
	} else {
		challenge, err = h.decoyChallenge()
	}
	if err != nil {
		stepUpInternalError(w)
		return
	}
	writePlatformJSON(w, http.StatusOK, beginLoginResponse{Challenge: challenge, RPID: h.rpID, AllowCredentials: []string{}})
}

// finishRecoveryPasskey turns a fresh, user-verified passkey assertion into a reset ticket
// (#347 owner decision 3). It is the only factor that can: KyAuth never resets a password.
func (h *WebAuthnHandler) finishRecoveryPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		finishLoginRequest
		Address, UserHandle string
	}
	if !readHostedCeremony(w, r, &req) {
		return
	}
	u, err := h.store.RecoveryPasskeyHolder(strings.ToLower(strings.TrimSpace(req.Address)))
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	cred, ok := h.verifyUserAssertion(w, u.ID, recoveryAssertion, req.finishLoginRequest, req.UserHandle)
	if !ok {
		return
	}
	if err := h.store.RecordWebAuthnUse(cred.ID, cred.SignCount, cred.BackupState, true, time.Now().UTC()); err != nil {
		stepUpInternalError(w)
		return
	}
	raw, ticket, err := newRecoveryTicket()
	if err == nil {
		err = h.store.IssuePasskeyTicket(u.ID, ticket)
	}
	if !hostedCeremonyAccount(w, u, err) {
		return
	}
	writeGroupJSON(w, map[string]any{"ticket": raw, "notice": recoveryDataCopy})
}

// verifyUserAssertion checks a user-verified assertion by userID's passkey against a live
// challenge of purpose, and spends the challenge. It returns the credential with the new
// sign count and backup state.
func (h *WebAuthnHandler) verifyUserAssertion(w http.ResponseWriter, userID, purpose string, req finishLoginRequest, userHandle string) (*store.WebAuthnCredential, bool) {
	clientData, challenge, ok := hostedClientData(req.ClientDataJSON)
	authData, authErr := passkeyB64.DecodeString(req.AuthenticatorData)
	sig, sigErr := passkeyB64.DecodeString(req.Signature)
	if !ok || authErr != nil || sigErr != nil || (userHandle != "" && userHandle != passkeyB64.EncodeToString([]byte(userID))) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return nil, false
	}
	if !h.spendHostedChallenge(w, challenge, purpose, userID) {
		return nil, false
	}
	cred, err := h.store.GetWebAuthnCredential(userID, req.CredentialID)
	if err != nil {
		stepUpInternalError(w)
		return nil, false
	}
	if cred == nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "")
		return nil, false
	}
	key, keyErr := passkeyB64.DecodeString(cred.PublicKeySPKI)
	id, idErr := passkeyB64.DecodeString(cred.CredentialID)
	if keyErr != nil || idErr != nil {
		stepUpInternalError(w)
		return nil, false
	}
	assertion, err := webauthn.VerifyAssertion(webauthn.AssertionInput{
		CredentialID: id, UserHandle: []byte(userID), AuthenticatorData: authData, ClientDataJSON: clientData,
		Signature: sig, PublicKeySPKI: key, Challenge: challenge, Origin: h.origin, RPID: h.rpID,
		StoredSignCount: cred.SignCount, BackupEligible: cred.BackupEligible,
	})
	if err != nil || !assertion.UserVerified() {
		writeAPIError(w, http.StatusUnauthorized, "invalid_credential", "Use a passkey with device verification")
		return nil, false
	}
	cred.SignCount, cred.BackupState = assertion.SignCount, assertion.BackupState()
	return cred, true
}

func (s *Server) recoveryResetNotices(contacts []store.RecoveryContact) ([]store.RecoveryMessage, error) {
	life := recoveryNoticeTTL
	if s.direct != nil {
		life = directNoticeTTL
	}
	var out []store.RecoveryMessage
	for _, c := range contacts {
		if c.Kind != "email" {
			continue
		}
		to, err := s.openContact(c.ID, c.Sealed)
		if err != nil {
			return nil, err
		}
		m, err := s.recoveryMessage(mail.Notice, "email", to, "Your password was reset",
			"The password for your account was just reset and every device was signed out. If this was not you, contact support now.", time.Now().UTC().Add(life))
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// finishRecoveryReset is OPAQUE register/finish under authority recovery_ticket.
func (s *Server) finishRecoveryReset(w http.ResponseWriter, r *http.Request, _, token string, record []byte, next int64, _ *store.Agreement) {
	pending := s.audit.Prepare("auth.password_reset", "", "", "", "user", s.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	_, err := s.store.RedeemRecoveryTicket(token, opaque.Version, next, record, s.recoveryPhoneAllowed, s.recoveryResetNotices, pending.Row)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeInvalidLink(w)
	case errors.Is(err, store.ErrCredentialChanged):
		writeCredentialChanged(w)
	case err != nil:
		log.Print("recovery reset: store error")
		stepUpInternalError(w)
	default:
		pending.Committed()
		s.deliverRecoverySoon(r)
		writeGroupJSON(w, map[string]any{"success": true, "notice": recoveryDataCopy})
	}
}

// smsSinkMessages lets the end-to-end harness read codes the sink recorded. It is
// mounted on the private platform listener only when the sink is configured.
func (h *PlatformHandler) smsSinkMessages(w http.ResponseWriter, r *http.Request) {
	to, ok := canonicalUSPhone(r.PathValue("number"))
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	writePlatformJSON(w, http.StatusOK, map[string][]sms.Message{"messages": h.smsSink.Messages(to)})
}
