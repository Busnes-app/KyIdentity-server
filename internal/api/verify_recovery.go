package api

import (
	"cmp"
	"context"
	"errors"
	"log"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

func (s *Server) recoverySMSAvailable() bool { return s.sms != nil || s.verify != nil }
func validRecoveryDelivery(delivery string) bool {
	return delivery == "" || delivery == "sms" || delivery == "call"
}
func (s *Server) recoveryPhone(raw string) (string, bool) {
	if s.cfg.Verify != nil {
		return s.cfg.Verify.Countries.Phone(raw)
	}
	return canonicalUSPhone(raw)
}

// recoveryCallAllowed reports whether a canonical number may be called.
func (s *Server) recoveryCallAllowed(to string) bool {
	return s.cfg.Verify != nil && s.cfg.Verify.VoiceCountries.Allows(to)
}

func (s *Server) recoveryPhoneAllowed(id, sealed string) bool {
	raw, err := crypto.Open(s.cfg.EncryptionKey, "recovery_contact", id, sealed)
	if err != nil {
		return false
	}
	_, ok := s.recoveryPhone(string(raw))
	return ok
}

// sendEmail submits a queued email once, fenced first. Only a refusal requeues it; an
// uncertain one stays held, where the recovery outage alert shows it.
func (s *Server) sendEmail(ctx context.Context, m store.RecoveryMessage, env recoveryEnvelope) {
	if err := s.store.BeginEmailAttempt(m.ID); err != nil {
		return
	}
	delivery := mail.Delivery{ID: m.ID, To: env.To, Subject: env.Subject, Body: env.Body}
	sub, err := s.email.Submit(ctx, delivery)
	second := s.second.Seal(sub.OperationID, env.Proof, delivery)
	if finishErr := s.store.FinishEmailAttempt(m.ID, sub.OperationID, string(cmp.Or(env.Kind, mail.Recovery)), errors.Is(err, mail.ErrEmailRefused), second); finishErr != nil {
		log.Print("recovery delivery: cannot record an email outcome")
	}
	if err != nil {
		log.Printf("recovery delivery: email %s: %v", m.ID, err)
	}
}

// sendDirect is sendEmail through the deployment's own SMTP server. A message that server can't take
// now is tried again, one it never takes ends, and one that may be out is never sent again. A notice
// to an address the account no longer has ends too.
func (s *Server) sendDirect(ctx context.Context, m store.RecoveryMessage, env recoveryEnvelope) (down bool) {
	if err := s.store.BeginEmailAttempt(m.ID); err != nil {
		return false
	}
	env.Kind = cmp.Or(env.Kind, mail.Recovery)
	holds, err := s.store.NoticeAddressHolds(m, env.To)
	switch {
	case err != nil:
		err = store.ErrMailLater
	case !holds:
		log.Printf("recovery delivery: email %s ended: the account's address changed", m.ID)
		err = store.ErrMailRefused
	default:
		err = s.direct.Submit(ctx, s.store, m.ID, env)
	}
	if ferr := s.store.FinishMail(m.ID, mail.Outcome(err)); ferr != nil {
		log.Print("recovery delivery: cannot record an email outcome")
	}
	return errors.Is(err, store.ErrMailRouteDown)
}

func (s *Server) utcDay() int64 { return s.middleware.now().Unix() / 86400 }

func (s *Server) sendVerify(ctx context.Context, m store.RecoveryMessage, env recoveryEnvelope) {
	if m.Notice {
		// Notices are email-only (owner, 5 Dec 2026). Verify cannot carry free text, so an SMS
		// notice queued before this policy is retired, not retried forever.
		if err := s.store.RecoveryMessageSent(m.ID); err != nil {
			log.Print("verify delivery: cannot retire an SMS notice")
		}
		return
	}
	if env.ProofID == "" || env.ProofID != m.ProofID || time.Now().After(m.Expires) {
		return
	}
	to, ok := s.recoveryPhone(env.To)
	if !ok || to != env.To || m.Voice && !s.recoveryCallAllowed(to) {
		return
	}
	day := s.utcDay()
	attempt, err := s.store.BeginVerifyAttempt(m.ID)
	if err != nil {
		return
	}
	channel := "sms"
	if m.Voice {
		channel = "call"
	}
	ctx, cancel := context.WithDeadline(ctx, m.Expires)
	defer cancel()
	// A send after midnight counts for the new day, or isn't made when that day is full.
	if s.utcDay() != day {
		if err := s.store.MoveVerifyAttempt(m.ID, attempt); err != nil {
			return
		}
	}
	result, err := s.verify.Start(ctx, sms.Code{To: env.To, Value: env.Code, Channel: channel})
	sid := ""
	if err == nil {
		sid = result.SID
	}
	if finishErr := s.store.FinishVerifyAttempt(m.ID, attempt, sid, errors.Is(err, sms.ErrRefused)); finishErr != nil {
		log.Print("verify delivery: cannot record outcome")
	}
	outcome := "accepted"
	if errors.Is(err, sms.ErrRefused) {
		outcome = "refused"
	} else if err != nil {
		outcome = "uncertain"
	}
	s.audit.Observe("recovery.delivery", "", "", m.User, "user", "", "", map[bool]string{true: "success", false: "failure"}[err == nil], map[string]any{"channel": channel, "reason": outcome})
	if err != nil {
		log.Print("verify delivery: send failed or uncertain")
	}
}

// verifiedCodeReport is billing/delivery reconciliation after the local proof transaction.
// No network result is fed back into local contact, ticket, session or MFA authority.
func (s *Server) verifiedCodeReport(p store.RecoveryProof, code string) *outgoing {
	if s.verify == nil || p.Kind != "sms" || p.ID == "" {
		return nil
	}
	sid, err := s.store.VerifyReceipt(p.ID)
	if err != nil || sid == "" {
		return nil
	}
	id := p.ID
	if p.Purpose == "reset" {
		id = p.ContactID
	}
	to, err := s.openContact(id, p.Sealed)
	if err != nil {
		return nil
	}
	return &outgoing{send: func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := s.verify.Check(ctx, to, sid, code)
		if err != nil {
			log.Print("verify reconciliation: check failed")
		}
		return err
	}}
}
