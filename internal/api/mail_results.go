package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

const (
	mailCheckEvery = 15 * time.Second
	// mailCheckSilence without a usable answer counts as failing; a refused read does at once.
	mailCheckSilence = 15 * time.Minute
	// mailCheckPause follows a refused read, and a 429 that names no time.
	mailCheckPause = 5 * time.Minute
)

// mailChecks looks up what became of the messages Twilio accepted. Every server runs it; they
// share the work through the database (store.ClaimMailResult).
type mailChecks struct {
	store *store.Store
	email interface {
		Poll(context.Context, string) (mail.EmailOperation, error)
	}
	// second sends once more what didn't arrive; nil sends nothing again.
	second *mail.Second
	now    func() time.Time

	mu      sync.Mutex
	refused bool
	since   time.Time // the first failure since Twilio last answered; zero after an answer
	until   time.Time // no reads by this server before this
}

func (c *mailChecks) run(ctx context.Context) {
	t := time.NewTicker(mailCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.pass(ctx)
		}
	}
}

// pass asks about what is due. It ends at the first read that fails: the next one would too.
func (c *mailChecks) pass(ctx context.Context) {
	if err := c.store.ForgetUsedSecondMail(); err != nil {
		log.Print("email results: cannot delete the messages that are no longer needed")
	}
	// A slow SMTP server holds up no other message's check.
	var sends sync.WaitGroup
	defer sends.Wait()
	for range 20 {
		c.mu.Lock()
		paused := c.now().Before(c.until)
		c.mu.Unlock()
		if paused || ctx.Err() != nil {
			return
		}
		operation, age, err := c.store.ClaimMailResult()
		if err != nil {
			log.Print("email results: cannot read what is due")
			return
		}
		if operation == "" {
			return
		}
		op, err := c.email.Poll(ctx, operation)
		if ctx.Err() != nil {
			return
		}
		answered := c.note(err)
		result := op.Result()
		wait := toldToWait(err)
		if wait > 0 {
			if err := c.store.PauseMailResults(operation, wait); err != nil {
				log.Print("email results: cannot record how long to wait")
			}
		}
		// Asked for long enough. Being told to wait is no answer, so that one stays open.
		if result == "" && age >= store.MailResultWait && wait == 0 {
			result = store.MailUnknown
		}
		if result != "" {
			sealed, err := c.store.FinishMailResult(operation, result, c.second != nil)
			if err != nil {
				log.Print("email results: cannot record a result")
				return
			}
			log.Printf("email: %s: %s", operation, result)
			if sealed != "" {
				sends.Go(func() { c.sendAgain(operation, sealed) })
			}
		}
		if !answered {
			return
		}
	}
}

// sendAgain makes the one second try. The database has already given the message away, so it isn't
// repeated, whatever happens here.
func (c *mailChecks) sendAgain(operation, sealed string) {
	err := c.second.Send(operation, sealed)
	if err != nil {
		log.Printf("email: %s: second try failed: %s", operation, mail.SafeError(err))
	} else {
		log.Printf("email: %s: sent again over SMTP", operation)
	}
	if err := c.store.FinishSecondTry(operation, err == nil); err != nil {
		log.Print("email results: cannot record a second try")
	}
}

// toldToWait is how long a 429 keeps every server from asking; 0 for any other answer.
func toldToWait(err error) time.Duration {
	var read *mail.ReadError
	if !errors.As(err, &read) || read.Status != http.StatusTooManyRequests {
		return 0
	}
	if read.RetryAfter > 0 {
		return read.RetryAfter
	}
	return mailCheckPause
}

// note keeps the state for the metric and reports whether Twilio answered. An operation it doesn't
// know is an answer.
func (c *mailChecks) note(err error) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	var read *mail.ReadError
	if errors.As(err, &read); err == nil || read != nil && read.Status == http.StatusNotFound {
		c.refused, c.since = false, time.Time{}
		return true
	}
	if c.since.IsZero() {
		c.since = c.now()
	}
	if read != nil && read.Refused() {
		if !c.refused {
			log.Print("email results: Twilio refuses to let this key read what became of a message")
		}
		c.refused, c.until = true, c.now().Add(mailCheckPause)
	}
	if wait := toldToWait(err); wait > 0 {
		c.until = c.now().Add(wait)
	}
	return false
}

func (c *mailChecks) failing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused || !c.since.IsZero() && c.now().Sub(c.since) >= mailCheckSilence
}

// writeMailRoute says which way system mail takes. Through the deployment's own SMTP server there
// are no results to look up, so their metrics are absent rather than 0.
func (s *Server) writeMailRoute(w io.Writer) {
	if s.email == nil && s.direct == nil {
		return
	}
	for route, on := range map[string]bool{"smtp": s.direct != nil, "twilio_email": s.email != nil} {
		n := 0
		if on {
			n = 1
		}
		fmt.Fprintf(w, "kyidentity_mail_route{route=%q} %d\n", route, n)
	}
	if s.direct == nil {
		return
	}
	mail.WriteHandovers(w)
	now := time.Now()
	if oldest, err := s.store.OldestWaitingMail(now); err == nil {
		age := 0.0
		if !oldest.IsZero() {
			age = max(0, now.Sub(oldest).Seconds())
		}
		fmt.Fprintf(w, "kyidentity_mail_oldest_waiting_seconds %.0f\n", age)
	}
}

func (c *mailChecks) writeMetrics(w io.Writer) {
	if counts, err := c.store.MailResultCounts(); err == nil {
		for _, kind := range mail.Kinds {
			for _, result := range []string{store.MailDelivered, store.MailUndelivered, store.MailUnknown, ""} {
				label := result
				if label == "" {
					label = "pending"
				}
				fmt.Fprintf(w, "kyidentity_mail_results{kind=%q,result=%q} %d\n", kind, label, counts[[2]string{string(kind), result}])
			}
		}
	}
	if times, err := c.store.MailResultTimes(); err == nil {
		for _, kind := range mail.Kinds {
			for _, result := range []string{store.MailDelivered, store.MailUndelivered} {
				within := times[[2]string{string(kind), result}]
				for i, limit := range store.MailResultSeconds {
					n := 0
					if within != nil {
						n = within[i]
					}
					fmt.Fprintf(w, "kyidentity_mail_results_within{kind=%q,result=%q,seconds=\"%d\"} %d\n", kind, result, limit, n)
				}
			}
		}
	}
	if counts, err := c.store.SecondTryCounts(); err == nil {
		for _, kind := range mail.CodeKinds {
			for _, state := range []string{store.SecondTrying, store.SecondSent, store.SecondFailed, store.SecondSkipped} {
				fmt.Fprintf(w, "kyidentity_mail_second_tries{kind=%q,result=%q} %d\n", kind, state, counts[[2]string{string(kind), state}])
			}
		}
	}
	failing := 0
	if c.failing() {
		failing = 1
	}
	fmt.Fprintf(w, "kyidentity_mail_result_checks_failing %d\n", failing)
}
