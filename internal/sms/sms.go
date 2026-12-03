// Package sms is the recovery SMS sender interface (#347 Delivery and limits).
//
// Two adapters exist. Sink records messages for the end-to-end harness and is only
// allowed for .test issuers outside the hosted build (config.Load refuses it otherwise).
// AWS is the production adapter's place, a stub that refuses every send until the
// owner approves AWS End User Messaging setup; config.Load refuses to enable it.
package sms

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Sender sends one transactional text to an E.164 number. An error means the message
// may not have been sent; callers keep it queued.
type Sender interface {
	Send(ctx context.Context, to, body string) error
}

// Message is one message the sink recorded.
type Message struct {
	To   string    `json:"to"`
	Body string    `json:"body"`
	At   time.Time `json:"at"`
}

// sinkLimit bounds the sink's memory; the oldest messages go first.
const sinkLimit = 256

// Sink records messages in memory for the test harness. It never sends anything.
type Sink struct {
	mu   sync.Mutex
	msgs []Message
}

func (s *Sink) Send(_ context.Context, to, body string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, Message{To: to, Body: body, At: time.Now().UTC()})
	if len(s.msgs) > sinkLimit {
		s.msgs = s.msgs[len(s.msgs)-sinkLimit:]
	}
	return nil
}

// Messages returns the recorded messages to number, oldest first.
func (s *Sink) Messages(to string) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Message{}
	for _, m := range s.msgs {
		if m.To == to {
			out = append(out, m)
		}
	}
	return out
}

// ErrDisabled is every AWS send until the adapter is built and approved.
var ErrDisabled = errors.New("sms: the AWS adapter is disabled")

// AWS stands in for AWS End User Messaging SMS (pinpoint-sms-voice-v2 SendTextMessage).
// ponytail: a stub; build it with workload identity, a pinned region, origination identity
// and US-only country allowlist when the owner approves the AWS registration.
type AWS struct{}

func (AWS) Send(context.Context, string, string) error { return ErrDisabled }
