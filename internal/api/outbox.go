package api

import (
	"context"
	"log"
	"sync"
)

// A send can wait tens of seconds for a slow relay or provider: at most outboxSending of them
// run at once in a server, and outboxTotal counts those that wait or are being prepared too. The last in line then
// still goes out before a code in it expires (10 minutes).
const outboxSending, outboxTotal = 8, 64

// outbox sends what a request started, after its answer and outside database admission.
type outbox struct {
	sending, total chan struct{}
	background     *sync.WaitGroup // stopping waits for it (Server.WaitResets)
}

func newOutbox(background *sync.WaitGroup) *outbox {
	return &outbox{sending: make(chan struct{}, outboxSending), total: make(chan struct{}, outboxTotal), background: background}
}

// outgoing is a message to send. done gets the outcome, may be nil, and may use the database.
type outgoing struct {
	send func() error
	done func(error)
}

// goSend runs prepare on its own goroutine under the request's place, as goDB does. The message
// it returns, if any, is sent after the place was given back; done has a place again. With too
// many waiting prepare doesn't run: a link nobody gets must not replace the one they have.
// Nothing here reaches the answer.
func (o *outbox) goSend(ctx context.Context, prepare func() *outgoing) {
	select {
	case o.total <- struct{}{}:
	default:
		log.Print("outbox: full, a message was not prepared or sent")
		return
	}
	permit, _ := ctx.Value(dbPermitKey{}).(*dbPermit)
	o.background.Add(1)
	leave := func() { <-o.total; o.background.Done() }
	goDB(ctx, func() {
		m := prepare()
		if m == nil {
			leave()
			return
		}
		go func() { // goDB gives the place back now
			defer leave()
			o.sending <- struct{}{}
			err := m.send()
			<-o.sending
			if m.done == nil {
				return
			}
			if permit != nil {
				permit.active <- struct{}{}
				defer func() { <-permit.active }()
			}
			m.done(err)
		}()
	})
}
