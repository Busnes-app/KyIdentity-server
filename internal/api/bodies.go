package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// bodyTime is how long a client has to send a body of at most maxRequestBody: 32 KiB a
	// second for the largest, below the listener's ReadTimeout.
	bodyTime = 8 * time.Second
	// largeBodyTime is the same for a sealed KyDrive record entry.
	largeBodyTime = 15 * time.Second
	// bodyGrace is how long a body keeps its place whatever else arrives.
	bodyGrace = time.Second
)

// bodyQueue reads request bodies before they take one of the slots every request needs for the
// database (dbAdmission), so a slot is never held while a body is still arriving. At most places
// bodies have a place at once, and at most share of them for one key, which bounds the memory they
// use to places times the body limit.
//
// When the places or the share are used up, a body that has had bodyGrace gives its place to the
// new one: a body normally arrives within that, so slow senders make way for the others. It is the
// oldest of the key with the most bodies arriving, so a key with few is not pushed out by one with
// many. If that body has not had bodyGrace, the new one is refused.
type bodyQueue struct {
	places, share int
	limit         time.Duration

	mu      sync.Mutex
	reading map[*bodyRead]struct{}
	refused atomic.Uint64 // answered 503: refused at once, or gave way
	late    atomic.Uint64 // answered 408
}

type bodyRead struct {
	key     string
	start   time.Time
	stop    func(time.Time) error // sets the connection's read deadline
	arrived bool                  // read to its end; it keeps its place until done
	gaveWay bool
}

func newBodyQueue(places, share int, limit time.Duration) *bodyQueue {
	return &bodyQueue{places: places, share: share, limit: limit, reading: map[*bodyRead]struct{}{}}
}

// enter takes a place for b, if need be from an older body.
func (q *bodyQueue) enter(b *bodyRead) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	arriving, own := map[string]int{}, 0
	for o := range q.reading {
		if !o.arrived {
			arriving[o.key]++
		}
		if o.key == b.key {
			own++
		}
	}
	if full := own >= q.share; full || len(q.reading) >= q.places {
		var give *bodyRead
		for o := range q.reading {
			if o.arrived || full && o.key != b.key {
				continue
			}
			if give == nil || arriving[o.key] > arriving[give.key] ||
				arriving[o.key] == arriving[give.key] && o.start.Before(give.start) {
				give = o
			}
		}
		if give == nil || b.start.Sub(give.start) < bodyGrace || give.stop(time.Now()) != nil {
			return false
		}
		give.gaveWay = true
		delete(q.reading, give)
	}
	q.reading[b] = struct{}{}
	return true
}

// finish ends b's reading, and says whether b had given its place up. From here on nothing but
// b's own request sets the connection's read deadline.
func (q *bodyQueue) finish(b *bodyRead) (gaveWay bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	b.arrived = true
	return b.gaveWay
}

func (q *bodyQueue) leave(b *bodyRead) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.reading, b)
}

// read replaces r.Body with a copy in memory, whose place is held until done. It reports false
// once it has answered instead. A body over its limit (limitRequestBody) keeps that error at its
// end, for the handler to answer.
func (q *bodyQueue) read(w http.ResponseWriter, r *http.Request, key string) (done func(), ok bool) {
	done = func() {}
	if r.Body == nil || r.ContentLength == 0 {
		return done, true
	}
	b := &bodyRead{key: key, start: time.Now(), stop: http.NewResponseController(w).SetReadDeadline}
	// unread ends a connection whose body is not read to its end: without the deadline net/http
	// would wait for the rest before it lets go.
	unread := func() {
		w.Header().Set("Connection", "close")
		_ = b.stop(time.Now())
	}
	busy := func() {
		q.refused.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "1")
		writeAPIError(w, http.StatusServiceUnavailable, "server_busy", "The server is busy. Try again shortly.")
	}
	_ = b.stop(b.start.Add(q.limit)) // a test's recorder has no connection
	if !q.enter(b) {
		unread()
		busy()
		return done, false
	}
	done = func() { q.leave(b) }
	defer func() {
		if !ok {
			done()
		}
	}()
	body, err := readWhole(r)
	gaveWay := q.finish(b)
	if err == nil && !gaveWay {
		// The listener's ReadTimeout ends with the body; requestDeadline bounds what follows.
		_ = b.stop(time.Time{})
		r.Body = &bodyInMemory{bytes.NewReader(body), body}
		return done, true
	}
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge && !gaveWay {
		w.Header().Set("Connection", "close")
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), failedReader{err}))
		return done, true
	}
	unread()
	switch {
	case gaveWay:
		busy()
	case errors.Is(err, os.ErrDeadlineExceeded):
		q.late.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		writeAPIError(w, http.StatusRequestTimeout, "request_timeout", "The request took too long to arrive. Try again.")
	default: // the client went away, or its body is malformed
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
	}
	return done, false
}

// wholeBody is all of r's body, without a copy if bodyQueue has read it and nothing has used it.
func wholeBody(r *http.Request) ([]byte, error) {
	if b, ok := r.Body.(*bodyInMemory); ok && b.Len() == len(b.data) {
		return b.data, nil
	}
	return readWhole(r)
}

// readWhole reads r's body into one buffer: of its declared size, else of its limit, since a
// buffer that grows takes more than the limit for a moment. A GET's keeps only its first byte: no
// handler uses more, and those that refuse a body still see that there is one.
func readWhole(r *http.Request) ([]byte, error) {
	size := requestBodyLimit(r)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		size = 1
	} else if n := r.ContentLength; n >= 0 && n < size {
		size = n
	}
	body, n := make([]byte, size), 0
	for n < len(body) {
		got, err := r.Body.Read(body[n:])
		n += got
		if err == io.EOF {
			return body[:n], nil
		} else if err != nil {
			return body[:n], err
		}
	}
	// net/http ends the body, and starts to watch the connection, at EOF.
	_, err := io.Copy(io.Discard, r.Body)
	return body, err
}

// bodyInMemory is a body that bodyQueue has read; data is all of it.
type bodyInMemory struct {
	*bytes.Reader
	data []byte
}

func (*bodyInMemory) Close() error { return nil }

type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }

// wrap reads every body before next, but for the large requests (largeRequest), whose handlers
// read theirs once they know the sender. key names whose share a request counts against.
func (q *bodyQueue) wrap(key func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 && !largeRequest(r) {
			done, ok := q.read(w, r, key(r))
			if !ok {
				return
			}
			done() // its slot, or a wait for one, counts it from here
		}
		next.ServeHTTP(w, r)
	})
}
