package officedeny

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// MaxFeedBytes caps one feed body. Apple's egress list, the largest, is about 12 MB.
const MaxFeedBytes = 32 << 20

// FetchTimeout bounds one feed.
const FetchTimeout = 60 * time.Second

// ErrRedirect is a feed that answered with a redirect. Feeds are fetched from their
// published URL only.
var ErrRedirect = errors.New("officedeny: feed redirected")

// Fetcher downloads deny sources: HTTPS only, no redirects, a size cap per feed.
type Fetcher struct {
	Client   *http.Client
	MaxBytes int64
	// AllowHTTP admits http:// feed URLs. Tests only.
	AllowHTTP bool
}

// NewFetcher returns a Fetcher with production limits.
func NewFetcher() *Fetcher {
	return &Fetcher{
		Client: &http.Client{
			Timeout:       FetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
		},
		MaxBytes: MaxFeedBytes,
	}
}

// Fetched is a source's canonical content.
type Fetched struct {
	Source   string
	Prefixes []netip.Prefix
	Digest   string
}

// Fetch downloads and parses every feed of src. Any feed failing fails the source, so a
// partial list never replaces a whole one.
func (f *Fetcher) Fetch(ctx context.Context, src Source) (*Fetched, error) {
	var all []netip.Prefix
	for _, feed := range src.Feeds {
		body, err := f.get(ctx, feed.URL)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.Name, err)
		}
		got, err := ParseFeed(feed.Format, body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.Name, err)
		}
		all = append(all, got...)
	}
	norm := Normalize(all, src.Coarsen)
	return &Fetched{Source: src.Name, Prefixes: norm, Digest: Digest(norm)}, nil
}

func (f *Fetcher) get(ctx context.Context, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !(u.Scheme == "https" || f.AllowHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("officedeny: feed URL must be https")
	}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	// A generic client name: nothing about the install or its operator goes out.
	req.Header.Set("User-Agent", "kyidentity-office-denylist/1")
	resp, err := f.Client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirect) {
			return nil, ErrRedirect
		}
		return nil, fmt.Errorf("officedeny: fetch %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 3 {
		return nil, ErrRedirect
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("officedeny: fetch %s: status %d", u.Host, resp.StatusCode)
	}
	limit := f.MaxBytes
	if limit <= 0 {
		limit = MaxFeedBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("officedeny: read %s: %w", u.Host, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("officedeny: %s is larger than %d bytes", u.Host, limit)
	}
	return body, nil
}
