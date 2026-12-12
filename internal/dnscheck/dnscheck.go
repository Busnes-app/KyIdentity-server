// Package dnscheck reads TXT records through one configured validating resolver, and tells
// a definitive answer (found, absent, DNSSEC-bogus) from a temporary failure. Go's own
// resolver cannot: it folds NXDOMAIN, SERVFAIL and bogus answers into errors.
package dnscheck

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Result is what one lookup proves.
type Result int

const (
	// Temporary is a timeout, a transport error or a SERVFAIL without a DNSSEC reason.
	Temporary Result = iota
	// Absent is NXDOMAIN or an answer with no TXT record.
	Absent
	// Bogus is a SERVFAIL whose Extended DNS Error (RFC 8914) is a DNSSEC failure.
	Bogus
	// Found is an answer with at least one TXT record.
	Found
)

// Resolver asks only Addr (host:port). The operator points it at a validating resolver
// that refuses private nameservers; nothing here follows a customer-supplied address.
type Resolver struct {
	Addr    string
	Timeout time.Duration
}

// DNSSEC Extended DNS Error codes: bogus, signature expired, not yet valid, DNSKEY,
// RRSIGs and NSEC missing.
var bogusEDE = map[uint16]bool{6: true, 7: true, 8: true, 9: true, 10: true, 12: true}

const maxMessage = 65535

// TXT returns each TXT record at name (its strings joined) and what the answer proves.
func (r Resolver) TXT(ctx context.Context, name string) ([]string, Result) {
	if r.Addr == "" {
		return nil, Temporary
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	query, id, qname, err := buildQuery(name)
	if err != nil {
		return nil, Temporary
	}
	resp, err := exchange(ctx, "udp", r.Addr, query)
	if err == nil && truncated(resp) {
		resp, err = exchange(ctx, "tcp", r.Addr, query)
	}
	if err != nil {
		return nil, Temporary
	}
	return parse(resp, id, qname)
}

func buildQuery(name string) ([]byte, uint16, dnsmessage.Name, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	// Request AD so the configured validating resolver enforces DNSSEC (bogus answers return
	// SERVFAIL + EDE -> Bogus). Unsigned zones legitimately reply with AD=0.
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true},
		Questions:   []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}},
	}
	b, err := msg.Pack()
	return b, id, n, err
}

func exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if network == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, maxMessage)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := conn.Write(append(framed, query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err = io.ReadFull(conn, buf)
	return buf, err
}

func truncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err == nil && h.Truncated
}

const maxCNAMEHops = 8

func equalDNSName(a, b dnsmessage.Name) bool {
	return strings.EqualFold(a.String(), b.String())
}

func parse(resp []byte, id uint16, want dnsmessage.Name) ([]string, Result) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != id {
		return nil, Temporary
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 || !equalDNSName(qs[0].Name, want) || qs[0].Type != dnsmessage.TypeTXT || qs[0].Class != dnsmessage.ClassINET {
		return nil, Temporary
	}
	switch h.RCode {
	case dnsmessage.RCodeNameError:
		return nil, Absent
	case dnsmessage.RCodeServerFailure:
		if hasBogusEDE(&p) {
			return nil, Bogus
		}
		return nil, Temporary
	case dnsmessage.RCodeSuccess:
	default:
		return nil, Temporary
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, Temporary
	}
	cnames := map[string]dnsmessage.Name{}
	for _, a := range answers {
		if a.Header.Class != dnsmessage.ClassINET {
			continue
		}
		cn, ok := a.Body.(*dnsmessage.CNAMEResource)
		if !ok {
			continue
		}
		owner := strings.ToLower(a.Header.Name.String())
		if prev, exists := cnames[owner]; exists && !equalDNSName(prev, cn.CNAME) {
			return nil, Temporary
		}
		cnames[owner] = cn.CNAME
	}
	target := want
	seen := map[string]bool{strings.ToLower(target.String()): true}
	for hops := 0; ; hops++ {
		next, ok := cnames[strings.ToLower(target.String())]
		if !ok {
			break
		}
		if hops >= maxCNAMEHops {
			return nil, Temporary
		}
		key := strings.ToLower(next.String())
		if seen[key] {
			return nil, Temporary
		}
		seen[key] = true
		target = next
	}
	var out []string
	for _, a := range answers {
		if a.Header.Class != dnsmessage.ClassINET || !equalDNSName(a.Header.Name, target) {
			continue
		}
		if txt, ok := a.Body.(*dnsmessage.TXTResource); ok {
			out = append(out, strings.Join(txt.TXT, ""))
		}
	}
	if len(out) == 0 {
		return nil, Absent
	}
	return out, Found
}

func hasBogusEDE(p *dnsmessage.Parser) bool {
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return false
	}
	extra, err := p.AllAdditionals()
	if err != nil {
		return false
	}
	for _, rr := range extra {
		opt, ok := rr.Body.(*dnsmessage.OPTResource)
		if !ok {
			continue
		}
		for _, o := range opt.Options {
			if o.Code == 15 && len(o.Data) >= 2 && bogusEDE[binary.BigEndian.Uint16(o.Data)] {
				return true
			}
		}
	}
	return false
}
