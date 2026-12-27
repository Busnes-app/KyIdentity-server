package dnscheck

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func startFake(t *testing.T, answer func(q dnsmessage.Question, tcp bool) dnsmessage.Message) string {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	var err error
	// The resolver uses one address for UDP and TCP fallback. Reserve TCP first,
	// then retry with a new port if another process already holds its UDP port.
	for attempt := 0; attempt < 10; attempt++ {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err = net.ListenPacket("udp", ln.Addr().String())
		if err == nil {
			break
		}
		ln.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatalf("reserve UDP and TCP listeners after 10 attempts: %v", err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	reply := func(query []byte, tcp bool) []byte {
		var p dnsmessage.Parser
		h, err := p.Start(query)
		if err != nil {
			return nil
		}
		q, err := p.Question()
		if err != nil {
			return nil
		}
		m := answer(q, tcp)
		m.Header.ID, m.Header.Response = h.ID, true
		m.Questions = []dnsmessage.Question{q}
		b, _ := m.Pack()
		return b
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if b := reply(buf[:n], false); b != nil {
				_, _ = pc.WriteTo(b, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					b := reply(q, true)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
				}
			}
			c.Close()
		}
	}()
	return pc.LocalAddr().String()
}

func txt(name dnsmessage.Name, parts ...string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.TXTResource{TXT: parts},
	}
}

func ede(code uint16) dnsmessage.Resource {
	var h dnsmessage.ResourceHeader
	_ = h.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	return dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: binary.BigEndian.AppendUint16(nil, code)}}}}
}

func TestTXTResults(t *testing.T) {
	addr := startFake(t, func(q dnsmessage.Question, tcp bool) dnsmessage.Message {
		switch q.Name.String() {
		case "found.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{txt(q.Name, "krotri-domain-verify=", "abc"), txt(q.Name, "other")}}
		case "nodata.example.":
			return dnsmessage.Message{}
		case "nx.example.":
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError}}
		case "bogus.example.":
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}, Additionals: []dnsmessage.Resource{ede(6)}}
		case "servfail.example.":
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}, Additionals: []dnsmessage.Resource{ede(23)}}
		case "refused.example.":
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeRefused}}
		case "big.example.":
			if !tcp {
				return dnsmessage.Message{Header: dnsmessage.Header{Truncated: true}}
			}
			return dnsmessage.Message{Answers: []dnsmessage.Resource{txt(q.Name, "over-tcp")}}
		}
		return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}
	})
	r := Resolver{Addr: addr, Timeout: 2 * time.Second}
	for _, c := range []struct {
		name string
		want Result
		vals []string
	}{
		{"found.example", Found, []string{"krotri-domain-verify=abc", "other"}},
		{"nodata.example", Absent, nil},
		{"nx.example", Absent, nil},
		{"bogus.example", Bogus, nil},
		{"servfail.example", Temporary, nil},
		{"refused.example", Temporary, nil},
		{"big.example", Found, []string{"over-tcp"}},
	} {
		vals, got := r.TXT(context.Background(), c.name)
		if got != c.want || !slices.Equal(vals, c.vals) {
			t.Errorf("%s: got %v %q, want %v %q", c.name, got, vals, c.want, c.vals)
		}
	}
}

func TestTXTTemporaryWithoutAnswer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	r := Resolver{Addr: pc.LocalAddr().String(), Timeout: 200 * time.Millisecond}
	if _, got := r.TXT(context.Background(), "silent.example"); got != Temporary {
		t.Fatalf("silent resolver: %v", got)
	}
	if _, got := (Resolver{}).TXT(context.Background(), "x.example"); got != Temporary {
		t.Fatalf("unconfigured resolver: %v", got)
	}
}

// A reply to another query ID or question is never taken as the answer.
func TestTXTRejectsMismatchedID(t *testing.T) {
	query, id, qname, err := buildQuery("found.example")
	if err != nil || len(query) == 0 {
		t.Fatal(err)
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id + 1, Response: true}}
	b, _ := m.Pack()
	if _, got := parse(b, id, qname); got != Temporary {
		t.Fatalf("mismatched ID: %v", got)
	}
	otherQ := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("other.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		Answers:   []dnsmessage.Resource{txt(qname, "krotri-domain-verify=abc")},
	}
	b, _ = otherQ.Pack()
	if _, got := parse(b, id, qname); got != Temporary {
		t.Fatalf("mismatched question: %v", got)
	}
}

func cname(name, target dnsmessage.Name) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.CNAMEResource{CNAME: target},
	}
}

// TXT answers are accepted only for the queried owner name (or a valid CNAME chain from
// it), in class IN, and only when the response echoes the queried question.
func TestTXTOwnerNameAndQuestionMatching(t *testing.T) {
	other := dnsmessage.MustNewName("other.example.")
	target := dnsmessage.MustNewName("target.example.")
	loopA := dnsmessage.MustNewName("loop-a.example.")
	loopB := dnsmessage.MustNewName("loop-b.example.")
	addr := startFake(t, func(q dnsmessage.Question, _ bool) dnsmessage.Message {
		switch q.Name.String() {
		case "foreign-only.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{txt(other, "krotri-domain-verify=wrong")}}
		case "mixed.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{
				txt(other, "krotri-domain-verify=wrong"),
				txt(dnsmessage.MustNewName("MIXED.Example."), "krotri-domain-verify=right"),
			}}
		case "cname-ok.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{
				cname(q.Name, target),
				txt(other, "krotri-domain-verify=wrong"),
				txt(target, "krotri-domain-verify=via-cname"),
			}}
		case "cname-unrelated.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{
				cname(other, target),
				txt(target, "krotri-domain-verify=wrong"),
			}}
		case "cname-loop.example.":
			return dnsmessage.Message{Answers: []dnsmessage.Resource{
				cname(q.Name, loopA),
				cname(loopA, loopB),
				cname(loopB, loopA),
				txt(loopA, "krotri-domain-verify=wrong"),
			}}
		case "wrong-class.example.":
			r := txt(q.Name, "krotri-domain-verify=chaos")
			r.Header.Class = dnsmessage.ClassCHAOS
			return dnsmessage.Message{Answers: []dnsmessage.Resource{r}}
		}
		return dnsmessage.Message{}
	})
	r := Resolver{Addr: addr, Timeout: 2 * time.Second}
	for _, c := range []struct {
		name string
		want Result
		vals []string
	}{
		{"foreign-only.example", Absent, nil},
		{"mixed.example", Found, []string{"krotri-domain-verify=right"}},
		{"cname-ok.example", Found, []string{"krotri-domain-verify=via-cname"}},
		{"cname-unrelated.example", Absent, nil},
		{"cname-loop.example", Temporary, nil},
		{"wrong-class.example", Absent, nil},
	} {
		vals, got := r.TXT(context.Background(), c.name)
		if got != c.want || !slices.Equal(vals, c.vals) {
			t.Errorf("%s: got %v %q, want %v %q", c.name, got, vals, c.want, c.vals)
		}
	}
}

func mx(name dnsmessage.Name, pref uint16, host string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 60},
		Body: &dnsmessage.MXResource{Pref: pref, MX: dnsmessage.MustNewName(host)}}
}

func TestMXAndCNAME(t *testing.T) {
	addr := startFake(t, func(q dnsmessage.Question, _ bool) dnsmessage.Message {
		m := dnsmessage.Message{}
		other := dnsmessage.MustNewName("elsewhere.example.")
		switch q.Name.String() + q.Type.String() {
		case "mail.example.TypeMX":
			m.Answers = []dnsmessage.Resource{mx(q.Name, 10, "mx.one.example."), mx(q.Name, 20, "mx.two.example."), mx(other, 1, "mx.bad.example.")}
		case "k1.example.TypeCNAME":
			m.Answers = []dnsmessage.Resource{cname(q.Name, dnsmessage.MustNewName("Target.example."))}
		case "two.example.TypeCNAME":
			m.Answers = []dnsmessage.Resource{cname(q.Name, dnsmessage.MustNewName("a.example.")), cname(q.Name, dnsmessage.MustNewName("b.example."))}
		case "foreign.example.TypeCNAME":
			m.Answers = []dnsmessage.Resource{cname(other, dnsmessage.MustNewName("a.example."))}
		case "none.example.TypeMX", "none.example.TypeCNAME":
			m.RCode = dnsmessage.RCodeNameError
		case "bogus.example.TypeMX", "bogus.example.TypeCNAME":
			m.RCode = dnsmessage.RCodeServerFailure
			m.Additionals = []dnsmessage.Resource{ede(6)}
		default:
			m.RCode = dnsmessage.RCodeServerFailure
		}
		return m
	})
	r := Resolver{Addr: addr, Timeout: 2 * time.Second}
	ctx := context.Background()
	got, res := r.MX(ctx, "mail.example")
	if res != Found || len(got) != 2 || got[0] != (MX{"mx.one.example.", 10}) || got[1] != (MX{"mx.two.example.", 20}) {
		t.Errorf("MX = %v %v", got, res)
	}
	if target, res := r.CNAME(ctx, "k1.example"); res != Found || target != "Target.example." {
		t.Errorf("CNAME = %q %v", target, res)
	}
	for name, want := range map[string]Result{"two.example": Temporary, "none.example": Absent, "bogus.example": Bogus, "down.example": Temporary} {
		if target, res := r.CNAME(ctx, name); res != want || target != "" {
			t.Errorf("CNAME %s = %q %v, want %v", name, target, res, want)
		}
	}
	if target, res := r.CNAME(ctx, "foreign.example"); res == Found {
		t.Errorf("a CNAME of another name was accepted: %q", target)
	}
	for name, want := range map[string]Result{"none.example": Absent, "bogus.example": Bogus, "down.example": Temporary} {
		if got, res := r.MX(ctx, name); res != want || len(got) != 0 {
			t.Errorf("MX %s = %v %v, want %v", name, got, res, want)
		}
	}
	if _, res := (Resolver{}).MX(ctx, "mail.example"); res != Temporary {
		t.Errorf("no resolver: %v", res)
	}
}
