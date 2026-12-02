package dnscheck

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func startFake(t *testing.T, answer func(q dnsmessage.Question, tcp bool) dnsmessage.Message) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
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

// A reply to another query ID is never taken as the answer.
func TestTXTRejectsMismatchedID(t *testing.T) {
	query, id, err := buildQuery("found.example")
	if err != nil || len(query) == 0 {
		t.Fatal(err)
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id + 1, Response: true}}
	b, _ := m.Pack()
	if _, got := parse(b, id); got != Temporary {
		t.Fatalf("mismatched ID: %v", got)
	}
}
