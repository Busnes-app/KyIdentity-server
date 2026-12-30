package purgeorder

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"
)

// List is what an erasure covers, as KyPost's database makes it
// (kypost_tenancy.sys_purge_list): one line for each entry, "<kind> TAB <issuer> TAB <id>" and
// a line feed, kind mailbox, subject or user, the issuer only for a subject. The lines ascend
// in byte order, so one set has one encoding, no entry comes twice and the hash is the set's.
type List struct {
	SHA256    string
	Count     int
	Mailboxes int
	Users     int
	Issuers   []string // of the subjects, each once
	Subjects  []string
}

var errList = errors.New("purge order: malformed list")

// ParseList refuses everything but the one encoding.
func ParseList(raw []byte) (List, error) {
	sum := sha256.Sum256(raw)
	l := List{SHA256: hex.EncodeToString(sum[:])}
	if !utf8.Valid(raw) || len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return List{}, errList
	}
	last := ""
	for line := range bytes.Lines(raw) {
		text := string(line[:len(line)-1])
		f := strings.Split(text, "\t")
		if len(f) != 3 || f[2] == "" || l.Count > 0 && text <= last || strings.ContainsFunc(f[1]+f[2], func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return List{}, errList
		}
		switch {
		case f[0] == "mailbox" && f[1] == "":
			l.Mailboxes++
		case f[0] == "user" && f[1] == "":
			l.Users++
		case f[0] == "subject" && f[1] != "":
			if len(l.Issuers) == 0 || l.Issuers[len(l.Issuers)-1] != f[1] {
				l.Issuers = append(l.Issuers, f[1])
			}
			l.Subjects = append(l.Subjects, strings.Clone(f[2])) // not the whole line
		default:
			return List{}, errList
		}
		l.Count++
		last = text
	}
	return l, nil
}
