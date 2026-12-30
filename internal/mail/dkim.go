package mail

import (
	"bufio"
	"bytes"
	stdcrypto "crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/textproto"
	"regexp"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// dkimKey signs mail that this server hands to an SMTP server itself.
type dkimKey struct {
	domain, selector string
	key              *rsa.PrivateKey
}

var dkimSelector = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// parseDKIM reads {"domain","selector","private_key"}, the key as PEM (PKCS #8, RSA). Errors carry no value.
func parseDKIM(raw string) (*dkimKey, error) {
	var in struct {
		Domain     string `json:"domain"`
		Selector   string `json:"selector"`
		PrivateKey string `json:"private_key"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one object with domain, selector and private_key")
	}
	if in.Domain == "" || !dkimSelector.MatchString(in.Selector) {
		return nil, errors.New("domain and a selector of lower-case letters, digits and hyphens are required")
	}
	block, rest := pem.Decode([]byte(in.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("private_key must be one PEM block of type PRIVATE KEY")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("private_key must be an RSA key of at least 2048 bits")
	}
	return &dkimKey{in.Domain, in.Selector, key}, nil
}

// dkimHeaders are signed, each listed once more than it occurs, so that nobody on the way can add
// or replace one, even one the message lacks.
var dkimHeaders = []string{"From", "Sender", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID", "In-Reply-To", "References", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"}

// sign returns msg, whose lines end in CRLF, with a DKIM-Signature in front.
func (k *dkimKey) sign(msg []byte) ([]byte, error) {
	header, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(msg))).ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range dkimHeaders {
		for range len(header.Values(name)) + 1 {
			names = append(names, name)
		}
	}
	var out bytes.Buffer
	err = dkim.Sign(&out, bytes.NewReader(msg), &dkim.SignOptions{
		Domain: k.domain, Selector: k.selector, Signer: k.key, Hash: stdcrypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed, BodyCanonicalization: dkim.CanonicalizationRelaxed,
		HeaderKeys: names,
	})
	return out.Bytes(), err
}
