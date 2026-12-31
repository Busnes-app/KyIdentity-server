package mail

import (
	_ "embed"
	"html/template"
	"net/url"
	"regexp"
	"strings"
)

// mailLayoutSource is the one HTML layout of every message through Twilio Email or a signed SMTP
// server.
//
//go:embed mail.html.tmpl
var mailLayoutSource string

var mailLayout = template.Must(template.New("mail").Parse(mailLayoutSource))

type mailColours struct{ Bg, Panel, Line, Ink, Strong, Accent, Soft, ButtonText string }

type mailBrand struct {
	Name, Footer string
	Light, Dark  mailColours
}

// The names, footers and colours are ky-ui's; TestMailBrandsMatchKyUI compares them. Line is
// the solid equivalent over the panel, because mail programs drop translucent colours.
var (
	kyMail = mailBrand{
		Name: "KyIdentity", Footer: "Built on Ky Technologies.",
		Light: mailColours{Bg: "#f8f6f0", Panel: "#ffffff", Line: "#cccfcf", Ink: "#566461", Strong: "#182326", Accent: "#bf3f18", Soft: "#fbf0ec", ButtonText: "#ffffff"},
		Dark:  mailColours{Bg: "#182326", Panel: "#1f2b2e", Line: "#525a5b", Ink: "#b3bcb8", Strong: "#f2efe8", Accent: "#f5865f", Soft: "#2b2622", ButtonText: "#182326"},
	}
	krotriMail = mailBrand{
		Name: "Krotri Account", Footer: "Krotri, built on Ky\u00a0Technologies.",
		Light: mailColours{Bg: "#f3f4f7", Panel: "#ffffff", Line: "#c8cbd6", Ink: "#4c5061", Strong: "#1b1e2b", Accent: "#5b4482", Soft: "#ece8f5", ButtonText: "#ffffff"},
		Dark:  mailColours{Bg: "#1e212b", Panel: "#282c38", Line: "#43485c", Ink: "#bcc1d4", Strong: "#eff1f7", Accent: "#baa6e3", Soft: "#35314a", ButtonText: "#1e212b"},
	}
)

var (
	mailURL = regexp.MustCompile(`https?://[^\s<>"“”‘’]+`)
	// mailCode is how a code mail begins. Mail programs find the code by this sentence, so the
	// HTML shows the code large above it and keeps the sentence whole.
	mailCode = regexp.MustCompile(`^Your verification code is ([0-9]{4,10})\.`)
	// mailToken is a value to copy that stands alone, such as a termination grant.
	mailToken = regexp.MustCompile(`^[A-Za-z0-9._~-]{20,}$`)
)

type mailPart struct {
	Text, URL string
	Break     bool
}

type mailParagraph struct {
	Code, Button, Token string
	Parts               []mailPart
}

// mailHTML lays out the plain body as HTML. A body can hold text a user wrote, so only
// addresses on origin, this server's own, become links; everything else stays escaped text.
func mailHTML(b mailBrand, origin, subject, body string) (string, error) {
	view := struct {
		mailBrand
		Subject    string
		Paragraphs []mailParagraph
	}{mailBrand: b, Subject: subject}
	for _, text := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n\n") {
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		p := mailParagraph{Token: mailToken.FindString(text)}
		if m := mailCode.FindStringSubmatch(text); m != nil && len(view.Paragraphs) == 0 {
			p.Code = m[1]
		}
		if p.Parts = mailParts(origin, text); len(p.Parts) == 1 {
			p.Button = p.Parts[0].URL
		}
		view.Paragraphs = append(view.Paragraphs, p)
	}
	var out strings.Builder
	err := mailLayout.Execute(&out, view)
	return out.String(), err
}

func mailParts(origin, text string) (parts []mailPart) {
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			parts = append(parts, mailPart{Break: true})
		}
		rest := 0
		for _, at := range mailURL.FindAllStringIndex(line, -1) {
			address := strings.TrimRight(line[at[0]:at[1]], ".,;:!?)]}'")
			if !sameOrigin(origin, address) {
				continue
			}
			if at[0] > rest {
				parts = append(parts, mailPart{Text: line[rest:at[0]]})
			}
			parts = append(parts, mailPart{URL: address})
			rest = at[0] + len(address)
		}
		if rest < len(line) {
			parts = append(parts, mailPart{Text: line[rest:]})
		}
	}
	return parts
}

func sameOrigin(origin, address string) bool {
	s, err := url.Parse(origin)
	if err != nil || s.Host == "" {
		return false
	}
	a, err := url.Parse(address)
	return err == nil && a.User == nil && (a.Scheme == "https" || a.Scheme == "http") && a.Scheme == s.Scheme && a.Host == s.Host
}
