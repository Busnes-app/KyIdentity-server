package mail

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/config"
)

const testOrigin = "https://id.example.test"

func layout(t *testing.T, subject, body string) string {
	t.Helper()
	out, err := mailHTML(kyMail, testOrigin, subject, body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var (
	mailTag  = regexp.MustCompile(`<[^>]*>`)
	mailHref = regexp.MustCompile(`href="([^"]*)"`)
)

// visible is the text of the message, without markup.
func visible(page string) string {
	_, body, _ := strings.Cut(page, "<body")
	return html.UnescapeString(mailTag.ReplaceAllString("<body"+body, ""))
}

func mailLinks(page string) (out []string) {
	for _, m := range mailHref.FindAllStringSubmatch(page, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func TestMailHTMLCode(t *testing.T) {
	sentence := "Your verification code is 123456. It expires in 15 minutes. Never share it."
	page := layout(t, "Your verification code", sentence)
	if !strings.Contains(page, ">"+sentence+"</p>") {
		t.Error("the code sentence is broken up")
	}
	large := regexp.MustCompile(`font-size:32px[^>]*>123456</p>`)
	if !large.MatchString(page) {
		t.Error("the code is not shown large")
	}
	// Later paragraphs can hold a user's text, so only the opening sentence can name a code.
	if large.MatchString(layout(t, "s", "Hello.\r\n\r\n"+sentence)) {
		t.Error("a later paragraph shows a large code")
	}
	grant := strings.Repeat("Ab1_-", 9)
	if page := layout(t, "s", "Enter this code.\r\n\r\n"+grant+"\r\n"); !regexp.MustCompile(`monospace[^>]*>` + grant + `</p>`).MatchString(page) {
		t.Error("a value to copy is not set apart")
	}
}

func TestMailHTMLLinks(t *testing.T) {
	long := testOrigin + "/activate?a=1&token=" + strings.Repeat("x", 300)
	page := layout(t, "s", "Hello Sam,\r\n\r\nOpen this link:\r\n\r\n"+long+"\r\n\r\nSign in at "+testOrigin+"/recover#token=a-b_c, then go on.\r\n")
	want := []string{long, long, testOrigin + "/recover#token=a-b_c"}
	if got := mailLinks(page); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("links %q, want %q", got, want)
	}
	// A link opens directly, without the mail provider's click tracking, only with this attribute before href.
	// The page has all three kinds: the button, its written address and a link in a sentence.
	if tags, direct := len(regexp.MustCompile(`<a\b`).FindAllString(page, -1)), strings.Count(page, "<a clicktracking=off "); tags != len(want) || direct != tags {
		t.Errorf("%d of %d link tags start with clicktracking=off, want %d", direct, tags, len(want))
	}
	if !strings.Contains(visible(page), "Sign in at "+testOrigin+"/recover#token=a-b_c, then go on.") {
		t.Error("text around a link changed")
	}
	for _, address := range []string{
		"javascript:alert(1)", "data:text/html,x", "https://evil.test/", testOrigin + ".evil.test/",
		testOrigin + "@evil.test/", "https://user@id.example.test/", "http://id.example.test/",
		testOrigin + ":444/", "//id.example.test/",
	} {
		page := layout(t, "s", "Open "+address+" now.\r\n\r\n"+address)
		if got := mailLinks(page); len(got) != 0 {
			t.Errorf("%s became a link: %q", address, got)
		}
		if !strings.Contains(visible(page), "Open "+address+" now.") {
			t.Errorf("%s is missing from the text", address)
		}
	}
	if page, err := mailHTML(kyMail, "", "s", "https://evil.test/"); err != nil || len(mailLinks(page)) != 0 {
		t.Errorf("without an own address: %v", err)
	}
}

func TestMailHTMLEscapes(t *testing.T) {
	hostile := `<script>x</script> <img src=x onerror=y> " ' & {{ ky_text }} {% raw %} </td>`
	page := layout(t, hostile, hostile+"\r\n\r\n"+testOrigin+`/a"onclick="x`+"\r\n\r\n"+testOrigin+"/a'><b>")
	for _, raw := range []string{"<script", "<img", "<b>", `"onclick`, "'>"} {
		if strings.Contains(page, raw) {
			t.Errorf("%q reached the HTML raw", raw)
		}
	}
	if strings.Count(visible(page), hostile) != 2 {
		t.Error("the text is not shown as written in heading and body")
	}
}

// The sender a deployment builds links to its own issuer, in this build's brand, and leaves
// the plain text and the fixed templates as they were.
func TestDeploymentEmailLayout(t *testing.T) {
	var payload struct {
		To      []struct{ Variables map[string]string }
		Content map[string]string
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"operationId":"` + operationForTest + `"}`))
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	sender, err := NewTwilioEmail("SK00000000000000000000000000000000", strings.Repeat("a", 32), "Ky <system@example.test>", testOrigin, emailTestTransport{target})
	if err != nil {
		t.Fatal(err)
	}
	body := "Hello {{ ky_subject }},\r\n\r\n" + testOrigin + "/activate?token=x\r\n"
	if _, err := sender.Submit(t.Context(), Delivery{ID: "d", To: "contact@elsewhere.test", Subject: "Welcome", Body: body}); err != nil || len(payload.To) != 1 {
		t.Fatalf("submit: %v", err)
	}
	brand := kyMail
	if config.HostedBuild {
		brand = krotriMail
	}
	page := payload.To[0].Variables["ky_html"]
	if payload.To[0].Variables["ky_text"] != body || payload.Content["html"] != "{{ ky_html | default: '' }}" {
		t.Error("the plain text or the template changed")
	}
	if len(mailLinks(page)) != 2 || !strings.Contains(page, brand.Light.Accent) || !strings.Contains(visible(page), brand.Footer) {
		t.Error("the message lacks its links or its brand")
	}
}

// The layout loads nothing from elsewhere, and both looks are ky-ui's.
func TestMailBrandsMatchKyUI(t *testing.T) {
	for _, bad := range []string{"<img", "<script", "<link", "url(", "@import", "http", "src=", "#"} {
		if strings.Contains(mailLayoutSource, bad) {
			t.Errorf("layout contains %q", bad)
		}
	}
	css, err := os.ReadFile("../../web/src/ky-ui/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		brand             mailBrand
		file, light, dark string
	}{
		{kyMail, "brand-build.json", "busnes-light", "busnes-dark"},
		{krotriMail, "brand-build-krotri.json", "heather-light", "heather-dark"},
	} {
		raw, err := os.ReadFile("../../web/src/ky-ui/" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		var ui struct {
			Strings  struct{ OperatorLine string }
			Products map[string]struct{ Title string }
		}
		if err := json.Unmarshal(raw, &ui); err != nil {
			t.Fatal(err)
		}
		if tc.brand.Name != ui.Products["kyidentity"].Title || tc.brand.Footer != ui.Strings.OperatorLine {
			t.Errorf("%s: name %q or footer %q differs from ky-ui", tc.file, tc.brand.Name, tc.brand.Footer)
		}
		for theme, c := range map[string]mailColours{tc.light: tc.brand.Light, tc.dark: tc.brand.Dark} {
			block := regexp.MustCompile(`(?s):root\[data-theme="` + theme + `"\][^{]*\{.*?\n\}`).FindString(string(css))
			for token, colour := range map[string]string{"bg": c.Bg, "panel": c.Panel, "ink": c.Ink, "ink-strong": c.Strong, "accent": c.Accent, "accent-soft": c.Soft, "button-text": c.ButtonText} {
				if !strings.Contains(block, "--ky-"+token+": "+colour+";") {
					t.Errorf("%s: %s is not %s", theme, token, colour)
				}
			}
		}
	}
}
