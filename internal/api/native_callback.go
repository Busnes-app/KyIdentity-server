package api

import (
	"html/template"
	"net"
	"net/http"
	"net/url"
)

const nativeAndroidCallbackPath = "/auth/android/callback"

// nativeIOSCallbackPath is the iPhone apps' callback. Their sign-in sheet follows a redirect
// there by itself, so only a cancelled sign-in, which leaves a page open, asks for a tap.
const nativeIOSCallbackPath = "/auth/ios/callback"

// isNativeAppLinkRedirectURI reports whether a client-registered redirect_uri is a native
// Android App Link callback. Callers must validate redirectURI via ValidateRedirectURI first.
func isNativeAppLinkRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && u.Path == nativeAndroidCallbackPath
}

// isPhoneAppRedirectURI reports whether a stored sign-in request returns to an app instead of a
// web page: a phone app's App Link or universal link, or any address but an https one on a real
// host (an app's own scheme, loopback). Only for what the sign-in page shows; no sign-in
// decision may depend on it.
func isPhoneAppRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Hostname() == "localhost" {
		return true
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
		return true
	}
	return u.Path == nativeAndroidCallbackPath || u.Path == nativeIOSCallbackPath
}

var nativeCallbackPageTmpl = template.Must(template.New("native_callback").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.Heading}}</title>
<link rel="stylesheet" href="/css/styles.css">
</head>
<body>
<main class="auth-frame">
  <h1>{{.Heading}}</h1>
  <p>{{.Detail}}</p>
  <p><a class="primary-btn" href="{{.Target}}">{{.ActionLabel}}</a></p>
</main>
</body>
</html>
`))

// writeNativeCallbackPage renders a strict-CSP HTML tap-to-continue page for a registered
// native Android App Link callback instead of issuing an HTTP 302 redirect (which Chrome and
// Firefox Custom Tabs do not reliably dispatch to an App Link without a user gesture).
func writeNativeCallbackPage(w http.ResponseWriter, target *url.URL, heading, detail, actionLabel string) {
	if target == nil || target.Scheme != "https" || target.Host == "" || target.Path != nativeAndroidCallbackPath {
		http.Error(w, `{"error":"invalid_redirect_uri"}`, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_ = nativeCallbackPageTmpl.Execute(w, struct {
		Heading     string
		Detail      string
		ActionLabel string
		Target      string
	}{
		Heading:     heading,
		Detail:      detail,
		ActionLabel: actionLabel,
		Target:      target.String(),
	})
}
