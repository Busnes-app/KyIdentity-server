package mfa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// FCMSender sends Android pushes to FCM HTTP v1 itself, with a service account, instead of
// through a relay: the hosted cell, which keeps push off Cloudflare. It sends what the FCM
// relay sends (workers/fcn/src/fcm.ts): data only, high priority, no notification block.
type FCMSender struct {
	projectID, email string
	key              *rsa.PrivateKey
	tokenURL         string
	sendURL          string
	client           *http.Client
	now              func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

const (
	googleTokenURL = "https://oauth2.googleapis.com/token"
	fcmScope       = "https://www.googleapis.com/auth/firebase.messaging"
	fcmMinKeyBits  = 2048
	// A cached access token is dropped this long before Google says it expires.
	fcmTokenMargin = 5 * time.Minute
)

var projectIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{4,61}[a-z0-9]$`)

// NewFCMSender reads a Google service-account key file's JSON. Errors never quote it.
func NewFCMSender(serviceAccountJSON string) (*FCMSender, error) {
	var sa struct {
		Type        string `json:"type"`
		ProjectID   string `json:"project_id"`
		PrivateKey  string `json:"private_key"`
		ClientEmail string `json:"client_email"`
	}
	if err := json.Unmarshal([]byte(serviceAccountJSON), &sa); err != nil {
		return nil, errors.New("fcm service account: not JSON")
	}
	if sa.Type != "service_account" || !projectIDRE.MatchString(sa.ProjectID) || !strings.Contains(sa.ClientEmail, "@") {
		return nil, errors.New("fcm service account: expected type service_account with project_id and client_email")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("fcm service account: private_key is not a PEM PRIVATE KEY")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("fcm service account: private_key is not PKCS #8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < fcmMinKeyBits {
		return nil, fmt.Errorf("fcm service account: private_key must be RSA of at least %d bits", fcmMinKeyBits)
	}
	return &FCMSender{
		projectID: sa.ProjectID,
		email:     sa.ClientEmail,
		key:       key,
		tokenURL:  googleTokenURL,
		sendURL:   "https://fcm.googleapis.com/v1/projects/" + sa.ProjectID + "/messages:send",
		client:    &http.Client{Timeout: 5 * time.Second},
		now:       time.Now,
	}, nil
}

func (s *FCMSender) SendPush(dev store.NativeDevice, ch MFAChallengePush) error {
	if dev.Platform != "" && dev.Platform != "android" {
		return fmt.Errorf("fcm: unsupported push platform %q", dev.Platform)
	}
	data, err := pushData(dev, ch)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"token":   dev.PushToken,
		"data":    data,
		"android": map[string]string{"priority": "HIGH"},
	}})
	for attempt := 0; ; attempt++ {
		token, err := s.accessToken(attempt > 0)
		if err != nil {
			return err
		}
		status, resp, err := s.post(token, body)
		if err != nil {
			return err
		}
		switch {
		case status == http.StatusOK:
			return nil
		case status == http.StatusUnauthorized && attempt == 0:
			continue // Google dropped the cached token early: mint one and retry once
		case fcmStale(status, resp):
			return ErrStalePushToken
		}
		// The status and FCM's error enum only: the body may echo the request.
		return fmt.Errorf("fcm send failed: status %d %s", status, fcmErrorCode(resp))
	}
}

func (s *FCMSender) post(token string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, s.sendURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, errors.New("fcm send: " + redactURLError(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	return resp.StatusCode, raw, nil
}

// accessToken returns the cached Google token, or mints one when it is near expiry or fresh
// is set. One replica holds one token; the mutex keeps concurrent sends to one mint.
func (s *FCMSender) accessToken(fresh bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && s.token != "" && s.now().Before(s.expires) {
		return s.token, nil
	}
	s.token = ""
	now := s.now()
	assertion, err := s.assertion(now)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	resp, err := s.client.PostForm(s.tokenURL, form)
	if err != nil {
		return "", errors.New("fcm oauth: " + redactURLError(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return "", fmt.Errorf("fcm oauth failed: status %d %s", resp.StatusCode, safeCode(e.Error))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	// Never wrap the decode error: it can quote the token.
	if json.Unmarshal(raw, &parsed) != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return "", errors.New("fcm oauth: response carried no access token")
	}
	life := time.Duration(parsed.ExpiresIn) * time.Second
	if life <= 0 {
		life = time.Hour
	}
	s.token, s.expires = strings.TrimSpace(parsed.AccessToken), now.Add(life-fcmTokenMargin)
	return s.token, nil
}

// assertion is the RS256 JWT a service account exchanges for an access token, scoped to
// sending FCM messages only.
func (s *FCMSender) assertion(now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": s.email, "scope": fcmScope, "aud": googleTokenURL,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("fcm: signing the token request failed")
	}
	return input + "." + enc.EncodeToString(sig), nil
}

// fcmStale is FCM's verdict that the token is retired: 404 with errorCode UNREGISTERED in a
// structured detail, never a substring, so an error page cannot unpair a device (fcm.ts
// isStaleResponse).
func fcmStale(status int, body []byte) bool {
	if status != http.StatusNotFound {
		return false
	}
	var parsed struct {
		Error struct {
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return false
	}
	for _, d := range parsed.Error.Details {
		if d.ErrorCode == "UNREGISTERED" {
			return true
		}
	}
	return false
}

// fcmErrorCode is the error.status enum of an FCM error body, or a placeholder.
func fcmErrorCode(body []byte) string {
	var parsed struct {
		Error struct {
			Status string `json:"status"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &parsed)
	return safeCode(parsed.Error.Status)
}

var safeCodeRE = regexp.MustCompile(`^[A-Za-z_]{1,40}$`)

func safeCode(code string) string {
	if !safeCodeRE.MatchString(code) {
		return "unrecognised"
	}
	return code
}

// redactURLError drops the request URL a transport error carries; the send URL is fixed,
// but an error must never be a way for request data into the log.
func redactURLError(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err.Error()
	}
	return err.Error()
}

// PlatformSender sends each device through the sender for its platform. A nil sender skips
// the device. Apple goes to the APNs relay today; a direct APNs sender would drop in here.
type PlatformSender struct {
	Android, Apple PushSender
}

func (p PlatformSender) SendPush(dev store.NativeDevice, ch MFAChallengePush) error {
	var s PushSender
	switch dev.Platform {
	case "", "android":
		s = p.Android
	case "ios", "macos":
		s = p.Apple
	default:
		return fmt.Errorf("unsupported push platform %q", dev.Platform)
	}
	if s == nil {
		return nil
	}
	return s.SendPush(dev, ch)
}
