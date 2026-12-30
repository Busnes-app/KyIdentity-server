package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"golang.org/x/net/publicsuffix"
)

type DeviceHandler struct {
	store      *store.Store
	mfaEngine  *mfa.Engine
	audit      *audit.Logger
	middleware *MiddlewareManager
	issuerURL  string
	// multiTenant sends each user to their org's home region of a regioned app.
	multiTenant bool
	// portalClient is the billing portal's client, which the export page keeps out of its list.
	portalClient string
}

func NewDeviceHandler(s *store.Store, mfaEngine *mfa.Engine, audit *audit.Logger, mm *MiddlewareManager, issuerURL string) *DeviceHandler {
	return &DeviceHandler{
		store:      s,
		mfaEngine:  mfaEngine,
		audit:      audit,
		middleware: mm,
		issuerURL:  issuerURL,
	}
}

// GenerateDevicePairingToken creates an ephemeral 90s PIN/QR pairing token.
func (h *DeviceHandler) GenerateDevicePairingToken(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	// Optional body; absent or empty means the device may not sign on.
	var body struct {
		SignOn *bool `json:"signOn"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	signOn := body.SignOn != nil && *body.SignOn

	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	generated := h.audit.Prepare("device.pairing_token_generated", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"signOn": signOn})
	token, pin, expiresAt, err := h.mfaEngine.GenerateDevicePairingToken(user.ID, signOn, generated.Row)
	if err != nil {
		log.Printf("device pairing token creation failed for user %s: %v", user.ID, err)
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	qrPayload := map[string]any{
		"type":      "kyidentity_device_pairing",
		"serverUrl": h.issuerURL,
		// The token is the credential. userId is carried so a device pairing by PIN can
		// scope its redemption to this account rather than matching any live PIN.
		"pairingToken": token,
		"pinCode":      pin,
		"userId":       user.ID,
		"username":     user.Username,
		"expiresAt":    expiresAt.Unix(),
	}
	qrBytes, _ := json.Marshal(qrPayload)

	generated.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"signOn":       signOn,
		"pairingToken": token,
		"pinCode":      pin,
		"expiresAt":    expiresAt,
		"qrPayload":    string(qrBytes),
	})
}

// RegisterNativeDevice allows native mobile client to exchange 90s pairing token or PIN for registration.
func (h *DeviceHandler) RegisterNativeDevice(w http.ResponseWriter, r *http.Request) {
	var req mfa.NativeDeviceRegisterRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
	if err != nil || json.Unmarshal(body, &req) != nil {
		http.Error(w, `{"error":"invalid_request","error_description":"Malformed JSON body"}`, http.StatusBadRequest)
		return
	}
	if proof := r.Header.Get(mfa.PairingProofHeader); proof != "" {
		req.Proof = &mfa.PairingProof{Header: proof, Body: body}
	}

	var registered *audit.Pending
	dev, err := h.mfaEngine.RegisterNativeDevice(&req, func(dev *store.NativeDevice) *store.AuditEvent {
		registered = h.audit.Prepare("device.registered", dev.UserID, "", dev.ID, "device", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{
			"deviceId":          dev.ID,
			"attestedLevel":     dev.AttestedLevel,
			"bootState":         dev.BootState,
			"attestationReason": dev.AttestationReason,
			"pushTransport":     dev.PushTransport,
			"pairingProof":      req.Proof != nil,
		})
		return registered.Row
	})
	if err != nil {
		writeInputError(w, "registration_failed", err)
		return
	}
	if registered != nil { // nil: a repeated request, which changed nothing
		registered.Committed()
	}

	var resp bytes.Buffer
	_ = json.NewEncoder(&resp).Encode(map[string]any{
		"success":  true,
		"deviceId": dev.ID,
		"device":   dev,
	})
	if req.Proof != nil {
		w.Header().Set(mfa.PairingProofHeader, h.mfaEngine.ReplyProof(req.Proof, resp.Bytes()))
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(resp.Bytes())
}

const pushTokenClockSkew = 5 * time.Minute

type pushTokenRefreshRequest struct {
	PushToken     string `json:"pushToken"`
	PushTransport string `json:"pushTransport"`
	PushP256dh    string `json:"pushP256dh"`
	PushAuth      string `json:"pushAuth"`
	IssuedAt      int64  `json:"issuedAt"`
	Signature     string `json:"signature"`
}

// RefreshNativeDevicePushToken lets an already-paired device replace its push target.
// Its enrolled P-256 key is the credential; a push token or endpoint is only a delivery address.
func (h *DeviceHandler) RefreshNativeDevicePushToken(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	var req pushTokenRefreshRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request","error_description":"Malformed JSON body"}`, http.StatusBadRequest)
		return
	}
	req.PushToken = strings.TrimSpace(req.PushToken)
	transport, err := mfa.ValidatePushTarget(req.PushTransport, req.PushToken, req.PushP256dh, req.PushAuth)
	if err != nil || req.IssuedAt <= 0 {
		http.Error(w, `{"error":"invalid_request","error_description":"A valid push target and issuedAt are required"}`, http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	issuedAt := time.UnixMilli(req.IssuedAt)
	if issuedAt.Before(now.Add(-pushTokenClockSkew)) || issuedAt.After(now.Add(pushTokenClockSkew)) {
		http.Error(w, `{"error":"stale_request","error_description":"issuedAt is outside the allowed clock window"}`, http.StatusBadRequest)
		return
	}

	dev, err := h.store.GetNativeDevice(deviceID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	origin, err := mfa.IssuerOrigin(h.issuerURL)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	message, err := mfa.PushTokenRefreshMessage(origin, deviceID, req.IssuedAt, transport, req.PushToken, req.PushP256dh, req.PushAuth)
	if err != nil || dev == nil || dev.PublicKey == "" || !crypto.VerifyDeviceSignature(dev.PublicKey, crypto.DevicePushTokenLabel, message, req.Signature) {
		http.Error(w, `{"error":"device_authentication_failed"}`, http.StatusUnauthorized)
		return
	}
	if !mfa.PlatformAllowsTransport(dev.Platform, transport) {
		http.Error(w, `{"error":"invalid_request","error_description":"pushTransport is not available on this device platform"}`, http.StatusBadRequest)
		return
	}

	pending := h.audit.Prepare("device.push_token_refreshed", dev.UserID, "", dev.ID, "device",
		h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"pushTransport": transport})
	updated, err := h.store.UpdateNativeDevicePushToken(dev.ID, transport, req.PushToken, req.PushP256dh, req.PushAuth, req.IssuedAt, now, pending.Row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !updated {
		http.Error(w, `{"error":"replayed_request"}`, http.StatusConflict)
		return
	}
	pending.Committed()
	w.WriteHeader(http.StatusNoContent)
}

type deviceRevokeRequest struct {
	IssuedAt  int64  `json:"issuedAt"`
	Signature string `json:"signature"`
}

// absentDeviceKey is checked for a device that does not exist, so it costs what a wrong
// signature does. Nobody holds its private half.
var absentDeviceKey = sync.OnceValues(func() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return base64.StdEncoding.EncodeToString(der), err
})

// RevokeNativeDevice lets a paired device remove itself, authenticated by its enrolled key.
// A device that is already gone answers like a removed one, so a repeated request succeeds.
func (h *DeviceHandler) RevokeNativeDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	var req deviceRevokeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil || req.IssuedAt <= 0 || req.Signature == "" {
		http.Error(w, `{"error":"invalid_request","error_description":"issuedAt and signature are required"}`, http.StatusBadRequest)
		return
	}
	now, issuedAt := time.Now(), time.UnixMilli(req.IssuedAt)
	if issuedAt.Before(now.Add(-pushTokenClockSkew)) || issuedAt.After(now.Add(pushTokenClockSkew)) {
		http.Error(w, `{"error":"stale_request","error_description":"issuedAt is outside the allowed clock window"}`, http.StatusBadRequest)
		return
	}

	absentKey, err := absentDeviceKey()
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	origin, err := mfa.IssuerOrigin(h.issuerURL)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	dev, err := h.store.GetNativeDevice(deviceID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	publicKey := absentKey
	if dev != nil {
		publicKey = dev.PublicKey
	}
	message, err := mfa.DeviceRevokeMessage(origin, deviceID, req.IssuedAt)
	signed := err == nil && crypto.VerifyDeviceSignature(publicKey, crypto.DeviceRevokeLabel, message, req.Signature)
	if dev == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !signed {
		http.Error(w, `{"error":"device_authentication_failed"}`, http.StatusUnauthorized)
		return
	}

	deleted := h.audit.Prepare("device.deleted", dev.UserID, "", dev.ID, "device", "", r.UserAgent(), "success", map[string]any{"by": "device"})
	err = h.store.DeleteNativeDeviceByKey(dev.ID, dev.UserID, dev.PublicKey, req.IssuedAt, deleted.Row)
	if errors.Is(err, sql.ErrNoRows) {
		if dev, err = h.store.GetNativeDevice(deviceID); err == nil && dev == nil { // removed meanwhile
			w.WriteHeader(http.StatusNoContent)
			return
		} else if err == nil {
			http.Error(w, `{"error":"stale_request","error_description":"issuedAt is before the device's current pairing: the request is an old one, or the device's clock is slow"}`, http.StatusBadRequest)
			return
		}
	}
	if !deviceChangeFailed(w, err) {
		deleted.Committed()
		w.WriteHeader(http.StatusNoContent)
	}
}

// ListUserDevices lists registered devices for current user.
func (h *DeviceHandler) ListUserDevices(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	devices, err := h.store.ListUserNativeDevices(user.ID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	if devices == nil {
		devices = []store.NativeDevice{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"devices": devices})
}

// DeleteUserDevice deletes a device. Removing a factor costs a step-up grant, as for passkeys.
func (h *DeviceHandler) DeleteUserDevice(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	deviceID := r.PathValue("id")
	deleted := h.audit.Prepare("device.deleted", user.ID, user.Username, deviceID, "device", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if !deviceChangeFailed(w, h.store.DeleteNativeDevice(deviceID, user.ID, deleted.Row)) {
		deleted.Committed()
		writeDeviceSuccess(w)
	}
}

// SetDeviceMFAApprover enables/disables a device as an MFA approver. Either direction
// changes which phone can approve sign-ins, so it costs a step-up grant.
func (h *DeviceHandler) SetDeviceMFAApprover(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	deviceID := r.PathValue("id")
	var req struct {
		IsMFAApprover bool `json:"isMfaApprover"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	changed := h.audit.Prepare("device.mfa_approver_changed", user.ID, user.Username, deviceID, "device", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"isMfaApprover": req.IsMFAApprover})
	if !deviceChangeFailed(w, h.store.SetNativeDeviceMFAApprover(deviceID, user.ID, req.IsMFAApprover, changed.Row)) {
		changed.Committed()
		writeDeviceSuccess(w)
	}
}

// SetDeviceSignOn enables/disables a device as a sign-on device. Both directions cost a
// step-up grant: one rule is simpler to reason about than a per-direction one.
func (h *DeviceHandler) SetDeviceSignOn(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	deviceID := r.PathValue("id")
	var req struct {
		CanSignOn bool `json:"canSignOn"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	details := map[string]any{"canSignOn": req.CanSignOn}
	changed := h.audit.Prepare("device.sign_on_changed", user.ID, user.Username, deviceID, "device", h.middleware.ClientIP(r), r.UserAgent(), "success", details)
	err := h.store.SetNativeDeviceCanSignOn(deviceID, user.ID, req.CanSignOn, changed.Row)
	if deviceChangeFailed(w, err) {
		h.audit.Observe("device.sign_on_changed", user.ID, user.Username, deviceID, "device", h.middleware.ClientIP(r), r.UserAgent(), "failure", details)
		return
	}
	changed.Committed()
	writeDeviceSuccess(w)
}

// deviceChangeFailed writes the error response for a failed device mutation.
func deviceChangeFailed(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, sql.ErrNoRows):
		http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
	case errors.Is(err, store.ErrDeviceNotApprover):
		http.Error(w, `{"error":"device_not_approver"}`, http.StatusConflict)
	case errors.Is(err, store.ErrLastCompliantFactor):
		enrollmentError(w, err)
	default:
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
	}
	return true
}

func writeDeviceSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

// SetupTOTP generates a new TOTP secret and QR/URI.
func (h *DeviceHandler) SetupTOTP(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	// Checked but not spent: this only mints a candidate secret, and failing here rather
	// than after the operator has scanned a QR code is the better experience.
	if err := requireStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	secret, uri, err := h.mfaEngine.GenerateTOTPSecret(user.Username, "KyIdentity")
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"secret": secret,
		"uri":    uri,
	})
}

type EnableTOTPRequest struct {
	Secret string `json:"secret"`
	Code   string `json:"code"`
}

// EnableTOTP validates the code and persists the TOTP secret.
func (h *DeviceHandler) EnableTOTP(w http.ResponseWriter, r *http.Request) {
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	if user == nil || sess == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	var req EnableTOTPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Secret == "" || req.Code == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	// A code generated by this request's own secret proves nothing about the account holder,
	// so entitlement comes from the step-up grant, not from the code. The code is checked
	// first so a typo does not spend the grant and force a new secret.
	if !mfa.ValidateTOTP(req.Secret, req.Code) {
		http.Error(w, `{"error":"invalid_code","error_description":"TOTP code verification failed"}`, http.StatusBadRequest)
		return
	}
	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	// Enrolling a factor and the record of who enrolled it commit together. An account that
	// gained an authenticator with no durable trail of where it came from is exactly the
	// state an attacker who has borrowed a session wants to leave behind.
	enabled := h.audit.Prepare("mfa.totp_enabled", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	// Replacing an authenticator app logs out every other session. If the replacement was an
	// attacker with a stolen cookie, the legitimate user keeps nothing; if it was the
	// legitimate user, the stolen cookie is what gets cut. A first one replaces nothing and
	// ends only what the password alone had opened (store.EnrollTOTP).
	err := h.mfaEngine.EnrollUserTOTP(user.Org(), user.ID, req.Secret, sess.ID, crypto.HashSHA256(r.Header.Get(StepUpHeader)), enabled.Row)
	if errors.Is(err, store.ErrStepUpNeedsFactor) {
		writeStepUpError(w, errStepUpRequired)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	enabled.Committed()

	issued := h.audit.Prepare("mfa.recovery_codes_generated", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", map[string]any{"reason": "totp_enrollment"})
	recoveryCodes, err := h.mfaEngine.GenerateRecoveryCodes(user.ID, issued.Row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	issued.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":       true,
		"recoveryCodes": recoveryCodes,
	})
}

// GenerateRecoveryCodes generates 8 new recovery codes for user.
func (h *DeviceHandler) GenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if user == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	// Regenerating invalidates the codes the account holder is already storing offline, so
	// it is a factor change and gated the same way.
	if err := consumeStepUp(h.store, r); err != nil {
		writeStepUpError(w, err)
		return
	}

	regenerated := h.audit.Prepare("mfa.recovery_codes_generated", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	codes, err := h.mfaEngine.GenerateRecoveryCodes(user.ID, regenerated.Row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	regenerated.Committed()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"recoveryCodes": codes,
	})
}

// ConfirmRecoveryCodes records that a hosted customer has saved the current recovery codes: they
// type one of them, which stays unused. It takes no step-up, because it opens nothing, and is
// limited per account so that it is no place to guess codes.
func (h *DeviceHandler) ConfirmRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	if !h.multiTenant {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if !h.middleware.allowRateLimit("recovery_confirm:"+user.ID, 10, 0.05) {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "Too many requests")
		return
	}
	confirmed := h.audit.Prepare("mfa.recovery_codes_confirmed", user.ID, user.Username, user.ID, "user", h.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	ok, err := h.mfaEngine.ConfirmRecoveryCodes(user.ID, req.Code, confirmed.Row)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_code", "That is not one of your current recovery codes.")
		return
	}
	confirmed.Committed()
	writeGroupJSON(w, map[string]bool{"success": true})
}

// ssoLoginPaths maps a suite client to the endpoint that starts its SSO handshake, so the
// launcher lands the user signed in rather than on a login form. Anything not listed opens
// at its origin.
var ssoLoginPaths = map[string]string{
	"kydns":       "/auth/sso/login",
	"kypost":      "/api/auth/oidc/login",
	"kypasswords": "/api/auth/oidc/login",
	"kybookmarks": "/api/auth/oidc/login",
	"kynotes":     "/api/auth/oidc/login",
	"kycalendar":  "/api/sso/kysignon/login",
	"kydrive":     "/api/sso/kysignon/login",
	"kymessage":   "/api/sso/kyidentity/login",
}

// clientRedirectOrigin is the origin of the client's first redirect URI, preferring one
// off localhost, plus the parsed URIs.
func clientRedirectOrigin(client store.OAuthClient) (string, []string) {
	var uris []string
	_ = json.Unmarshal([]byte(client.RedirectURIsJSON), &uris)
	return redirectOrigin(uris), uris
}

func redirectOrigin(uris []string) string {
	origin := ""
	for _, uStr := range uris {
		if parsed, err := url.Parse(uStr); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			if origin == "" || (strings.Contains(origin, "localhost") && !strings.Contains(parsed.Host, "localhost")) {
				origin = fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
			}
		}
	}
	return origin
}

// onIssuerDomain keeps the URIs whose host shares the issuer's registrable domain, so a
// stale redirect URI on another domain never becomes a launcher link. An issuer without
// one (localhost, an IP address) or none given keeps every URI.
func onIssuerDomain(uris []string, issuer string) []string {
	site := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		if net.ParseIP(u.Hostname()) != nil {
			return ""
		}
		d, _ := publicsuffix.EffectiveTLDPlusOne(u.Hostname())
		return d
	}
	want := site(issuer)
	if want == "" {
		return uris
	}
	var kept []string
	for _, u := range uris {
		if site(u) == want {
			kept = append(kept, u)
		}
	}
	return kept
}

// clientLaunchURL is where a client's card opens: its launch URL, else the origin of a
// redirect URI on the issuer's domain plus its SSO start path, else such a redirect URI.
// Empty means not launchable.
func clientLaunchURL(client store.OAuthClient, issuer string) string {
	if launchURL := strings.TrimSpace(client.LaunchURL); launchURL != "" {
		return launchURL
	}
	_, uris := clientRedirectOrigin(client)
	uris = onIssuerDomain(uris, issuer)
	origin := redirectOrigin(uris)
	switch {
	case origin != "":
		return origin + ssoLoginPaths[strings.ToLower(client.ID)]
	case len(uris) > 0:
		return uris[0]
	}
	return ""
}

// launcherApps lists the enabled custom cards and OAuth clients whose key allow admits, in
// launcher order, under each client's launcher name. A card for admins only shows when
// admin holds its client ID (nil for no viewer). The launcher and the suite directory both
// read it; neither audience nor name changes access. regions (orgRegionOrigins, nil for none)
// moves a regioned client to the viewer's home-region origin, and drops it without one.
func launcherApps(st *store.Store, hosted bool, issuer string, allow func(key string) bool, admin map[string]bool, regions map[string]string) ([]store.Application, error) {
	customApps, err := st.ListApplications()
	if err != nil {
		return nil, err
	}
	oauthClients, err := st.ListOAuthClients()
	if err != nil {
		return nil, err
	}

	result := make([]store.Application, 0, len(customApps)+len(oauthClients))
	for _, app := range customApps {
		if app.Enabled && allow("custom:"+app.ID) {
			app.Source = "custom"
			app.Key = "custom:" + app.ID
			app.IconName = launcherIconName(app.IconName, app.Name)
			result = append(result, app)
		}
	}

	// Registered OAuth clients are launchable too. What they look like on the launcher is
	// whatever an admin set on the client; an undescribed card carries no description rather
	// than a generated one, because "OAuth 2.0 / OIDC SSO App (confidential)" restates the
	// page title and tells the user nothing about the app.
	for _, client := range oauthClients {
		if !client.Enabled || !allow("client:"+client.ID) || client.LauncherAudience == store.LauncherAdmins && !admin[client.ID] {
			continue
		}
		launchURL := clientLaunchURL(client, issuer)
		if origin, ok := regions[client.ID]; ok && launchURL != "" {
			launchURL = regionLaunchURL(client, launchURL, origin)
		}
		if launchURL == "" {
			continue
		}
		result = append(result, store.Application{
			Source:      "client",
			Key:         "client:" + client.ID,
			ID:          client.ID,
			Name:        clientDisplayName(hosted, client),
			URL:         launchURL,
			IconName:    launcherIconName(client.IconName, client.ID, client.ClientName),
			Description: client.Description,
			Enabled:     true,
		})
	}

	// Without this the launcher reshuffles on every page load despite sort_order existing.
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].SortOrder != result[j].SortOrder {
			return result[i].SortOrder < result[j].SortOrder
		}
		return result[i].Name < result[j].Name
	})
	return result, nil
}

// ListApplications returns dashboard application links, aggregating custom applications and registered OAuth clients.
func (h *DeviceHandler) ListApplications(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	userID := user.ID
	allowed, err := h.store.LauncherAppAccess(userID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	admin, err := h.store.LauncherAdminClients(userID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	regions, err := orgRegionOrigins(h.store, h.multiTenant, user.Org())
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	result, err := launcherApps(h.store, config.HostedBuild, h.issuerURL, func(key string) bool { return allowed[key] }, admin, regions)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	for i := range result {
		result[i].Portal = h.portalClient != "" && result[i].Source == "client" && result[i].ID == h.portalClient
	}

	prefs, err := h.store.GetLauncherPrefs(userID)
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"applications": result, "preferences": prefs})
}

// PutLauncherPrefs saves how the caller arranges their own launcher. It changes no access,
// so it needs no step-up and leaves no audit entry.
func (h *DeviceHandler) PutLauncherPrefs(w http.ResponseWriter, r *http.Request) {
	var prefs store.LauncherPrefs
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&prefs); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	err := h.store.SetLauncherPrefs(GetUserFromContext(r.Context()).ID, prefs)
	if errors.Is(err, store.ErrInvalidLauncherPrefs) {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *DeviceHandler) DeleteLauncherPrefs(w http.ResponseWriter, r *http.Request) {
	if err := h.store.DeleteLauncherPrefs(GetUserFromContext(r.Context()).ID); err != nil {
		http.Error(w, `{"error":"internal_error"}`, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
