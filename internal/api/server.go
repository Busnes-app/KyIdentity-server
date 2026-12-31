package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/auth"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/opaque"
	"github.com/Busnes-app/kyidentity-server/internal/sms"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
)

type Server struct {
	adminRoutes []adminRoute
	onboarding  *OnboardingHandler
	auth        *AuthHandler // tests reach its afterAnswer work (later, background)
	cfg         *config.Config
	store       *store.Store
	keyManager  *crypto.JWTKeyManager
	syncEngine  *sync.Engine
	mfaEngine   *mfa.Engine
	oauthEngine *oauth.Engine
	audit       *audit.Logger
	middleware  *MiddlewareManager
	httpServer  *http.Server
	// platformServer is the platform provisioning API's listener; nil when unset.
	platformServer *http.Server
	// conns and platformConns bound the open connections; nil without a memory limit.
	conns, platformConns *connPlaces
	staticFS             fs.FS
	mailSource           mail.Source
	forward              *ForwardHandler
	// draining turns /readyz to 503 while a stopping replica leaves rotation; work is the
	// deposits and drills in flight.
	draining     atomic.Bool
	work         *backupWork
	admission    *dbAdmission
	powAdmission *dbAdmission
	purge        purgeQueue
	bodies       *bodyQueue    // every request body but the large ones, a share per address
	largeBodies  *bodyQueue    // sealed KyDrive record entries, a share per person
	largeWork    *dbAdmission  // how many of those are worked on at once, for their memory
	notes        chan struct{} // SuiteHandler.Storage's places for its notes
	mux          *http.ServeMux
	// answerMinimum is the least time a route that takes a name needs for its answer
	// (holdAnswers); answers counts them, lateAnswers those that took longer.
	answerMinimum        time.Duration
	answers, lateAnswers atomic.Uint64
	// pow is the proof-of-work check (requirePoW); nil when KYIDENTITY_POW=off.
	pow *auth.PoW
	// sweptAt is when refreshSpray last left no expired sign-in handle behind (unix ns):
	// refused starts' audit rows older than that are written (sweepLag).
	sweptAt atomic.Int64
	// opaque answers OPAQUE registration and sign-in; keys come from the encryption key.
	opaque *opaque.Server
	// legacy is the self-hosted legacy upgrade (legacy_handlers.go).
	legacy *legacyUpgrades
	// domains is hosted custom-domain binding; its routes answer 404 outside multi-tenant mode.
	domains *CustomDomainHandler
	// sms sends recovery texts; nil when KYIDENTITY_SMS_SENDER is unset. smsSink is the
	// same sender when it is the test sink.
	sms     sms.Sender
	smsSink *sms.Sink
	verify  *sms.Verify
	// recoveryMail is the recovery queue's mail sender; nil when mail is not configured.
	recoveryMail func() (func(to, subject, body string) error, error)
	// email, when set, sends the recovery queue's mail through Twilio Email, fenced per message.
	email mail.DeliverySender
	// direct is the deployment's own SMTP server as the main way; nil unless it is.
	direct *mail.Direct
	// mailChecks looks up what became of the mail Twilio Email accepted; nil without it.
	mailChecks *mailChecks
	// second keeps queued mail for its second try; nil without one.
	second *mail.Second
	// hosted selects Krotri display copy on the guided page; it follows the build tag.
	hosted bool
	// office is customer office networks (office_networks.go).
	office *officeNetworks
	// orgStepUpScope reports whether an admin operation requires an X-Ky-Org binding in
	// multi-tenant mode (nil in single-tenant mode).
	orgStepUpScope func(operation string) routeScope
}

// hostedSMTPRoots replaces the system roots for the hosted SMTP server in tests.
var hostedSMTPRoots *x509.CertPool

func NewServer(
	cfg *config.Config,
	s *store.Store,
	km *crypto.JWTKeyManager,
	syncEngine *sync.Engine,
	mfaEngine *mfa.Engine,
	oauthEngine *oauth.Engine,
	auditLogger *audit.Logger,
	staticFS fs.FS,
) *Server {
	mm := NewMiddlewareManager(s, cfg.TrustedProxyCIDRs, cfg.ForwardedHeader, cfg.SecretKey)
	mm.shared = cfg.Replicated
	mm.exemptEnv = cfg.RateLimitExemptCIDRs
	mm.multiTenant, mm.staffToken = cfg.Tenancy == "multi", mfaEngine.StaffMFAToken
	mm.reloadExemptNetworks(true)
	if cfg.FCMServiceAccount != "" {
		mfaEngine.SetPushBudget(mm.pushBudget)
	}

	admissionLimit := cfg.MaxInflightRequests
	if admissionLimit == 0 {
		admissionLimit = cfg.PostgresPools.MaxOpen
	}
	srv := &Server{
		cfg:         cfg,
		store:       s,
		keyManager:  km,
		syncEngine:  syncEngine,
		mfaEngine:   mfaEngine,
		oauthEngine: oauthEngine,
		audit:       auditLogger,
		middleware:  mm,
		staticFS:    staticFS,
		work:        newBackupWork(),
		admission:   newDBAdmission(admissionLimit),
		hosted:      config.HostedBuild,
	}
	srv.answerMinimum = answerMinimum
	srv.purge = newPurgeQueue(srv.admission)
	// The bodies that arrive, those whose requests hold a slot or wait for one, and what working on
	// them takes fit the container next to the password hashes and the connections
	// (TestTheMemoryOfAllBodies). Change a number here only with that test.
	srv.bodies = newBodyQueue(64, 32, bodyTime)
	srv.largeBodies = newBodyQueue(12, 4, largeBodyTime)
	srv.largeWork = newDBAdmissionWithQueue(2, 14)
	srv.notes = make(chan struct{}, 2)
	srv.sweptAt.Store(time.Now().UnixNano())

	email, err := mail.DeploymentEmail(cfg.Email, cfg.IssuerURL)
	if err != nil {
		panic("invalid Twilio Email configuration")
	}
	srv.mailSource = mail.RuntimeSource(s, cfg.EncryptionKey, cfg.Tenancy == "multi", cfg.HostedSMTP, email)
	if email != nil {
		srv.email = email
		srv.second = email.Second(cfg.EncryptionKey)
		srv.mailChecks = &mailChecks{store: s, email: email, second: srv.second, now: time.Now}
	}
	srv.direct, err = mail.DeploymentSMTP(cfg.HostedSMTP, cfg.HostedDKIM, cfg.IssuerURL, hostedSMTPRoots)
	if err != nil {
		panic("invalid hosted SMTP configuration")
	}
	if srv.direct != nil {
		srv.mailSource = srv.direct.Source(s, cfg.EncryptionKey)
	}
	srv.office = newOfficeNetworks(cfg, s, auditLogger, mm, srv.mailSource)
	srv.recoveryMail = func() (func(to, subject, body string) error, error) {
		settings, err := srv.mailSource()
		if err != nil || settings == nil {
			return nil, err
		}
		return settings.For(mail.Recovery), nil
	}
	if cfg.Verify != nil {
		var err error
		srv.verify, err = cfg.Verify.Client()
		if err != nil {
			panic("invalid Verify configuration")
		}
	}
	if cfg.SMSSender == "sink" {
		srv.smsSink = &sms.Sink{}
		srv.sms = srv.smsSink
	}
	srv.legacy = newLegacyUpgrades(cfg.EncryptionKey, srv.mailSource)
	op, err := opaque.NewServer(cfg.EncryptionKey)
	if err != nil {
		panic(err) // config refuses a short encryption key before this runs
	}
	srv.opaque = op
	if cfg.PoWEnabled {
		// Its own key, derived like the other purpose keys, so every replica holds it.
		srv.pow = auth.NewPoW(crypto.DeriveKey(cfg.EncryptionKey, "kyidentity:pow/1"), cfg.PoWBase, cfg.PoWCeiling, cfg.PoWBusy, s.SpendPoW)
		spray := cfg.PoWSpray
		if spray == 0 {
			spray = config.DefaultPoWSpray
		}
		srv.pow.SetSprayThreshold(spray)
		srv.pow.SetCeilingFor(srv.forgotFriction)
	}
	// A challenge fetch only spends its limiter's atomic statement. Resolve the effective
	// PostgreSQL atomic pool size (matching store.openPostgres), cap active PoW handlers
	// at AtomicOpen-1 so at least one atomic connection stays reserved for non-PoW work
	// (proof spends, MFA updates, leases), and place overflow in a bounded waiting queue
	// that does not acquire a database connection.
	if s.Postgres() {
		if cfg.PostgresPools.AtomicOpen == 1 {
			panic("invalid PostgreSQL pool config: KYIDENTITY_DB_ATOMIC_OPEN_CONNS must be at least 2 to reserve an atomic connection for non-PoW work")
		}
		_, _, atomicPool := cfg.PostgresPools.Pools()
		active, waiting := powAdmissionLimits(atomicPool.Open, cfg.MaxInflightRequests)
		srv.powAdmission = newDBAdmissionWithQueue(active, waiting)
	}
	mux := srv.routes()
	srv.mux = mux

	// Keep admission inside the deadline, after the body has arrived and ahead of everything that uses it.
	handler := withDeadline(srv.holdAnswers(limitRequestBody(mm.SecurityHeaders(srv.bodies.wrap(mm.rateLimitIP, srv.admission.wrapPublic(srv.powAdmission, mux, refusePasswordFields(mm.CSRFValidate(mux))))))), mux, requestDeadline)

	srv.httpServer = &http.Server{
		Addr:    net.JoinHostPort(cfg.ListenHost, cfg.Port),
		Handler: handler,
		// Without these a single idle connection can be held open indefinitely.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.PlatformListen != "" && cfg.Tenancy == "multi" {
		srv.platformServer = &http.Server{Addr: cfg.PlatformListen, Handler: newPlatformHandler(srv),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	}
	if limit := auth.MemoryLimit(); limit > 0 {
		srv.conns = limitConns(srv.httpServer, connLimit(admissionLimit, limit), spareConns)
		srv.conns.check = func(ctx context.Context) bool { _, ready := srv.checkReady(ctx); return ready }
		if srv.platformServer != nil {
			srv.platformConns = limitConns(srv.platformServer, maxPlatformConns, 4)
		}
	}
	return srv
}

// platformBodies is how many bodies may arrive at once on the platform listener.
const platformBodies = 16

// maxRequestBody caps any single request body but two (requestBodyLimit). Every other handler
// here decodes small JSON documents; nothing legitimate approaches this.
const maxRequestBody = 256 << 10 // 256 KiB

// requestBodyLimit is larger for exactly two requests: a sealed KyDrive record entry and the
// list of an erasure.
func requestBodyLimit(r *http.Request) int64 {
	switch {
	case !largeRequest(r):
		return maxRequestBody
	case r.URL.Path == purgeOrderPath:
		return maxPurgeOrderBody
	}
	return seenHeadsMaxBody
}

// largeRequest marks the requests whose body is read only once the sender is known.
func largeRequest(r *http.Request) bool {
	return r.Method == http.MethodPut && r.URL.Path == seenHeadsPath || r.Method == http.MethodPost && r.URL.Path == purgeOrderPath
}

func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, requestBodyLimit(r))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()

	authH := NewAuthHandler(s.store, s.mfaEngine, s.audit, s.middleware, s.cfg.SecureCookies)
	authH.multiTenant = s.cfg.Tenancy == "multi"
	authH.legacy = s.legacy
	authH.office = s.office
	s.auth = authH
	devH := NewDeviceHandler(s.store, s.mfaEngine, s.audit, s.middleware, s.cfg.IssuerURL)
	devH.portalClient = s.cfg.PlatformPortalClientID
	devH.multiTenant = s.cfg.Tenancy == "multi"
	adminH := NewAdminHandler(s.store, s.syncEngine, s.audit, s.middleware, s.cfg.IssuerURL)
	adminH.keyManager = s.keyManager
	adminH.multiTenant = s.cfg.Tenancy == "multi"
	adminH.portalClient = s.cfg.PlatformPortalClientID
	onboardH := NewOnboardingHandler(s.store, s.audit, s.middleware, s.cfg.IssuerURL, s.cfg.EncryptionKey)
	onboardH.mailSource, onboardH.multiTenant = s.mailSource, s.cfg.Tenancy == "multi"
	onboardH.terminationGrantsEnabled = s.cfg.TerminationGrantsEnabled
	onboardH.portalClient = s.cfg.PlatformPortalClientID
	onboardH.activationSink = s.cfg.ActivationSink
	onboardH.pow = s.pow
	s.onboarding = onboardH
	authH.outbox = onboardH.outbox // one bound for the server
	requestH := NewAccessRequestHandler(s.store, s.audit, s.middleware, s.mailSource)
	requestH.hosted = s.hosted
	alertH := NewAlertHandler(s.store, s.audit, s.middleware)
	alertH.multiTenant = s.cfg.Tenancy == "multi"
	attestationH := NewAttestationHandler(s.store, s.audit, s.middleware)
	sessionSettingsH := &SessionSettingsHandler{store: s.store, audit: s.audit, middleware: s.middleware, multiTenant: s.cfg.Tenancy == "multi"}
	networksH := &RateLimitNetworksHandler{store: s.store, audit: s.audit, middleware: s.middleware}
	scimH := NewSCIMHandler(s.store, s.audit, s.middleware, s.cfg.IssuerURL)
	sessH := NewSessionHandler(s.store, s.audit, s.middleware)
	sessH.multiTenant = s.cfg.Tenancy == "multi"
	oauthH := NewOAuthHandler(s.store, s.oauthEngine, s.audit, s.middleware)
	oauthH.multiTenant = s.cfg.Tenancy == "multi"
	oauthH.hosted = s.hosted
	backupH := newBackupHandler(s.cfg, s.store, s.audit, s.middleware, s.work)
	webauthnH := NewWebAuthnHandler(s.store, s.audit, s.mfaEngine, s.middleware, s.cfg.RPID, s.cfg.Origin)

	// The public suite health check is cached by its handler for five seconds.
	mux.Handle("GET /healthz", s.healthHandler())

	// Liveness only proves that this process can serve a request.
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "alive"})
	})

	// Readiness: this instance can actually authenticate someone. A load balancer that keeps
	// sending logins to a server whose database has gone read-only, because the server said
	// "healthy" from a goroutine that only encodes JSON, is the failure this separates out.
	mux.HandleFunc("GET /readyz", s.readiness)

	// Suite installer status (`kyquickstart verify-edge`): what this server made of the
	// request after its own trusted-proxy handling.
	mux.HandleFunc("GET /api/installer/network", s.installerNetwork)

	// OIDC Discovery & JWKS
	mux.HandleFunc("GET /.well-known/openid-configuration", oauthH.OIDCConfiguration)
	mux.HandleFunc("GET /.well-known/jwks.json", oauthH.JWKS)

	// Auth Endpoints
	mux.HandleFunc("GET /api/auth/csrf", authH.GetCSRFToken)
	preAuth := func(next http.Handler) http.Handler { return next }
	if s.cfg.Tenancy == "multi" {
		preAuth = s.middleware.preAuthIPv6Budget
	}
	// Proof of work (requirePoW) sits inside each route's rate limits and before its
	// handler: rate limit, then proof, then Argon2, link lookup or mail.
	mux.Handle("GET /api/auth/pow", s.middleware.RateLimit("pow", 60, 1)(http.HandlerFunc(s.powChallenge)))
	pow := s.requirePoW
	// OPAQUE sign-in: the password never reaches the server (no /api/auth/login).
	prover := s.prover()
	mux.Handle("POST /api/auth/opaque/login/start", s.middleware.loginGate(preAuth(pow("login", "username")(evenAnswer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.LoginStart(w, r, prover) }))))))
	// Its own bucket, sized for an office's 9 am: a finish spends a handle only start mints.
	// The shared bucket is spent with the handle (RateLimitWithWrite, TakeOpaqueLogin).
	mux.Handle("POST /api/auth/opaque/login/finish", s.middleware.RateLimitWithWrite("login_finish", 300, 5)(preAuth(evenAnswer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.LoginFinish(w, r, prover) })))))
	// The self-hosted legacy upgrade (design §4.3): 404 unless the window is open.
	mux.Handle("POST /api/auth/opaque/legacy/finish", s.middleware.RateLimit("login_finish", 300, 5)(preAuth(evenAnswer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.LegacyFinish(w, r, prover) })))))
	mux.Handle("POST /api/auth/opaque/legacy/upgrade", s.middleware.RateLimit("legacy_upgrade", 10, 0.2)(preAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.LegacyUpgrade(w, r, prover) }))))
	mux.Handle("POST /api/auth/opaque/legacy/verify", s.middleware.RateLimit("legacy_verify", 10, 0.2)(preAuth(http.HandlerFunc(authH.LegacyVerify))))
	s.addOpaqueRegisterRoutes(mux, preAuth, s.opaqueAuthorities(onboardH))
	mux.Handle("POST /api/auth/activation/resend", s.middleware.RateLimit("activation_resend", 5, 0.05)(pow("activation_resend", "email")(evenAnswer(http.HandlerFunc(onboardH.ResendActivation)))))
	mux.Handle("POST /api/auth/termination/request", s.middleware.RateLimit("termination_pow", 10, 0.2)(pow("termination", "email")(evenAnswer(onboardH.requestTerminationGrant(onboardH.loadTerminationMailer)))))
	mux.Handle("POST /api/auth/password/forgot", s.middleware.RateLimit("password_forgot", 5, 0.05)(pow("forgot", "identifier")(evenAnswer(http.HandlerFunc(onboardH.Forgot)))))
	mux.Handle("POST /api/auth/mfa/totp/verify", s.middleware.RateLimitSecondFactor("mfa", 10, 0.2)(http.HandlerFunc(authH.VerifyTOTP)))
	mux.Handle("POST /api/auth/mfa/recovery/verify", s.middleware.RateLimit("mfa_recovery", 5, 0.1)(pow("recovery", "")(http.HandlerFunc(authH.VerifyRecoveryCode))))
	mux.Handle("POST /api/auth/mfa/push/poll", s.middleware.RateLimitSecondFactor("push_poll", 120, 2.0)(http.HandlerFunc(authH.PollPushChallenge)))
	mux.Handle("POST /api/auth/mfa/push/finish", s.middleware.RateLimitSecondFactor("mfa", 10, 0.2)(http.HandlerFunc(authH.FinishPushLogin)))
	mux.Handle("POST /api/mfa/push/respond", s.middleware.RateLimitExemptible("push_respond", 15, 0.5)(http.HandlerFunc(authH.RespondPush)))
	mux.Handle("POST /api/auth/mfa/webauthn/begin", s.middleware.RateLimitSecondFactor("mfa", 10, 0.2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webauthnH.BeginLogin(w, r, authH)
	})))
	mux.Handle("POST /api/auth/mfa/webauthn/verify", s.middleware.RateLimitSecondFactor("mfa", 10, 0.2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webauthnH.FinishLogin(w, r, authH)
	})))

	if s.cfg.Tenancy == "multi" {
		s.addGuidedRoutes(mux, webauthnH)
		s.addRecoveryRoutes(mux, preAuth, webauthnH)
		mux.HandleFunc("GET /api/auth/hosted-passkey/enabled", func(w http.ResponseWriter, _ *http.Request) {
			writePlatformJSON(w, http.StatusOK, map[string]bool{"success": true, "inUse": webauthnH.passkeyOnly.inUse(s.middleware)})
		})
		passkeyRoute := func(path string, fn http.HandlerFunc) {
			mux.Handle("POST /api/auth/hosted-passkey/"+path, s.middleware.RateLimit("hosted_passkey", 15, 0.3)(preAuth(fn)))
		}
		mux.Handle("POST /api/auth/setup/agreement", s.middleware.RateLimit("setup_agreement", 15, 0.3)(preAuth(http.HandlerFunc(s.setupAgreement))))
		passkeyRoute("enroll/begin", webauthnH.beginHostedPasskey)
		// Hosted sign-up: the finish activates the account, so it costs a proof; passkey sign-in does not.
		passkeyRoute("enroll/finish", pow("hosted_signup", "")(http.HandlerFunc(webauthnH.activateHostedPasskey)).ServeHTTP)
		passkeyRoute("login/begin", evenAnswer(http.HandlerFunc(webauthnH.beginHostedPasskeyLogin)).ServeHTTP)
		passkeyRoute("login/finish", evenAnswer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			webauthnH.finishHostedPasskeyLogin(w, r, authH)
		})).ServeHTTP)
	}

	// Native device routes authenticate with a short-lived pairing token or enrolled device key.
	mux.Handle("POST /api/notifications/native/register", s.middleware.RateLimit("device_reg", 10, 0.2)(http.HandlerFunc(devH.RegisterNativeDevice)))
	mux.Handle("PUT /api/notifications/native/devices/{id}/push-token", s.middleware.RateLimit("push_token", 10, 0.2)(http.HandlerFunc(devH.RefreshNativeDevicePushToken)))
	mux.Handle("POST /api/notifications/native/devices/{id}/revoke", s.middleware.RateLimit("device_revoke", 10, 0.2)(http.HandlerFunc(devH.RevokeNativeDevice)))

	// Authenticated User Routes
	authM := s.middleware.RequireAuth
	s.registerKeyring(mux)
	s.registerSeenHeads(mux)
	mux.Handle("POST /api/auth/logout", authM(http.HandlerFunc(authH.Logout)))
	mux.Handle("GET /api/auth/me", authM(http.HandlerFunc(authH.Me)))
	// Its own bucket: a step-up is two requests, and must not halve the allowance.
	mux.Handle("POST /api/auth/step-up/start", authM(s.middleware.RateLimit("step_up_start", 10, 0.2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.StepUpStart(w, r, prover) }))))
	mux.Handle("POST /api/auth/step-up", authM(s.middleware.RateLimit("step_up", 10, 0.2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.RequestStepUp(w, r, webauthnH, prover) }))))
	mux.Handle("GET /api/auth/step-up/methods", authM(http.HandlerFunc(authH.StepUpMethods)))
	mux.Handle("POST /api/auth/step-up/finish", authM(s.middleware.RateLimit("step_up_finish", 120, 2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { authH.FinishStepUp(w, r, webauthnH) }))))
	mux.Handle("POST /api/auth/step-up/cancel", authM(http.HandlerFunc(authH.CancelStepUp)))

	mux.Handle("POST /api/user/devices/pairing-token", authM(http.HandlerFunc(devH.GenerateDevicePairingToken)))
	mux.Handle("GET /api/user/devices", authM(http.HandlerFunc(devH.ListUserDevices)))
	mux.Handle("DELETE /api/user/devices/{id}", authM(http.HandlerFunc(devH.DeleteUserDevice)))
	mux.Handle("PUT /api/notifications/native/devices/{id}/mfa", authM(http.HandlerFunc(devH.SetDeviceMFAApprover)))
	mux.Handle("PUT /api/notifications/native/devices/{id}/sign-on", authM(http.HandlerFunc(devH.SetDeviceSignOn)))

	mux.Handle("POST /api/user/mfa/totp/setup", authM(http.HandlerFunc(devH.SetupTOTP)))
	mux.Handle("POST /api/user/mfa/totp/enable", authM(http.HandlerFunc(devH.EnableTOTP)))
	mux.Handle("POST /api/user/recovery-codes", authM(http.HandlerFunc(devH.GenerateRecoveryCodes)))
	mux.Handle("POST /api/user/recovery-codes/confirm", authM(http.HandlerFunc(devH.ConfirmRecoveryCodes)))
	mux.Handle("POST /api/user/password/start", authM(http.HandlerFunc(onboardH.ChangePasswordStart(s.opaque))))
	mux.Handle("POST /api/user/password", authM(s.requireStepUp(onboardH.ChangePassword(s.opaque))))
	mux.Handle("GET /api/user/applications", authM(http.HandlerFunc(devH.ListApplications)))
	mux.Handle("PUT /api/user/launcher-preferences", authM(http.HandlerFunc(devH.PutLauncherPrefs)))
	mux.Handle("DELETE /api/user/launcher-preferences", authM(http.HandlerFunc(devH.DeleteLauncherPrefs)))
	mux.Handle("GET /api/user/access-requests", authM(http.HandlerFunc(requestH.ListOwn)))
	mux.Handle("GET /api/user/access-explanation", authM(s.middleware.RateLimit("access_explanation", 10, 0.2)(http.HandlerFunc(requestH.OwnAccessExplanation))))
	mux.Handle("POST /api/user/access-requests", authM(s.middleware.RateLimit("access_request", 10, 0.2)(http.HandlerFunc(requestH.Create))))
	mux.Handle("DELETE /api/user/access-requests/{id}", authM(http.HandlerFunc(requestH.Cancel)))
	mux.Handle("GET /api/user/sessions", authM(http.HandlerFunc(sessH.ListOwn)))
	mux.Handle("DELETE /api/user/sessions/{id}", authM(http.HandlerFunc(sessH.RevokeOwn)))
	mux.Handle("POST /api/user/sessions/revoke-others", authM(http.HandlerFunc(sessH.RevokeOthers)))
	eraseH := &EraseHandler{store: s.store, audit: s.audit, middleware: s.middleware, multiTenant: s.cfg.Tenancy == "multi"}
	mux.Handle("GET /api/user/org-export/status", authM(http.HandlerFunc(eraseH.OrgExportStatus)))
	mux.Handle("GET /api/user/office-networks", authM(http.HandlerFunc(s.office.HolderList)))
	mux.Handle("POST /api/user/office-networks/{id}/confirm", authM(s.middleware.RateLimit("office_confirm", 10, 0.1)(http.HandlerFunc(s.office.HolderConfirm))))
	mux.Handle("GET /api/user/org-export", authM(s.middleware.RateLimit("org_export", 5, 0.1)(http.HandlerFunc(eraseH.ExportOrg))))
	mux.Handle("GET /api/user/erase", authM(http.HandlerFunc(eraseH.Options)))
	mux.Handle("POST /api/user/erase", authM(s.middleware.RateLimit("erase", 5, 0.05)(http.HandlerFunc(eraseH.Erase))))
	s.domains = newCustomDomainHandler(s)
	mux.Handle("GET /api/user/org-domains", authM(s.domains.only(http.HandlerFunc(s.domains.List))))
	mux.Handle("POST /api/user/org-domains", authM(s.domains.only(s.middleware.RateLimit("org_domain_add", 10, 0.05)(s.requireStepUp(http.HandlerFunc(s.domains.Add))))))
	mux.Handle("POST /api/user/org-domains/{id}/verify", authM(s.domains.only(http.HandlerFunc(s.domains.Verify))))
	mux.Handle("POST /api/user/org-domains/{id}/check-records", authM(s.domains.only(http.HandlerFunc(s.domains.CheckRecords))))
	mux.Handle("DELETE /api/user/org-domains/{id}", authM(s.domains.only(s.requireStepUp(http.HandlerFunc(s.domains.Remove)))))
	mux.Handle("POST /api/user/org-domains/{id}/rotate-key", authM(s.domains.only(s.requireStepUp(http.HandlerFunc(s.domains.RotateKey)))))

	mux.Handle("POST /api/user/passkeys/register/begin", authM(s.middleware.RateLimit("passkey_enrol", 10, 0.2)(http.HandlerFunc(webauthnH.BeginRegistration))))
	mux.Handle("POST /api/user/passkeys/register/finish", authM(s.middleware.RateLimit("passkey_enrol", 10, 0.2)(http.HandlerFunc(webauthnH.FinishRegistration))))
	mux.Handle("GET /api/user/passkeys", authM(http.HandlerFunc(webauthnH.ListPasskeys)))
	mux.Handle("DELETE /api/user/passkeys/{id}", authM(http.HandlerFunc(webauthnH.DeletePasskey)))

	// OAuth & OIDC. OptionalAuth is the same session check RequireAuth uses, so an
	// expired session cannot authorise an SSO redirect.
	mux.HandleFunc("GET /api/auth/authorization/{id}", oauthH.InteractionDetails)
	mux.Handle("POST /api/auth/authorization/cancel", s.middleware.RateLimit("authorization_cancel", 20, 1)(http.HandlerFunc(oauthH.CancelInteraction)))
	mux.Handle("GET /api/user/keyring/handoff/{id}", authM(s.middleware.RateLimit("keyring_handoff_read", 60, 2)(http.HandlerFunc(oauthH.KeyringHandoffDetails))))
	mux.Handle("POST /api/user/keyring/handoff/{id}/complete", authM(s.middleware.RateLimit("keyring_handoff_write", 30, 0.5)(http.HandlerFunc(oauthH.KeyringHandoffComplete))))
	mux.Handle("POST /api/user/keyring/handoff/{id}/provision-app", authM(s.middleware.RateLimit("keyring_handoff_provision", 30, 0.5)(http.HandlerFunc(oauthH.KeyringHandoffProvisionApp))))
	mux.Handle("DELETE /api/user/keyring/handoff/{id}", authM(s.middleware.RateLimit("keyring_handoff_write", 30, 0.5)(http.HandlerFunc(oauthH.KeyringHandoffCancel))))
	mux.Handle("GET /oauth/authorize", s.middleware.OptionalAuth(http.HandlerFunc(oauthH.Authorize)))
	mux.Handle("GET /oauth/logout", s.middleware.OptionalAuth(s.middleware.RateLimit("oauth_logout", 30, 1.0)(http.HandlerFunc(oauthH.EndSession))))
	mux.Handle("POST /oauth/logout", s.middleware.OptionalAuth(s.middleware.RateLimit("oauth_logout", 30, 1.0)(http.HandlerFunc(oauthH.EndSession))))
	mux.Handle("POST /oauth/token", oauthH.clientRateLimit("oauth_token", 30, 1.0)(http.HandlerFunc(oauthH.Token)))
	mux.HandleFunc("POST /oauth/device_authorization", oauthH.DeviceAuthorization)
	mux.Handle("POST /api/device/lookup", authM(http.HandlerFunc(oauthH.DeviceLookup)))
	mux.Handle("POST /api/device/decision", authM(http.HandlerFunc(oauthH.DeviceDecision)))
	mux.Handle("GET /oauth/userinfo", oauthH.bearerRateLimit("oauth_userinfo", 120, 2.0)(http.HandlerFunc(oauthH.Userinfo)))
	mux.Handle("POST /oauth/revoke", oauthH.clientRateLimit("oauth_revoke", 30, 1.0)(http.HandlerFunc(oauthH.Revoke)))

	// Suite directory: server-to-server, HTTP Basic client credentials (docs/SUITE-DIRECTORY.md).
	suiteH := &SuiteHandler{store: s.store, oauthEngine: s.oauthEngine, audit: s.audit, middleware: s.middleware, encryptionKey: s.cfg.EncryptionKey, issuerURL: s.cfg.IssuerURL, multiTenant: s.cfg.Tenancy == "multi", purgeKeys: s.cfg.PurgeKeys, purge: s.purge, notes: s.notes, background: &s.onboarding.background}
	mux.Handle("GET /api/suite/apps", suiteH.Authenticate(suiteH.Apps))
	mux.Handle("GET /api/suite/peer", suiteH.Authenticate(suiteH.Peer))
	mux.Handle("GET /api/suite/people", suiteH.Authenticate(suiteH.People))
	mux.Handle("GET /api/suite/groups", suiteH.Authenticate(suiteH.Groups))
	mux.Handle("GET /api/suite/orgs", suiteH.Authenticate(suiteH.Orgs))
	mux.Handle("GET /api/suite/standing", suiteH.Authenticate(suiteH.Standing))
	mux.Handle("GET /api/suite/v1/org-domains", suiteH.Authenticate(suiteH.SuiteDomains))
	mux.Handle("GET /api/suite/v1/domain-cells", suiteH.Authenticate(suiteH.DomainCells))
	mux.Handle("PUT /api/suite/v1/org-domains/{id}/mail-status", suiteH.Authenticate(suiteH.SuiteDomainReport))
	mux.Handle("POST /api/suite/v1/org-domains/{id}/miss", suiteH.Authenticate(suiteH.SuiteDomainReport))
	mux.Handle("PUT /api/suite/v1/org-domains/{id}/dkim-label", suiteH.Authenticate(suiteH.SuiteDomainReport))
	mux.Handle("POST /api/suite/v1/org-domains/{id}/rotation", suiteH.Authenticate(suiteH.SuiteDomainReport))
	mux.Handle("GET /api/suite/v1/org-domains/rotations", suiteH.Authenticate(suiteH.DomainRotations))
	mux.Handle("GET /api/suite/erased", suiteH.Authenticate(suiteH.Erased))
	mux.Handle("POST "+purgeOrderPath, http.HandlerFunc(suiteH.PurgeOrder))
	mux.Handle("POST /api/suite/storage", suiteH.Authenticate(suiteH.Storage))
	mux.Handle("GET /api/suite/storage", suiteH.Authenticate(suiteH.StorageRead))

	// Active Directory agent (docs/ACTIVE-DIRECTORY.md): Bearer agent token, one connector's queue.
	adAgentH := &ADAgentHandler{store: s.store}
	mux.Handle("GET /api/ad-agent/v1/passwords", s.middleware.RateLimit("ad_agent", 60, 2)(adAgentH.authenticate(adAgentH.Passwords)))
	mux.Handle("POST /api/ad-agent/v1/passwords/{userId}/{seq}", s.middleware.RateLimit("ad_agent", 60, 2)(adAgentH.authenticate(adAgentH.Result)))

	// Organisation branding: public, because the sign-in page shows it (issue #145).
	// Forward-auth (docs/FORWARD-AUTH.md): edge routes authenticate the per-app secret.
	forwardH := NewForwardHandler(s.store, s.audit, s.middleware, s.cfg.IssuerURL)
	forwardH.shared = s.cfg.Replicated
	s.forward = forwardH
	mux.HandleFunc("GET /api/forward/check", forwardH.Check)
	mux.Handle("GET /forward/begin", s.middleware.RateLimit("forward_begin", 30, 1)(http.HandlerFunc(forwardH.Begin)))
	mux.Handle("GET /forward/start", s.middleware.OptionalAuth(s.middleware.RateLimit("forward_start", 30, 1)(http.HandlerFunc(forwardH.Start))))
	mux.Handle("GET /forward/callback", s.middleware.RateLimit("forward_callback", 30, 1)(http.HandlerFunc(forwardH.Callback)))
	mux.Handle("GET /forward/logout", s.middleware.RateLimit("forward_logout", 30, 1)(http.HandlerFunc(forwardH.Logout)))

	brandingH := &BrandingHandler{store: s.store, audit: s.audit, middleware: s.middleware}
	mux.Handle("GET /api/branding", s.middleware.RateLimit("branding", 120, 2)(http.HandlerFunc(brandingH.Get)))
	mux.Handle("GET /api/branding/logo", s.middleware.RateLimit("branding", 120, 2)(http.HandlerFunc(brandingH.Logo)))
	// Suite settings: the default theme is public like branding; the domains are suite-only.
	suiteSettingsH := &SuiteSettingsHandler{store: s.store, audit: s.audit, middleware: s.middleware}
	mux.Handle("GET /api/appearance", s.middleware.RateLimit("branding", 120, 2)(http.HandlerFunc(suiteSettingsH.Appearance)))
	mux.Handle("GET /api/suite/email-domains", suiteH.Authenticate(suiteH.EmailDomains))

	// Admin routes: every one names its permission and whether it spends a step-up grant.
	//
	// Destructive and secret-bearing routes additionally spend a step-up grant. "Is this
	// session an admin" is the wrong question for creating an administrator, resetting
	// someone else's MFA, rotating a client secret, or exporting recovery material: a
	// stolen cookie answers it. The grant costs the password plus an enrolled factor,
	// binds to this session and operation, and authorizes exactly one change.
	s.adminRoutes = []adminRoute{
		{"GET", "/api/admin/org/export", permAdmin, orgRoute, true, s.middleware.RateLimit("org_export", 5, 0.1)(http.HandlerFunc(adminH.ExportOrg))},
		{"POST", "/api/admin/org/restore-hold", permAdmin, orgRoute, true, http.HandlerFunc(adminH.SettleRestore)},
		{"POST", "/api/admin/org/block", permAdmin, orgRoute, true, http.HandlerFunc(adminH.BlockOrg)},
		{"POST", "/api/admin/org/block/lift", permAdmin, orgRoute, true, http.HandlerFunc(adminH.LiftOrgBlock)},
		{"GET", "/api/admin/audit-by-actor", permAdmin, crossOrgRoute, false, http.HandlerFunc(adminH.AuditByActor)},
		{"GET", "/api/admin/org/limits", permAdmin, orgRoute, false, http.HandlerFunc(adminH.OrgLimits)},
		{"PUT", "/api/admin/org/limits", permAdmin, orgRoute, true, http.HandlerFunc(adminH.OrgLimits)},
		{"GET", "/api/admin/org/enrollment-policies", permAdmin, orgRoute, false, http.HandlerFunc(adminH.ListEnrollmentPolicies)},
		{"POST", "/api/admin/org/enrollment-policies/preview", permAdmin, orgRoute, false, http.HandlerFunc(adminH.PreviewEnrollmentPolicy)},
		{"PUT", "/api/admin/org/enrollment-policies", permAdmin, orgRoute, true, http.HandlerFunc(adminH.SetEnrollmentPolicy)},

		{"GET", "/api/admin/orgs", permDirectory, crossOrgRoute, false, http.HandlerFunc(adminH.FindOrgs)},
		{"GET", "/api/admin/restore-holds", permAdmin, platformRoute, false, http.HandlerFunc(adminH.RestoreHolds)},
		{"GET", "/api/admin/office-networks/report", permAdmin, crossOrgRoute, false, http.HandlerFunc(s.office.Report)},
		{"GET", "/api/admin/enrollment-policies", permRead, platformRoute, false, http.HandlerFunc(adminH.ListEnrollmentPolicies)},
		{"POST", "/api/admin/enrollment-policies/preview", permAdmin, platformRoute, false, http.HandlerFunc(adminH.PreviewEnrollmentPolicy)},
		{"PUT", "/api/admin/enrollment-policies", permAdmin, platformRoute, true, http.HandlerFunc(adminH.SetEnrollmentPolicy)},
		{"GET", "/api/admin/groups", permDirectory, orgRoute, false, http.HandlerFunc(adminH.ListGroups)},
		{"POST", "/api/admin/groups", permAdmin, orgRoute, true, http.HandlerFunc(adminH.CreateGroup)},
		{"PUT", "/api/admin/groups/{id}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.UpdateGroup)},
		{"DELETE", "/api/admin/groups/{id}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.DeleteGroup)},
		{"GET", "/api/admin/groups/{id}/members", permDirectory, orgRoute, false, http.HandlerFunc(adminH.ListGroupUsers)},
		{"GET", "/api/admin/groups/{id}/suite", permDirectory, orgRoute, false, http.HandlerFunc(adminH.GetSuiteGroup)},
		{"PUT", "/api/admin/groups/{id}/suite", permAdmin, orgRoute, true, http.HandlerFunc(adminH.SetSuiteGroup)},
		{"PUT", "/api/admin/groups/{id}/members/{userId}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.SetGroupMembership)},
		{"DELETE", "/api/admin/groups/{id}/members/{userId}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.SetGroupMembership)},
		{"GET", "/api/admin/users", permDirectory, orgRoute, false, http.HandlerFunc(adminH.ListUsers)},
		{"POST", "/api/admin/users", permAdmin, orgRoute, true, http.HandlerFunc(adminH.CreateUser)},
		{"PUT", "/api/admin/users/{id}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.UpdateUser)},
		{"PUT", "/api/admin/users/{id}/mailbox-address", permAdmin, orgRoute, true, http.HandlerFunc(adminH.PutMailboxAddress)},
		// Office networks, the interim staff path (docs/OFFICE-NETWORKS.md): staff with a
		// customer org selected; multi-tenant only.
		{"GET", "/api/admin/office-networks", permAdmin, orgRoute, false, http.HandlerFunc(s.office.List)},
		{"POST", "/api/admin/office-networks", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Request)},
		{"POST", "/api/admin/office-networks/{id}/approve", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Approve)},
		{"POST", "/api/admin/office-networks/{id}/suspend", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Suspend)},
		{"POST", "/api/admin/office-networks/{id}/unsuspend", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Unsuspend)},
		{"DELETE", "/api/admin/office-networks/{id}", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Remove)},
		{"PUT", "/api/admin/office-networks/limits", permAdmin, orgRoute, true, http.HandlerFunc(s.office.Limits)},
		{"POST", "/api/admin/users/{id}/reset-mfa", permRecovery, orgRoute, true, http.HandlerFunc(adminH.ResetUserMFA)},
		{"POST", "/api/admin/users/{id}/revoke-sessions", permRecovery, orgRoute, false, http.HandlerFunc(adminH.RevokeUserSessions)},
		{"GET", "/api/admin/users/{id}/sessions", permUserRead, orgRoute, false, http.HandlerFunc(sessH.AdminList)},
		{"DELETE", "/api/admin/users/{id}/sessions/{sid}", permRecovery, orgRoute, false, http.HandlerFunc(sessH.AdminRevokeSession)},
		{"POST", "/api/admin/users/{id}/apps/{clientId}/revoke", permRecovery, orgRoute, false, http.HandlerFunc(sessH.AdminRevokeApp)},
		{"POST", "/api/admin/users/{id}/logouts/{deliveryId}/retry", permRecovery, orgRoute, false, http.HandlerFunc(sessH.AdminRetryLogout)},
		{"GET", "/api/admin/users/{id}/offboarding", permUserRead, orgRoute, false, http.HandlerFunc(adminH.UserOffboarding)},
		{"POST", "/api/admin/users/{id}/activation-link", permRecovery, orgRoute, true, onboardH.AdminIssueLink("activation")},
		{"POST", "/api/admin/users/{id}/reset-link", permRecovery, orgRoute, true, onboardH.AdminIssueLink("reset")},
		{"GET", "/api/admin/app-registry/{id}/roles", permAppRead, orgRoute, false, http.HandlerFunc(adminH.ListAppRoles)},
		{"POST", "/api/admin/app-registry/{id}/roles", permAppGrants, platformRoute, true, http.HandlerFunc(adminH.CreateAppRole)},
		{"DELETE", "/api/admin/app-registry/{id}/roles/{roleId}", permAppGrants, selfHostedRoute, true, http.HandlerFunc(adminH.DeleteAppRole)},
		{"PUT", "/api/admin/app-registry/{id}/roles/{roleId}/assignments/{kind}/{principal}", permAppGrants, orgRoute, true, http.HandlerFunc(adminH.SetAppRoleAssignment)},
		{"DELETE", "/api/admin/app-registry/{id}/roles/{roleId}/assignments/{kind}/{principal}", permAppGrants, orgRoute, true, http.HandlerFunc(adminH.SetAppRoleAssignment)},
		{"PUT", "/api/admin/app-registry/{id}/claims", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.SetAppClaimSettings)},
		{"PUT", "/api/admin/app-registry/{id}/staff-org", permAdmin, staffOrgRoute, true, http.HandlerFunc(adminH.SetStaffOrgApp)},
		{"GET", "/api/admin/scim-connectors", permRead, orgRoute, false, http.HandlerFunc(scimH.AdminList)},
		{"PUT", "/api/admin/scim-connectors/{id}/hr", permAdmin, selfHostedRoute, true, http.HandlerFunc(s.configureHR)},
		{"GET", "/api/admin/scim-connectors/{id}/hr", permRead, orgRoute, false, http.HandlerFunc(s.hrStatus)},
		{"POST", "/api/admin/scim-connectors", permAdmin, selfHostedRoute, true, http.HandlerFunc(scimH.AdminCreate)},
		{"PUT", "/api/admin/scim-connectors/{id}", permAdmin, selfHostedRoute, true, http.HandlerFunc(scimH.AdminUpdate)},
		{"POST", "/api/admin/scim-connectors/{id}/tokens", permAdmin, selfHostedRoute, true, http.HandlerFunc(scimH.AdminIssueToken)},
		{"DELETE", "/api/admin/scim-connectors/{id}/tokens/{tokenId}", permAdmin, orgRoute, false, http.HandlerFunc(scimH.AdminRevokeToken)},
		{"DELETE", "/api/admin/scim-connectors/{id}", permAdmin, orgRoute, true, http.HandlerFunc(scimH.AdminDelete)},
		{"GET", "/api/admin/mail", permRead, platformRoute, false, http.HandlerFunc(onboardH.GetMail)},
		{"PUT", "/api/admin/mail", permAdmin, selfHostedRoute, true, http.HandlerFunc(onboardH.PutMail)},
		{"POST", "/api/admin/mail/test", permAdmin, selfHostedRoute, false, http.HandlerFunc(onboardH.TestMail)},
		{"DELETE", "/api/admin/users/{id}", permAdmin, orgRoute, true, http.HandlerFunc(adminH.DeleteUser)},
		{"GET", "/api/admin/deleted-users", permAdmin, orgRoute, false, http.HandlerFunc(adminH.DeletedUsers)},
		{"POST", "/api/admin/users/{id}/restore", permAdmin, orgRoute, true, http.HandlerFunc(adminH.RestoreUser)},
		{"POST", "/api/admin/users/{id}/erase", permAdmin, orgRoute, true, http.HandlerFunc(adminH.EraseUser)},
		{"GET", "/api/admin/systems/{id}/deliveries", permRead, platformRoute, false, http.HandlerFunc(adminH.ListSyncDeliveries)},
		{"GET", "/api/admin/systems/{id}/deliveries/failing", permRead, platformRoute, false, http.HandlerFunc(adminH.ListFailingSyncDeliveries)},
		{"GET", "/api/admin/directory-tasks", permRead, platformRoute, false, http.HandlerFunc(adminH.ListRefusedRemovals)},
		{"POST", "/api/admin/systems/{id}/deliveries/{token}/read-back", permAdmin, platformRoute, false, http.HandlerFunc(adminH.ReadBackSyncDelivery)},
		{"POST", "/api/admin/systems/{id}/deliveries/{token}/resume", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ResumeSyncDelivery)},
		{"POST", "/api/admin/systems/{id}/deliveries/resume", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ResumeSyncDeliveries)},
		{"GET", "/api/admin/systems/{id}/provisioning", permRead, platformRoute, false, http.HandlerFunc(adminH.ListProvisioningState)},
		{"POST", "/api/admin/systems/{id}/provisioning/{userId}/retry", permAdmin, platformRoute, true, http.HandlerFunc(adminH.RetryProvisioning)},
		{"GET", "/api/admin/systems/{id}/reconcile", permRead, platformRoute, false, http.HandlerFunc(adminH.ListReconcileJobs)},
		{"POST", "/api/admin/systems/{id}/reconcile/preview", permAdmin, platformRoute, false, adminH.startReconcile("preview")},
		{"POST", "/api/admin/systems/{id}/reconcile/repair", permAdmin, platformRoute, true, adminH.startReconcile("repair")},
		{"GET", "/api/admin/systems", permRead, platformRoute, false, http.HandlerFunc(adminH.ListPairedSystems)},
		{"PUT", "/api/admin/systems/{id}/connection", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.ConfigureSystem)},
		{"POST", "/api/admin/systems/{id}/test", permAdmin, platformRoute, false, http.HandlerFunc(adminH.TestSystem)},
		{"POST", "/api/admin/systems", permAdmin, platformRoute, true, http.HandlerFunc(adminH.CreatePairedSystem)},
		{"POST", "/api/admin/systems/{id}/resync", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ResyncSystem)},
		{"POST", "/api/admin/systems/{id}/recovery-evidence", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ExportRecoveryEvidence)},
		{"POST", "/api/admin/systems/{id}/recovery-release", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ExportRecoveryRelease)},
		{"POST", "/api/admin/systems/{id}/provisioning/resume", permAdmin, platformRoute, true, http.HandlerFunc(adminH.ResumeProvisioning)},
		{"DELETE", "/api/admin/systems/{id}", permAdmin, platformRoute, true, http.HandlerFunc(adminH.DeletePairedSystem)},
		{"GET", "/api/admin/systems/{id}/active-directory", permRead, platformRoute, false, http.HandlerFunc(adminH.GetActiveDirectory)},
		{"PUT", "/api/admin/systems/{id}/active-directory", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.PutActiveDirectory)},
		{"POST", "/api/admin/systems/{id}/active-directory/agent-token", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.IssueADAgentToken)},
		{"GET", "/api/admin/clients", permRead, platformRoute, false, http.HandlerFunc(adminH.ListOAuthClients)},
		{"POST", "/api/admin/clients", permAdmin, platformRoute, true, http.HandlerFunc(adminH.CreateOAuthClient)},
		{"GET", "/api/admin/workstation-apps", permRead, platformRoute, false, http.HandlerFunc(adminH.ListWorkstationApps)},
		{"POST", "/api/admin/workstation-apps", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.CreateWorkstationApp)},
		{"PUT", "/api/admin/workstation-apps/{id}", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.UpdateWorkstationApp)},
		{"PUT", "/api/admin/clients/{id}", permAdmin, platformRoute, true, http.HandlerFunc(adminH.UpdateOAuthClient)},
		{"DELETE", "/api/admin/clients/{id}", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.DeleteOAuthClient)},
		{"PUT", "/api/admin/clients/{id}/launcher", permAdmin, platformRoute, false, http.HandlerFunc(adminH.UpdateClientLauncher)},
		{"GET", "/api/admin/clients/{id}/regions", permRead, platformRoute, false, http.HandlerFunc(adminH.GetClientRegions)},
		{"PUT", "/api/admin/clients/{id}/regions", permAdmin, platformRoute, true, http.HandlerFunc(adminH.PutClientRegions)},
		{"GET", "/api/admin/app-registry/{id}/access-users", permAppRead, orgRoute, false, http.HandlerFunc(adminH.ListAppAccessUsers)},
		{"GET", "/api/admin/app-registry/{id}/access-groups", permAppRead, orgRoute, false, http.HandlerFunc(adminH.ListAppAccessGroups)},
		{"PUT", "/api/admin/app-registry/{id}/access-policy", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.SetAppPolicy)},
		{"PUT", "/api/admin/app-registry/{id}/assignments/{kind}/{principal}", permAppGrants, orgRoute, true, http.HandlerFunc(adminH.SetAppAssignment)},
		{"DELETE", "/api/admin/app-registry/{id}/assignments/{kind}/{principal}", permAppGrants, orgRoute, true, http.HandlerFunc(adminH.SetAppAssignment)},
		{"PUT", "/api/admin/app-registry/{id}/authentication-policy", permAdmin, platformRoute, true, http.HandlerFunc(adminH.SetAppAuthenticationPolicy)},
		{"GET", "/api/admin/app-registry", permDirectory, orgRoute, false, http.HandlerFunc(adminH.ListAppRecords)},
		{"POST", "/api/admin/app-registry/{id}/link", permAdmin, platformRoute, true, http.HandlerFunc(adminH.LinkAppRecords)},
		{"POST", "/api/admin/app-registry/{id}/unlink", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.UnlinkAppRecord)},
		{"GET", "/api/admin/proxy-apps", permRead, platformRoute, false, http.HandlerFunc(adminH.ListProxyApps)},
		{"POST", "/api/admin/proxy-apps", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.CreateProxyApp)},
		{"PUT", "/api/admin/proxy-apps/{id}", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.UpdateProxyApp)},
		{"POST", "/api/admin/proxy-apps/{id}/secret", permAdmin, platformRoute, true, http.HandlerFunc(adminH.RotateProxySecret)},
		{"GET", "/api/admin/applications", permRead, platformRoute, false, http.HandlerFunc(adminH.ListApplications)},
		{"POST", "/api/admin/applications", permAdmin, selfHostedRoute, false, http.HandlerFunc(adminH.CreateApplication)},
		{"PUT", "/api/admin/applications/{id}", permAdmin, selfHostedRoute, false, http.HandlerFunc(adminH.UpdateApplication)},
		{"DELETE", "/api/admin/applications/{id}", permAdmin, selfHostedRoute, false, http.HandlerFunc(adminH.DeleteApplication)},
		{"POST", "/api/admin/icons", permAdmin, selfHostedRoute, false, s.middleware.RateLimit("icon_upload", 20, 0.1)(http.HandlerFunc(adminH.UploadIcon))},
		{"GET", "/api/admin/audit-events", permRead, orgRoute, false, s.middleware.RateLimit("audit_list", 60, 1)(http.HandlerFunc(adminH.ListAuditEvents))},
		{"GET", "/api/admin/audit-events/export", permRead, orgRoute, true, s.middleware.RateLimit("audit_export", 5, 0.1)(http.HandlerFunc(adminH.ExportAuditEvents))},
		{"GET", "/api/admin/alerts", permRead, orgRoute, false, http.HandlerFunc(alertH.List)},
		{"POST", "/api/admin/alerts/{id}/acknowledge", permAdmin, orgRoute, false, http.HandlerFunc(alertH.Acknowledge)},
		{"GET", "/api/admin/alerts/settings", permRead, platformRoute, false, http.HandlerFunc(alertH.GetSettings)},
		{"PUT", "/api/admin/alerts/settings", permAdmin, platformRoute, true, http.HandlerFunc(alertH.PutSettings)},
		{"GET", "/api/admin/attestation/settings", permRead, platformRoute, false, http.HandlerFunc(attestationH.GetSettings)},
		{"PUT", "/api/admin/attestation/settings", permAdmin, platformRoute, true, http.HandlerFunc(attestationH.PutSettings)},
		{"PUT", "/api/admin/branding/name", permAdmin, selfHostedRoute, false, http.HandlerFunc(brandingH.PutName)},
		{"PUT", "/api/admin/branding/logo", permAdmin, selfHostedRoute, false, s.middleware.RateLimit("icon_upload", 20, 0.1)(http.HandlerFunc(brandingH.PutLogo))},
		{"DELETE", "/api/admin/branding/logo", permAdmin, selfHostedRoute, false, http.HandlerFunc(brandingH.DeleteLogo)},
		{"GET", "/api/admin/suite-settings", permRead, platformRoute, false, http.HandlerFunc(suiteSettingsH.Get)},
		{"PUT", "/api/admin/suite-settings/email-domains", permAdmin, platformRoute, true, http.HandlerFunc(suiteSettingsH.PutEmailDomains)},
		{"PUT", "/api/admin/suite-settings/default-theme", permAdmin, selfHostedRoute, false, http.HandlerFunc(suiteSettingsH.PutDefaultTheme)},
		{"GET", "/api/admin/session-settings", permRead, platformRoute, false, http.HandlerFunc(sessionSettingsH.Get)},
		{"PUT", "/api/admin/session-settings", permAdmin, platformRoute, true, http.HandlerFunc(sessionSettingsH.Put)},
		{"GET", "/api/admin/rate-limit-networks", permAdmin, platformRoute, false, http.HandlerFunc(networksH.Get)},
		{"PUT", "/api/admin/rate-limit-networks", permAdmin, platformRoute, true, http.HandlerFunc(networksH.Put)},
		{"POST", "/api/admin/backup/drill", permAdmin, selfHostedRoute, false, http.HandlerFunc(backupH.RunDrill)},
		{"GET", "/api/admin/backup/export-capsule", permAdmin, selfHostedRoute, true, http.HandlerFunc(backupH.ExportCapsule)},
		{"POST", "/api/admin/backup/pair-remote", permAdmin, selfHostedRoute, true, http.HandlerFunc(backupH.PairRemote)},
		{"POST", "/api/admin/backup/deposit", permAdmin, selfHostedRoute, false, http.HandlerFunc(backupH.Deposit)},
		{"DELETE", "/api/admin/backup/pairing", permAdmin, selfHostedRoute, true, http.HandlerFunc(backupH.Unpair)},
		{"POST", "/api/admin/backup/pin-key", permAdmin, selfHostedRoute, true, http.HandlerFunc(backupH.PinKey)},
		{"PUT", "/api/admin/backup/schedule", permAdmin, selfHostedRoute, true, http.HandlerFunc(backupH.SetSchedule)},
		{"GET", "/api/admin/backup/status", permRead, selfHostedRoute, false, http.HandlerFunc(backupH.Status)},
		{"GET", "/api/admin/users/{id}/delegations", permAdmin, platformRoute, false, http.HandlerFunc(adminH.GetDelegations)},
		{"PUT", "/api/admin/users/{id}/delegations", permAdmin, platformRoute, true, http.HandlerFunc(adminH.SetDelegations)},
		{"PUT", "/api/admin/app-registry/{id}/requestable", permAdmin, selfHostedRoute, true, http.HandlerFunc(adminH.SetAppRequestable)},
		{"GET", "/api/admin/app-registry/{id}/access-users/{userId}/explain", permAppRead, orgRoute, false, http.HandlerFunc(adminH.ExplainAppAccess)},
		{"GET", "/api/admin/access-requests", permRequests, orgRoute, false, http.HandlerFunc(requestH.Inbox)},
		{"POST", "/api/admin/access-requests/{id}/approve", permRequests, selfHostedRoute, true, requestH.Decide(true)},
		{"POST", "/api/admin/access-requests/{id}/deny", permRequests, selfHostedRoute, true, requestH.Decide(false)},
	}
	if s.cfg.Tenancy == "multi" {
		mux.Handle("POST "+nameCheckPath, suiteH.Authenticate(suiteH.CheckNames))
		s.adminRoutes = append(s.adminRoutes,
			adminRoute{"POST", "/api/admin/systems/{id}/address-match", permAdmin, platformRoute, false, http.HandlerFunc(adminH.MatchSystemAddress)},
			adminRoute{"GET", "/api/admin/reserved-names/report", permAdmin, orgRoute, false, http.HandlerFunc(adminH.nameReport)},
			adminRoute{"POST", "/api/admin/reserved-names/exceptions", permAdmin, platformRoute, true, http.HandlerFunc(adminH.nameException)},
			adminRoute{"DELETE", "/api/admin/reserved-names/exceptions/{id}", permAdmin, platformRoute, true, http.HandlerFunc(adminH.nameException)},
			adminRoute{"POST", "/api/admin/reserved-names/rules", permAdmin, platformRoute, true, http.HandlerFunc(adminH.nameRule)},
			adminRoute{"DELETE", "/api/admin/reserved-names/rules/{id}", permAdmin, platformRoute, true, http.HandlerFunc(adminH.nameRule)},
			adminRoute{"GET", "/api/admin/custom-domains", permAdmin, platformRoute, false, http.HandlerFunc(s.domains.StaffList)},
			adminRoute{"PUT", "/api/admin/custom-domains/settings", permAdmin, platformRoute, true, http.HandlerFunc(s.domains.StaffSwitch)},
			adminRoute{"POST", "/api/admin/custom-domains/overrides", permAdmin, platformRoute, true, http.HandlerFunc(s.domains.StaffOverride)},
			adminRoute{"DELETE", "/api/admin/custom-domains/overrides/{id}", permAdmin, platformRoute, true, http.HandlerFunc(s.domains.StaffOverride)},
			adminRoute{"POST", "/api/admin/custom-domains/{id}/end", permAdmin, platformRoute, true, http.HandlerFunc(s.domains.StaffEnd)},
		)
	}
	scopeMux := http.NewServeMux()
	for _, rt := range s.adminRoutes {
		if rt.scope != orgRoute && rt.scope != staffOrgRoute && rt.scope != platformRoute && rt.scope != crossOrgRoute && rt.scope != selfHostedRoute {
			panic("admin route " + rt.method + " " + rt.path + " has invalid scope")
		}
		mux.Handle(rt.method+" "+rt.path, s.require(rt.perm, rt.scope, rt.stepUp, rt.h))
		scopeMux.Handle(rt.method+" "+rt.path, routeScopeHandler(rt.scope))
	}
	if s.cfg.Tenancy == "multi" {
		s.orgStepUpScope = func(operation string) routeScope {
			method, p, ok := strings.Cut(operation, " ")
			if !ok {
				return 0
			}
			h, pattern := scopeMux.Handler(&http.Request{Method: method, URL: &url.URL{Path: p}})
			if pattern == "" {
				return 0
			}
			sc, ok := h.(routeScopeHandler)
			if !ok || (routeScope(sc) != orgRoute && routeScope(sc) != staffOrgRoute) {
				return 0
			}
			return routeScope(sc)
		}
		authH.orgStepUpScope = s.orgStepUpScope
	}
	mux.Handle("GET /api/icons/{id}", authM(http.HandlerFunc(adminH.ServeIcon)))

	// Inbound SCIM: Bearer connector tokens only, never cookies. Discovery is readable
	// with any live token; Users need write scope to change anything.
	mux.Handle("GET /scim/v2/ServiceProviderConfig", scimH.Authenticate(false, scimH.ServiceProviderConfig))
	mux.Handle("POST /hr/v1/workers", scimH.Authenticate(true, s.importHR))
	mux.Handle("GET /hr/v1/workers", scimH.Authenticate(false, s.readHR))
	mux.Handle("GET /scim/v2/ResourceTypes", scimH.Authenticate(false, scimH.ResourceTypes))
	mux.Handle("GET /scim/v2/ResourceTypes/{id}", scimH.Authenticate(false, scimH.ResourceTypes))
	mux.Handle("GET /scim/v2/Schemas", scimH.Authenticate(false, scimH.Schemas))
	mux.Handle("GET /scim/v2/Schemas/{id}", scimH.Authenticate(false, scimH.Schemas))
	mux.Handle("GET /scim/v2/Users", scimH.Authenticate(false, scimH.List))
	mux.Handle("GET /scim/v2/Users/{id}", scimH.Authenticate(false, scimH.Get))
	mux.Handle("POST /scim/v2/Users", scimH.Authenticate(true, scimH.Create))
	mux.Handle("PUT /scim/v2/Users/{id}", scimH.Authenticate(true, scimH.Replace))
	mux.Handle("PATCH /scim/v2/Users/{id}", scimH.Authenticate(true, scimH.Patch))
	mux.Handle("DELETE /scim/v2/Users/{id}", scimH.Authenticate(true, scimH.Delete))
	mux.Handle("GET /scim/v2/Groups", scimH.Authenticate(false, scimH.ListGroups))
	mux.Handle("GET /scim/v2/Groups/{id}", scimH.Authenticate(false, scimH.GetGroup))
	mux.Handle("POST /scim/v2/Groups", scimH.Authenticate(true, scimH.CreateGroup))
	mux.Handle("PUT /scim/v2/Groups/{id}", scimH.Authenticate(true, scimH.ReplaceGroup))
	mux.Handle("PATCH /scim/v2/Groups/{id}", scimH.Authenticate(true, scimH.PatchGroup))
	mux.Handle("DELETE /scim/v2/Groups/{id}", scimH.Authenticate(true, scimH.DeleteGroup))

	// Static CSS & Fonts from filesystem if present
	cssDir := http.Dir("./css")
	mux.Handle("GET /css/", http.StripPrefix("/css/", http.FileServer(cssDir)))

	fontsDir := http.Dir("./fonts")
	mux.Handle("GET /fonts/", http.StripPrefix("/fonts/", http.FileServer(fontsDir)))

	// Explicit Favicon routes
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		if s.staticFS != nil {
			if data, err := fs.ReadFile(s.staticFS, "favicon.svg"); err == nil {
				_, _ = w.Write(data)
				return
			}
		}
		if data, err := os.ReadFile("web/dist/favicon.svg"); err == nil {
			_, _ = w.Write(data)
			return
		}
		_, _ = w.Write([]byte(defaultFaviconSVG))
	})

	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		if s.staticFS != nil {
			if data, err := fs.ReadFile(s.staticFS, "favicon.ico"); err == nil {
				w.Header().Set("Content-Type", "image/x-icon")
				_, _ = w.Write(data)
				return
			}
			if data, err := fs.ReadFile(s.staticFS, "favicon.svg"); err == nil {
				_, _ = w.Write(data)
				return
			}
		}
		if data, err := os.ReadFile("web/dist/favicon.ico"); err == nil {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(data)
			return
		}
		_, _ = w.Write([]byte(defaultFaviconSVG))
	})

	// Static Frontend SPA fallback handler
	serveFrontend := func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Check if requesting static asset file directly
		if s.staticFS != nil {
			name := strings.TrimPrefix(path, "/")
			f, err := s.staticFS.Open(name)
			if err == nil {
				_ = f.Close()
				if name == "" || strings.HasSuffix(name, ".html") {
					revalidateEntryDocument(w)
				}
				http.FileServer(http.FS(s.staticFS)).ServeHTTP(w, r)
				return
			}

			// SPA Fallback to index.html
			revalidateEntryDocument(w)
			indexData, err := fs.ReadFile(s.staticFS, "index.html")
			if err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(indexData)
				return
			}
		}

		// Fallback to local web/dist or minimal placeholder
		revalidateEntryDocument(w)
		if data, err := os.ReadFile(filepath.Join("web", "dist", "index.html")); err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(data)
			return
		}

		// Serve minimal SPA bootstrap
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(defaultIndexHTML))
	}
	mux.HandleFunc("GET /", serveFrontend)
	// An unknown API path is a JSON 404, never the sign-in page with 200 (audit R4).
	mux.HandleFunc("GET /api/", func(w http.ResponseWriter, r *http.Request) {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
	})
	// Both take a secret from the address: no caching and no referrer.
	hostedPage := func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Tenancy != "multi" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		serveFrontend(w, r)
	}
	mux.HandleFunc("GET /onboarding", hostedPage)
	mux.HandleFunc("GET /recover", hostedPage)

	return mux
}

// The entry document names the current hashed bundles: browsers revalidate it, so a tab
// opened after an upgrade loads the new build. A stricter header set earlier (no-store on
// /api/ and /oauth/) stays; assets keep their caching.
func revalidateEntryDocument(w http.ResponseWriter) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-cache")
	}
}

// Start serves until Shutdown; the limiter sweeper lives exactly as long.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Shutdown closes both listeners at once, under one deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	done := make(chan struct{})
	if s.platformServer != nil {
		go func() {
			defer close(done)
			if err := s.platformServer.Shutdown(ctx); err != nil {
				log.Printf("platform listener shutdown: %v", err)
			}
		}()
	} else {
		close(done)
	}
	err := s.httpServer.Shutdown(ctx)
	<-done
	return err
}

// StartPlatform serves the platform provisioning API until Shutdown; a no-op without
// KYIDENTITY_PLATFORM_LISTEN.
func (s *Server) StartPlatform() error {
	if s.platformServer == nil {
		return nil
	}
	ln, err := net.Listen("tcp", s.platformServer.Addr)
	if err != nil {
		return err
	}
	return s.platformServer.Serve(s.platformConns.listener(ln))
}

const defaultIndexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>KyIdentity — Identity & SSO</title>
    <link rel="stylesheet" href="/css/styles.css">
    <style>
        body { margin: 0; background: #0d0f14; color: #e2e8f0; font-family: 'Space Grotesk', sans-serif; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .card { background: #161a22; border: 1px solid rgba(77, 238, 234, 0.2); border-radius: 8px; padding: 2rem; max-width: 480px; width: 90%; box-shadow: 0 8px 24px rgba(0,0,0,0.5); }
        h1 { font-family: 'Space Grotesk', sans-serif; color: #4deeea; font-size: 1.5rem; margin-top: 0; }
        p { color: #94a3b8; font-size: 0.9rem; line-height: 1.5; }
        .badge { font-family: 'IBM Plex Mono', monospace; background: rgba(77, 238, 234, 0.1); color: #4deeea; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.8rem; }
    </style>
</head>
<body>
    <div id="root">
        <div class="card">
            <h1>KyIdentity Server</h1>
            <p>Single-Organization Identity & Account Replication Service.</p>
            <p><span class="badge">API READY</span> • Check <code>/healthz</code> or <code>/.well-known/openid-configuration</code>.</p>
        </div>
    </div>
</body>
</html>`

const defaultFaviconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#0d0f14"/>
  <rect x="1" y="1" width="62" height="62" rx="13" stroke="#4deeea" stroke-opacity="0.3" stroke-width="1.5"/>
  <path d="M32 10 L48 16 V30 C48 41.5 41.2 50.2 32 54 C22.8 50.2 16 41.5 16 30 V16 L32 10 Z" fill="#121820" stroke="#4deeea" stroke-width="2.5" stroke-linejoin="round"/>
  <circle cx="32" cy="27" r="5.5" fill="#0d0f14" stroke="#4deeea" stroke-width="2"/>
  <path d="M32 32.5 V42 M29 42 H35" stroke="#4deeea" stroke-width="2.5" stroke-linecap="round"/>
  <circle cx="32" cy="27" r="2" fill="#4deeea"/>
</svg>`

// requireStepUp spends the step-up grant carried on this request before the handler runs.
//
// The grant is consumed up front rather than after the work: a grant that survives a failed
// attempt is a grant an attacker can retry with.
func (s *Server) requireStepUp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := consumeStepUp(s.store, r); err != nil {
			user := GetUserFromContext(r.Context())
			var actorID string
			if user != nil {
				actorID = user.ID
			}
			target := r.Pattern
			if target == "" {
				target = "unknown"
			}
			s.audit.Observe("admin.step_up_required", actorID, "", target, "endpoint",
				s.middleware.ClientIP(r), "", "denied", map[string]any{"method": r.Method})
			writeStepUpError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stepUpSpentKey{}, true)))
	})
}

// installerNetwork answers the suite status the other Ky products serve: the client address
// and scheme as resolved by the existing trusted-proxy rules, and whether the immediate peer
// is a trusted proxy whose forwarding headers were believed. Public and fixed-size.
func (s *Server) installerNetwork(w http.ResponseWriter, r *http.Request) {
	scheme := "http"
	if s.middleware.IsHTTPS(r) {
		scheme = "https"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"clientIp":            s.middleware.ClientIP(r),
		"proxyHeadersTrusted": s.middleware.isTrustedProxy(r),
		"scheme":              scheme,
	})
}

// readiness reports whether this instance can do its job, not merely whether it is running.
//
// It is unauthenticated, because a load balancer probe cannot hold a session, so it reports
// fixed verdicts and never the underlying error. The detail goes to the process log, where
// an operator can already see it and an anonymous caller cannot.
func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	checks, ready := s.checkReady(ctx)
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": map[bool]string{true: "ready", false: "not_ready"}[ready],
		"checks": checks,
	})
}

// checkReady is what /readyz reports: each check's verdict, and whether all that matter are good.
func (s *Server) checkReady(ctx context.Context) (checks map[string]string, ready bool) {
	checks, ready = map[string]string{}, true
	fail := func(name string, detail error) {
		checks[name] = "unavailable"
		ready = false
		log.Printf("readiness: %s unavailable: %v", name, detail)
	}

	// A bounded read against the table every login touches. A volume that has gone read-only
	// or vanished fails here rather than at the next sign-in.
	if err := s.store.PingContext(ctx); err != nil {
		fail("database", err)
	} else {
		checks["database"] = "ok"
	}

	// Key material is loaded once at start; without it no token can be issued and no stored
	// secret can be read, so serving traffic would only produce failed logins.
	if s.keyManager == nil || len(s.keyManager.GetJWKS().Keys) == 0 {
		fail("signing_key", errors.New("RSA signing key is not loaded"))
	} else {
		checks["signing_key"] = "ok"
	}
	if len(s.cfg.EncryptionKey) != config.KeyLength {
		fail("encryption_key", errors.New("deployment encryption key is missing or the wrong size"))
	} else {
		checks["encryption_key"] = "ok"
	}

	// A stopping replica leaves rotation before its listener closes.
	if s.draining.Load() {
		checks["server"] = "draining"
		ready = false
	} else {
		checks["server"] = "ok"
	}

	// A server still authenticating people while keeping no record of it is degraded, not
	// healthy. It is reported rather than fatal: pulling an identity provider out of rotation
	// over audit storage would trade an evidence gap for an outage.
	if degraded, failures, lastErr, _ := s.audit.Health(); degraded {
		checks["audit"] = "degraded"
		log.Printf("readiness: audit persistence degraded after %d consecutive failures: %s", failures, lastErr)
	} else {
		checks["audit"] = "ok"
	}

	return checks, ready
}
