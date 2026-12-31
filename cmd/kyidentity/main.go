package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	gosync "sync"
	"syscall"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/ky-primitives/recoveryclient"

	"github.com/Busnes-app/kyidentity-server/internal/api"
	"github.com/Busnes-app/kyidentity-server/internal/appattest"
	"github.com/Busnes-app/kyidentity-server/internal/appversion"
	"github.com/Busnes-app/kyidentity-server/internal/attest"
	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/backup"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	kymail "github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/mfa"
	"github.com/Busnes-app/kyidentity-server/internal/netguard"
	"github.com/Busnes-app/kyidentity-server/internal/oauth"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	"github.com/Busnes-app/kyidentity-server/internal/store/pgdialect"
	"github.com/Busnes-app/kyidentity-server/internal/sync"
	"github.com/Busnes-app/kyidentity-server/web"
	"github.com/google/uuid"
)

// attestationSweepInterval is how often revoked device attestations are swept for; the
// lease of that length is what makes it once across replicas and restarts.
const attestationSweepInterval = 24 * time.Hour

// hostedCommands are the subcommands a hosted build runs. Each goes through config.Load, which
// there refuses every mode but multi; the others would open a single-tenant install.
// healthcheck (the image HEALTHCHECK) opens nothing: it only asks /readyz on loopback.
// purge-key opens nothing either: it makes or reads one key file.
// resync-system is there with --removed-only alone (openHostedResync).
// The backup commands are missing: a hosted server is backed up outside this program.
var hostedCommands = []string{"backfill-holder-apps", "platform-events", "platform-token", "purge-key", "bootstrap-admin",
	"accept-replica-config", "fence-restored-database", "put-back-records", "carry-keyrings", "erase-restored-accounts", "seen-heads-raise-generation", "list-app-keys", "resync-system", "healthcheck"}

func checkHostedCommand(args []string) error {
	if config.HostedBuild && len(args) > 0 && !slices.Contains(hostedCommands, args[0]) {
		return fmt.Errorf("this is a hosted build: %q is not available", args[0])
	}
	return nil
}

func main() {
	if err := checkHostedCommand(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			if err := healthcheck(); err != nil {
				log.Fatal(err)
			}
			return
		case "apply-setup":
			if err := runSetup(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "platform-events":
			if err := runPlatformEvents(os.Args[2:], os.Stdin, os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "platform-token":
			if err := runPlatformToken(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "purge-key":
			if err := runPurgeKey(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "backfill-holder-apps":
			if err := runBackfillHolderApps(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "disable-user":
			if err := runDisableUser(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "proxy-app":
			if err := runProxyApp(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "resync-system":
			if err := runResyncSystem(os.Args[2:], os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		case "bootstrap-admin":
			runBootstrap(os.Args[2:])
			return
		case "backup-drill":
			runBackupDrill()
			return
		case "export-capsule":
			exportCmd := flag.NewFlagSet("export-capsule", flag.ExitOnError)
			outPath := exportCmd.String("out", "", "output path (default <capsule-id>.kycap in the current directory)")
			_ = exportCmd.Parse(os.Args[2:])
			runExportCapsule(*outPath)
			return
		case "deposit":
			runDeposit()
			return
		case "restore":
			runRestore(os.Args[2:])
			return
		case "accept-replica-config":
			if err := runAcceptReplicaConfig(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "fence-restored-database":
			if err := runFenceRestoredDatabase(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "put-back-records":
			if err := runPutBackRecords(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "carry-keyrings":
			if err := runCarryKeyrings(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "erase-restored-accounts":
			if err := runEraseRestored(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "seen-heads-raise-generation":
			if err := runRaiseGeneration(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "list-app-keys":
			if err := runListAppKeys(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "migrate-to-postgres":
			if err := migrateToPostgres(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		}
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	if _, err := kymail.ParseHostedSMTP(cfg.HostedSMTP); err != nil {
		log.Fatalf("Refusing to start: %s: %v", config.HostedSMTPFileEnv, err)
	}
	email, err := kymail.DeploymentEmail(cfg.Email, cfg.IssuerURL)
	if err != nil {
		log.Fatalf("Refusing to start: Twilio Email: %v", err)
	}

	direct, err := kymail.DeploymentSMTP(cfg.HostedSMTP, cfg.HostedDKIM, cfg.IssuerURL, nil)
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}

	ipHasher := iphash.New()
	defer ipHasher.Close()

	dbStore, err := openStore(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize database store: %v", err)
	}
	defer dbStore.Close()
	dbStore.SetIPHasher(ipHasher)
	keyManager, err := loadSigningKeys(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize JWT signing key manager: %v", err)
	}
	pushOrigin, err := mfa.IssuerOrigin(cfg.IssuerURL)
	if err != nil {
		log.Fatalf("Invalid issuer URL for push approvals: %v", err)
	}
	unifiedPush, err := mfa.NewUnifiedPushSender(cfg.VAPIDKeyPath, pushOrigin, cfg.VAPIDKeyMounted)
	if err != nil {
		log.Fatalf("Failed to initialize UnifiedPush sender: %v", err)
	}
	// Before anything else reads or writes shared state: a replica configured unlike the
	// others would split the identity.
	keys, err := replicaKeys(keyManager, unifiedPush)
	if err == nil {
		err = checkDatabaseMark(dbStore, log.Printf)
	}
	if err == nil {
		err = checkReplicaConfig(cfg, dbStore, keys)
	}
	if err == nil {
		err = checkTenancy(cfg, dbStore)
	}
	if err != nil {
		line, code := startRefusal(err)
		log.Print(line)
		os.Exit(code)
	}
	// A crash mid-backup leaves a plaintext snapshot under the data directory.
	backup.SweepScratch(cfg.DataDir)
	dbStore.SetRecoveryTextLimit(cfg.RecoveryTextsPerDay)
	dbStore.SetDKIMSuffix(cfg.DKIMSuffix)
	dbStore.SetAgreement(store.Agreement{EULA: cfg.EULAVersion, Privacy: cfg.PrivacyVersion})
	mailCells, err := config.ParseMailCells(cfg.MailCells)
	if err != nil {
		log.Fatalf("mail cells: %v", err)
	}
	dbStore.SetMailCells(mailCells)
	if cfg.Verify != nil {
		dbStore.SetRecoveryCountryLimit(cfg.Verify.CountryPerDay)
	}
	// The environment seeds session limits until an administrator stores their own.
	if err := dbStore.LoadSessionLimits(store.SessionLimits{Absolute: int64(cfg.SessionTTL / time.Second), Idle: int64(cfg.SessionIdleTTL / time.Second)}); err != nil {
		log.Fatalf("Session limits: %v", err)
	}
	// Before anything reads a secret: the read path refuses legacy ciphertext.
	if err := dbStore.SealLegacySecrets(cfg.EncryptionKey); err != nil {
		log.Fatalf("Sealing legacy secrets failed, refusing to start: %v", err)
	}
	if err := dbStore.SealPushAuth(cfg.EncryptionKey); err != nil {
		log.Fatalf("Sealing push auth secrets failed, refusing to start: %v", err)
	}
	// Rewrites an old-format platform events secret sealed; none set is fine.
	if _, err := dbStore.PlatformEventsSecret(cfg.EncryptionKey); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Fatalf("Sealing the platform events secret failed, refusing to start: %v", err)
	}

	// Paired systems on a shared container network need private callbacks; on a public
	// deployment allowing them turns an attacker-chosen callback into an SSRF primitive.
	netguard.AllowPrivate = cfg.AllowPrivateCallbacks
	if cfg.BackupAllowPrivateRecovery {
		log.Printf("[BACKUP] KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY is set: capsules may be deposited to a KyRecovery on a private address (HTTPS still required)")
	}
	if cfg.AllowPrivateCallbacks {
		log.Println("WARNING: KYIDENTITY_ALLOW_PRIVATE_CALLBACKS is on; paired systems may register internal callback URLs")
	}
	if strings.HasPrefix(cfg.IssuerURL, "https://") && len(cfg.TrustedProxyCIDRs) == 0 {
		// Plain HTTP here, https outside: a proxy is in front, and without its address every
		// caller is keyed as the proxy, so a stranger's wrong passwords lock the admin out.
		log.Println("WARNING: TRUSTED_PROXY_CIDRS is not set; behind a TLS proxy every client shares the proxy's address for sign-in lockout and rate limits. Set it to the proxy's peer address (INSTALL.md).")
	}

	auditLogger := audit.NewLogger(dbStore)
	// A restored directory is applied before anything can authenticate against it or
	// deliver from it.
	if direct != nil {
		dbStore.EndRestoredNotices()
	}
	if err := applyRestoreMarker(cfg.DataDir, dbStore, auditLogger); err != nil {
		log.Fatalf("Applying the restored state failed, refusing to start: %v", err)
	}
	syncEngine := sync.NewEngine(dbStore, cfg.EncryptionKey)
	syncEngine.SetMultiTenant(cfg.Tenancy == "multi")
	syncEngine.SetEraseEarlierDeletions(cfg.EraseEarlierDeletions)
	if n, err := dbStore.Platform().EarlierDeletions(); err != nil {
		log.Fatalf("Reading the earlier deletions failed: %v", err)
	} else if n > 0 && !cfg.EraseEarlierDeletions {
		log.Printf("%d people deleted before schema version 71 still have data in the apps; KYIDENTITY_ERASE_EARLIER_DELETIONS=true erases it", n)
	}
	if direct != nil {
		if err := dbStore.CloseMailResults(); err != nil {
			log.Fatalf("Closing the open Twilio Email results failed: %v", err)
		}
		syncEngine.SetMailSource(direct.Source(dbStore, cfg.EncryptionKey))
	} else {
		syncEngine.SetMailSource(kymail.RuntimeSource(dbStore, cfg.EncryptionKey, cfg.Tenancy == "multi", cfg.HostedSMTP, email))
	}
	syncEngine.SetIssuerURL(cfg.IssuerURL)
	if cfg.PlatformEventsURL != "" {
		syncEngine.SetPlatformEventsURL(cfg.PlatformEventsURL)
	}
	mfaEngine := mfa.NewEngine(dbStore, cfg.EncryptionKey)
	relaySender, err := mfa.NewRelaySender(
		mfa.RelayConfig{
			URL:      cfg.PushRelayURL,
			Key:      cfg.PushRelayKey,
			KeyFile:  mfa.RelayKeyFile(cfg.DataDir, "fcm", cfg.PushRelayURL),
			Keys:     dbStore,
			SealKey:  cfg.EncryptionKey,
			Label:    "kyidentity-" + cfg.IssuerURL,
			Optional: cfg.PushRelayURL == config.DefaultPushRelayURL,
		},
		mfa.RelayConfig{
			URL:      cfg.APNSRelayURL,
			Key:      cfg.APNSRelayKey,
			KeyFile:  mfa.RelayKeyFile(cfg.DataDir, "apns", cfg.APNSRelayURL),
			Keys:     dbStore,
			SealKey:  cfg.EncryptionKey,
			Label:    "kyidentity-" + cfg.IssuerURL,
			Optional: cfg.APNSRelayURL == config.DefaultAPNSRelayURL,
		},
	)
	if err != nil {
		log.Fatalf("Failed to initialize push relay sender: %v", err)
	}
	var fcm *mfa.FCMSender
	if cfg.FCMServiceAccount != "" {
		if fcm, err = mfa.NewFCMSender(cfg.FCMServiceAccount); err != nil {
			log.Fatalf("%s: %v", config.FCMServiceAccountFileEnv, err)
		}
	}
	switch { // a typed nil would reach SendPush
	case fcm != nil:
		var apple mfa.PushSender
		if relaySender != nil {
			apple = relaySender
		}
		mfaEngine.SetPushSender(mfa.PlatformSender{Android: fcm, Apple: apple})
		log.Print("mfa push: Android pushes go directly to FCM")
	case relaySender != nil:
		mfaEngine.SetPushSender(relaySender)
	}
	embedded, err := attest.LoadEmbeddedRoots()
	if err != nil {
		log.Fatalf("Failed to load attestation roots: %v", err)
	}
	extra, err := attest.LoadExtraRoots(cfg.AttestationExtraRoots)
	if err != nil {
		log.Fatalf("Failed to load extra attestation roots: %v", err)
	}
	_, base := embedded.Pool()
	attestRoots := attest.NewRefreshingRoots(append(base, extra...), "https://android.googleapis.com/attestation/root", httpFetch, log.Printf)
	attestStatus := attest.NewStatusList(cfg.AttestationStatusURL, httpFetch)
	if cfg.AttestationStatusURL == "" {
		log.Print("attestation revocation check disabled: KYIDENTITY_ATTESTATION_STATUS_URL is empty")
	}
	digests := make([][]byte, 0, len(cfg.KyAuthCertSHA256))
	for _, d := range cfg.KyAuthCertSHA256 {
		b, _ := hex.DecodeString(d) // validated by config.Load
		digests = append(digests, b)
	}
	mfaEngine.SetAttestor(attest.NewVerifier(attestRoots, attestStatus, "org.kysecurity.authenticator", digests, requireLockedBootloader(dbStore.AttestationSettings, log.Printf)))
	if len(cfg.AppAttestAppIDs) == 0 {
		log.Print("iOS App Attest grading disabled: KYIDENTITY_APPATTEST_APP_IDS is empty")
	} else {
		appAttest, err := appattest.NewVerifier(cfg.AppAttestAppIDs, cfg.AppAttestAllowDevelopment)
		if err != nil {
			log.Fatalf("Failed to load the App Attest root: %v", err)
		}
		mfaEngine.SetAppAttestor(appAttest)
	}
	mfaEngine.SetIssuerOrigin(pushOrigin)
	mfaEngine.SetUnifiedPushSender(unifiedPush)
	mfaEngine.SetUbuntuPushSender(mfa.NewUbuntuPushSender(cfg.UbuntuPushURL, cfg.UbuntuPushAppID))
	oauthEngine := oauth.NewEngine(dbStore, keyManager, cfg.IssuerURL)
	oauthEngine.SetUserCodeKey(cfg.SecretKey)
	oauthEngine.SetMultiTenant(cfg.Tenancy == "multi")
	warnPortalClient(dbStore, cfg, log.Printf)

	if err := bootstrapOnStart(dbStore, cfg.BootstrapUser, cfg.BootstrapPass, cfg.DataDir, cfg.IssuerURL, cfg.Replicated); err != nil {
		log.Fatalf("Bootstrap failed: %v", err)
	}
	warnStaffNames(dbStore, log.Printf)
	legacyUntil, err := startLegacyPasswords(dbStore, cfg, time.Now())
	if err != nil {
		log.Fatalf("Legacy passwords: %v", err)
	}

	// ctx ends when draining starts: no worker starts anything new. work ends at the cancel
	// phase: a backup run still going then is abandoned and records its failure.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	work, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()

	waitSync := startWorker(ctx, syncEngine.StartWorker)
	waitLogouts := startWorker(ctx, oauthEngine.StartLogoutWorker)

	// Background housekeeping.
	go func() {
		housekeep := func() {
			_ = purgeExpired(dbStore, time.Now().UTC(), cfg.AuditRetention) // each failure is logged
			if err := clearFirstRunPasswordFile(dbStore, cfg.DataDir); err != nil {
				log.Printf("Housekeeping: %v", err)
			}
			var releaseSweep func()
			runAttestationHousekeeping(attestStatus.Stale(), func() bool {
				release, ok, err := dbStore.AcquireLease("attestation-sweep", attestationSweepInterval)
				if err != nil {
					log.Printf("attestation sweep: lease: %v", err)
				}
				releaseSweep = release
				return ok
			}, func() {
				if err := attestRoots.Refresh(); err != nil {
					log.Printf("attestation roots refresh failed: %v", err)
				}
				if err := attestStatus.Refresh(); err != nil {
					log.Printf("attestation status refresh failed: %v", err)
				}
			}, func() {
				n, err := mfaEngine.SweepAttestations(attestStatus, sweepRequireLocked(dbStore.AttestationSettings, log.Printf), func(id, uid, reason string) {
					// The downgrade stands even if its record is lost: rolling it back would keep
					// trusting a revoked key.
					auditLogger.Observe("device.attestation_downgraded", "", "", id, "device", "", "sweep", "success", map[string]any{"userId": uid, "reason": reason})
				})
				log.Printf("attestation sweep: %d downgraded", n)
				if err != nil {
					log.Printf("attestation sweep failed: %v", err)
					releaseSweep() // so the next tick, on any replica, tries again
				}
			})
		}
		housekeep()

		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				housekeep()
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				watchDatabaseMark(dbStore, time.Now().UTC(), log.Printf)
			}
		}
	}()

	staticFS, _ := web.FS()

	backupDone := make(chan struct{})
	go func() {
		defer close(backupDone)
		backupLoop(ctx, work, cfg, dbStore, backup.NewKyRecoveryClient(cfg.BackupAllowPrivateRecovery), auditLogger, time.Minute)
	}()

	server := api.NewServer(
		cfg,
		dbStore,
		keyManager,
		syncEngine,
		mfaEngine,
		oauthEngine,
		auditLogger,
		staticFS,
	)
	server.SetLegacyWindow(legacyUntil)

	go func() {
		log.Printf("KyIdentity Server listening on %s (Issuer: %s)", net.JoinHostPort(cfg.ListenHost, cfg.Port), cfg.IssuerURL)
		if err := server.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Server error: %v", err)
		}
	}()

	if cfg.PlatformListen != "" {
		go func() {
			log.Printf("Platform provisioning API listening on %s", cfg.PlatformListen)
			if err := server.StartPlatform(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("Platform listener error: %v", err)
			}
		}()
	}

	if port := os.Getenv("KYIDENTITY_DB_METRICS_PORT"); port != "" {
		ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			log.Fatalf("Database metrics listener: %v", err)
		}
		metrics := &http.Server{Handler: server.DBMetrics(), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second}
		defer metrics.Close()
		go func() {
			if err := metrics.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("Database metrics listener: %v", err)
			}
		}()
	}

	// Graceful shutdown handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	<-sigChan

	gracefulStop(shutdownPlan(cfg.Replicated), server, cancel, cancelWork, map[string]func(context.Context) bool{
		"the sync worker (an attempt it began stays fenced for operator recovery)":     waitSync,
		"the logout worker (an attempt it began is tried again once its lease lapses)": waitLogouts,
		"password reset requests already answered":                                     server.WaitResets,
		"the scheduled backup": func(done context.Context) bool {
			select {
			case <-backupDone:
				return true
			case <-done.Done():
				return false
			}
		},
	})
	log.Println("KyIdentity Server stopped.")
}

// The shutdown budget. A replica keeps serving with /readyz at 503 for readinessDrainDelay,
// five one-second proxy probes, so it leaves rotation before its listener closes; then the
// listener drains for httpShutdownTimeout; then deposits, drills, the sync and the logout worker get the
// work wait to record outcomes and give back leases. Replicated: 5+5+10 = 20 s, inside the
// 30 s grace period the replica docs require. One server has no drain: 5+3 = 8 s, inside
// Docker's default 10 s. TestShutdownBudgetFitsTheGracePeriods holds them there.
const (
	readinessDrainDelay = 5 * time.Second
	httpShutdownTimeout = 5 * time.Second
	replicatedWorkWait  = 10 * time.Second
	singleWorkWait      = 3 * time.Second
)

type stopPlan struct{ drain, shutdown, wait time.Duration }

func shutdownPlan(replicated bool) stopPlan {
	if replicated {
		return stopPlan{readinessDrainDelay, httpShutdownTimeout, replicatedWorkWait}
	}
	return stopPlan{0, httpShutdownTimeout, singleWorkWait}
}

// stopper is the server as gracefulStop drives it.
type stopper interface {
	StartDraining()
	Shutdown(context.Context) error
	CancelBackups()
	WaitBackups(context.Context) bool
}

// gracefulStop is the SIGTERM order: drain (/readyz 503, no new deposits, drills or scheduled
// runs, workers stopped), keep serving for plan.drain, close the listener and let in-flight
// requests finish for plan.shutdown, cancel the backup work still running, then wait up to
// plan.wait for it and for waits, all at once on one deadline, so one stuck wait cannot take
// the others' time.
func gracefulStop(plan stopPlan, srv stopper, stopWorkers, cancelWork func(), waits map[string]func(context.Context) bool) {
	srv.StartDraining()
	stopWorkers()
	if plan.drain > 0 {
		log.Printf("Shutting down KyIdentity Server: /readyz answers 503; serving %s more before closing the listener", plan.drain)
		time.Sleep(plan.drain)
	} else {
		log.Println("Shutting down KyIdentity Server")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), plan.shutdown)
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("Shutdown: %v", err)
	}
	shutdownCancel()

	srv.CancelBackups()
	cancelWork()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), plan.wait)
	defer waitCancel()
	all := map[string]func(context.Context) bool{"backup and drill requests": srv.WaitBackups}
	maps.Copy(all, waits)
	var wg gosync.WaitGroup
	for name, wait := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !wait(waitCtx) {
				log.Printf("Shutdown: %s still running at the deadline", name)
			}
		}()
	}
	wg.Wait()
}

// startWorker runs a delivery worker until ctx ends. The returned wait blocks until it has
// returned or done ends, so shutdown does not exit between an attempt and its recorded
// outcome.
func startWorker(ctx context.Context, run func(context.Context)) (wait func(context.Context) bool) {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		run(ctx)
	}()
	return func(done context.Context) bool {
		select {
		case <-stopped:
			return true
		case <-done.Done():
			return false
		}
	}
}

// bootstrapLinkTTL is how long the bootstrap administrator's activation link lives.
const bootstrapLinkTTL = 24 * time.Hour

// bootstrapOnStart creates the first administrator when none is active, pending and with no
// password, and writes a one-time activation link to first-run-password.txt (0600). The
// administrator sets the password in a browser over OPAQUE: no server or file ever holds it.
// BOOTSTRAP_ADMIN_PASS is refused.
func bootstrapOnStart(dbStore *store.Store, username, password, dataDir, issuerURL string, replicated bool) error {
	if password != "" {
		return errors.New("BOOTSTRAP_ADMIN_PASS is no longer accepted: KyIdentity never receives a password. Unset it; the first start writes a one-time activation link to first-run-password.txt, or run `kyidentity bootstrap-admin`")
	}
	adminCount, err := dbStore.Platform().CountAdmins()
	if err != nil {
		return fmt.Errorf("failed to count administrators: %w", err)
	}
	if adminCount > 0 {
		return nil
	}
	if err := checkBootstrapName(dbStore, username); err != nil {
		if !errors.Is(err, errBootstrapName) {
			return err
		}
		// Only a new server refuses to start; one that has its staff org goes on serving.
		if started, serr := dbStore.HasStaffOrg(); serr != nil || !started {
			return errors.Join(err, serr)
		}
		log.Printf("No active administrator, and none is created: %v", err)
		return nil
	}
	if replicated {
		// A link file would land in one pod's own directory, where nobody looks for it, and a
		// link in the log is a credential in collected output. Serve, and say what to do.
		log.Println("No administrator yet: run `kyidentity bootstrap-admin` once, with this replica's configuration, and open the link it prints.")
		return nil
	}
	// Issuing a link retires the one before it, so issuing and writing the file happen under
	// one lock: concurrent starts on this data directory never leave a retired link behind.
	unlock, err := lockFirstRun(dataDir)
	if err != nil {
		return err
	}
	defer unlock()
	raw, orgID, err := bootstrapAdmin(dbStore, username, "", "kyidentity-startup")
	if err != nil || raw == "" {
		return err
	}
	beforeFirstRunWrite()
	linkFile, err := writeFirstRunLink(dataDir, username, activationLink(issuerURL, raw))
	if err != nil {
		return err
	}
	if orgID.String() != store.DefaultOrgID {
		log.Printf("Bootstrap admin created in staff org %s. A one-time activation link is in %s (removed after first sign-in).", orgID, linkFile)
	} else {
		log.Printf("Bootstrap admin created. A one-time activation link is in %s (removed after first sign-in).", linkFile)
	}
	return nil
}

// beforeFirstRunWrite runs between issuing the first-run link and writing it; a test holds a
// start there to check the lock.
var beforeFirstRunWrite = func() {}

// lockFirstRun holds an exclusive lock on the data directory's first-run lock file.
func lockFirstRun(dataDir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dataDir, ".first-run.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("could not write the first-run lock in %s: %w", dataDir, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			return nil, fmt.Errorf("could not lock %s: %w", f.Name(), errors.Join(err, closeErr))
		}
		return nil, fmt.Errorf("could not lock %s: %w", f.Name(), err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		if err := f.Close(); err != nil {
			log.Printf("warning: closing first-run lock %s: %v", f.Name(), err)
		}
	}, nil
}

func activationLink(issuerURL, raw string) string {
	return strings.TrimRight(issuerURL, "/") + "/activate?token=" + raw
}

// writeFirstRunLink hands the activation link over in a private file, never on stdout or in
// a log: container output is routinely collected.
func writeFirstRunLink(dataDir, username, link string) (string, error) {
	file := filepath.Join(dataDir, "first-run-password.txt")
	if err := os.WriteFile(file, []byte(fmt.Sprintf("User: %s\nActivation link (sets the password; valid %s): %s\n", username, bootstrapLinkTTL, link)), 0600); err != nil {
		return "", fmt.Errorf("created the bootstrap admin but could not write %s: %w", file, err)
	}
	return file, nil
}

type bootstrapRequest struct{ username, email string }

// parseBootstrap reads the bootstrap-admin flags. A password is refused in every form: the
// administrator sets it through the activation link.
func parseBootstrap(args []string) (bootstrapRequest, error) {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	username := fs.String("username", "admin", "Admin username")
	email := fs.String("email", "", "Admin email (default <username>@local.kysecurity)")
	argvPass := fs.String("password", "", "refused: the password is set through the activation link")
	if err := fs.Parse(args); err != nil {
		return bootstrapRequest{}, err
	}
	if *argvPass != "" {
		return bootstrapRequest{}, errors.New("refusing -password: KyIdentity never receives a password; open the activation link this command prints")
	}
	req := bootstrapRequest{username: strings.TrimSpace(*username), email: strings.TrimSpace(*email)}
	if req.username == "" {
		return bootstrapRequest{}, errors.New("-username must not be empty")
	}
	if req.email != "" {
		if a, err := mail.ParseAddress(req.email); err != nil || a.Address != req.email {
			return bootstrapRequest{}, fmt.Errorf("-email %q is not a bare email address", req.email)
		}
	}
	return req, nil
}

func runBootstrap(args []string) {
	req, err := parseBootstrap(args)
	if err != nil {
		log.Fatalf("bootstrap-admin: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Config load error: %v", err)
	}
	dbStore, err := openStore(cfg)
	if err != nil {
		log.Fatalf("Store error: %v", err)
	}
	defer dbStore.Close()
	dbStore.SetSealKey(cfg.EncryptionKey)

	raw, orgID, err := bootstrapAdmin(dbStore, req.username, req.email, "kyidentity-cli")
	if err != nil {
		log.Fatalf("Bootstrap failed: %v", err)
	}
	if raw == "" {
		fmt.Printf("%q is already an active administrator; nothing changed.\n", req.username)
		return
	}
	// The operator's own terminal: the link sets the password in a browser, once.
	fmt.Printf("Open this one-time link within %s to set the password for '%s':\n%s\n", bootstrapLinkTTL, req.username, activationLink(cfg.IssuerURL, raw))
	if orgID.String() != store.DefaultOrgID {
		fmt.Printf("Staff org: %s\n", orgID)
	}
}

// warnStaffNames names, by account ID, the staff accounts whose user names are from before
// the staff prefix. Nothing is renamed by itself.
func warnStaffNames(dbStore *store.Store, printf func(string, ...any)) {
	ids, err := dbStore.Platform().StaffNamesToChange()
	if err != nil {
		printf("staff account names: %v", err)
	} else if len(ids) > 0 {
		printf("WARNING: these staff accounts have administrator rights and a user name that does not start with %s; change it under Users: %s", store.StaffNamePrefix, strings.Join(ids, ", "))
	}
}

var errBootstrapName = errors.New("the first administrator of a hosted server needs a user name that starts with " + store.StaffNamePrefix +
	": set BOOTSTRAP_ADMIN_USER, or -username for `kyidentity bootstrap-admin`")

// checkBootstrapName is errBootstrapName when a hosted server would create username as an
// administrator and it is no staff name. An account that exists already keeps its name.
func checkBootstrapName(dbStore *store.Store, username string) error {
	if store.IsStaffName(username) {
		return nil
	}
	mode, err := dbStore.GetSetting(store.TenancySetting)
	if err != nil {
		return fmt.Errorf("failed to read tenancy mode: %w", err)
	}
	if mode != "multi" {
		return nil
	}
	existing, err := dbStore.GetUserByUsername(username)
	if err != nil {
		return fmt.Errorf("failed to check for an existing bootstrap account: %w", err)
	}
	if existing != nil {
		return nil
	}
	return errBootstrapName
}

// bootstrapAdmin creates a pending administrator, or finds the pending one an earlier
// bootstrap created, and issues it a fresh activation link (raw). An active administrator
// of that name is left alone and raw is "". An existing account that is not an
// administrator is an error: bootstrap neither promotes nor re-enables anyone.
func bootstrapAdmin(dbStore *store.Store, username, email, via string) (string, store.OrgID, error) {
	mode, err := dbStore.GetSetting(store.TenancySetting)
	if err != nil {
		return "", store.OrgID{}, fmt.Errorf("failed to read tenancy mode: %w", err)
	}
	if mode != "single" && mode != "multi" {
		return "", store.OrgID{}, fmt.Errorf("unknown tenancy mode %q", mode)
	}
	multi := mode == "multi"

	existing, err := dbStore.GetUserByUsername(username)
	if err != nil {
		return "", store.OrgID{}, fmt.Errorf("failed to check for an existing bootstrap account: %w", err)
	}
	if existing != nil && multi && existing.Role == "admin" {
		staff, err := dbStore.IsStaffOrg(existing.Org())
		if err != nil {
			return "", store.OrgID{}, fmt.Errorf("failed to check staff org for bootstrap account: %w", err)
		}
		if !staff {
			return "", store.OrgID{}, errors.New("bootstrap account exists outside the staff org; bootstrap will not move it")
		}
	}
	switch {
	case existing != nil && existing.Role == "admin" && existing.Status == "active" && !existing.Pending:
		return "", existing.Org(), nil
	case existing != nil && existing.Role == "admin" && existing.Pending:
		return issueBootstrapLink(dbStore, existing, via)
	case existing != nil:
		return "", store.OrgID{}, errors.New("bootstrap account exists but is not an active administrator; bootstrap will not promote or re-enable it")
	}
	if err := checkBootstrapName(dbStore, username); err != nil {
		return "", store.OrgID{}, err
	}
	if email == "" {
		email = username + "@local.kysecurity"
	}
	targetOrg := dbStore.DefaultOrg()
	if multi {
		staffOrgID, err := dbStore.EnsureStaffOrg()
		if err != nil {
			return "", store.OrgID{}, fmt.Errorf("failed to ensure the staff org: %w", err)
		}
		targetOrg = dbStore.Org(staffOrgID)
	}
	admin := &store.User{ID: uuid.New().String(), Username: username, DisplayName: "Administrator", Email: email,
		Role: "admin", Status: "disabled", Pending: true}
	event := audit.NewLogger(dbStore).Prepare("admin.user_created", "bootstrap", "", admin.ID, "user", "", via, "success",
		map[string]any{"userId": admin.ID, "role": admin.Role, "pending": true})
	if err := targetOrg.CreateBootstrapAdmin(admin, event.Row); err != nil {
		// Two first starts on one database both see no administrator; the name is unique,
		// so one insert fails. Only the winner issues and writes a link: a second link
		// would retire the first while the winner's file still names it.
		if won, rerr := dbStore.GetUserByUsername(username); rerr == nil && won != nil && won.Role == "admin" && won.Org() == targetOrg.ID() {
			return "", won.Org(), nil
		}
		return "", store.OrgID{}, fmt.Errorf("failed to create the bootstrap administrator: %w", err)
	}
	event.Committed()
	return issueBootstrapLink(dbStore, admin, via)
}

func issueBootstrapLink(dbStore *store.Store, admin *store.User, via string) (string, store.OrgID, error) {
	event := audit.NewLogger(dbStore).Prepare("admin.account_link_issued", "bootstrap", "", admin.ID, "user", "", via, "success",
		map[string]any{"kind": "activation", "delivery": "manual"})
	raw, err := dbStore.Org(admin.Org()).IssueAccountToken(admin.ID, "activation", "manual", bootstrapLinkTTL, event.Row)
	if err != nil {
		return "", store.OrgID{}, fmt.Errorf("failed to issue the bootstrap activation link: %w", err)
	}
	event.Committed()
	return raw, admin.Org(), nil
}

func adminSessionExpiry() time.Time {
	return time.Now().UTC().Add(24 * time.Hour)
}

// clearFirstRunPasswordFile removes the generated credentials file once the account it names
// has signed in and no longer needs a plaintext password on disk. Other users' sessions say
// nothing about it: the emergency bootstrap-admin runbook writes the file while they exist.
func clearFirstRunPasswordFile(dbStore *store.Store, dataDir string) error {
	path := filepath.Join(dataDir, "first-run-password.txt")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}

	userID := "" // a file that names no account falls back to any sign-in
	if first, _, _ := strings.Cut(string(raw), "\n"); strings.HasPrefix(first, "User: ") {
		u, err := dbStore.GetUserByUsername(strings.TrimPrefix(first, "User: "))
		if err != nil {
			return err
		}
		if u != nil {
			userID = u.ID
		}
	}
	loggedIn, err := dbStore.HasAnySession(userID)
	if err != nil {
		return err
	}
	if !loggedIn {
		return nil
	}

	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", path, err)
	}
	log.Printf("Removed %s; the first administrator has signed in.", path)
	return nil
}

// openStore opens the shared Postgres database when one is configured, else the SQLite file.
func openStore(cfg *config.Config) (*store.Store, error) {
	if cfg.DatabaseURL != "" {
		return store.NewPostgresWithTenancy(cfg.DatabaseURL, cfg.Tenancy, cfg.PostgresPools)
	}
	return store.New(cfg.DBPath)
}

// openStoreForBackup opens the live database so backups can take a consistent snapshot
// through it rather than copying the file out from under WAL.
//
// It also materializes the RSA signing key the same way the server does. The key is created
// lazily on first server start, so backing up a freshly bootstrapped install would otherwise
// fail on a missing file — and a capsule without the signing key cannot restore a working
// service, which is why its absence is fatal rather than skipped.
func openStoreForBackup(cfg *config.Config) *store.Store {
	if _, err := loadSigningKeys(cfg); err != nil {
		log.Fatalf("Failed to load the signing keys at %s: %v", cfg.RSAKeyPath, err)
	}
	dbStore, err := openStore(cfg)
	if err != nil {
		where := cfg.DBPath
		if cfg.DatabaseURL != "" {
			where = pgdialect.Describe(cfg.DatabaseURL)
		}
		log.Fatalf("Failed to open the database at %s: %v", where, err)
	}
	return dbStore
}

func runBackupDrill() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	dbStore := openStoreForBackup(cfg)
	defer dbStore.Close()

	ctx, release, ok, err := dbStore.HoldLease(context.Background(), backup.DrillLease, backup.LeaseTTL)
	if err != nil || !ok {
		log.Fatalf("A restore drill is already running, or its lease is unreadable (%v)", err)
	}
	// log.Fatalf skips defers, and a lease left behind would refuse the next drill.
	result, err := func() (*backup.DrillResult, error) {
		defer release()
		// Before the collect: on a replica this is what writes recovery.pub, a capsule member.
		pinned, err := backup.LoadRecoveryKey(cfg, dbStore)
		if err != nil && !errors.Is(err, backup.ErrNotPaired) {
			return nil, fmt.Errorf("recovery key: %w", err)
		}
		payload, err := backup.CollectSealable(cfg, dbStore, appversion.String())
		if err != nil {
			return nil, fmt.Errorf("failed to collect backup payload: %w", err)
		}
		return backup.RunRestoreDrill(ctx, cfg.DataDir, payload.ServiceName, payload.AppVersion, payload.Files, payload.Dependencies, payload.VerificationRecipe, pinned)
	}()
	if err != nil {
		log.Fatalf("Drill execution failed: %v", err)
	}

	fmt.Printf("\n=== KyBackup Restore Drill Summary ===\n")
	statusStr := "PASSED (OK)"
	if !result.Passed {
		statusStr = "FAILED"
	}
	fmt.Printf("Status:   %s\n", statusStr)
	fmt.Printf("Duration: %d ms\n", result.DurationMs)
	for _, check := range result.Checks {
		status := "\u2713"
		if !check.Passed {
			status = "\u2717"
		}
		fmt.Printf("  [%s] %s: %s\n", status, check.Name, check.Message)
	}
	fmt.Println("==================================================")
	if !result.Passed {
		os.Exit(1)
	}
}

// runExportCapsule writes the capsule sealed to the suite recovery key. Only k custodian
// shares open it, so the file is safe anywhere; kyrecovery is where it belongs.
func runExportCapsule(outPath string) {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	dbStore := openStoreForBackup(cfg)
	defer dbStore.Close()

	key, err := backup.LoadRecoveryKey(cfg, dbStore)
	if err != nil {
		log.Fatalf("Recovery key: %v", err)
	}
	payload, err := backup.CollectSealable(cfg, dbStore, appversion.String())
	if err != nil {
		log.Fatalf("Failed to collect backup payload: %v", err)
	}
	raw, m, err := backup.Seal(payload.ServiceName, payload.AppVersion, payload.Files, payload.Dependencies, payload.VerificationRecipe, key)
	if err != nil {
		log.Fatalf("Seal: %v", err)
	}
	if outPath == "" {
		outPath = backup.FilenameSafe(m.CapsuleID) + ".kycap"
	}
	if err := os.WriteFile(outPath, raw, 0600); err != nil {
		log.Fatalf("Write: %v", err)
	}
	// The digest is what `restore -expect-digest` checks; record it away from the file.
	log.Printf("Capsule %s sealed to recovery key %s, written to %s (%d bytes); digest %s", m.CapsuleID, m.RecoveryKeyID, outPath, len(raw), sha256Hex(raw))
}

// runDeposit seals and deposits one capsule now, for cron or an operator at a shell.
func runDeposit() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	dbStore := openStoreForBackup(cfg)
	defer dbStore.Close()
	auditLogger := audit.NewLogger(dbStore)

	var res backup.Result
	ctx, release, ok, err := dbStore.HoldLease(context.Background(), backup.Lease, backup.LeaseTTL)
	if err == nil && !ok {
		err = backup.ErrDepositInProgress
	}
	if err == nil {
		res, err = backup.RunBackup(ctx, cfg, dbStore, dbStore, backup.NewKyRecoveryClient(cfg.BackupAllowPrivateRecovery), appversion.String())
		release() // before log.Fatalf below, which skips defers
	}
	action, outcome, details := backup.Outcome(res, err)
	auditLogger.Observe(action, "", "cli", res.Manifest.CapsuleID, "backup", "", "kyidentity-cli", outcome, details)
	if err != nil {
		log.Fatalf("Backup: %v", err)
	}
	log.Print(describe(res))
}

// describe says where one run's capsule went.
func describe(res backup.Result) string {
	msg := fmt.Sprintf("capsule %s (%d bytes, sealed to recovery key %s)", res.Manifest.CapsuleID, res.SizeBytes, res.Manifest.RecoveryKeyID)
	if res.LocalPath != "" {
		msg += " written to " + res.LocalPath
	}
	if res.Receipt != nil {
		msg += fmt.Sprintf(" deposited with KyRecovery at %s; digest %s", res.Receipt.DepositedAt.Format(time.RFC3339), res.Receipt.Digest)
	}
	return msg
}

// backupLoop runs the schedule the admin set (or the KYIDENTITY_BACKUP_DEPOSIT_INTERVAL
// default). It checks every tick whether a run is due, so a schedule changed in the UI takes
// effect without a restart and a restart never loses its place: the last attempt is in the
// database. It starts nothing once sched ends; a run in progress then ends with work, at the
// shutdown's cancel phase, and records its failure before backupLoop returns.
func backupLoop(sched, work context.Context, cfg *config.Config, dbStore *store.Store, client backup.Depositor, auditLogger *audit.Logger, tick time.Duration) {
	// A hosted server is backed up by its operator, outside this process.
	if cfg.Tenancy == "multi" {
		switch names, err := backup.StoredSettings(dbStore); {
		case err != nil:
			log.Printf("[BACKUP] stored settings: %v", err)
		case len(names) > 0:
			log.Printf("[BACKUP] no scheduled backup runs on a hosted server; these stored settings are not used: %s", strings.Join(names, ", "))
		}
		return
	}
	// An install paired before the key was kept in the database shares it now, before
	// another replica's backup comes due and needs it.
	if _, err := backup.LoadRecoveryKey(cfg, dbStore); err != nil && !errors.Is(err, backup.ErrNotPaired) {
		log.Printf("[BACKUP] recovery key: %s", backup.AuditSafe(err.Error()))
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-sched.Done():
			return
		case <-ticker.C:
		}
		scheduledBackup(work, cfg, dbStore, client, auditLogger)
	}
}

// scheduledBackup runs one backup if the schedule says one is due. The schedule is read
// under the lease, and the run stamps its attempt before anything else: of two replicas
// that both tick while a run is due, the second finds the lease held or the run no longer
// due. The lease is renewed while the run lasts; losing it ends the run's context.
func scheduledBackup(work context.Context, cfg *config.Config, dbStore *store.Store, client backup.Depositor, auditLogger *audit.Logger) {
	ctx, release, ok, err := dbStore.HoldLease(work, backup.Lease, backup.LeaseTTL)
	if err != nil {
		log.Printf("[BACKUP] lease: %v", err)
	}
	if !ok {
		return
	}
	defer release()
	var res backup.Result
	next, on, err := backup.NextRun(cfg, dbStore)
	if err != nil {
		err = fmt.Errorf("the backup schedule could not be read: %w", err)
	} else if !on || time.Now().Before(next) {
		return
	} else {
		res, err = backup.RunBackup(ctx, cfg, dbStore, dbStore, client, appversion.String())
	}
	if errors.Is(err, backup.ErrNotPaired) {
		// Nothing to back up to is quiet. A pinned key this server cannot load, or a pin it
		// cannot read, is a backup that silently never runs.
		switch pinned, perr := backup.KeyPinned(dbStore); {
		case perr != nil:
			err = fmt.Errorf("the recovery key pin could not be read: %w", perr)
		case !pinned:
			return
		default:
			err = fmt.Errorf("a recovery key is pinned but this server has no recovery.pub, and takes the key from the database only when KYIDENTITY_RECOVERY_KEY_ID names it: %w", err)
		}
	}
	if errors.Is(err, backup.ErrNoDestination) {
		return
	}
	action, outcome, details := backup.Outcome(res, err)
	auditLogger.Observe(action, "", "system", res.Manifest.CapsuleID, "backup", "", "kyidentity-scheduler", outcome, details)
	if err != nil {
		log.Printf("[BACKUP] scheduled backup: %s", backup.AuditSafe(err.Error()))
		return
	}
	log.Printf("[BACKUP] scheduled %s", describe(res))
}

func stdinIsTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// restoreMarkerName is dropped into the restored data directory by `kysignon restore`
// and read once by the next start. It is the seam between unpacking a capsule and
// putting it into service: the restore command cannot reach the running server, and the
// server cannot otherwise tell a restored directory from the one it wrote itself.
const restoreMarkerName = "restored.json"

type restoreMarker struct {
	Capsule string `json:"capsule"`
	Service string `json:"service"`
	// Digest is the deposit-record SHA-256 the capsule was checked against; empty when the
	// operator accepted it unauthenticated.
	Digest     string    `json:"digest,omitempty"`
	RestoredAt time.Time `json:"restoredAt"`
}

// writeRestoreMarker records that this directory came out of a capsule. It holds no
// secret: the capsule name, the service name, the verified digest and the time.
func writeRestoreMarker(targetDir, capsulePath, service, digest string) error {
	body, err := json.Marshal(restoreMarker{Capsule: filepath.Base(capsulePath), Service: service, Digest: digest, RestoredAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	dataDir := filepath.Join(targetDir, "data")
	if _, err := os.Stat(dataDir); err != nil {
		// A capsule that unpacked no data directory is not something to paper over.
		return err
	}
	return os.WriteFile(filepath.Join(dataDir, restoreMarkerName), body, 0600)
}

// applyRestoreMarker invalidates the ephemeral credentials a restored snapshot carries
// and holds outbound provisioning until each connector has been reconciled. The marker
// is removed only after that has committed, so a crash midway repeats the work rather
// than skipping it.
func applyRestoreMarker(dataDir string, s *store.Store, auditLogger *audit.Logger) error {
	path := filepath.Join(dataDir, restoreMarkerName)
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var marker restoreMarker
	if err := json.Unmarshal(body, &marker); err != nil {
		// An unreadable marker still means a restore happened. Apply it.
		log.Printf("Restore marker at %s is unreadable (%v); applying the restore anyway", path, err)
	}
	event := restoredEvent(auditLogger, marker)
	apply := s.ApplyRestoredState
	if s.Postgres() { // which other servers may be using
		apply = s.ApplyRestoredStateUnmarked
	}
	report, err := apply(time.Now().UTC(), event.Row)
	if err != nil {
		return err
	}
	event.Committed()
	log.Print(describeRestore(report))
	log.Printf("Scheduled backup deposits are off; turn them back on (Disaster recovery, Schedule) once this server is the one in service")
	return os.Remove(path)
}

func restoredEvent(l *audit.Logger, marker restoreMarker) *audit.Pending {
	return l.Prepare("system.restored", "", "restore", "", "system", "", "", "success",
		map[string]any{"capsule": marker.Capsule, "restoredAt": marker.RestoredAt, "digest": marker.Digest, "authenticated": marker.Digest != ""})
}

func describeRestore(report store.RestoreReport) string {
	notices := ""
	if report.NoticesEnded > 0 {
		notices = fmt.Sprintf("; %d notice(s) or alert mail(s) of the backup won't be sent, as they may be out already", report.NoticesEnded)
	}
	return fmt.Sprintf("Restored directory applied: %d credential(s) invalidated, %d queued delivery/deliveries closed, %d directory password(s) discarded, %d back-channel logout(s) queued for the logins it ended and %d for whole persons, one for each app, provisioning held on %v until each is reconciled; review their stored credentials for rotation",
		report.Credentials, report.QueuedDeliveries, report.ADEntriesDiscarded, report.LogoutsQueued, report.PeopleLoggedOut, report.Connectors) + notices
}

// sha256Hex is a capsule's digest as KyRecovery records it at deposit.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readAuthenticCapsule returns the capsule's bytes only when they hash to wantDigest. The
// suite recovery public key is not secret, so a capsule that opens proves nothing about who
// sealed it; the digest KyRecovery recorded when this server deposited it does.
func readAuthenticCapsule(path, wantDigest string) ([]byte, error) {
	want := strings.ToLower(strings.TrimSpace(wantDigest))
	if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("-expect-digest must be the 64-hex-character SHA-256 from the deposit record, got %q", wantDigest)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(raw); got != want {
		return nil, fmt.Errorf("capsule digest is %s, the deposit record says %s; refusing a capsule this server did not deposit", got, want)
	}
	return raw, nil
}

// restore is the one place in this server that combines custodian shares and opens a capsule
// sealed to the suite key; the decrypt guard test pins that. It opens a private copy of raw,
// so the file cannot change between its digest check and the open.
func restore(raw []byte, targetDir, expectService string, shares []string, stdout io.Writer) error {
	dir, err := os.MkdirTemp("", "kyidentity-restore-") // mode 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "capsule.kycap")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return err
	}
	if err := recoveryclient.Restore(path, targetDir, expectService, shares, stdout); err != nil {
		return err
	}
	return backup.JoinDatabaseParts(targetDir)
}

const restoreUsage = "Usage: kyidentity restore -capsule <file.kycap> -to <dir> -expect-digest <sha256> [-service <name>] [-replace-database]\n\n" +
	"-expect-digest is the capsule's digest from KyRecovery's deposit record (or the one\n" +
	"export-capsule printed), checked before any share is read: anyone can seal a capsule to\n" +
	"the public recovery key. Custodian shares are read from stdin, one ky2-... share per\n" +
	"line, and never from the command line: argv is world-readable and lands in shell history.\n\n" +
	"With KYIDENTITY_DATABASE_URL[_FILE] set, the keys go to -to as always and the database is\n" +
	"loaded into Postgres, with the restored state applied in the same transaction. A Postgres\n" +
	"database that holds rows is refused unless -replace-database is given.\n\n"

// sessionsOn is a variable because tests share one database.
var sessionsOn = store.SessionsOn

func restoreCommand(args []string, stdin io.Reader, stdout, stderr io.Writer, prompt bool) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	capsulePath := fs.String("capsule", "", "path to the .kycap file")
	target := fs.String("to", "", "empty directory to restore into")
	service := fs.String("service", "", restoreServiceHelp())
	digest := fs.String("expect-digest", "", "SHA-256 of the capsule from KyRecovery's deposit record")
	unauthenticated := fs.Bool("accept-unauthenticated-capsule", false, "restore without -expect-digest: whoever could write the capsule file chooses the restored administrators and keys")
	replace := fs.Bool("replace-database", false, "Postgres only: replace every row of a database that is not empty, in the restore's one transaction")
	fs.Usage = func() {
		fmt.Fprint(stderr, restoreUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *capsulePath == "" || *target == "" {
		fs.Usage()
		return errors.New("-capsule and -to are required")
	}
	databaseURL, err := config.LoadDatabaseURL()
	if err != nil {
		return err
	}
	if *replace && databaseURL == "" {
		return errors.New("-replace-database applies only to a restore into Postgres (KYIDENTITY_DATABASE_URL)")
	}
	app := "kyidentity-restore-" + uuid.NewString()[:8]
	if databaseURL != "" {
		// While they can still be closed. A database that can't be reached fails the import below.
		if sessions, err := sessionsOn(databaseURL, app); err == nil && len(sessions) > 0 {
			fmt.Fprintf(stderr, "WARNING: %s If you can, stop this restore now and close them.%s\n", besideSessions(len(sessions)), nameSessions(sessions))
		}
	}
	var raw []byte
	switch {
	case *digest != "" && *unauthenticated:
		return errors.New("-expect-digest and -accept-unauthenticated-capsule contradict each other")
	case *digest != "":
		raw, err = readAuthenticCapsule(*capsulePath, *digest)
	case *unauthenticated:
		fmt.Fprintln(stderr, "WARNING: -accept-unauthenticated-capsule: this capsule's origin is unproven; anyone who could write it chose its administrators and keys.")
		raw, err = os.ReadFile(*capsulePath)
	default:
		fs.Usage()
		return errors.New("-expect-digest is required: take it from KyRecovery's deposit record for this capsule")
	}
	if err != nil {
		return err
	}
	if *service == "" {
		*service = os.Getenv("KYIDENTITY_APP_NAME")
	}
	if *service == "" {
		*service = config.DefaultAppName
	}
	if prompt {
		fmt.Fprintln(stderr, "Paste the custodian shares, one per line, then press Ctrl-D:")
	}
	shares, err := recoveryclient.ReadShares(stdin)
	if err != nil {
		return fmt.Errorf("reading shares: %w", err)
	}
	if len(shares) == 0 {
		return errors.New("no shares read from stdin")
	}
	if err := restore(raw, *target, *service, shares, stdout); err != nil {
		return err
	}
	if err := writeRestoreMarker(*target, *capsulePath, *service, strings.ToLower(strings.TrimSpace(*digest))); err != nil {
		return fmt.Errorf("restore unpacked but the restore marker could not be written (%v); the next start would treat the old sessions, tokens and queued deliveries as live", err)
	}
	if databaseURL != "" {
		return restoreIntoPostgres(databaseURL, *target, *capsulePath, strings.ToLower(strings.TrimSpace(*digest)), app, *replace, stdout)
	}
	fmt.Fprintln(stdout, "Restored. On first start the server invalidates the sessions, tokens and invitations this capsule contains, holds outbound provisioning until each connector is reconciled, and turns scheduled backup deposits off; turn them back on once this server is the one in service.")
	return nil
}

// restoreIntoPostgres loads the unpacked capsule's database into Postgres and applies the
// restored state with its audit row in the same transaction, so no replica ever sees the
// capsule's sessions. The SQLite file and the marker stay until that commits: a failure
// leaves Postgres unchanged and the directory as a SQLite restore would leave it.
func restoreIntoPostgres(databaseURL, target, capsulePath, digest, app string, replace bool, stdout io.Writer) error {
	dbPath := filepath.Join(target, "data", "kyidentity.db")
	restoreLogger := audit.NewLoggerWithHasher(nil, nil)
	event := restoredEvent(restoreLogger, restoreMarker{Capsule: filepath.Base(capsulePath), Digest: digest, RestoredAt: time.Now().UTC()})
	res, err := store.ImportSQLite(databaseURL, dbPath, store.ImportOptions{Replace: replace, Restored: event.Row, EndNotices: config.OwnSMTPIsMainWay(), App: app})
	if err != nil {
		return fmt.Errorf("loading the capsule's database into Postgres at %s failed; the database is unchanged: %w", pgdialect.Describe(databaseURL), err)
	}
	event.Committed()
	printCounts(stdout, res.Rows)
	fmt.Fprintln(stdout, describeRestore(res.Restore))
	if res.OtherSessions > 0 {
		fmt.Fprintln(stdout, plainLogouts(res.OtherSessions)+" If no server was started since, close the sessions and restore again with -replace-database to change that.")
	}
	for _, p := range []string{filepath.Join(target, "data", restoreMarkerName), dbPath} {
		if err := os.Remove(p); err != nil {
			return fmt.Errorf("the restore committed to Postgres, but %s could not be removed: %w; remove it before starting a server on this directory", p, err)
		}
	}
	fmt.Fprintf(stdout, "Restored into Postgres at %s; start the servers with -to's data directory for the keys. Scheduled backup deposits are off; turn them back on once this server is the one in service.\n", pgdialect.Describe(databaseURL))
	return nil
}

func printCounts(w io.Writer, rows map[string]int64) {
	for _, name := range slices.Sorted(maps.Keys(rows)) {
		fmt.Fprintf(w, "  %-36s %d\n", name, rows[name])
	}
}

const migrateUsage = "Usage: kyidentity migrate-to-postgres -from <kyidentity.db>\n\n" +
	"Copies a stopped server's SQLite database into the empty Postgres database named by\n" +
	"KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE, in one transaction. The file is\n" +
	"never modified. Going back is a restore of a capsule into SQLite.\n\n"

// migrateToPostgres is the one-way move of a SQLite install onto Postgres.
func migrateToPostgres(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("migrate-to-postgres", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "the SQLite database file (never modified)")
	fs.Usage = func() {
		fmt.Fprint(stderr, migrateUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" {
		fs.Usage()
		return errors.New("-from is required")
	}
	databaseURL, err := config.LoadDatabaseURL()
	if err != nil {
		return err
	}
	if databaseURL == "" {
		return errors.New("set KYIDENTITY_DATABASE_URL or KYIDENTITY_DATABASE_URL_FILE to the Postgres database to migrate into")
	}
	where := pgdialect.Describe(databaseURL)
	res, err := store.ImportSQLite(databaseURL, *from, store.ImportOptions{})
	if err != nil {
		return fmt.Errorf("migration into %s failed; the database is unchanged: %w", where, err)
	}
	printCounts(stdout, res.Rows)
	got, err := store.PostgresRowCounts(databaseURL)
	if err != nil {
		return fmt.Errorf("the migration committed, but counting the rows in %s failed: %w", where, err)
	}
	if err := sameCounts(res.Rows, got); err != nil {
		return fmt.Errorf("the migration committed, but %w; do not start a server on %s", err, where)
	}
	fmt.Fprintf(stdout, "Migrated %d tables into %s; every table's row count matches the file. Set KYIDENTITY_DATABASE_URL on the server and start it.\n", len(got), where)
	return nil
}

// sameCounts refuses unless both sides count the same rows in the same tables.
func sameCounts(file, pg map[string]int64) error {
	names := map[string]bool{}
	for name := range file {
		names[name] = true
	}
	for name := range pg {
		names[name] = true
	}
	var wrong []string
	for _, name := range slices.Sorted(maps.Keys(names)) {
		want, inFile := file[name]
		got, inPG := pg[name]
		if !inFile || !inPG || want != got {
			wrong = append(wrong, fmt.Sprintf("%s: file %d, Postgres %d", name, want, got))
		}
	}
	if len(wrong) > 0 {
		return fmt.Errorf("the row counts differ (%s)", strings.Join(wrong, "; "))
	}
	return nil
}

func runRestore(args []string) {
	if err := restoreCommand(args, os.Stdin, os.Stdout, os.Stderr, stdinIsTerminal()); err != nil {
		log.Fatalf("Restore: %v", err)
	}
}

func restoreServiceHelp() string {
	return "expected service name (default: $KYIDENTITY_APP_NAME or " + config.DefaultAppName + ")"
}

// purgeExpired deletes rows past their use. Every table here is written by unauthenticated
// or per-request paths, so none may grow without bound; a failed purge is retried next tick.
// Every replica runs it each tick with no lease: each purge is one idempotent DELETE of
// expired rows, so passes that overlap delete each row once
// (TestHousekeepingPurgesOnEveryReplicaAtOnce). auditRetention is how long audit events,
// resolved alerts and finished alert mails stay (KYIDENTITY_AUDIT_RETENTION).
func purgeExpired(s *store.Store, now time.Time, auditRetention time.Duration) error {
	purges := []struct {
		name string
		run  func() error
	}{
		{"sessions", s.CleanupExpiredSessions},
		{"MFA tokens", s.DeleteExpiredMFATokens},
		{"login failure counters", s.DeleteExpiredLoginFailures},
		{"authorization codes", s.DeleteExpiredAuthorizationCodes},
		{"device codes", s.DeleteExpiredDeviceCodes},
		{"issued tokens", s.DeleteExpiredIssuedTokens},
		{"device pairing tokens", s.DeleteExpiredDevicePairingTokens},
		{"account tokens", s.DeleteExpiredAccountTokens},
		{"recovery proofs and send budgets", s.DeleteExpiredRecoveryRows},
		{"mail results", s.DeleteOldMailResults},
		{"MFA challenges", s.DeleteExpiredMFAChallenges},
		{"WebAuthn challenges", s.DeleteExpiredWebAuthnChallenges},
		{"step-up tokens", s.DeleteExpiredStepUpTokens},
		{"expired keyring transfers", s.DeleteExpiredKeyringTransfers},
		{"forward-auth codes and sessions", s.DeleteExpiredForwardRows},
		{"delivered sync events", func() error { return s.DeleteDeliveredSyncEvents(now.Add(-7 * 24 * time.Hour)) }},
		{"logout deliveries", func() error { return s.Platform().DeleteLogoutDeliveriesOlderThan(now.Add(-7 * 24 * time.Hour)) }},
		{"old untold logouts", func() error { return s.Platform().GiveUpOldLogouts(now) }},
		{"failed logouts", func() error { return s.Platform().RequeueFailedLogouts() }},
		{"app session links", func() error { return s.Platform().DeleteExpiredAppSessionLinks(now) }},
		{"audit events", func() error { return s.DeleteAuditEventsOlderThan(now.Add(-auditRetention)) }},
		{"alerts", func() error { return s.DeleteAlertsOlderThan(now.Add(-auditRetention)) }},
		{"facts kept beside the audit trail", func() error { return s.DeleteOldAuditFacts(now) }},
		{"held notices", func() error { return s.DeleteHeldNoticesOlderThan(now.Add(-30 * 24 * time.Hour)) }},
		{"notices of new keyring devices", func() error { return s.DeleteKeyringNoticesOlderThan(now.Add(-store.KeyringNoticeLife)) }},
		{"organisations no app reports any more", func() error { return s.Platform().DeleteOldUnknownOrgs(now.Add(-store.UnknownOrgLife)) }},
		{"platform API answers", func() error { return s.Platform().DeleteExpiredPlatformRequests(now) }},
		{"delivered platform events", func() error { return s.Platform().DeleteDeliveredPlatformEvents(now.Add(-7 * 24 * time.Hour)) }},
		{"orphaned launcher icons", func() error { _, err := s.DeleteOrphanedLauncherIcons(time.Hour); return err }},
		{"office networks of erased orgs", s.DeleteErasedOrgOfficeNetworks},
	}
	var errs []error
	for _, p := range purges {
		if err := p.run(); err != nil {
			log.Printf("Housekeeping: purge %s: %v", p.name, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// runAttestationHousekeeping refreshes the attestation caches whenever the status list is
// stale or this replica claimed the daily sweep, then sweeps if it did. A sweep that fails
// gives its claim back, so the fetch and the sweep are retried next tick.
func runAttestationHousekeeping(stale bool, claimSweep func() bool, refresh, sweep func()) {
	due := claimSweep()
	if stale || due {
		refresh()
	}
	if due {
		sweep()
	}
}

// fetchClient refuses redirects: a 3xx fails as non-2xx instead of leaving the pinned host.
var fetchClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// httpFetch GETs url for the attestation caches; the body is capped at 4 MiB.
func httpFetch(url string) ([]byte, http.Header, error) {
	resp, err := fetchClient.Get(url)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	return body, resp.Header, nil
}

// requireLockedBootloader reads the admin policy per grade. A failed read keeps the
// requirement on: an error may only downgrade a grade, never relax the policy.
func requireLockedBootloader(read func() (store.AttestationSettings, error), warn func(string, ...any)) func() bool {
	return func() bool {
		s, err := read()
		if err != nil {
			warn("attestation settings unreadable, requiring locked bootloader: %v", err)
			return true
		}
		return s.RequireLockedBootloader
	}
}

// sweepRequireLocked is the sweep's bootloader policy. Unlike registration it does not fail
// closed on a read error: a downgrade needs re-pairing to undo, so unknown state downgrades no one.
func sweepRequireLocked(read func() (store.AttestationSettings, error), warn func(string, ...any)) bool {
	s, err := read()
	if err != nil {
		warn("attestation sweep: settings unreadable, skipping bootloader check: %v", err)
		return false
	}
	return s.RequireLockedBootloader
}
