package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/capsule"
	"github.com/Busnes-app/ky-primitives/keyfile"
	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/ky-primitives/recoverykey"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// This package is KyIdentity's adapter over ky-primitives/recoveryclient: what to seal
// (payload.go), the drill's application checks (drill.go), and the glue below that maps the
// store, the deployment key and the config onto the lib's interfaces. Behaviour lives in the
// lib; nothing here decides anything about keys, destinations or schedules.

// Aliases so handlers and the CLI read the lib's types under the names they already use.
type (
	RecoveryKey   = recoveryclient.RecoveryKey
	Receipt       = recoveryclient.Receipt
	Result        = recoveryclient.Result
	PairingResult = recoveryclient.PairingResult
	Depositor     = recoveryclient.Depositor
	Payload       = recoveryclient.Payload
	File          = recoveryclient.File
	LocalCopy     = recoveryclient.LocalCopy
	DrillResult   = recoveryclient.DrillResult
	CheckItem     = recoveryclient.Check
	Client        = recoveryclient.Client
)

var (
	ErrNotPaired           = recoveryclient.ErrNotPaired
	ErrRecoveryKeyMismatch = recoveryclient.ErrKeyMismatch
	ErrKeyPinMissing       = recoveryclient.ErrKeyPinMissing
	ErrNoDestination       = recoveryclient.ErrNoDestination
	ErrDepositInProgress   = recoveryclient.ErrInProgress
	ErrReceiptUnrecorded   = recoveryclient.ErrReceiptUnrecorded
	ErrRemote              = recoveryclient.ErrRemote
	ErrBadInterval         = recoveryclient.ErrBadInterval
	TooLargeMessage        = recoveryclient.TooLargeMessage
)

// Sanitisers are wrapped as functions, not re-exported as variables, so nothing in the
// package can reassign them.
func AuditSafe(s string) string             { return recoveryclient.AuditSafe(s) }
func FilenameSafe(s string) string          { return recoveryclient.FilenameSafe(s) }
func RecoveryKeyPath(dataDir string) string { return recoveryclient.RecoveryKeyPath(dataDir) }

// privateSwitch names the deployment's own switch in refusals the lib phrases generically,
// so the operator reads what to flip.
func privateSwitch(err error) error {
	if err != nil && strings.Contains(err.Error(), "private-destination option") {
		return fmt.Errorf("%w (set KYIDENTITY_BACKUP_ALLOW_PRIVATE_RECOVERY=true for a KyRecovery on your own network)", err)
	}
	return err
}

// recoveryTokenLabel is the domain-separation label the sealed KyRecovery token has always
// been encrypted under. Changing it would orphan every live pairing.
const recoveryTokenLabel = "kysignon:setting:kyrecovery_token"

// Lease names the database lease one backup run holds, so replicas never run two at once;
// DrillLease does the same for the restore drill. Both are held with store.HoldLease, which
// renews every LeaseTTL/4, so a holder that dies delays the next run by at most LeaseTTL.
const (
	Lease      = "backup"
	DrillLease = "restore-drill"
)

// LeaseTTL bounds how long a dead replica can hold a backup or drill lease.
const LeaseTTL = 2 * time.Minute

// SettingsStore is the slice of the store this adapter needs; *store.Store satisfies it.
type SettingsStore interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	DeleteSetting(key string) error
}

// pairingKeys are the rows one pairing and its key pin span. They are read in one
// statement, so a concurrent unpair and re-pair on another replica can never pair one
// pairing's URL with another's token or one pin's key with another's topology.
var pairingKeys = []string{"kyrecovery_url", "kyrecovery_token_enc", "kyrecovery_key_id",
	"kyrecovery_threshold", "kyrecovery_total_shares", settingRecoveryPublicKey}

// StoredSettings names the backup settings the database holds, never their values.
func StoredSettings(s *store.Store) ([]string, error) {
	keys := append(slices.Clone(pairingKeys), "backup_interval_sec")
	rows, err := s.GetSettings(keys...)
	return slices.DeleteFunc(keys, func(k string) bool { _, ok := rows[k]; return !ok }), err
}

// coherent serves pairingKeys from one read taken on first use, for one operation. Other
// keys and every write pass through; a write to a pairing key updates what it serves.
type coherent struct {
	s      SettingsStore
	rows   map[string]string
	err    error
	loaded bool
}

// Coherent wraps s for one operation's pairing reads. Inside EditSettings the transaction
// already serialises them, and they are read key by key.
func Coherent(s SettingsStore) SettingsStore {
	if c, ok := s.(*coherent); ok {
		return c
	}
	return &coherent{s: s}
}

func (c *coherent) load() error {
	if !c.loaded {
		c.loaded = true
		if multi, ok := c.s.(interface {
			GetSettings(keys ...string) (map[string]string, error)
		}); ok {
			c.rows, c.err = multi.GetSettings(pairingKeys...)
		} else {
			c.rows = map[string]string{}
			for _, k := range pairingKeys {
				v, err := c.s.GetSetting(k)
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				if err != nil {
					c.err = err
					break
				}
				c.rows[k] = v
			}
		}
	}
	return c.err
}

func (c *coherent) GetSetting(k string) (string, error) {
	if !slices.Contains(pairingKeys, k) {
		return c.s.GetSetting(k)
	}
	if err := c.load(); err != nil {
		return "", err
	}
	v, ok := c.rows[k]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}

func (c *coherent) SetSetting(k, v string) error {
	if err := c.s.SetSetting(k, v); err != nil {
		return err
	}
	if c.loaded && c.err == nil && slices.Contains(pairingKeys, k) {
		c.rows[k] = v
	}
	return nil
}

func (c *coherent) DeleteSetting(k string) error {
	if err := c.s.DeleteSetting(k); err != nil {
		return err
	}
	if c.loaded && c.err == nil {
		delete(c.rows, k)
	}
	return nil
}

// settings maps the store onto recoveryclient.Settings, translating not-found.
type settings struct{ s SettingsStore }

func (a settings) Get(k string) (string, error) {
	v, err := a.s.GetSetting(k)
	if errors.Is(err, store.ErrNotFound) {
		return "", recoveryclient.ErrNotFound
	}
	return v, err
}
func (a settings) Set(k, v string) error { return a.s.SetSetting(k, v) }
func (a settings) Delete(k string) error { return a.s.DeleteSetting(k) }

// sealer wraps the deployment-key AEAD this server has always sealed the token with, so a
// pairing stored before the lib existed keeps opening.
type sealer struct{ key []byte }

func newSealer(encryptionKey []byte) sealer {
	return sealer{key: crypto.DeriveKey(encryptionKey, recoveryTokenLabel)}
}
func (s sealer) Seal(plain []byte) (string, error)  { return crypto.EncryptAESGCM(s.key, plain) }
func (s sealer) Open(sealed string) ([]byte, error) { return crypto.DecryptAESGCM(s.key, sealed) }

// ValidateRecoveryURL is the URL rule for where this server sends a capsule.
func ValidateRecoveryURL(raw string, allowPrivate bool) error {
	return privateSwitch(recoveryclient.ValidateURL(raw, allowPrivate))
}

// NewKyRecoveryClient builds the client with this deployment's private-destination choice.
func NewKyRecoveryClient(allowPrivate bool) *Client {
	return recoveryclient.NewClient(recoveryclient.Options{AllowPrivate: allowPrivate})
}

// The recovery public key also lives in the settings, sealed under the encryption key, so
// a replica that did not do the pairing has it. The settings alone never choose the key:
// whoever can write the database can put back an older sealed copy and its ID, so the copy
// is used only when KYIDENTITY_RECOVERY_KEY_ID, which they cannot write, names it.
const (
	settingRecoveryPublicKey = "kyrecovery_public_key"
	recoveryPublicKeyLabel   = "kyidentity:setting:kyrecovery_public_key"
)

// ErrKeyRefused is a recovery key this server's configuration does not accept.
var ErrKeyRefused = errors.New("recovery key refused")

// accepted holds a key to KYIDENTITY_RECOVERY_KEY_ID. Replicas must set it: one of them
// may hold a recovery.pub from before a rotation, which a rolled-back pin would match.
func accepted(cfg *config.Config, id string) error {
	switch {
	case cfg.RecoveryKeyID == id:
		return nil
	case cfg.RecoveryKeyID != "":
		return fmt.Errorf("%w: KYIDENTITY_RECOVERY_KEY_ID names %s, not %s", ErrKeyRefused, cfg.RecoveryKeyID, id)
	case cfg.Replicated:
		return fmt.Errorf("%w: set KYIDENTITY_RECOVERY_KEY_ID on every replica; this one holds key %s, check it against KyRecovery", ErrKeyRefused, id)
	}
	return nil
}

// ErrTopologyChanged is the pinned key offered again with a different k-of-n. The split a
// key was made with does not change, so a different one is a mistake or a forgery. The error
// normally returned is a *TopologyError naming the pinned split, also matching fs.ErrExist.
// An unreadable stored split returns only ErrTopologyChanged.
var ErrTopologyChanged = errors.New("this recovery key is already pinned with a different custodian topology")

// TopologyError says which k-of-n the key is pinned with. Both are public: the ceremony page
// shows them, and they are on the backup page.
type TopologyError struct{ Threshold, TotalShares int }

func (e *TopologyError) Error() string {
	return fmt.Sprintf("this recovery key is already pinned as %d of %d custodian cards", e.Threshold, e.TotalShares)
}
func (e *TopologyError) Is(target error) bool { return target == ErrTopologyChanged }
func (e *TopologyError) Unwrap() error        { return fs.ErrExist }

func StoreRecoveryKey(cfg *config.Config, s SettingsStore, k RecoveryKey) error {
	s = Coherent(s)
	if cfg.RecoveryKeyID != "" {
		if err := accepted(cfg, k.Public.ID()); err != nil {
			return err
		}
	}
	// The lib re-sets the topology for the pinned key; it is written once here.
	if pinned, err := s.GetSetting("kyrecovery_key_id"); err == nil && pinned == k.Public.ID() {
		var have [2]string
		for i, setting := range []string{"kyrecovery_threshold", "kyrecovery_total_shares"} {
			if have[i], err = s.GetSetting(setting); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		threshold, terr := strconv.Atoi(have[0])
		total, nerr := strconv.Atoi(have[1])
		if (have[0] != "" && have[0] != strconv.Itoa(k.Threshold)) || (have[1] != "" && have[1] != strconv.Itoa(k.TotalShares)) {
			if terr != nil || nerr != nil {
				return ErrTopologyChanged // stored but unreadable: still never rewritten
			}
			return &TopologyError{Threshold: threshold, TotalShares: total}
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := recoveryclient.StoreRecoveryKey(cfg.DataDir, settings{s}, k); err != nil {
		return err
	}
	return sealRecoveryKey(cfg, s, k)
}

func sealRecoveryKey(cfg *config.Config, s SettingsStore, k RecoveryKey) error {
	sealed, err := crypto.EncryptAESGCM(crypto.DeriveKey(cfg.EncryptionKey, recoveryPublicKeyLabel), k.Public.Bytes())
	if err != nil {
		return err
	}
	return s.SetSetting(settingRecoveryPublicKey, sealed)
}

// LoadRecoveryKey returns the pinned key, if the configuration accepts it. When
// recovery.pub is absent it is first written from the settings copy, if that copy is the
// pinned key and the configured one; an install paired before the copy existed gains one
// here. The file is still what the pin is checked against.
func LoadRecoveryKey(cfg *config.Config, s SettingsStore) (RecoveryKey, error) {
	s = Coherent(s)
	if err := shareRecoveryKey(cfg, s); err != nil {
		return RecoveryKey{}, err
	}
	k, err := recoveryclient.LoadRecoveryKey(cfg.DataDir, settings{s})
	if err != nil {
		return RecoveryKey{}, err
	}
	if err := accepted(cfg, k.Public.ID()); err != nil {
		return RecoveryKey{}, err
	}
	return k, nil
}

func shareRecoveryKey(cfg *config.Config, s SettingsStore) error {
	path := RecoveryKeyPath(cfg.DataDir)
	sealed, err := s.GetSetting(settingRecoveryPublicKey)
	if errors.Is(err, store.ErrNotFound) {
		k, err := recoveryclient.LoadRecoveryKey(cfg.DataDir, settings{s})
		if err != nil {
			return nil // not paired, or a file the pin rejects: the caller's load reports it
		}
		return sealRecoveryKey(cfg, s, k)
	}
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	raw, err := crypto.DecryptAESGCM(crypto.DeriveKey(cfg.EncryptionKey, recoveryPublicKeyLabel), sealed)
	if err != nil {
		return errors.New("the stored recovery public key does not open under this encryption key")
	}
	pub, err := recoverykey.ParsePublicKey(raw)
	if err != nil {
		return err
	}
	if pub.ID() != cfg.RecoveryKeyID {
		return nil // not the key this server is configured for
	}
	if pinned, err := s.GetSetting("kyrecovery_key_id"); err != nil || pinned != pub.ID() {
		return nil // a copy of a key that is no longer pinned
	}
	if err := keyfile.Store(path, raw, keyfile.Raw); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// ParsePinRequest turns the pasted public key and its k-of-n into a RecoveryKey.
func ParsePinRequest(publicKeyB64 string, threshold, total int) (RecoveryKey, error) {
	return recoveryclient.ParsePinRequest(publicKeyB64, threshold, total)
}

func StorePairing(s SettingsStore, encryptionKey []byte, serverURL, token string) error {
	return recoveryclient.StorePairing(settings{s}, newSealer(encryptionKey), serverURL, token)
}

func LoadPairing(cfg *config.Config, s SettingsStore) (recoveryclient.Pairing, error) {
	s = Coherent(s)
	if err := shareRecoveryKey(cfg, s); err != nil {
		return recoveryclient.Pairing{}, err
	}
	p, err := recoveryclient.LoadPairing(cfg.DataDir, settings{s}, newSealer(cfg.EncryptionKey))
	if err != nil {
		return recoveryclient.Pairing{}, err
	}
	if err := accepted(cfg, p.Key.Public.ID()); err != nil {
		return recoveryclient.Pairing{}, err
	}
	return p, nil
}

// KeyPinned reports whether the settings pin a recovery key, whether or not this server
// holds its recovery.pub. A read that fails is an error, never "not pinned".
func KeyPinned(s SettingsStore) (bool, error) {
	_, err := Coherent(s).GetSetting("kyrecovery_key_id")
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// HasPairing reports whether a KyRecovery pairing is stored. A read that fails is an error,
// never "unpaired".
func HasPairing(s SettingsStore) (bool, error) {
	c := Coherent(s).(*coherent)
	if err := c.load(); err != nil {
		return false, err
	}
	return recoveryclient.HasPairing(settings{c}), nil
}

func ClearPairing(s SettingsStore) error { return recoveryclient.ClearPairing(settings{s}) }
func LastDeposit(s SettingsStore) (Receipt, bool, error) {
	return recoveryclient.LastDeposit(settings{s})
}

// Seal writes a capsule for the given payload members, sealed to key.
func Seal(serviceName, appVersion string, files []File, deps, recipe map[string]any, key RecoveryKey) ([]byte, capsule.Manifest, error) {
	return recoveryclient.Seal(Payload{ServiceName: serviceName, AppVersion: appVersion, Files: files, Dependencies: deps, VerificationRecipe: recipe}, key)
}

// ListLocalCopies only reads. Renaming legacy files and pruning happen in RunBackup, under
// the backup lease, so a directory every replica shares has one writer at a time.
func ListLocalCopies(dir, appName string) ([]LocalCopy, error) {
	return recoveryclient.ListLocalCopies(dir, appName)
}

func migrateLegacyLocalCopies(dir, appName string) error {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	legacyPrefix := FilenameSafe(appName) + "-"
	legacyName := regexp.MustCompile(`^` + regexp.QuoteMeta(legacyPrefix+"cap-"+appName+"-") + `[0-9]+\.kycap$`)
	for _, entry := range entries {
		if entry.IsDir() || !legacyName.MatchString(entry.Name()) {
			continue
		}
		oldPath := filepath.Join(dir, entry.Name())
		newPath := filepath.Join(dir, recoveryclient.LocalPrefix(appName)+entry.Name()[len(legacyPrefix):])
		if _, err := os.Stat(newPath); err == nil {
			return fmt.Errorf("migrate legacy local copy %s: destination already exists", entry.Name())
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(oldPath, newPath); err != nil {
			return fmt.Errorf("migrate legacy local copy %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func Interval(cfg *config.Config, s SettingsStore) (time.Duration, error) {
	return recoveryclient.Interval(cfg.BackupDepositInterval, settings{s})
}

func SetInterval(s SettingsStore, sec int64) error {
	return recoveryclient.SetInterval(settings{s}, sec)
}

func NextRun(cfg *config.Config, s SettingsStore) (time.Time, bool, error) {
	return recoveryclient.NextRun(cfg.BackupDepositInterval, settings{s})
}

// RunBackup seals the instance once and delivers to every configured destination. The caller
// holds Lease; ctx reaches only the upload.
func RunBackup(ctx context.Context, cfg *config.Config, s SettingsStore, snap Snapshotter, client Depositor, appVersion string) (Result, error) {
	s = Coherent(s)
	if err := migrateLegacyLocalCopies(cfg.BackupDir, cfg.AppName); err != nil {
		return Result{}, err
	}
	if err := shareRecoveryKey(cfg, s); err != nil {
		return Result{}, err
	}
	return recoveryclient.Run(ctx, recoveryclient.RunConfig{
		DataDir: cfg.DataDir, AppName: cfg.AppName, AppVersion: appVersion,
		BackupDir: cfg.BackupDir, Keep: cfg.BackupKeep, Sealer: newSealer(cfg.EncryptionKey),
	}, settings{s}, func() (Payload, error) {
		// The lib has loaded the key it will seal to by now; refuse here, after the
		// attempt is stamped, so a refused key is not retried every minute.
		if _, err := LoadRecoveryKey(cfg, s); err != nil {
			return Payload{}, err
		}
		p, err := CollectSealable(cfg, snap, appVersion)
		if err != nil {
			return Payload{}, err
		}
		// A run whose lease ended during the snapshot neither seals nor writes a local copy:
		// another replica may hold the lease, and the backup directory, by now.
		if ctx.Err() != nil {
			return Payload{}, context.Cause(ctx)
		}
		return *p, nil
	}, client)
}

// Outcome classifies a run for the audit log.
func Outcome(res Result, err error) (action, outcome string, details map[string]any) {
	return recoveryclient.Outcome(res, err)
}
