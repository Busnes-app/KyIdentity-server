package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/capsule"
	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/store"
	_ "modernc.org/sqlite"
)

// RunRestoreDrill proves the backup pipeline: recoveryclient.Drill seals the payload to a
// throwaway key, opens it into a 0700 scratch directory under dataDir, and this function
// adds KyIdentity's own checks: required files present, SQLite integrity and application
// records, MFA secrets decrypt and the signing key issues a verifiable token. A separate
// check reports whether the suite key is pinned; the drill itself never touches it.
func RunRestoreDrill(ctx context.Context, dataDir, serviceName, appVersion string, files []File, deps, recipe map[string]any, pinned RecoveryKey) (*DrillResult, error) {
	payload := Payload{ServiceName: serviceName, AppVersion: appVersion, Files: files, Dependencies: deps, VerificationRecipe: recipe}
	if recipe == nil {
		recipe = map[string]any{}
	}
	result, err := recoveryclient.Drill(ctx, dataDir, payload, func(scratchDir string, opened capsule.Manifest) []CheckItem {
		recipe, _ := opened.VerificationRecipe.(map[string]any)
		result := &DrillResult{}
		// The restore command joins a split database the same way before anything reads it.
		if err := JoinDatabaseParts(scratchDir); err != nil {
			return []CheckItem{{Name: "Database Parts", Passed: false, Message: AuditSafe(err.Error())}}
		}
		// 2. Verify Required Files
		if reqFiles := stringList(recipe["required_files"]); len(reqFiles) > 0 {
			allFound := true
			for _, pathStr := range reqFiles {
				fullPath, err := drillPath(scratchDir, pathStr)
				if err != nil {
					allFound = false
					result.Passed = false
					result.Checks = append(result.Checks, CheckItem{
						Name:    fmt.Sprintf("Required File: %s", pathStr),
						Passed:  false,
						Message: "Recipe path escapes scratch directory",
					})
					continue
				}
				fi, err := os.Stat(fullPath)
				if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
					allFound = false
					result.Passed = false
					result.Checks = append(result.Checks, CheckItem{
						Name:    fmt.Sprintf("Required File: %s", pathStr),
						Passed:  false,
						Message: "File missing or empty in unpacked capsule",
					})
				}
			}
			if allFound && len(reqFiles) > 0 {
				result.Checks = append(result.Checks, CheckItem{
					Name:    "Required Files",
					Passed:  true,
					Message: fmt.Sprintf("All %d required files verified", len(reqFiles)),
				})
			}
		}

		// 3. SQLite Integrity Check
		if checkDB, ok := recipe["check_sqlite_integrity"].(bool); ok && checkDB {
			sqlitePaths := stringList(recipe["sqlite_paths"])
			if len(sqlitePaths) == 0 {
				result.Passed = false
				result.Checks = append(result.Checks, CheckItem{
					Name:    "SQLite Verification",
					Passed:  false,
					Message: "Recipe requires a SQLite integrity check but names no database",
				})
			}
			{
				for _, dbRelPath := range sqlitePaths {
					fullDBPath, err := drillPath(scratchDir, dbRelPath)
					if err != nil {
						result.Passed = false
						result.Checks = append(result.Checks, CheckItem{
							Name:    fmt.Sprintf("DB Integrity Check: %s", dbRelPath),
							Passed:  false,
							Message: "Recipe path escapes scratch directory",
						})
						continue
					}
					if fi, err := os.Stat(fullDBPath); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
						result.Passed = false
						result.Checks = append(result.Checks, CheckItem{
							Name:    fmt.Sprintf("SQLite Open: %s", dbRelPath),
							Passed:  false,
							Message: "Extracted database is missing or empty",
						})
						continue
					}

					db, err := sql.Open("sqlite", fullDBPath)
					if err != nil {
						result.Passed = false
						result.Checks = append(result.Checks, CheckItem{
							Name:    fmt.Sprintf("SQLite Open: %s", dbRelPath),
							Passed:  false,
							Message: fmt.Sprintf("Failed to open extracted DB: %v", err),
						})
						continue
					}

					// Run PRAGMA integrity_check
					var integrityResult string
					row := db.QueryRowContext(ctx, "PRAGMA integrity_check;")
					if err := row.Scan(&integrityResult); err != nil || integrityResult != "ok" {
						result.Passed = false
						result.Checks = append(result.Checks, CheckItem{
							Name:    fmt.Sprintf("DB Integrity Check: %s", dbRelPath),
							Passed:  false,
							Message: fmt.Sprintf("Integrity failure (%s): %v", integrityResult, err),
						})
					} else {
						var tableCount int
						_ = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table';").Scan(&tableCount)

						result.Checks = append(result.Checks, CheckItem{
							Name:    fmt.Sprintf("DB Integrity Check: %s", dbRelPath),
							Passed:  true,
							Message: fmt.Sprintf("SQLite PRAGMA integrity_check passed (found %d tables)", tableCount),
						})

						// integrity_check only proves the file is not corrupt. A restore is
						// only useful if the identity records are actually in it.
						checkApplicationRecords(ctx, db, dbRelPath, recipe, result)
					}
					_ = db.Close()
				}
			}
		}

		// 4. Prove the restored bytes are usable, not merely present. This is the difference
		// between a drill and a recovery test: encrypted MFA state that cannot be decrypted and
		// a signing key that cannot mint a token both survive every check above unnoticed.
		proveRestoreIsUsable(ctx, scratchDir, recipe, result)

		return result.Checks
	})
	if err != nil {
		return nil, err
	}
	pin := CheckItem{Name: "Recovery Key", Passed: true, Message: fmt.Sprintf("Sealing to recovery key %s (%d-of-%d custodians)", shortID(pinned), pinned.Threshold, pinned.TotalShares)}
	if pinned.Public.IsZero() {
		pin = CheckItem{Name: "Recovery Key", Passed: false, Message: ErrNotPaired.Error()}
		result.Passed = false
		if result.ErrorMessage == "" {
			result.ErrorMessage = pin.Message
		}
	}
	result.Checks = append([]CheckItem{pin}, result.Checks...)
	return result, nil
}

func shortID(k RecoveryKey) string {
	if k.Public.IsZero() {
		return "-"
	}
	id := k.Public.ID()
	if len(id) > 16 {
		id = id[:16]
	}
	return id
}

var errRecipePathEscapes = errors.New("recipe path escapes scratch directory")

// drillPath resolves rel inside root, refusing absolute paths, traversal, NUL/backslash/URI
// characters, and any symlink component along the path.
func drillPath(root, rel string) (string, error) {
	if rel == "" || strings.ContainsAny(rel, "\\\x00?#") || !filepath.IsLocal(rel) {
		return "", errRecipePathEscapes
	}
	cleanRel := filepath.Clean(rel)
	if cleanRel == "." || cleanRel == ".." {
		return "", errRecipePathEscapes
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(realRoot, cleanRel)
	relCheck, err := filepath.Rel(realRoot, full)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", errRecipePathEscapes
	}
	cur := realRoot
	for _, part := range strings.Split(cleanRel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errRecipePathEscapes
		}
	}
	return full, nil
}

func checkApplicationRecords(ctx context.Context, db *sql.DB, dbRelPath string, recipe map[string]interface{}, result *DrillResult) {
	for _, table := range stringList(recipe["required_tables"]) {
		{
			var rows int
			err := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&rows)
			if err != nil || rows != 1 {
				result.Passed = false
				result.Checks = append(result.Checks, CheckItem{
					Name:    fmt.Sprintf("Table Present: %s", table),
					Passed:  false,
					Message: fmt.Sprintf("Table %q is missing from the restored database", table),
				})
			}
		}
	}

	if requireAdmin, ok := recipe["require_any_admin"].(bool); ok && requireAdmin {
		var admins int
		err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&admins)
		passed := err == nil && admins > 0
		if !passed {
			result.Passed = false
		}
		msg := fmt.Sprintf("%d active administrator(s) present in the restored directory", admins)
		if err != nil {
			msg = fmt.Sprintf("Could not read the restored user directory: %v", err)
		} else if admins == 0 {
			msg = "The restored directory has no active administrator; nobody could log in after a restore"
		}
		result.Checks = append(result.Checks, CheckItem{
			Name:    fmt.Sprintf("Administrator Directory: %s", dbRelPath),
			Passed:  passed,
			Message: msg,
		})
	}
}

// stringList reads a recipe list that may be []string (an in-process capsule) or
// []interface{} (the same recipe after a JSON round trip). Asserting only one of the two
// silently skipped every check whose list came from the other path.
func stringList(v interface{}) []string {
	switch typed := v.(type) {
	case []string:
		return typed
	case []interface{}:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			out = append(out, fmt.Sprintf("%v", item))
		}
		return out
	default:
		return nil
	}
}

// proveRestoreIsUsable loads the restored key material and exercises it against the restored
// database: decrypt what the service must decrypt on the next login, and sign and verify a
// token the way the token endpoint would. Everything here is read-only and confined to the
// drill sandbox.
func proveRestoreIsUsable(ctx context.Context, scratchDir string, recipe map[string]interface{}, result *DrillResult) {
	fail := func(name, msg string) {
		result.Passed = false
		result.Checks = append(result.Checks, CheckItem{Name: name, Passed: false, Message: msg})
	}
	pass := func(name, msg string) {
		result.Checks = append(result.Checks, CheckItem{Name: name, Passed: true, Message: msg})
	}

	if secretPath, _ := recipe["secret_key_file"].(string); secretPath != "" {
		fullSecret, err := drillPath(scratchDir, secretPath)
		if err != nil {
			fail("Session Secret Restored", fmt.Sprintf("Recipe path %s escapes scratch directory", secretPath))
		} else if data, err := os.ReadFile(fullSecret); err != nil || len(data) != config.KeyLength {
			fail("Session Secret Restored",
				fmt.Sprintf("%s is missing or not %d bytes; every session and CSRF token would be invalidated by a restore", secretPath, config.KeyLength))
		} else {
			pass("Session Secret Restored", "Session and CSRF secret recovered intact")
		}
	}

	if prove, _ := recipe["prove_secret_decryption"].(bool); prove {
		proveSecretDecryption(ctx, scratchDir, recipe, fail, pass)
	}

	if prove, _ := recipe["prove_token_signing"].(bool); prove {
		rsaPath, _ := recipe["rsa_key_file"].(string)
		if rsaPath == "" {
			fail("Token Signing", "Recipe asks to prove token signing but names no signing key")
			return
		}
		// LoadOrCreateRSAKey would generate a fresh key if the restored one were unreadable,
		// which would turn this proof into a tautology, so the file is checked first.
		full, err := drillPath(scratchDir, rsaPath)
		if err != nil {
			fail("Token Signing", fmt.Sprintf("Recipe path %s escapes scratch directory", rsaPath))
			return
		}
		if fi, err := os.Stat(full); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			fail("Token Signing", fmt.Sprintf("Restored signing key %s is missing or empty", rsaPath))
			return
		}
		km, err := crypto.LoadOrCreateRSAKey(full)
		if err != nil {
			fail("Token Signing", fmt.Sprintf("Restored signing key will not load: %v", err))
			return
		}
		token, err := km.SignJWT(map[string]any{
			"iss":       "kyidentity-restore-drill",
			"sub":       "drill",
			"exp":       time.Now().Add(time.Minute).Unix(),
			"token_use": "restore_drill",
		})
		if err != nil {
			fail("Token Signing", fmt.Sprintf("Restored signing key could not sign a token: %v", err))
			return
		}
		if _, err := km.VerifyJWT(token, "kyidentity-restore-drill", "restore_drill"); err != nil {
			fail("Token Signing", fmt.Sprintf("Token signed by the restored key did not verify: %v", err))
			return
		}
		if mldsaPath, _ := recipe["mldsa_key_file"].(string); mldsaPath != "" {
			fullMLDSA, err := drillPath(scratchDir, mldsaPath)
			if err != nil {
				fail("Token Signing", fmt.Sprintf("Recipe path %s escapes scratch directory", mldsaPath))
				return
			}
			if fi, err := os.Stat(fullMLDSA); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
				fail("Token Signing", fmt.Sprintf("Restored ML-DSA-65 signing key %s is missing or empty", mldsaPath))
				return
			}
			kmPQ, err := crypto.LoadOrCreateSigningKeys(full, fullMLDSA)
			if err != nil {
				fail("Token Signing", fmt.Sprintf("Restored ML-DSA-65 signing key will not load: %v", err))
				return
			}
			pqToken, err := kmPQ.SignJWTWithAlg(crypto.AlgMLDSA65, "JWT", map[string]any{
				"iss":       "kyidentity-restore-drill",
				"sub":       "drill",
				"exp":       time.Now().Add(time.Minute).Unix(),
				"token_use": "restore_drill",
			})
			if err != nil {
				fail("Token Signing", fmt.Sprintf("Restored ML-DSA-65 key could not sign a token: %v", err))
				return
			}
			if _, err := kmPQ.VerifyJWT(pqToken, "kyidentity-restore-drill", "restore_drill"); err != nil {
				fail("Token Signing", fmt.Sprintf("Token signed by the restored ML-DSA-65 key did not verify: %v", err))
				return
			}
			pass("Token Signing", "Restored RSA and ML-DSA-65 keys signed and verified JWTs; issued tokens survive a restore")
			return
		}
		pass("Token Signing", "Restored RSA key signed and verified a JWT; issued tokens survive a restore")
	}
}

// proveSecretDecryption reads the encrypted columns the service cannot start a login without
// and decrypts them under the restored encryption key.
func proveSecretDecryption(ctx context.Context, scratchDir string, recipe map[string]interface{}, fail, pass func(string, string)) {
	keyPath, _ := recipe["encryption_key_file"].(string)
	if keyPath == "" {
		fail("MFA Secret Decryption", "Recipe asks to prove decryption but names no encryption key")
		return
	}
	fullKey, err := drillPath(scratchDir, keyPath)
	if err != nil {
		fail("MFA Secret Decryption", fmt.Sprintf("Recipe path %s escapes scratch directory", keyPath))
		return
	}
	key, err := os.ReadFile(fullKey)
	if err != nil || len(key) != config.KeyLength {
		fail("MFA Secret Decryption",
			fmt.Sprintf("Restored capsule has no usable %s; every enrolled TOTP secret and paired-system token would be unreadable after a restore", keyPath))
		return
	}

	dbPaths := stringList(recipe["sqlite_paths"])
	if len(dbPaths) == 0 {
		fail("MFA Secret Decryption", "Recipe asks to prove decryption but names no database")
		return
	}
	fullDBPath, err := drillPath(scratchDir, dbPaths[0])
	if err != nil {
		fail("MFA Secret Decryption", fmt.Sprintf("Recipe path %s escapes scratch directory", dbPaths[0]))
		return
	}
	if fi, err := os.Stat(fullDBPath); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		fail("MFA Secret Decryption", fmt.Sprintf("Restored database %s is missing or empty", dbPaths[0]))
		return
	}
	db, err := sql.Open("sqlite", fullDBPath)
	if err != nil {
		fail("MFA Secret Decryption", fmt.Sprintf("Could not open the restored database: %v", err))
		return
	}
	defer func() { _ = db.Close() }()

	// Startup seals legacy secrets only in a database never marked sealed; anywhere else
	// the service refuses them, so the drill does too.
	var marker string
	legacyOK := db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, store.SealedSecretsSetting).Scan(&marker) == sql.ErrNoRows
	open := func(purpose, row, ciphertext string) error {
		if !crypto.IsSealed(ciphertext) && legacyOK {
			_, err := crypto.DecryptAESGCM(key, ciphertext)
			return err
		}
		_, err := crypto.Open(key, purpose, row, ciphertext)
		return err
	}

	for _, target := range []struct {
		name    string
		purpose string
		query   string
		empty   string
		// table, when set, may be absent: a capsule taken before the table existed.
		table string
	}{
		{
			"MFA Secret Decryption", store.SealTOTP,
			`SELECT user_id, encrypted_secret FROM mfa_methods WHERE method_type = 'totp' AND encrypted_secret IS NOT NULL AND encrypted_secret != ''`,
			"No TOTP secrets are enrolled, so none could be checked",
			"",
		},
		{
			"Paired System Token Decryption", store.SealConnector,
			`SELECT id, hmac_secret_encrypted FROM paired_systems WHERE hmac_secret_encrypted IS NOT NULL AND hmac_secret_encrypted != ''`,
			"No paired systems are configured, so none could be checked",
			"",
		},
		{
			// Mail settings are the one encrypted blob in system_settings; a restore
			// that cannot read them cannot send an activation or reset link.
			"Mail Settings Decryption", store.SealMail,
			`SELECT key, value FROM system_settings WHERE key = '` + store.MailSettingKey + `' AND value != ''`,
			"Mail delivery is not configured, so nothing could be checked",
			"",
		},
		{
			"HR Writeback Token Decryption", store.SealHRWriteback,
			`SELECT connector_id, writeback_secret FROM hr_connections`,
			"No HR writeback token is stored, so none could be checked",
			"hr_connections",
		},
		{
			// Without it the restored server registers afresh, which is recoverable, but a
			// key that does not open means the encryption key is not the one that sealed it.
			"Push Relay Key Decryption", store.SealRelayKey,
			`SELECT name, key_sealed FROM push_relay_keys`,
			"No push relay key is stored, so none could be checked",
			"push_relay_keys",
		},
	} {
		if target.table != "" {
			var present int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, target.table).Scan(&present); err == nil && present == 0 {
				pass(target.name, target.empty)
				continue
			}
		}
		rows, err := db.QueryContext(ctx, target.query)
		if err != nil {
			fail(target.name, fmt.Sprintf("Could not read the restored ciphertext: %v", err))
			continue
		}
		var checked, failed int
		for rows.Next() {
			var row, ciphertext string
			if err := rows.Scan(&row, &ciphertext); err != nil {
				failed++
				continue
			}
			checked++
			if err := open(target.purpose, row, ciphertext); err != nil {
				failed++
			}
		}
		_ = rows.Close()

		switch {
		case failed > 0:
			fail(target.name, fmt.Sprintf("%d of %d restored secrets did not decrypt under the restored encryption key", failed, checked))
		case checked == 0:
			// Nothing to prove is not the same as proven. Say so rather than showing a tick
			// the operator would read as "MFA state verified".
			pass(target.name, target.empty)
		default:
			pass(target.name, fmt.Sprintf("All %d restored secrets decrypted under the restored encryption key", checked))
		}
	}
}
