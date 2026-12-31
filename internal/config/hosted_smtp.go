package config

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	HostedSMTPFileEnv = "KYIDENTITY_HOSTED_SMTP_FILE"
	// HostedSMTPDKIMFileEnv names the key that signs what goes through HostedSMTPFileEnv.
	HostedSMTPDKIMFileEnv = "KYIDENTITY_HOSTED_SMTP_DKIM_FILE"
)

func loadHostedSMTP(tenancy string) (string, error) {
	path := os.Getenv(HostedSMTPFileEnv)
	if tenancy != "multi" || path == "" {
		return "", nil
	}
	return readPrivateFile(HostedSMTPFileEnv, path, "SMTP settings", 8<<10)
}

// OwnSMTPIsMainWay reports whether the environment sends system mail signed through
// HostedSMTPFileEnv, for a command that doesn't load the whole configuration.
func OwnSMTPIsMainWay() bool {
	return os.Getenv("KYIDENTITY_TENANCY") == "multi" && os.Getenv(HostedSMTPFileEnv) != "" && os.Getenv(HostedSMTPDKIMFileEnv) != ""
}

func loadHostedDKIM(tenancy string) (string, error) {
	path := os.Getenv(HostedSMTPDKIMFileEnv)
	if tenancy != "multi" || path == "" {
		return "", nil
	}
	return readPrivateFile(HostedSMTPDKIMFileEnv, path, "DKIM key", 8<<10)
}

// readPrivateFile reads a nonempty secret file of at most max bytes that only its owner may
// write and only owner or group may read. Errors name the variable, never the content.
func readPrivateFile(env, path, what string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("%s: cannot open %s", env, what)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return "", fmt.Errorf("%s: expected a regular file readable only by owner or group and writable only by owner", env)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max || strings.TrimSpace(string(raw)) == "" {
		return "", fmt.Errorf("%s: expected a nonempty %s file of at most %d KiB", env, what, max>>10)
	}
	return string(raw), nil
}
