package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const HostedSMTPFileEnv = "KYIDENTITY_HOSTED_SMTP_FILE"

func loadHostedSMTP(tenancy string) (string, error) {
	path := os.Getenv(HostedSMTPFileEnv)
	if tenancy != "multi" || path == "" {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("%s: cannot open SMTP settings", HostedSMTPFileEnv)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o027 != 0 {
		return "", fmt.Errorf("%s: expected a regular file readable only by owner or group and writable only by owner", HostedSMTPFileEnv)
	}
	const maxSMTPFile = 8 << 10
	raw, err := io.ReadAll(io.LimitReader(f, maxSMTPFile+1))
	if err != nil || len(raw) > maxSMTPFile || strings.TrimSpace(string(raw)) == "" {
		return "", errors.New(HostedSMTPFileEnv + ": expected a nonempty SMTP settings file of at most 8 KiB")
	}
	return string(raw), nil
}
