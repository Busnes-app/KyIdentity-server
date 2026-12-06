package main

import (
	"os"
	"testing"

	"github.com/Busnes-app/kyidentity-server/internal/auth"
)

var prodArgon2Params *auth.Argon2Params

func TestMain(m *testing.M) {
	// Production Argon2id parameters (64 MiB, t=3, p=4) are tested in internal/auth.
	// Keep a copy so TestStartLegacyPasswords can still verify production parameter encoding.
	prodArgon2Params = auth.DefaultParams
	auth.DefaultParams = &auth.Argon2Params{
		Memory:      1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	os.Exit(m.Run())
}
