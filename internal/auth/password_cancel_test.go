package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPasswordSlotWaitIsCancelable(t *testing.T) {
	hash, err := HashPassword("fixture-password-123")
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func(context.Context) error{
		"hash": func(ctx context.Context) error {
			_, err := HashPasswordContext(ctx, "fixture-password-123")
			return err
		},
		"verify": func(ctx context.Context) error {
			_, err := VerifyPasswordContext(ctx, "fixture-password-123", hash)
			return err
		},
		"dummy": func(ctx context.Context) error { return DummyVerifyContext(ctx, "fixture-password-123") },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := check(ctx); !errors.Is(err, ErrBusy) {
				t.Fatalf("cancelled request started a hash with a slot free: %v", err)
			}
			release := Saturate()
			defer release()
			start := time.Now()
			if err := check(ctx); !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
				t.Fatalf("cancelled request did not leave the slot wait promptly: %v after %v", err, time.Since(start))
			}
		})
	}
}
