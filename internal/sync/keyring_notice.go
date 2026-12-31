package sync

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// sendKeyringNotices mails people that a new browser or passkey can open their keyring.
func (e *Engine) sendKeyringNotices(ctx context.Context, now time.Time, settings *mail.Settings) error {
	return e.store.DeliverKeyringNotices(ctx, now, func(n store.KeyringNotice) error {
		to := n.Email
		if n.RecoveryID != "" {
			plain, err := crypto.Open(e.encryptionKey, "recovery_contact", n.RecoveryID, n.RecoverySealed)
			if err != nil {
				log.Print("a notice of a new keyring device: the recovery email is unreadable")
				return err
			}
			to = string(plain)
		}
		subject, body := keyringNoticeMail(e.multiTenant, n)
		err := alertSender(settings.Once(n.Source), mail.Notice)(to, subject, body)
		if errors.Is(err, mail.ErrEmailUncertain) {
			return nil // it may have gone out, and must not be submitted again
		}
		if err != nil {
			log.Printf("sending a notice of a new keyring device failed: %s", mail.SafeError(err))
		}
		return err
	})
}

// keyringNoticeMail names the pages and buttons as the web app does (Settings, Keyring.tsx).
// It has no link on purpose: a copy of this mail with a link would be a good trap.
func keyringNoticeMail(hosted bool, n store.KeyringNotice) (subject, body string) {
	product, help := config.ProductName(hosted), "Contact your administrator"
	if hosted {
		help = "Write to support@krotri.com"
	}
	what, happened, signsOut := "device", "a new device was trusted in your "+product, ""
	if n.Kind == "prf" {
		what, happened = "passkey", "a new passkey was added to your "+product
	} else if hosted {
		signsOut = " This also signs you out of your other browsers and apps, and phones delete the data they keep."
	}
	if !hosted {
		happened += " account"
	}
	signOut := "change your password. This signs out every other device and app."
	if !n.HasPassword {
		signOut = "remove any passkey you don't know. Then choose \"Sign out other sessions\". This signs out every other device and app."
	}
	return "A new " + what + " can now open your encrypted data",
		"On " + n.AddedAt.UTC().Format("2 January 2006 at 15:04") + " UTC, " + happened + ". It can open your encrypted data.\r\n\r\n" +
			"If this was you, you don't need to do anything.\r\n\r\n" +
			"If this wasn't you:\r\n\r\n" +
			"1. Sign in to " + product + " yourself. Don't use a link from an email.\r\n" +
			"2. Open Settings \u2192 Account and " + signOut + "\r\n" +
			"3. Open Settings \u2192 Suite keyring. Under \"Trusted browsers and passkeys\", revoke the entry that starts with " + n.WrapperStart + "." + signsOut + "\r\n\r\n" +
			"Your data may already have been read, even if that entry is gone. " + help + ", also if you can't sign in.\r\n"
}
