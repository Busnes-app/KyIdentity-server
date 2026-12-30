package sync

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// An expired budget prevents delivery; cancellation during a send leaves the rest
// pending. Neither assertion depends on database work beating a wall-clock timer.
func TestAlertPassReturnsAtItsBudget(t *testing.T) {
	e, db, admin, cleanup := setupSync(t)
	defer cleanup()
	if err := db.SetAlertSettings(store.AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := db.RecordAuditEvent(&store.AuditEvent{ID: "ev" + string(rune('a'+i)), ActorUsername: "root", Action: "admin.scim_token_issued", TargetID: "c" + string(rune('a'+i)), TargetType: "scim_connector", Outcome: "success", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	oldSender, oldBudget := alertSender, alertPassBudget
	defer func() { alertSender, alertPassBudget = oldSender, oldBudget }()
	alertPassBudget = 0
	alertSender = func(*mail.Settings, mail.Kind) func(string, string, string) error {
		return func(string, string, string) error {
			t.Fatal("sent mail after the pass budget expired")
			return nil
		}
	}
	e.runAlerts(context.Background())
	alerts, _, err := db.DefaultOrg().ListAlerts("open", 10, 0)
	if err != nil || len(alerts) != 3 {
		t.Fatal(alerts, err)
	}
	for _, a := range alerts {
		if a.Delivery.Pending != 1 || a.Delivery.Delivered != 0 {
			t.Fatalf("expired budget changed delivery state: %+v", a.Delivery)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	alertPassBudget = time.Hour
	sent := 0
	alertSender = func(*mail.Settings, mail.Kind) func(string, string, string) error {
		return func(string, string, string) error {
			sent++
			cancel()
			return nil
		}
	}
	e.runAlerts(ctx)
	alerts, _, err = db.DefaultOrg().ListAlerts("open", 10, 0)
	if err != nil || len(alerts) != 3 {
		t.Fatal(alerts, err)
	}
	pending, delivered := 0, 0
	for _, a := range alerts {
		pending += a.Delivery.Pending
		delivered += a.Delivery.Delivered
	}
	if sent != 1 || delivered != 1 || pending != 2 {
		t.Fatalf("cancellation must leave the remaining mail pending: sent=%d delivered=%d pending=%d", sent, delivered, pending)
	}
}

// What a relay answered is stored as its code only: it can repeat the address. That there is no
// relay stays readable.
func TestAlertDeliveryErrorNamesNobody(t *testing.T) {
	e, db, admin, cleanup := setupSync(t)
	defer cleanup()
	if err := db.SetAlertSettings(store.AlertSettings{LoginFailureThreshold: 10, LoginFailureWindowSeconds: 600, Recipients: []string{admin.ID}}, nil); err != nil {
		t.Fatal(err)
	}
	oldSender := alertSender
	defer func() { alertSender = oldSender }()
	for i, tc := range []struct {
		err  error
		want string
	}{
		{&textproto.Error{Code: 550, Msg: "<" + admin.Email + "> unknown"}, "smtp_550"},
		{errors.New("rejected " + admin.Email), "mail_delivery_failed"},
		{(*mail.Settings)(nil).Send(mail.Alert, admin.Email, "s", "b"), "mail delivery is not configured"},
	} {
		alertSender = func(*mail.Settings, mail.Kind) func(string, string, string) error {
			return func(string, string, string) error { return tc.err }
		}
		target := fmt.Sprint("c", i)
		if err := db.RecordAuditEvent(&store.AuditEvent{ID: "ev" + target, Action: "admin.scim_token_issued", TargetID: target, TargetType: "scim_connector", Outcome: "success", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		e.runAlerts(context.Background())
		alerts, _, err := db.DefaultOrg().ListAlerts("open", 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		j := slices.IndexFunc(alerts, func(a store.Alert) bool { return a.Key == target })
		if j < 0 || alerts[j].Delivery.LastError != tc.want {
			t.Errorf("%v: %+v", tc.err, alerts)
		}
	}
}

// The same pass sends the notices held back for an unsettled email, and keeps them while
// there is no relay.
func TestAlertPassSendsHeldNotices(t *testing.T) {
	e, db, admin, cleanup := setupSync(t)
	defer cleanup()
	if err := db.HoldNotice(admin.ID, "Subject", "Body.", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	oldSender := alertSender
	defer func() { alertSender = oldSender }()
	sent := 0
	alertSender = func(*mail.Settings, mail.Kind) func(string, string, string) error {
		return func(string, string, string) error { sent++; return nil }
	}
	for _, step := range []struct {
		settings *mail.Settings
		want     int
	}{{nil, 0}, {&mail.Settings{}, 1}, {&mail.Settings{}, 1}} {
		e.mailSource = func() (*mail.Settings, error) { return step.settings, nil }
		e.runAlerts(t.Context())
		if sent != step.want {
			t.Fatalf("%d sent, want %d", sent, step.want)
		}
	}
}
