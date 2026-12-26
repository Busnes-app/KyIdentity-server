package sync

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The body type each app's directory receiver decodes, as in that app's source on
// 22 Dec 2026. All use json.Unmarshal, so a field an app does not know is ignored.
type (
	shapeVersion struct {
		Version string `json:"version"`
	}
	shapeValues []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	}
	// KyDNS, KyRecovery, KyPulse, KyYard, and the installer-managed route of the others.
	shapeInstaller struct {
		ID     string       `json:"id"`
		Active *bool        `json:"active"`
		Roles  shapeValues  `json:"roles"`
		Meta   shapeVersion `json:"meta"`
	}
	shapeCalendar struct {
		ID          string      `json:"id"`
		Active      *bool       `json:"active"`
		OrgID       string      `json:"org_id"`
		DisplayName string      `json:"displayName"`
		Emails      shapeValues `json:"emails"`
	}
	shapeNotes struct {
		Schemas    []string        `json:"schemas"`
		Roles      json.RawMessage `json:"roles"`
		ID         string          `json:"id"`
		ExternalID string          `json:"externalId"`
		UserName   string          `json:"userName"`
		Active     *bool           `json:"active"`
		OrgID      string          `json:"org_id"`
		Meta       shapeVersion    `json:"meta"`
	}
	shapePost struct {
		Schemas    []string        `json:"schemas"`
		ID         string          `json:"id"`
		ExternalID string          `json:"externalId"`
		UserName   string          `json:"userName"`
		Active     *bool           `json:"active"`
		Roles      json.RawMessage `json:"roles"`
		Emails     shapeValues     `json:"emails"`
		Meta       shapeVersion    `json:"meta"`
	}
	// KyDrive and KyMessages.
	shapeDrive struct {
		ID          string `json:"id"`
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
		Name        *struct {
			Formatted string `json:"formatted"`
		} `json:"name"`
		Emails shapeValues   `json:"emails"`
		Active bool          `json:"active"`
		OrgID  string        `json:"org_id"`
		Meta   *shapeVersion `json:"meta"`
	}
	shapeVault struct {
		ID          string      `json:"id"`
		ExternalID  string      `json:"externalId"`
		UserName    string      `json:"userName"`
		DisplayName string      `json:"displayName"`
		Emails      shapeValues `json:"emails"`
		Active      *bool       `json:"active"`
		OrgID       string      `json:"org_id"`
		KyReason    string      `json:"ky_reason"`
	}
)

// The reason and the time of the event must not change what a receiver reads from the rest of the body.
func TestReceiversReadABodyWithAReason(t *testing.T) {
	t.Parallel()
	bodies := 0
	for _, file := range []string{"webhook.txt", "webhook_mailbox.txt"} {
		golden, err := os.ReadFile("testdata/tenancy-golden/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(golden), "\n") {
			_, with, ok := strings.Cut(line, " ")
			if !ok || !strings.Contains(with, `,"ky_reason":"access_ended"`) {
				continue
			}
			bodies++
			without := strings.Replace(with, `,"ky_reason":"access_ended","ky_event_at":0`, "", 1)
			if without == with {
				t.Fatalf("%s: no time of the event: %s", file, with)
			}
			for app, shape := range map[string]any{
				"installer": shapeInstaller{}, "KyCalendar": shapeCalendar{}, "KyNotes": shapeNotes{},
				"KyPost": shapePost{}, "KyDrive": shapeDrive{}, "KyVault": shapeVault{},
			} {
				read := func(body string) any {
					v := reflect.New(reflect.TypeOf(shape))
					if err := json.Unmarshal([]byte(body), v.Interface()); err != nil {
						t.Fatalf("%s, %s: %v", app, file, err)
					}
					return v.Elem().Interface()
				}
				got, want := read(with), read(without)
				if v, ok := got.(shapeVault); ok {
					if v.KyReason != "access_ended" {
						t.Errorf("KyVault, %s: no reason", file)
					}
					v.KyReason = ""
					got = v
				}
				if !reflect.DeepEqual(got, want) || reflect.ValueOf(got).FieldByName("ID").String() != "golden-user" {
					t.Errorf("%s, %s: read %+v, without the reason %+v", app, file, got, want)
				}
			}
		}
	}
	if bodies != 2 {
		t.Fatalf("%d bodies with a reason, want 2", bodies)
	}
}
