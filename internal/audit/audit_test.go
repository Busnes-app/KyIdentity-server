package audit

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"
)

func TestCommittedEmitsOpaqueFieldsWithoutPIIOrDetails(t *testing.T) {
	var output bytes.Buffer
	logger := NewLogger(nil)
	defer logger.Close()
	logger.stdout = log.New(&output, "", 0)
	pending := logger.Prepare("admin.group_deleted", "actor-id", "secret-admin", "group-id", "group", "203.0.113.42", "CanaryUA/9.9", "success", map[string]any{"name": "Operations"})
	pending.Row.DetailsJSON = `{"name":"Operations"}`
	pending.Committed()

	raw := output.String()
	for _, forbidden := range []string{"secret-admin", "203.0.113.42", "CanaryUA", "Operations", "actorUsername", "ipAddress", "userAgent", "details"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("console audit line leaked %q: %s", forbidden, raw)
		}
	}
	var entry LogEntry
	if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Action != "admin.group_deleted" || entry.ActorID != "actor-id" || entry.TargetID != "group-id" || entry.Outcome != "success" || entry.IPHash != "" {
		t.Fatalf("unexpected console entry: %+v", entry)
	}
}
