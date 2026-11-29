package mail

import "testing"

func TestHostedSMTPRejectsInvalidSettings(t *testing.T) {
	for _, raw := range []string{
		`null`,
		`{"host":"relay.example.test","port":587,"security":"cleartext","from":"id@example.test"}`,
		`{"host":"relay.example.test","port":587,"security":"starttls","from":"id@example.test","typo":true}`,
		`{"host":"relay.example.test","port":587,"security":"starttls","from":"id@example.test"} {}`,
	} {
		if settings, err := ParseHostedSMTP(raw); err == nil || settings != nil {
			t.Error("accepted invalid deployment SMTP settings")
		}
	}
}
