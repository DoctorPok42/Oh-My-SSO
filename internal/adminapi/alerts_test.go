package adminapi

import (
	"strings"
	"testing"
)

func TestMaskWebhookURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://hooks.slack.com/services/T000/B000/s3cr3tT0ken":  "https://hooks.slack.com/…",
		"https://alerts.example.test:8443/hook?token=s3cr3tT0ken": "https://alerts.example.test:8443/…",
		"not a url": "…",
	} {
		got := maskWebhookURL(raw)
		if got != want || strings.Contains(got, "s3cr3tT0ken") {
			t.Errorf("maskWebhookURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
