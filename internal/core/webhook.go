package core

import "context"

// WebhookSender posts one signed webhook body (internal/webhook).
// service.WebhookService builds and signs it, decides when, and what to do
// with a failure.
type WebhookSender interface {
	// PostWebhook POSTs body as JSON to url with the given headers. It
	// returns the HTTP status (0: no answer) and an error unless it is 2xx.
	PostWebhook(ctx context.Context, url string, headers map[string]string, body []byte) (int, error)
}
