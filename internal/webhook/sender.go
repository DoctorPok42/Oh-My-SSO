// Package webhook posts the webhooks of the audit log (core.WebhookSender);
// service.WebhookService builds, signs and schedules them.
package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"sso.internal/sso/internal/adapters/oidc"
)

// timeout of one post: an endpoint that takes longer is tried again later.
const timeout = 10 * time.Second

type Sender struct {
	client *http.Client
}

// New: allowPrivate lets an endpoint be on a private address
// (WEBHOOK_PRIVATE_NETWORKS). Never a proxy, never a redirect.
func New(allowPrivate bool) *Sender {
	return &Sender{client: oidc.NewOutboundHTTPClient(timeout, allowPrivate)}
}

func (s *Sender) PostWebhook(ctx context.Context, target string, headers map[string]string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// Without the URL: it may carry a key, and the error is kept in the
		// delivery log and the server log.
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // reuse the connection
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("the endpoint answered HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
