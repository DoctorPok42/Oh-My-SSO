package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"sync"
	"time"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

// SignatureHeader carries the HMAC of a webhook post: "t=<unix time>,v1=<hex>",
// v1 being HMAC-SHA256(secret, "<unix time>.<body>"). The time lets the
// receiver refuse an old post replayed.
const SignatureHeader = "X-OMSSO-Signature"

// webhookAttempts / webhookRetryDelay: a post that fails is tried again,
// attempt n waiting n×webhookRetryDelay first.
const (
	webhookAttempts   = 3
	webhookRetryDelay = 2 * time.Second
)

// AlertSender delivers administrator alerts (service.AlertDelivery).
type AlertSender struct {
	// Mail sends the e-mails; nil: e-mail is not configured. Not the
	// sender wrapped by WatchFailures: an alert that fails must not count.
	Mail EmailSender
	// HTTP posts the webhooks (its timeout bounds one attempt).
	HTTP    *http.Client
	Product string
	I18n    *i18n.Bundle // nil: the embedded languages
	Now     func() time.Time
}

func (a *AlertSender) languages() *i18n.Bundle {
	if a.I18n == nil {
		return i18n.MustDefault()
	}
	return a.I18n
}

// EmailAlert sends the alert to each address, one e-mail each.
func (a *AlertSender) EmailAlert(ctx context.Context, to []string, m domain.AdminAlertMessage) error {
	if a.Mail == nil {
		return errors.New("e-mail is not configured on this server")
	}
	loc := a.languages().Get(m.Lang)
	data := Data{
		Lang: loc.Lang(), Product: a.Product, Realm: m.Realm, When: formatTime(loc, m.OccurredAt),
		AlertTitle: m.Title, AlertText: m.Text, AlertDetail: m.Detail, AlertURL: m.ConsoleURL,
	}
	if data.Product == "" {
		data.Product = "Oh-My-SSO"
	}
	var errs []error
	for _, addr := range to {
		if err := a.Mail.Send(ctx, addr, TemplateAdminAlert, data); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", addr, err))
		}
	}
	return errors.Join(errs...)
}

// PostAlert posts the alert to url in this format, signed when there is a
// secret.
// A 2xx answer is a success; a 4xx other than 408 and 429 is not tried again.
func (a *AlertSender) PostAlert(ctx context.Context, url string, format domain.WebhookFormat, secret []byte, m domain.AdminAlertMessage) error {
	body, err := webhookformat.Body(format, m, webhookformat.Message{
		Title: m.Title, Text: m.Text, URL: m.ConsoleURL, Level: m.Kind.Level(), Image: m.ImageURL, Time: m.OccurredAt,
		Fields: []webhookformat.Field{
			{Name: "Realm", Value: m.Realm},
			{Name: a.languages().Get(m.Lang).T("email.alert.detail", "What the server saw"), Value: m.Detail},
		},
	})
	if err != nil {
		return err
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	var lastErr error
	for attempt := 1; attempt <= webhookAttempts; attempt++ {
		var retry bool
		retry, lastErr = a.post(ctx, url, secret, body, now())
		if lastErr == nil || !retry || attempt == webhookAttempts {
			break
		}
		select {
		case <-time.After(time.Duration(attempt) * webhookRetryDelay):
		case <-ctx.Done():
			return errors.Join(lastErr, ctx.Err())
		}
	}
	return lastErr
}

func (a *AlertSender) post(ctx context.Context, url string, secret, body []byte, at time.Time) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Oh-My-SSO alerts")
	if len(secret) > 0 {
		req.Header.Set(SignatureHeader, Signature(secret, at, body))
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		// Without the URL, which may carry a key: the error is logged.
		if ue := (*neturl.Error)(nil); errors.As(err, &ue) {
			err = ue.Err
		}
		return true, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // reuse the connection
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	err = fmt.Errorf("webhook answered %s", resp.Status)
	return resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests, err
}

// Signature is the value of SignatureHeader for a body posted at t.
func Signature(secret []byte, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// WatchFailures wraps the sender of the dispatcher: once `threshold` e-mails
// in a row have failed because of the mail server (a refused recipient does
// not count, a success starts the count again), each further failure calls
// onFailing, which raises the alert (sent once an hour at most).
func WatchFailures(s EmailSender, threshold int, onFailing func(ctx context.Context, failures int, err error)) EmailSender {
	return &watchedSender{EmailSender: s, threshold: threshold, onFailing: onFailing}
}

type watchedSender struct {
	EmailSender
	threshold int
	onFailing func(context.Context, int, error)

	mu       sync.Mutex
	failures int
}

func (w *watchedSender) Send(ctx context.Context, to string, tmpl Template, data Data) error {
	err := w.EmailSender.Send(ctx, to, tmpl, data)
	if errors.Is(err, ErrRecipient) || (err != nil && ctx.Err() != nil) {
		return err // not the mail server's fault (or the server is stopping)
	}
	w.mu.Lock()
	if err == nil {
		w.failures = 0
	} else {
		w.failures++
	}
	n := w.failures
	w.mu.Unlock()
	if err != nil && n >= w.threshold {
		w.onFailing(ctx, n, err)
	}
	return err
}
