package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

// The webhooks of the audit log in the console: the endpoints, their
// secret, and their delivery log with "send again".

// WebhookView: a row of the webhooks table / the drawer.
type WebhookView struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Format    string    `json:"format"`
	Events    []string  `json:"events"` // empty: every action
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	// Secret: only in the answer that makes it (creation, regeneration).
	Secret string `json:"secret,omitempty"`
}

// WebhookInput: nil fields are unchanged (update) or default (create).
type WebhookInput struct {
	URL     *string
	Format  *string
	Events  *[]string
	Enabled *bool
}

// WebhookDeliveryView is a line of a webhook's delivery log.
type WebhookDeliveryView struct {
	ID             string                       `json:"id"`
	AuditLogID     string                       `json:"audit_log_id"`
	Action         string                       `json:"action"`
	Status         domain.WebhookDeliveryStatus `json:"status"`
	Attempts       int                          `json:"attempts"`
	ResponseStatus int                          `json:"response_status"` // 0: no answer
	LastError      string                       `json:"last_error,omitempty"`
	CreatedAt      time.Time                    `json:"created_at"`
	DeliveredAt    *time.Time                   `json:"delivered_at"`
	NextAttemptAt  *time.Time                   `json:"next_attempt_at"` // pending only
	CanResend      bool                         `json:"can_resend"`
}

// webhookURLMask stands for the parts of a webhook URL that may carry a key
// of the endpoint: the page shows to audit log readers.
const webhookURLMask = "…"

// chatWebhookURL: what comes before the token of a Discord, Slack or Teams
// (former connector) webhook, which lets anyone post in its channel. A Teams
// Workflows URL has its key in the query string.
var chatWebhookURL = regexp.MustCompile(`(?i)^https://(([a-z]+\.)?discord(app)?\.com/api/(v\d+/)?webhooks/\d+/|hooks\.slack\.com/(services|triggers|workflows)/|([a-z0-9-]+\.webhook\.office\.com/webhookb2/)|outlook\.office(365)?\.com/webhook/)`)

// maskedWebhookURL: the URL without its query string, nor the token of a
// chat's webhook (whatever its format: the URL is the same).
func maskedWebhookURL(raw string) string {
	if before := chatWebhookURL.FindString(raw); before != "" {
		return before + webhookURLMask
	}
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	u.RawQuery = webhookURLMask
	return u.String()
}

func webhookView(w *domain.Webhook) WebhookView {
	return WebhookView{ID: w.ID, URL: maskedWebhookURL(w.URL), Format: string(w.Format), Events: append([]string{}, w.Events...), Enabled: w.Enabled, CreatedAt: w.CreatedAt}
}

func webhookDeliveryView(d *domain.WebhookDelivery) WebhookDeliveryView {
	v := WebhookDeliveryView{ID: d.ID, AuditLogID: d.AuditLogID, Action: d.Action, Status: d.Status, Attempts: d.Attempts,
		ResponseStatus: d.ResponseStatus, LastError: d.LastError, CreatedAt: d.CreatedAt, DeliveredAt: d.DeliveredAt,
		CanResend: d.Status != domain.WebhookDelivered}
	if d.Status == domain.WebhookPending {
		t := d.NextAttemptAt
		v.NextAttemptAt = &t
	}
	return v
}

func (s *AdminService) ListWebhooks(ctx context.Context, realm *domain.Realm) ([]WebhookView, error) {
	all, err := s.d.Webhooks.d.Webhooks.ListByRealm(ctx, realm.ID)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookView, 0, len(all))
	for _, w := range all {
		out = append(out, webhookView(w))
	}
	return out, nil
}

func (s *AdminService) GetWebhook(ctx context.Context, realm *domain.Realm, id string) (WebhookView, error) {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return WebhookView{}, err
	}
	return webhookView(w), nil
}

func (s *AdminService) webhookInRealm(ctx context.Context, realmID, id string) (*domain.Webhook, error) {
	w, err := s.d.Webhooks.d.Webhooks.Get(ctx, id)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && w.RealmID != realmID) {
		return nil, adminNotFound(i18n.M("admin.error.not_found.webhook", "webhook not found"))
	}
	return w, err
}

// webhookURL checks the URL of a webhook: https (http too when the server
// allows private networks), no credentials in it.
func (s *AdminService) webhookURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 2048 ||
		(u.Scheme != "https" && (u.Scheme != "http" || !s.d.Webhooks.d.AllowHTTP)) {
		return nil, adminInvalid("url", i18n.M("admin.error.webhook_url", "url: an https:// URL without user name or password"))
	}
	if strings.Contains(raw, webhookURLMask) {
		return nil, adminInvalid("url", i18n.M("admin.error.webhook_url_hidden", "url: its key is hidden (…): type the whole URL again to change it"))
	}
	return u, nil
}

// checkWebhookAddress: the URL must be the one of the chat the format writes
// for: a Discord message posted to another address is lost, with no one told.
func checkWebhookAddress(field string, format domain.WebhookFormat, raw string) error {
	if chat := webhookformat.URLProblem(format, raw); chat != "" {
		return adminInvalid(field, i18n.M("admin.error.webhook_url_format", "{field}: not the address of a {chat} webhook: pick the format of the address, or paste the right one", "field", field, "chat", chat))
	}
	return nil
}

// checkWebhookFormat: one of the formats of package webhookformat.
func checkWebhookFormat(field, v string) error {
	if !webhookformat.Known(domain.WebhookFormat(v)) {
		return adminInvalid(field, i18n.M("admin.error.webhook_format", "unknown webhook format \"{name}\"", "name", v))
	}
	return nil
}

// webhookEvents checks the actions a webhook listens to: names of the audit
// catalogue, each once. Empty: all of them.
func webhookEvents(in []string) ([]string, error) {
	out := []string{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if !audit.Known(e) {
			return nil, adminInvalid("events", i18n.M("admin.error.webhook_event", "unknown audit action \"{name}\"", "name", e))
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	slices.Sort(out)
	return out, nil
}

// sealWebhookSecret makes a new secret for the webhook id: the secret, and
// its sealed form for the database.
func (s *AdminService) sealWebhookSecret(ctx context.Context, realmID, id string) (string, string, error) {
	secret := newWebhookSecret()
	sealed, err := s.d.Webhooks.d.Envelope.Seal(ctx, realmID, []byte(secret), []byte(id))
	if err != nil {
		return "", "", fmt.Errorf("seal the webhook secret: %w", err)
	}
	return secret, sealed, nil
}

// CreateWebhook answers with the secret, shown once.
func (s *AdminService) CreateWebhook(ctx context.Context, actor AdminActor, realm *domain.Realm, in WebhookInput) (WebhookView, error) {
	u, err := s.webhookURL(strOr(in.URL, ""))
	if err != nil {
		return WebhookView{}, err
	}
	events, err := webhookEvents(listOr(in.Events, nil))
	if err != nil {
		return WebhookView{}, err
	}
	format := strOr(in.Format, string(domain.WebhookFormatJSON))
	if err := checkWebhookFormat("format", format); err != nil {
		return WebhookView{}, err
	}
	if err := checkWebhookAddress("url", domain.WebhookFormat(format), u.String()); err != nil {
		return WebhookView{}, err
	}
	id := uuid.NewString()
	secret, sealed, err := s.sealWebhookSecret(ctx, realm.ID, id)
	if err != nil {
		return WebhookView{}, err
	}
	now := s.d.Now()
	w := &domain.Webhook{ID: id, RealmID: realm.ID, URL: u.String(), Format: domain.WebhookFormat(format), Events: events, Enabled: in.Enabled == nil || *in.Enabled,
		SealedSecret: sealed, CreatedAt: now, UpdatedAt: now}
	if err := s.d.Webhooks.d.Webhooks.Create(ctx, w); err != nil {
		return WebhookView{}, fmt.Errorf("create webhook: %w", err)
	}
	// The host only: a webhook URL often carries a token.
	s.auditAdmin(ctx, actor, realm.ID, audit.WebhookCreated, "Webhook", w.ID, domain.AuditLogInfo, map[string]interface{}{
		"host": u.Host, "format": format, "events": events, "enabled": w.Enabled,
	})
	v := webhookView(w)
	v.Secret = secret
	return v, nil
}

func (s *AdminService) UpdateWebhook(ctx context.Context, actor AdminActor, realm *domain.Realm, id string, in WebhookInput) (WebhookView, error) {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return WebhookView{}, err
	}
	changed := []string{}
	// The URL as the console shows it (query string hidden) is no change.
	if in.URL != nil && strings.TrimSpace(*in.URL) != maskedWebhookURL(w.URL) {
		u, err := s.webhookURL(*in.URL)
		if err != nil {
			return WebhookView{}, err
		}
		w.URL = u.String()
		changed = append(changed, "url")
	}
	if in.Format != nil && *in.Format != string(w.Format) {
		if err := checkWebhookFormat("format", *in.Format); err != nil {
			return WebhookView{}, err
		}
		w.Format = domain.WebhookFormat(*in.Format)
		changed = append(changed, "format")
	}
	if slices.ContainsFunc(changed, func(c string) bool { return c == "url" || c == "format" }) {
		if err := checkWebhookAddress("url", w.Format, w.URL); err != nil {
			return WebhookView{}, err
		}
	}
	if in.Events != nil {
		if w.Events, err = webhookEvents(*in.Events); err != nil {
			return WebhookView{}, err
		}
		changed = append(changed, "events")
	}
	if in.Enabled != nil {
		w.Enabled = *in.Enabled
		changed = append(changed, "enabled")
	}
	if w, err = s.d.Webhooks.d.Webhooks.Update(ctx, w); err != nil {
		return WebhookView{}, fmt.Errorf("update webhook: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.WebhookUpdated, "Webhook", w.ID, domain.AuditLogInfo, map[string]interface{}{
		"changed": changed, "format": string(w.Format), "enabled": w.Enabled,
	})
	return webhookView(w), nil
}

// DeleteWebhook deletes it with its delivery log; what is pending is not
// posted.
func (s *AdminService) DeleteWebhook(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) error {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return err
	}
	if err := s.d.Webhooks.d.Webhooks.Delete(ctx, w.ID); err != nil {
		return fmt.Errorf("delete webhook: %w", err)
	}
	host := ""
	if u, err := url.Parse(w.URL); err == nil {
		host = u.Host
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.WebhookDeleted, "Webhook", w.ID, domain.AuditLogInfo, map[string]interface{}{"host": host})
	return nil
}

// RotateWebhookSecret replaces the secret at once (the pending deliveries
// are signed with the new one) and answers with it, shown once.
func (s *AdminService) RotateWebhookSecret(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) (WebhookView, error) {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return WebhookView{}, err
	}
	secret, sealed, err := s.sealWebhookSecret(ctx, realm.ID, w.ID)
	if err != nil {
		return WebhookView{}, err
	}
	w.SealedSecret = sealed
	if w, err = s.d.Webhooks.d.Webhooks.Update(ctx, w); err != nil {
		return WebhookView{}, fmt.Errorf("update webhook: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.WebhookSecretRotated, "Webhook", w.ID, domain.AuditLogWarning, nil)
	v := webhookView(w)
	v.Secret = secret
	return v, nil
}

// ListWebhookDeliveries: a page of the webhook's delivery log, newest first.
func (s *AdminService) ListWebhookDeliveries(ctx context.Context, realm *domain.Realm, id string, p repository.Page) ([]WebhookDeliveryView, int, error) {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := s.d.Webhooks.d.Webhooks.ListDeliveries(ctx, w.ID, p)
	if err != nil {
		return nil, 0, err
	}
	out := make([]WebhookDeliveryView, 0, len(rows))
	for _, d := range rows {
		out = append(out, webhookDeliveryView(d))
	}
	return out, total, nil
}

// ResendWebhookDelivery posts a failed (or still waiting) delivery again,
// at once, with 24 h more to get through.
func (s *AdminService) ResendWebhookDelivery(ctx context.Context, actor AdminActor, realm *domain.Realm, id, deliveryID string) (WebhookDeliveryView, error) {
	w, err := s.webhookInRealm(ctx, realm.ID, id)
	if err != nil {
		return WebhookDeliveryView{}, err
	}
	hooks := s.d.Webhooks
	d, err := hooks.d.Webhooks.GetDelivery(ctx, deliveryID)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && d.WebhookID != w.ID) {
		return WebhookDeliveryView{}, adminNotFound(i18n.M("admin.error.not_found.webhook_delivery", "delivery not found"))
	}
	if err != nil {
		return WebhookDeliveryView{}, err
	}
	if d.Status == domain.WebhookDelivered {
		return WebhookDeliveryView{}, adminRefused("webhook_delivered", i18n.M("admin.error.webhook_delivered", "this delivery was received by the endpoint"))
	}
	now := s.d.Now()
	ok, err := hooks.d.Webhooks.Requeue(ctx, d.ID, now, now.Add(webhookWindow))
	if err != nil {
		return WebhookDeliveryView{}, err
	}
	if !ok {
		return WebhookDeliveryView{}, adminRefused("webhook_sending", i18n.M("admin.error.webhook_sending", "this delivery is being posted right now"))
	}
	hooks.Wake()
	s.auditAdmin(ctx, actor, realm.ID, audit.WebhookRequeued, "Webhook", w.ID, domain.AuditLogInfo, map[string]interface{}{
		"delivery_id": d.ID, "action": d.Action, "previous_status": string(d.Status), "attempts": d.Attempts,
	})
	if d, err = hooks.d.Webhooks.GetDelivery(ctx, d.ID); err != nil {
		return WebhookDeliveryView{}, err
	}
	return webhookDeliveryView(d), nil
}
