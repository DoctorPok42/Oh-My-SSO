package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

// Webhooks of the audit log: each audit entry written (WebhookAuditLog)
// queues one delivery per webhook of its realm that listens to its action.
// WebhookService, run by every idp server, posts them through a
// core.WebhookSender, signed as Standard Webhooks (https://www.standardwebhooks.com):
// "webhook-id" (the delivery, the same at each attempt), "webhook-timestamp"
// and "webhook-signature" (v1, HMAC-SHA256 of "id.timestamp.body").

type WebhookDeps struct {
	Webhooks repository.WebhookRepository
	// Audit reads the entries to post: not the WebhookAuditLog wrapper.
	Audit    repository.AuditLogRepository
	Users    userLoader // names the actor and the target of an entry
	Envelope *EnvelopeService
	// Realms, Settings: the realm's name and language, in the chat formats.
	Realms    repository.RealmRepository
	Settings  repository.InstanceSettingsRepository
	Languages *i18n.Bundle // nil: the embedded languages
	// AllowHTTP: a webhook URL may be http:// (WEBHOOK_PRIVATE_NETWORKS,
	// endpoints on the IdP's own network). Default: https only.
	AllowHTTP bool
	Logger    *slog.Logger
	Now       func() time.Time
}

type WebhookService struct {
	d    WebhookDeps
	wake chan struct{}

	mu sync.Mutex
	// secrets: each webhook's secret, opened once (an Open is a KMS call).
	// A deleted webhook's stays until the restart: a few bytes each.
	secrets map[string]openedSecret
	// realms: what the chat messages of a realm need, read once a minute.
	realms map[string]realmInfo
}

// realmInfo is how a chat message writes about a realm.
type realmInfo struct {
	name, lang, image string
	readAt            time.Time
}

// webhookRealmTTL: a renamed realm, a new language or image shows in the chats
// within this time.
const webhookRealmTTL = time.Minute

type openedSecret struct {
	sealed string // the SealedSecret it was opened from: a new secret misses
	plain  []byte
}

func NewWebhookService(d WebhookDeps) *WebhookService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Languages == nil {
		d.Languages = i18n.MustDefault()
	}
	return &WebhookService{d: d, wake: make(chan struct{}, 1), secrets: map[string]openedSecret{}, realms: map[string]realmInfo{}}
}

const (
	// WebhookInterval: how often the outbox is looked at when nothing
	// wakes the sender (entries written by another server).
	WebhookInterval = 5 * time.Second
	// webhookLease: how long a server holds a delivery it posts; the
	// sender's HTTP timeout is far below.
	webhookLease = time.Minute
	// webhookWorkers: posts at once per server, so that an endpoint that
	// does not answer does not hold the other webhooks back.
	webhookWorkers = 4
	// webhookWindow: a delivery is given up 24 h after its entry.
	webhookWindow = 24 * time.Hour
	// webhookSecretPrefix: a Standard Webhooks secret is "whsec_" and the
	// base64 of the HMAC key.
	webhookSecretPrefix = "whsec_"
)

// WebhookAuditLog wraps the audit log so that each entry written queues a
// delivery for the webhooks of its realm that listen to it. Put it under
// BatchedAuditLog: a bulk action is then one delivery, like one entry.
func WebhookAuditLog(next repository.AuditLogRepository, hooks *WebhookService) repository.AuditLogRepository {
	if next == nil || hooks == nil {
		return next
	}
	return webhookAuditLog{next, hooks}
}

type webhookAuditLog struct {
	repository.AuditLogRepository
	hooks *WebhookService
}

func (r webhookAuditLog) Create(ctx context.Context, p repository.CreateAuditLogParams) (*domain.AuditLog, error) {
	e, err := r.AuditLogRepository.Create(ctx, p)
	if err == nil {
		r.hooks.Enqueue(ctx, e)
	}
	return e, err
}

// Enqueue queues e for the webhooks of its realm that listen to its
// action. A failure is logged: it never fails the audited action.
func (s *WebhookService) Enqueue(ctx context.Context, e *domain.AuditLog) {
	hooks, err := s.d.Webhooks.ListByRealm(ctx, e.RealmID)
	if err != nil {
		s.d.Logger.WarnContext(ctx, "webhooks: cannot queue an audit entry", "audit_log_id", e.ID, "action", e.Action, "error", err)
		return
	}
	now := s.d.Now()
	var ds []*domain.WebhookDelivery
	for _, w := range hooks {
		if w.Listens(e.Action) {
			ds = append(ds, &domain.WebhookDelivery{ID: uuid.NewString(), WebhookID: w.ID, AuditLogID: e.ID, RealmID: e.RealmID,
				Action: e.Action, Status: domain.WebhookPending, NextAttemptAt: now, Deadline: now.Add(webhookWindow), CreatedAt: now})
		}
	}
	if len(ds) == 0 {
		return
	}
	if err := s.d.Webhooks.Enqueue(ctx, ds); err != nil {
		s.d.Logger.WarnContext(ctx, "webhooks: cannot queue an audit entry", "audit_log_id", e.ID, "action", e.Action, "error", err)
		return
	}
	s.Wake()
}

// Wake makes Run look at the outbox now. It never blocks.
func (s *WebhookService) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run posts the due deliveries until ctx ends: every interval, and at once
// after Wake. Several servers may run it: each delivery goes to one of them.
func (s *WebhookService) Run(ctx context.Context, sender core.WebhookSender, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var wg sync.WaitGroup
		for range webhookWorkers { // Claim gives each delivery to one of them
			wg.Go(func() {
				if _, err := s.DeliverDue(ctx, sender); err != nil && ctx.Err() == nil {
					s.d.Logger.WarnContext(ctx, "webhooks: outbox", "error", err)
				}
			})
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// DeliverDue handles every delivery due now, one at a time, and tells how
// many it handled (delivered, given up or put back for later).
func (s *WebhookService) DeliverDue(ctx context.Context, sender core.WebhookSender) (int, error) {
	n := 0
	for ctx.Err() == nil {
		d, err := s.d.Webhooks.Claim(ctx, s.d.Now(), webhookLease)
		if errors.Is(err, repository.ErrNotFound) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("claim: %w", err)
		}
		n++
		if err := s.deliver(ctx, sender, d); err != nil {
			return n, err
		}
	}
	return n, ctx.Err()
}

// deliver makes one attempt at a claimed delivery and records the outcome.
// It only returns the errors of the database.
func (s *WebhookService) deliver(ctx context.Context, sender core.WebhookSender, d *domain.WebhookDelivery) error {
	log := s.d.Logger.With("delivery_id", d.ID, "webhook_id", d.WebhookID, "action", d.Action)
	if !s.d.Now().Before(d.Deadline) {
		log.WarnContext(ctx, "webhook delivery given up", "attempts", d.Attempts-1, "error", d.LastError)
		return s.d.Webhooks.Fail(ctx, d.ID, d.ResponseStatus, d.LastError)
	}
	hook, err := s.d.Webhooks.Get(ctx, d.WebhookID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil // deleted meanwhile, with its deliveries
	}
	if err != nil {
		return fmt.Errorf("load webhook: %w", err)
	}
	if !hook.Enabled {
		return s.d.Webhooks.Fail(ctx, d.ID, 0, "webhook disabled")
	}
	entry, err := s.d.Audit.GetByID(ctx, d.AuditLogID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil // purged meanwhile, with its deliveries
	}
	if err != nil {
		return fmt.Errorf("load audit entry: %w", err)
	}

	status, err := s.post(ctx, sender, hook, entry, d.ID)
	if err == nil {
		log.DebugContext(ctx, "webhook delivered", "status", status, "attempts", d.Attempts)
		// Even while stopping: a delivery left behind is posted twice.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return s.d.Webhooks.Delivered(dctx, d.ID, status, s.d.Now())
	}
	if ctx.Err() != nil {
		// Stopping: the delivery stays claimed until its lease ends, then
		// another server (or this one, restarted) takes it.
		return nil
	}
	next := s.d.Now().Add(backChannelLogoutDelay(d.Attempts)) // the same growing delays
	if !next.Before(d.Deadline) {
		log.WarnContext(ctx, "webhook delivery given up", "status", status, "attempts", d.Attempts, "error", err)
		err = s.d.Webhooks.Fail(ctx, d.ID, status, err.Error())
	} else {
		log.InfoContext(ctx, "webhook delivery failed, will try again", "status", status, "attempts", d.Attempts,
			"next_attempt", next, "error", err)
		err = s.d.Webhooks.Retry(ctx, d.ID, next, status, err.Error())
	}
	if err != nil {
		return err
	}
	// A refusal of this entry (another 4xx) holds back nothing else; no
	// answer, a 5xx, 408 or 429 means the endpoint is down.
	if status != 0 && status < 500 && status != 408 && status != 429 {
		return nil
	}
	// The endpoint is down: its other deliveries wait as long. It then costs
	// a few attempts per delay, not one per entry, and does not hold back the
	// other webhooks (the workers take the oldest first).
	return s.d.Webhooks.Postpone(ctx, d.WebhookID, next, s.d.Now())
}

// webhookBody is what a JSON webhook receives: the entry as the audit export
// shows it.
type webhookBody struct {
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Data      AuditView `json:"data"`
}

// post signs the entry and posts it: the HTTP status (0: none) and why it
// failed.
func (s *WebhookService) post(ctx context.Context, sender core.WebhookSender, hook *domain.Webhook, entry *domain.AuditLog, id string) (int, error) {
	secret, err := s.secret(ctx, hook)
	if err != nil {
		return 0, fmt.Errorf("open the secret: %w", err)
	}
	views, err := auditViews(ctx, s.d.Users, []*domain.AuditLog{entry})
	if err != nil {
		return 0, fmt.Errorf("load the entry's users: %w", err)
	}
	var m webhookformat.Message
	if webhookformat.IsChat(hook.Format) {
		if m, err = s.chatMessage(ctx, entry, views[0]); err != nil {
			return 0, err
		}
	}
	body, err := webhookformat.Body(hook.Format, webhookBody{Type: entry.Action, Timestamp: entry.Timestamp, Data: views[0]}, m)
	if err != nil {
		return 0, err
	}
	ts := s.d.Now().Unix()
	sig, err := SignWebhook(string(secret), id, ts, body)
	if err != nil {
		return 0, err
	}
	return sender.PostWebhook(ctx, hook.URL, map[string]string{
		"webhook-id": id, "webhook-timestamp": strconv.FormatInt(ts, 10), "webhook-signature": sig,
	}, body)
}

// secret opens the webhook's secret, or reuses it while it is the same.
func (s *WebhookService) secret(ctx context.Context, hook *domain.Webhook) ([]byte, error) {
	s.mu.Lock()
	c, ok := s.secrets[hook.ID]
	s.mu.Unlock()
	if ok && c.sealed == hook.SealedSecret {
		return c.plain, nil
	}
	plain, err := s.d.Envelope.Open(ctx, hook.SealedSecret, []byte(hook.ID))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.secrets[hook.ID] = openedSecret{sealed: hook.SealedSecret, plain: plain}
	s.mu.Unlock()
	return plain, nil
}

// newWebhookSecret makes a signing secret: 32 random bytes.
func newWebhookSecret() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails
	return webhookSecretPrefix + base64.StdEncoding.EncodeToString(key)
}

// SignWebhook is the "webhook-signature" header of a body (Standard
// Webhooks): "v1," and the base64 HMAC-SHA256 of "id.timestamp.body", keyed
// with the base64-decoded secret after "whsec_".
func SignWebhook(secret, id string, timestamp int64, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, webhookSecretPrefix))
	if err != nil {
		return "", fmt.Errorf("webhook secret: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s.%d.", id, timestamp)
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}
