package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// WebhookRepository stores the webhooks of the realms and their outbox
// (service.WebhookService). Several servers work on the same deliveries:
// Claim hands each due one to one of them at a time.
type WebhookRepository interface {
	// Create stores a new webhook. w.ID is set by the caller (the secret is
	// sealed with it).
	Create(ctx context.Context, w *domain.Webhook) error
	Get(ctx context.Context, id string) (*domain.Webhook, error)
	// ListByRealm: the realm's webhooks, oldest first.
	ListByRealm(ctx context.Context, realmID string) ([]*domain.Webhook, error)
	// Update saves the URL, format, events, enabled flag and sealed secret of w.
	Update(ctx context.Context, w *domain.Webhook) (*domain.Webhook, error)
	// Delete removes the webhook and its deliveries.
	Delete(ctx context.Context, id string) error

	// Enqueue stores new pending deliveries (their id, status and dates
	// are used).
	Enqueue(ctx context.Context, ds []*domain.WebhookDelivery) error
	// Claim takes one pending delivery that is due (next attempt reached,
	// no server holding it) and holds it until now+lease: its attempts grow
	// by one. ErrNotFound when there is none. Rows another server is
	// claiming at the same moment are skipped, never waited for.
	Claim(ctx context.Context, now time.Time, lease time.Duration) (*domain.WebhookDelivery, error)
	// Delivered records that the endpoint took it, with its HTTP status.
	Delivered(ctx context.Context, id string, status int, at time.Time) error
	// Retry puts the delivery back in the queue for next, with the outcome
	// of the attempt (status 0: no answer).
	Retry(ctx context.Context, id string, next time.Time, status int, lastError string) error
	// Postpone moves the webhook's pending deliveries due before next, and
	// held by no server at now, to next (its endpoint just failed).
	Postpone(ctx context.Context, webhookID string, next, now time.Time) error
	// Fail gives up, with the outcome of the last attempt.
	Fail(ctx context.Context, id string, status int, lastError string) error
	// Requeue posts a failed or pending delivery again at once, until
	// deadline. It reports false when it is neither (delivered, or another
	// server holds it right now).
	Requeue(ctx context.Context, id string, now, deadline time.Time) (bool, error)
	GetDelivery(ctx context.Context, id string) (*domain.WebhookDelivery, error)
	// ListDeliveries: a page of the webhook's deliveries, newest first, and
	// how many it has in all.
	ListDeliveries(ctx context.Context, webhookID string, p Page) ([]*domain.WebhookDelivery, int, error)
}
