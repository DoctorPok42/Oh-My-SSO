package entstore

import (
	"context"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/predicate"
	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/ent/webhook"
	"sso.internal/sso/ent/webhookdelivery"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entWebhookRepository struct {
	client *ent.Client
}

func NewWebhookRepository(client *ent.Client) repository.WebhookRepository {
	return &entWebhookRepository{client: client}
}

func (r *entWebhookRepository) Create(ctx context.Context, w *domain.Webhook) error {
	return r.client.Webhook.Create().
		SetID(w.ID).
		SetRealmID(w.RealmID).
		SetURL(w.URL).
		SetFormat(string(w.Format)).
		SetEvents(w.Events).
		SetEnabled(w.Enabled).
		SetSealedSecret(w.SealedSecret).
		SetCreatedAt(w.CreatedAt).
		SetUpdatedAt(w.UpdatedAt).
		Exec(ctx)
}

func (r *entWebhookRepository) Get(ctx context.Context, id string) (*domain.Webhook, error) {
	e, err := r.client.Webhook.Get(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainWebhook(e), nil
}

func (r *entWebhookRepository) ListByRealm(ctx context.Context, realmID string) ([]*domain.Webhook, error) {
	rows, err := r.client.Webhook.Query().
		Where(webhook.RealmID(realmID)).
		Order(ent.Asc(webhook.FieldCreatedAt), ent.Asc(webhook.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.Webhook, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainWebhook(e))
	}
	return out, nil
}

func (r *entWebhookRepository) Update(ctx context.Context, w *domain.Webhook) (*domain.Webhook, error) {
	e, err := r.client.Webhook.UpdateOneID(w.ID).
		SetURL(w.URL).
		SetFormat(string(w.Format)).
		SetEvents(w.Events).
		SetEnabled(w.Enabled).
		SetSealedSecret(w.SealedSecret).
		Save(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainWebhook(e), nil
}

func (r *entWebhookRepository) Delete(ctx context.Context, id string) error {
	_, err := r.client.Webhook.Delete().Where(webhook.ID(id)).Exec(ctx) // its deliveries: ON DELETE CASCADE
	return err
}

func (r *entWebhookRepository) Enqueue(ctx context.Context, ds []*domain.WebhookDelivery) error {
	builders := make([]*ent.WebhookDeliveryCreate, 0, len(ds))
	for _, d := range ds {
		builders = append(builders, r.client.WebhookDelivery.Create().
			SetID(d.ID).
			SetWebhookID(d.WebhookID).
			SetAuditLogID(d.AuditLogID).
			SetRealmID(d.RealmID).
			SetAction(d.Action).
			SetStatus(entschema.WebhookDeliveryStatus(d.Status)).
			SetNextAttemptAt(d.NextAttemptAt).
			SetDeadline(d.Deadline).
			SetCreatedAt(d.CreatedAt).
			SetUpdatedAt(d.CreatedAt))
	}
	return r.client.WebhookDelivery.CreateBulk(builders...).Exec(ctx)
}

func (r *entWebhookRepository) Claim(ctx context.Context, now time.Time, lease time.Duration) (*domain.WebhookDelivery, error) {
	mark := uuid.NewString()
	n, err := r.client.WebhookDelivery.Update().
		Where(predicate.WebhookDelivery(func(s *sql.Selector) {
			t := sql.Table(webhookdelivery.Table)
			sub := sql.Select(t.C(webhookdelivery.FieldID)).From(t).
				Where(sql.And(
					sql.EQ(t.C(webhookdelivery.FieldStatus), string(entschema.WebhookDeliveryPending)),
					sql.LTE(t.C(webhookdelivery.FieldNextAttemptAt), now),
					sql.Or(sql.IsNull(t.C(webhookdelivery.FieldLockedUntil)), sql.LT(t.C(webhookdelivery.FieldLockedUntil), now)),
				)).
				OrderBy(t.C(webhookdelivery.FieldNextAttemptAt)).Limit(1).
				ForUpdate(sql.WithLockTables(webhookdelivery.Table), sql.WithLockAction(sql.SkipLocked))
			s.Where(sql.In(s.C(webhookdelivery.FieldID), sub))
		})).
		SetClaim(mark).
		SetLockedUntil(now.Add(lease)).
		AddAttempts(1).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, repository.ErrNotFound
	}
	e, err := r.client.WebhookDelivery.Query().Where(webhookdelivery.Claim(mark)).Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainWebhookDelivery(e), nil
}

func (r *entWebhookRepository) Delivered(ctx context.Context, id string, status int, at time.Time) error {
	return r.client.WebhookDelivery.UpdateOneID(id).
		SetStatus(entschema.WebhookDeliveryDelivered).
		SetResponseStatus(status).
		SetDeliveredAt(at).
		ClearLastError().
		ClearLockedUntil().
		ClearClaim().
		Exec(ctx)
}

func (r *entWebhookRepository) Retry(ctx context.Context, id string, next time.Time, status int, lastError string) error {
	return r.client.WebhookDelivery.UpdateOneID(id).
		SetNextAttemptAt(next).
		SetResponseStatus(status).
		SetLastError(clip(lastError)).
		ClearLockedUntil().
		ClearClaim().
		Exec(ctx)
}

func (r *entWebhookRepository) Postpone(ctx context.Context, webhookID string, next, now time.Time) error {
	_, err := r.client.WebhookDelivery.Update().
		Where(
			webhookdelivery.WebhookID(webhookID),
			webhookdelivery.StatusEQ(entschema.WebhookDeliveryPending),
			webhookdelivery.NextAttemptAtLT(next),
			webhookdelivery.Or(webhookdelivery.LockedUntilIsNil(), webhookdelivery.LockedUntilLT(now)),
		).
		SetNextAttemptAt(next).
		Save(ctx)
	return err
}

func (r *entWebhookRepository) Fail(ctx context.Context, id string, status int, lastError string) error {
	return r.client.WebhookDelivery.UpdateOneID(id).
		SetStatus(entschema.WebhookDeliveryFailed).
		SetResponseStatus(status).
		SetLastError(clip(lastError)).
		ClearLockedUntil().
		ClearClaim().
		Exec(ctx)
}

func (r *entWebhookRepository) Requeue(ctx context.Context, id string, now, deadline time.Time) (bool, error) {
	n, err := r.client.WebhookDelivery.Update().
		Where(
			webhookdelivery.ID(id),
			webhookdelivery.StatusIn(entschema.WebhookDeliveryFailed, entschema.WebhookDeliveryPending),
			webhookdelivery.Or(webhookdelivery.LockedUntilIsNil(), webhookdelivery.LockedUntilLT(now)),
		).
		SetStatus(entschema.WebhookDeliveryPending).
		SetAttempts(0).
		SetNextAttemptAt(now).
		SetDeadline(deadline).
		ClearLockedUntil().
		ClearClaim().
		Save(ctx)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (r *entWebhookRepository) GetDelivery(ctx context.Context, id string) (*domain.WebhookDelivery, error) {
	e, err := r.client.WebhookDelivery.Get(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainWebhookDelivery(e), nil
}

func (r *entWebhookRepository) ListDeliveries(ctx context.Context, webhookID string, p repository.Page) ([]*domain.WebhookDelivery, int, error) {
	q := r.client.WebhookDelivery.Query().Where(webhookdelivery.WebhookID(webhookID))
	total, err := q.Clone().Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := q.Order(ent.Desc(webhookdelivery.FieldCreatedAt), ent.Desc(webhookdelivery.FieldID)).
		Offset(p.Offset).Limit(p.Limit).All(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*domain.WebhookDelivery, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainWebhookDelivery(e))
	}
	return out, total, nil
}

func toDomainWebhook(e *ent.Webhook) *domain.Webhook {
	return &domain.Webhook{
		ID:           e.ID,
		RealmID:      e.RealmID,
		URL:          e.URL,
		Format:       domain.WebhookFormat(e.Format),
		Events:       e.Events,
		Enabled:      e.Enabled,
		SealedSecret: e.SealedSecret,
		CreatedAt:    e.CreatedAt,
		UpdatedAt:    e.UpdatedAt,
	}
}

func toDomainWebhookDelivery(e *ent.WebhookDelivery) *domain.WebhookDelivery {
	return &domain.WebhookDelivery{
		ID:             e.ID,
		WebhookID:      e.WebhookID,
		AuditLogID:     e.AuditLogID,
		RealmID:        e.RealmID,
		Action:         e.Action,
		Status:         domain.WebhookDeliveryStatus(e.Status),
		Attempts:       e.Attempts,
		NextAttemptAt:  e.NextAttemptAt,
		Deadline:       e.Deadline,
		ResponseStatus: e.ResponseStatus,
		LastError:      e.LastError,
		CreatedAt:      e.CreatedAt,
		DeliveredAt:    e.DeliveredAt,
	}
}
