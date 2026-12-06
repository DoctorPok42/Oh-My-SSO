package entstore

import (
	"context"
	"fmt"
	"time"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/deviceauthorization"
	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entDeviceAuthorizationRepository struct {
	client *ent.Client
}

func NewDeviceAuthorizationRepository(client *ent.Client) repository.DeviceAuthorizationRepository {
	return &entDeviceAuthorizationRepository{client: client}
}

func (r *entDeviceAuthorizationRepository) Create(ctx context.Context, d *domain.DeviceAuthorization) (*domain.DeviceAuthorization, error) {
	e, err := r.client.DeviceAuthorization.Create().
		SetRealmID(d.RealmID).
		SetClientRefID(d.ClientRefID).
		SetDeviceCodeHash(d.DeviceCodeHash).
		SetUserCodeHash(d.UserCodeHash).
		SetScopes(d.Scopes).
		SetIPAddress(d.IPAddress).
		SetUserAgent(d.UserAgent).
		SetExpiresAt(d.ExpiresAt).
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return nil, fmt.Errorf("%w: %v", repository.ErrConflict, err)
		}
		return nil, err
	}
	return toDomainDeviceAuthorization(e), nil
}

func (r *entDeviceAuthorizationRepository) GetByID(ctx context.Context, id string) (*domain.DeviceAuthorization, error) {
	e, err := r.client.DeviceAuthorization.Get(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainDeviceAuthorization(e), nil
}

func (r *entDeviceAuthorizationRepository) GetByUserCode(ctx context.Context, realmID, userCodeHash string) (*domain.DeviceAuthorization, error) {
	e, err := r.client.DeviceAuthorization.Query().
		Where(deviceauthorization.RealmID(realmID), deviceauthorization.UserCodeHash(userCodeHash)).
		Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainDeviceAuthorization(e), nil
}

func (r *entDeviceAuthorizationRepository) GetByDeviceCode(ctx context.Context, deviceCodeHash string) (*domain.DeviceAuthorization, error) {
	e, err := r.client.DeviceAuthorization.Query().
		Where(deviceauthorization.DeviceCodeHash(deviceCodeHash)).
		Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainDeviceAuthorization(e), nil
}

// Decide is a conditional UPDATE: of two decisions racing, one wins.
func (r *entDeviceAuthorizationRepository) Decide(ctx context.Context, id string, d repository.DeviceAuthorizationDecision, now time.Time) error {
	u := r.client.DeviceAuthorization.Update().
		Where(
			deviceauthorization.ID(id),
			deviceauthorization.StatusEQ(entschema.DeviceAuthorizationPending),
			deviceauthorization.ExpiresAtGT(now),
		).
		SetStatus(entschema.DeviceAuthorizationStatus(d.Status))
	if d.UserID != "" {
		u = u.SetUserID(d.UserID)
	}
	if d.SessionID != "" {
		u = u.SetSessionID(d.SessionID).SetSubject(d.Subject).SetAuthTime(d.AuthTime).SetAmr(d.AMR)
	}
	n, err := u.Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *entDeviceAuthorizationRepository) Consume(ctx context.Context, id string) (bool, error) {
	n, err := r.client.DeviceAuthorization.Delete().
		Where(deviceauthorization.ID(id), deviceauthorization.StatusEQ(entschema.DeviceAuthorizationApproved)).
		Exec(ctx)
	return n == 1, err
}

func (r *entDeviceAuthorizationRepository) ListPending(ctx context.Context, realmID string, now time.Time, p repository.Page) ([]*domain.DeviceAuthorization, int, error) {
	q := r.client.DeviceAuthorization.Query().Where(
		deviceauthorization.RealmID(realmID),
		deviceauthorization.StatusEQ(entschema.DeviceAuthorizationPending),
		deviceauthorization.ExpiresAtGT(now),
	)
	offset, limit := clampPage(p)
	rows, err := q.Clone().Order(ent.Asc(deviceauthorization.FieldCreatedAt), ent.Asc(deviceauthorization.FieldID)).
		Offset(offset).Limit(limit).All(ctx)
	if err != nil {
		return nil, 0, err
	}
	total, err := pageTotal(ctx, p, offset, limit, len(rows), q.Count)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*domain.DeviceAuthorization, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainDeviceAuthorization(e))
	}
	return out, total, nil
}

func toDomainDeviceAuthorization(e *ent.DeviceAuthorization) *domain.DeviceAuthorization {
	d := &domain.DeviceAuthorization{
		ID:             e.ID,
		RealmID:        e.RealmID,
		ClientRefID:    e.ClientRefID,
		DeviceCodeHash: e.DeviceCodeHash,
		UserCodeHash:   e.UserCodeHash,
		Scopes:         e.Scopes,
		Status:         domain.DeviceAuthorizationStatus(e.Status),
		IPAddress:      e.IPAddress,
		UserAgent:      e.UserAgent,
		SessionID:      e.SessionID,
		Subject:        e.Subject,
		AMR:            e.Amr,
		ExpiresAt:      e.ExpiresAt,
		CreatedAt:      e.CreatedAt,
	}
	if e.UserID != nil {
		d.UserID = *e.UserID
	}
	if e.AuthTime != nil {
		d.AuthTime = *e.AuthTime
	}
	return d
}
