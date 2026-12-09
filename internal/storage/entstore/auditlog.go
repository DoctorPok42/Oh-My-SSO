package entstore

import (
	"context"
	"maps"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/auditlog"
	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/metrics"
)

type entAuditLogRepository struct {
	client *ent.Client
}

func NewAuditLogRepository(client *ent.Client) repository.AuditLogRepository {
	return &entAuditLogRepository{client: client}
}

func (r *entAuditLogRepository) Create(ctx context.Context, p repository.CreateAuditLogParams) (*domain.AuditLog, error) {
	p = p.Normalized()
	details := p.Details
	// The ID of the HTTP request (internal/logging), to find its log lines.
	if id := middleware.GetReqID(ctx); id != "" {
		details = make(map[string]interface{}, len(p.Details)+1) // a copy: the caller's map is left alone
		maps.Copy(details, p.Details)
		details["request_id"] = id
	}
	// The entry as it will read back (id and time set here, microseconds),
	// for its entry_hash: computed in memory, the write is not slower.
	entry := &domain.AuditLog{
		ID: uuid.NewString(), RealmID: p.RealmID, UserID: p.UserID, ActorType: p.ActorType,
		TargetUserID: p.TargetUserID, Action: p.Action, ResourceType: p.ResourceType, ResourceID: p.ResourceID,
		Timestamp: time.Now().UTC().Truncate(time.Microsecond), IPAddress: p.IPAddress, UserAgent: p.UserAgent,
		Level: p.Level, Status: p.Status, Details: details,
	}
	builder := r.client.AuditLog.
		Create().
		SetID(entry.ID).
		SetTimestamp(entry.Timestamp).
		SetEntryHash(audit.EntryHash(entry)).
		SetRealmID(p.RealmID).
		SetNillableUserID(nonEmpty(p.UserID)).
		SetActorType(entschema.AuditLogActorType(p.ActorType)).
		SetNillableTargetUserID(nonEmpty(p.TargetUserID)).
		SetAction(p.Action).
		SetNillableResourceType(nonEmpty(p.ResourceType)).
		SetNillableResourceID(nonEmpty(p.ResourceID)).
		SetNillableIPAddress(nonEmpty(p.IPAddress)).
		SetNillableUserAgent(nonEmpty(p.UserAgent)).
		SetLevel(entschema.AuditLogLevel(p.Level)).
		SetStatus(entschema.AuditLogStatus(p.Status))
	if details != nil {
		builder = builder.SetDetails(details)
	}
	e, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	metrics.AuditEvent(p.Action, string(p.Status))
	return toDomainAuditLog(e), nil
}

func (r *entAuditLogRepository) GetByID(ctx context.Context, id string) (*domain.AuditLog, error) {
	e, err := r.client.AuditLog.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLog(e), nil
}

func (r *entAuditLogRepository) ListByResource(ctx context.Context, resourceType, resourceID string) ([]*domain.AuditLog, error) {
	rows, err := r.client.AuditLog.
		Query().
		Where(auditlog.ResourceType(resourceType), auditlog.ResourceID(resourceID)).
		Order(ent.Desc(auditlog.FieldTimestamp)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLogs(rows), nil
}

// ListByUser: what the user did (actor) and what was done to them (target).
func (r *entAuditLogRepository) ListByUser(ctx context.Context, userID string) ([]*domain.AuditLog, error) {
	rows, err := r.client.AuditLog.
		Query().
		Where(auditlog.Or(auditlog.UserID(userID), auditlog.TargetUserID(userID))).
		Order(ent.Desc(auditlog.FieldTimestamp)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLogs(rows), nil
}

func (r *entAuditLogRepository) ListByRealm(ctx context.Context, realmID string) ([]*domain.AuditLog, error) {
	rows, err := r.client.AuditLog.
		Query().
		Where(auditlog.RealmID(realmID)).
		Order(ent.Desc(auditlog.FieldTimestamp)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLogs(rows), nil
}

func toDomainAuditLogs(rows []*ent.AuditLog) []*domain.AuditLog {
	out := make([]*domain.AuditLog, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainAuditLog(e))
	}
	return out
}

func toDomainAuditLog(e *ent.AuditLog) *domain.AuditLog {
	return &domain.AuditLog{
		ID:           e.ID,
		RealmID:      e.RealmID,
		UserID:       e.UserID,
		ActorType:    domain.AuditActorType(e.ActorType),
		TargetUserID: e.TargetUserID,
		Action:       e.Action,
		ResourceType: e.ResourceType,
		ResourceID:   e.ResourceID,
		Timestamp:    e.Timestamp,
		IPAddress:    e.IPAddress,
		UserAgent:    e.UserAgent,
		Level:        domain.AuditLogLevel(e.Level),
		Status:       domain.AuditLogStatus(e.Status),
		Details:      e.Details,
		EntryHash:    e.EntryHash,
		Seq:          deref(e.Seq),
		ChainHash:    e.ChainHash,
	}
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
