package entstore

import (
	"context"
	"fmt"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/ent/logoutoutbox"
	"sso.internal/sso/ent/predicate"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entLogoutOutboxRepository struct {
	client *ent.Client
}

func NewLogoutOutboxRepository(client *ent.Client) repository.LogoutOutboxRepository {
	return &entLogoutOutboxRepository{client: client}
}

func (r *entLogoutOutboxRepository) Enqueue(ctx context.Context, participants []*domain.Token, now, deadline time.Time) (int, error) {
	if len(participants) == 0 {
		return 0, nil
	}
	realmOf, err := r.reachableClients(ctx, participants)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range participants {
		realmID, ok := realmOf[p.ClientRefID]
		if !ok || p.SessionID == "" || p.Subject == "" {
			continue
		}
		added, err := r.enqueueOne(ctx, realmID, p, now, deadline)
		if err != nil {
			return n, err
		}
		if added {
			n++
		}
	}
	return n, nil
}

// reachableClients maps the id of each participant's client that has a
// back-channel URI to its realm: one query for all of them.
func (r *entLogoutOutboxRepository) reachableClients(ctx context.Context, participants []*domain.Token) (map[string]string, error) {
	refs := make([]string, 0, len(participants))
	for _, p := range participants {
		refs = append(refs, p.ClientRefID)
	}
	clients, err := r.client.ClientApp.Query().
		Where(clientapp.IDIn(refs...), clientapp.BackchannelLogoutURINEQ(""), clientapp.BackchannelLogoutURINotNil()).
		Select(clientapp.FieldID, clientapp.FieldRealmID).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("logout outbox: clients: %w", err)
	}
	realmOf := make(map[string]string, len(clients))
	for _, c := range clients {
		realmOf[c.ID] = c.RealmID
	}
	return realmOf, nil
}

// enqueueOne adds the row of one participant unless it is already there.
// A second pass over the same session (a revocation retried, two at once)
// adds nothing. A revocation runs in a transaction that locks the session's
// row first, so a second one waits for the commit and finds no live token to
// queue: the unique index is a last-resort guard. Reached inside a
// transaction, its error would have aborted it: the caller sees the next
// statement fail, not this one.
func (r *entLogoutOutboxRepository) enqueueOne(ctx context.Context, realmID string, p *domain.Token, now, deadline time.Time) (bool, error) {
	exists, err := r.client.LogoutOutbox.Query().
		Where(logoutoutbox.SessionID(p.SessionID), logoutoutbox.ClientRefID(p.ClientRefID)).
		Exist(ctx)
	if err != nil {
		return false, fmt.Errorf("logout outbox: %w", err)
	}
	if exists {
		return false, nil
	}
	err = r.client.LogoutOutbox.Create().
		SetRealmID(realmID).
		SetClientRefID(p.ClientRefID).
		SetSessionID(p.SessionID).
		SetSubject(p.Subject).
		SetNextAttemptAt(now).
		SetDeadline(deadline).
		SetCreatedAt(now).
		Exec(ctx)
	if ent.IsConstraintError(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("logout outbox: %w", err)
	}
	return true, nil
}

func (r *entLogoutOutboxRepository) Claim(ctx context.Context, now time.Time, lease time.Duration) (*domain.BackChannelLogout, error) {
	mark := uuid.NewString()
	n, err := r.client.LogoutOutbox.Update().
		Where(predicate.LogoutOutbox(func(s *sql.Selector) {
			t := sql.Table(logoutoutbox.Table)
			sub := sql.Select(t.C(logoutoutbox.FieldID)).From(t).
				Where(sql.And(
					sql.LTE(t.C(logoutoutbox.FieldNextAttemptAt), now),
					sql.Or(sql.IsNull(t.C(logoutoutbox.FieldLockedUntil)), sql.LT(t.C(logoutoutbox.FieldLockedUntil), now)),
				)).
				OrderBy(t.C(logoutoutbox.FieldNextAttemptAt)).Limit(1).
				ForUpdate(sql.WithLockTables(logoutoutbox.Table), sql.WithLockAction(sql.SkipLocked))
			s.Where(sql.In(s.C(logoutoutbox.FieldID), sub))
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
	e, err := r.client.LogoutOutbox.Query().Where(logoutoutbox.Claim(mark)).Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainBackChannelLogout(e), nil
}

func (r *entLogoutOutboxRepository) Retry(ctx context.Context, id string, next time.Time, lastError string) error {
	return r.client.LogoutOutbox.UpdateOneID(id).
		SetNextAttemptAt(next).
		SetLastError(clip(lastError)).
		ClearLockedUntil().
		ClearClaim().
		Exec(ctx)
}

func (r *entLogoutOutboxRepository) Delete(ctx context.Context, id string) error {
	_, err := r.client.LogoutOutbox.Delete().Where(logoutoutbox.ID(id)).Exec(ctx)
	return err
}

func toDomainBackChannelLogout(e *ent.LogoutOutbox) *domain.BackChannelLogout {
	return &domain.BackChannelLogout{
		ID:            e.ID,
		RealmID:       e.RealmID,
		ClientRefID:   e.ClientRefID,
		SessionID:     e.SessionID,
		Subject:       e.Subject,
		Attempts:      e.Attempts,
		NextAttemptAt: e.NextAttemptAt,
		Deadline:      e.Deadline,
		LastError:     e.LastError,
		CreatedAt:     e.CreatedAt,
	}
}
