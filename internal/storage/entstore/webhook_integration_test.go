package entstore_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/ent/webhookdelivery"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/storage/entstore"
)

// The webhook outbox: claims shared by several servers, the log, "send
// again", the purge and the cascades.
func TestWebhooks_OutboxClaimLogPurge(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	// The tests share the database: what other tests left waiting would be
	// claimed here.
	_, err := client.WebhookDelivery.Update().Where(webhookdelivery.StatusEQ(entschema.WebhookDeliveryPending)).
		SetStatus(entschema.WebhookDeliveryFailed).Save(ctx)
	require.NoError(t, err)
	realm := newTestRealm(t, ctx, client)
	repo := entstore.NewWebhookRepository(client)
	audit := entstore.NewAuditLogRepository(client)
	now := time.Now().UTC().Truncate(time.Millisecond)

	w := &domain.Webhook{ID: uuid.NewString(), RealmID: realm.ID, URL: "https://siem.example/hook", Format: domain.WebhookFormatJSON, Events: []string{"auth.login_failed"},
		Enabled: true, SealedSecret: "sealed", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, repo.Create(ctx, w))
	got, err := repo.Get(ctx, w.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"auth.login_failed"}, got.Events)
	require.Equal(t, domain.WebhookFormatJSON, got.Format)
	got.Enabled, got.Events, got.Format = false, nil, domain.WebhookFormatDiscord
	got, err = repo.Update(ctx, got)
	require.NoError(t, err)
	require.False(t, got.Enabled)
	require.Equal(t, domain.WebhookFormatDiscord, got.Format)
	require.Empty(t, got.Events)
	list, err := repo.ListByRealm(ctx, realm.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)

	var ids []string
	for i := range 3 {
		e, err := audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realm.ID, Action: "auth.login_failed"})
		require.NoError(t, err)
		d := &domain.WebhookDelivery{ID: uuid.NewString(), WebhookID: w.ID, AuditLogID: e.ID, RealmID: realm.ID, Action: e.Action,
			Status: domain.WebhookPending, NextAttemptAt: now.Add(time.Duration(i) * time.Second), Deadline: now.Add(24 * time.Hour),
			CreatedAt: now.Add(time.Duration(i) * time.Second)}
		require.NoError(t, repo.Enqueue(ctx, []*domain.WebhookDelivery{d}))
		ids = append(ids, d.ID)
	}

	// Four servers at once: each due delivery to one of them.
	at := now.Add(time.Minute)
	var mu sync.Mutex
	claimed := map[string]int{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			d, err := repo.Claim(ctx, at, time.Minute)
			if errors.Is(err, repository.ErrNotFound) {
				return
			}
			require.NoError(t, err)
			mu.Lock()
			claimed[d.ID]++
			mu.Unlock()
		})
	}
	wg.Wait()
	require.Len(t, claimed, 3)
	for id, n := range claimed {
		require.Equal(t, 1, n, id)
	}
	_, err = repo.Claim(ctx, at, time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound, "all held")

	require.NoError(t, repo.Delivered(ctx, ids[0], 204, at))
	require.NoError(t, repo.Retry(ctx, ids[1], at.Add(time.Hour), 503, "service unavailable"))
	require.NoError(t, repo.Fail(ctx, ids[2], 0, "connection refused"))

	// The log: newest first, paged.
	page, total, err := repo.ListDeliveries(ctx, w.ID, repository.Page{Offset: 0, Limit: 2})
	require.NoError(t, err)
	require.Equal(t, 3, total)
	require.Equal(t, []string{ids[2], ids[1]}, []string{page[0].ID, page[1].ID})
	require.Equal(t, domain.WebhookFailed, page[0].Status)
	require.Equal(t, "connection refused", page[0].LastError)
	require.Equal(t, 503, page[1].ResponseStatus)
	require.Equal(t, 1, page[1].Attempts)
	d0, err := repo.GetDelivery(ctx, ids[0])
	require.NoError(t, err)
	require.Equal(t, domain.WebhookDelivered, d0.Status)
	require.NotNil(t, d0.DeliveredAt)

	// "Send again": failed or pending, never delivered.
	ok, err := repo.Requeue(ctx, ids[0], at, at.Add(24*time.Hour))
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = repo.Requeue(ctx, ids[2], at, at.Add(24*time.Hour))
	require.NoError(t, err)
	require.True(t, ok)
	d, err := repo.Claim(ctx, at, time.Minute)
	require.NoError(t, err)
	require.Equal(t, ids[2], d.ID)
	require.Equal(t, 1, d.Attempts, "counted again from zero")
	require.NoError(t, repo.Fail(ctx, d.ID, 0, "still refused"))

	// The purge: the ended ones only.
	n, err := entstore.NewPurgeRepository(client).DeleteEndedWebhookDeliveries(ctx, realm.ID, time.Now().Add(time.Hour), 100)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	_, total, err = repo.ListDeliveries(ctx, w.ID, repository.Page{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, total, "the pending one stays")

	// The endpoint failed: its pending deliveries due sooner wait as long;
	// one held by a server is left alone.
	e, err := audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realm.ID, Action: "auth.login_failed"})
	require.NoError(t, err)
	held := &domain.WebhookDelivery{ID: uuid.NewString(), WebhookID: w.ID, AuditLogID: e.ID, RealmID: realm.ID, Action: e.Action,
		Status: domain.WebhookPending, NextAttemptAt: at, Deadline: at.Add(24 * time.Hour), CreatedAt: at}
	require.NoError(t, repo.Enqueue(ctx, []*domain.WebhookDelivery{held}))
	d, err = repo.Claim(ctx, at, time.Minute)
	require.NoError(t, err)
	require.Equal(t, held.ID, d.ID)
	later := at.Add(2 * time.Hour)
	require.NoError(t, repo.Postpone(ctx, w.ID, later, at))
	got1, err := repo.GetDelivery(ctx, ids[1])
	require.NoError(t, err)
	require.True(t, got1.NextAttemptAt.Equal(later), "%v", got1.NextAttemptAt)
	gotHeld, err := repo.GetDelivery(ctx, held.ID)
	require.NoError(t, err)
	require.True(t, gotHeld.NextAttemptAt.Equal(at), "held by a server: untouched")

	// Deleting the webhook takes its log along.
	require.NoError(t, repo.Delete(ctx, w.ID))
	_, err = repo.GetDelivery(ctx, ids[1])
	require.ErrorIs(t, err, repository.ErrNotFound)
	_, err = repo.Get(ctx, w.ID)
	require.ErrorIs(t, err, repository.ErrNotFound)
}
