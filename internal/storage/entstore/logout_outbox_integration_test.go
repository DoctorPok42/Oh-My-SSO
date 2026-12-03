package entstore_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/ent"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/storage/entstore"
)

type logoutOutboxFixture struct {
	ctx       context.Context
	client    *ent.Client
	drv       *entstore.Driver
	outbox    repository.LogoutOutboxRepository
	listening *domain.ClientApp // has a backchannel_logout_uri
	deaf      *domain.ClientApp // has none
	now       time.Time
}

func newLogoutOutboxFixture(t *testing.T) *logoutOutboxFixture {
	t.Helper()
	ctx := context.Background()
	db, err := sql.Open("pgx", testDSN)
	require.NoError(t, err)
	drv := entstore.NewDriver(db)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	// The tests share the database: what others left would be claimed here.
	_, err = client.LogoutOutbox.Delete().Exec(ctx)
	require.NoError(t, err)

	realm := newTestRealm(t, ctx, client)
	clients := entstore.NewClientRepository(client)
	mk := func(name, uri string) *domain.ClientApp {
		c, err := clients.Create(ctx, repository.CreateClientAppParams{RealmID: realm.ID, Name: name, Protocol: domain.ClientAppProtocolOIDC})
		require.NoError(t, err)
		c, err = clients.Update(ctx, c.ID, repository.UpdateClientAppParams{BackchannelLogoutURI: &uri})
		require.NoError(t, err)
		require.Equal(t, uri, c.BackchannelLogoutURI)
		return c
	}
	return &logoutOutboxFixture{
		ctx: ctx, client: client, drv: drv, outbox: entstore.NewLogoutOutboxRepository(client),
		listening: mk("listening", "https://app.example.test/bc"), deaf: mk("deaf", ""),
		now: time.Now().UTC().Truncate(time.Millisecond),
	}
}

func participant(sessionID string, c *domain.ClientApp) *domain.Token {
	return &domain.Token{SessionID: sessionID, ClientRefID: c.ID, Type: domain.TokenOIDCSession, Subject: "sub-" + sessionID}
}

func TestLogoutOutbox_EnqueueKeepsListeningClientsOnce(t *testing.T) {
	f := newLogoutOutboxFixture(t)
	sid := uuid.NewString()
	parts := []*domain.Token{participant(sid, f.listening), participant(sid, f.deaf)}

	n, err := f.outbox.Enqueue(f.ctx, parts, f.now, f.now.Add(24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 1, n, "only the client with a back-channel URI")
	n, err = f.outbox.Enqueue(f.ctx, parts, f.now, f.now.Add(24*time.Hour))
	require.NoError(t, err)
	require.Zero(t, n, "a session ends once")

	row, err := f.outbox.Claim(f.ctx, f.now, time.Minute)
	require.NoError(t, err)
	require.Equal(t, f.listening.ID, row.ClientRefID)
	require.Equal(t, f.listening.RealmID, row.RealmID)
	require.Equal(t, sid, row.SessionID)
	require.Equal(t, "sub-"+sid, row.Subject)
	require.Equal(t, 1, row.Attempts)
	require.True(t, row.Deadline.Equal(f.now.Add(24*time.Hour)))
}

func TestLogoutOutbox_ClaimRetryDelete(t *testing.T) {
	f := newLogoutOutboxFixture(t)
	_, err := f.outbox.Enqueue(f.ctx, []*domain.Token{participant(uuid.NewString(), f.listening)}, f.now, f.now.Add(time.Hour))
	require.NoError(t, err)

	_, err = f.outbox.Claim(f.ctx, f.now.Add(-time.Second), time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound, "not due yet")
	row, err := f.outbox.Claim(f.ctx, f.now, time.Minute)
	require.NoError(t, err)
	_, err = f.outbox.Claim(f.ctx, f.now, time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound, "held by the first server")

	// The first server died: once its lease ends, another one takes over.
	again, err := f.outbox.Claim(f.ctx, f.now.Add(2*time.Minute), time.Minute)
	require.NoError(t, err)
	require.Equal(t, row.ID, again.ID)
	require.Equal(t, 2, again.Attempts)

	next := f.now.Add(10 * time.Minute)
	require.NoError(t, f.outbox.Retry(f.ctx, row.ID, next, "connection refused"))
	_, err = f.outbox.Claim(f.ctx, next.Add(-time.Second), time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound)
	later, err := f.outbox.Claim(f.ctx, next, time.Minute)
	require.NoError(t, err)
	require.Equal(t, "connection refused", later.LastError)

	require.NoError(t, f.outbox.Delete(f.ctx, row.ID))
	require.NoError(t, f.outbox.Delete(f.ctx, row.ID), "idempotent")
	_, err = f.outbox.Claim(f.ctx, next.Add(time.Hour), time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound)
}

// Queued in the transaction of the revocation: a rollback leaves nothing.
func TestLogoutOutbox_EnqueueJoinsTheTransaction(t *testing.T) {
	f := newLogoutOutboxFixture(t)
	sid := uuid.NewString()
	boom := errors.New("rolled back")
	err := f.drv.InTx(f.ctx, func(ctx context.Context) error {
		n, err := f.outbox.Enqueue(ctx, []*domain.Token{participant(sid, f.listening)}, f.now, f.now.Add(time.Hour))
		require.NoError(t, err)
		require.Equal(t, 1, n)
		return boom
	})
	require.ErrorIs(t, err, boom)
	_, err = f.outbox.Claim(f.ctx, f.now, time.Minute)
	require.ErrorIs(t, err, repository.ErrNotFound)

	require.NoError(t, f.drv.InTx(f.ctx, func(ctx context.Context) error {
		_, err := f.outbox.Enqueue(ctx, []*domain.Token{participant(sid, f.listening)}, f.now, f.now.Add(time.Hour))
		return err
	}))
	_, err = f.outbox.Claim(f.ctx, f.now, time.Minute)
	require.NoError(t, err, "committed")
}
