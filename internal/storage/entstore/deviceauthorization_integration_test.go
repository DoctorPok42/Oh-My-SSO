package entstore_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/storage/entstore"
)

func TestDeviceAuthorizationRepository_Integration(t *testing.T) {
	f := newRBACFixture(t)
	repo := entstore.NewDeviceAuthorizationRepository(f.client)
	app := f.clientApp("tv")
	now := time.Now()
	create := func(deviceHash, userHash string, expires time.Time) *domain.DeviceAuthorization {
		t.Helper()
		d, err := repo.Create(f.ctx, &domain.DeviceAuthorization{
			RealmID: f.realm.ID, ClientRefID: app.ID, DeviceCodeHash: deviceHash, UserCodeHash: userHash,
			Scopes: []string{"openid"}, IPAddress: "198.51.100.9", UserAgent: "curl/8", ExpiresAt: expires,
		})
		require.NoError(t, err)
		return d
	}

	d := create("dev-hash-1", "user-hash-1", now.Add(10*time.Minute))
	require.Equal(t, domain.DeviceAuthorizationPending, d.Status)
	_, err := repo.Create(f.ctx, &domain.DeviceAuthorization{RealmID: f.realm.ID, ClientRefID: app.ID,
		DeviceCodeHash: "dev-hash-2", UserCodeHash: "user-hash-1", ExpiresAt: now.Add(time.Minute)})
	require.ErrorIs(t, err, repository.ErrConflict, "a user code is unique in its realm")

	got, err := repo.GetByUserCode(f.ctx, f.realm.ID, "user-hash-1")
	require.NoError(t, err)
	require.Equal(t, d.ID, got.ID)
	_, err = repo.GetByUserCode(f.ctx, "other-realm", "user-hash-1")
	require.ErrorIs(t, err, repository.ErrNotFound)

	pending, total, err := repo.ListPending(f.ctx, f.realm.ID, now, repository.Page{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Equal(t, "198.51.100.9", pending[0].IPAddress)

	// Decided once.
	u := f.user()
	authTime := now.Truncate(time.Second)
	dec := repository.DeviceAuthorizationDecision{Status: domain.DeviceAuthorizationApproved, UserID: u.ID,
		SessionID: "sess-1", Subject: u.ID, AuthTime: authTime, AMR: []string{"pwd"}}
	require.NoError(t, repo.Decide(f.ctx, d.ID, dec, now))
	require.ErrorIs(t, repo.Decide(f.ctx, d.ID, dec, now), repository.ErrNotFound)
	got, err = repo.GetByDeviceCode(f.ctx, "dev-hash-1")
	require.NoError(t, err)
	require.Equal(t, domain.DeviceAuthorizationApproved, got.Status)
	require.Equal(t, u.ID, got.UserID)
	require.Equal(t, "sess-1", got.SessionID)
	require.True(t, authTime.Equal(got.AuthTime))
	require.Equal(t, []string{"pwd"}, got.AMR)
	pending, _, err = repo.ListPending(f.ctx, f.realm.ID, now, repository.Page{Limit: 10})
	require.NoError(t, err)
	require.Empty(t, pending)

	// Consumed once.
	taken, err := repo.Consume(f.ctx, d.ID)
	require.NoError(t, err)
	require.True(t, taken)
	taken, err = repo.Consume(f.ctx, d.ID)
	require.NoError(t, err)
	require.False(t, taken)

	// An expired request is decided no more, and purged.
	old := create("dev-hash-3", "user-hash-3", now.Add(-time.Minute))
	require.ErrorIs(t, repo.Decide(f.ctx, old.ID, repository.DeviceAuthorizationDecision{Status: domain.DeviceAuthorizationDenied}, now),
		repository.ErrNotFound)
	purged, err := entstore.NewPurgeRepository(f.client).DeleteExpiredDeviceAuthorizations(f.ctx, now, 100)
	require.NoError(t, err)
	require.Equal(t, 1, purged)
	_, err = repo.GetByID(f.ctx, old.ID)
	require.ErrorIs(t, err, repository.ErrNotFound)
}
