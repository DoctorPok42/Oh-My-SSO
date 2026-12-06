package service_test

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
)

type fakeDeviceRepo struct {
	mu   sync.Mutex
	byID map[string]*domain.DeviceAuthorization
	n    int
}

func (r *fakeDeviceRepo) Create(_ context.Context, d *domain.DeviceAuthorization) (*domain.DeviceAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.byID {
		if o.RealmID == d.RealmID && o.UserCodeHash == d.UserCodeHash {
			return nil, repository.ErrConflict
		}
	}
	r.n++
	c := *d
	c.ID, c.Status = "dev-"+strconv.Itoa(r.n), domain.DeviceAuthorizationPending
	r.byID[c.ID] = &c
	out := c
	return &out, nil
}

func (r *fakeDeviceRepo) find(match func(*domain.DeviceAuthorization) bool) (*domain.DeviceAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.byID {
		if match(d) {
			c := *d
			return &c, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (r *fakeDeviceRepo) GetByID(_ context.Context, id string) (*domain.DeviceAuthorization, error) {
	return r.find(func(d *domain.DeviceAuthorization) bool { return d.ID == id })
}

func (r *fakeDeviceRepo) GetByUserCode(_ context.Context, realmID, h string) (*domain.DeviceAuthorization, error) {
	return r.find(func(d *domain.DeviceAuthorization) bool { return d.RealmID == realmID && d.UserCodeHash == h })
}

func (r *fakeDeviceRepo) GetByDeviceCode(_ context.Context, h string) (*domain.DeviceAuthorization, error) {
	return r.find(func(d *domain.DeviceAuthorization) bool { return d.DeviceCodeHash == h })
}

func (r *fakeDeviceRepo) Decide(_ context.Context, id string, dec repository.DeviceAuthorizationDecision, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.byID[id]
	if !ok || d.Status != domain.DeviceAuthorizationPending || d.Expired(now) {
		return repository.ErrNotFound
	}
	d.Status, d.UserID, d.SessionID, d.Subject, d.AuthTime, d.AMR = dec.Status, dec.UserID, dec.SessionID, dec.Subject, dec.AuthTime, dec.AMR
	return nil
}

func (r *fakeDeviceRepo) Consume(_ context.Context, id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.byID[id]
	if !ok || d.Status != domain.DeviceAuthorizationApproved {
		return false, nil
	}
	delete(r.byID, id)
	return true, nil
}

func (r *fakeDeviceRepo) ListPending(context.Context, string, time.Time, repository.Page) ([]*domain.DeviceAuthorization, int, error) {
	return nil, 0, nil
}

func (f *coreFixture) startDevice(t *testing.T, deviceCode, userCode string) *domain.DeviceAuthorization {
	t.Helper()
	d, err := f.core.StartDeviceAuthorization(context.Background(), core.DeviceRequest{
		RealmID: realmA, ClientRef: clientOIDC, DeviceCode: deviceCode, UserCode: userCode,
		Scopes: []string{"openid", "profile"}, IPAddress: "198.51.100.9", UserAgent: "curl/8",
	})
	require.NoError(t, err)
	return d
}

func TestDeviceAuthorization_ApproveThenPollOnce(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	lifetime, interval := f.core.DeviceFlowPolicy(ctx, realmA)
	require.Equal(t, 10*time.Minute, lifetime)
	require.Equal(t, 5*time.Second, interval)

	d := f.startDevice(t, "device-code-1", "BCDF-GHJK")
	require.Equal(t, f.now.Add(lifetime), d.ExpiresAt)
	require.NotEqual(t, "device-code-1", d.DeviceCodeHash, "codes are kept hashed")

	// Pending: the device keeps polling, nothing is consumed.
	got, err := f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-1")
	require.NoError(t, err)
	require.Equal(t, domain.DeviceAuthorizationPending, got.Status)
	_, err = f.core.PollDeviceAuthorization(ctx, realmA, clientOther, "device-code-1")
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound, "another client's device code")

	pending, err := f.core.PendingDeviceAuthorization(ctx, realmA, "BCDF-GHJK")
	require.NoError(t, err)
	require.Equal(t, d.ID, pending.ID)
	_, err = f.core.PendingDeviceAuthorization(ctx, "realm-b", "BCDF-GHJK")
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound, "another realm's user code")

	sess := f.aliceSession(t)
	authTime := f.now
	require.NoError(t, f.core.ApproveDeviceAuthorization(ctx, core.DeviceApproval{
		ID: d.ID, SessionID: sess.Session.ID, Subject: aliceID, AuthTime: authTime, AMR: []string{"pwd"},
		IPAddress: "203.0.113.7", UserAgent: "Firefox",
	}))
	entries := f.auditActions(audit.DeviceApproved)
	require.Len(t, entries, 1)
	require.Equal(t, aliceID, entries[0].UserID)
	require.Equal(t, d.ID, entries[0].ResourceID)

	// Decided once: neither a second approval nor a denial changes it.
	err = f.core.DenyDeviceAuthorization(ctx, core.DeviceDenial{ID: d.ID, Reason: "late"})
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound)
	_, err = f.core.PendingDeviceAuthorization(ctx, realmA, "BCDF-GHJK")
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound)

	got, err = f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-1")
	require.NoError(t, err)
	require.Equal(t, domain.DeviceAuthorizationApproved, got.Status)
	require.Equal(t, sess.Session.ID, got.SessionID)
	require.Equal(t, aliceID, got.Subject)
	require.Equal(t, []string{"pwd"}, got.AMR)

	_, err = f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-1")
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound, "one set of tokens per approval")
}

func TestDeviceAuthorization_DeniedBeforeSignIn(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	d := f.startDevice(t, "device-code-2", "LMNP-QRST")

	require.NoError(t, f.core.DenyDeviceAuthorization(ctx, core.DeviceDenial{ID: d.ID, Reason: "the user cancelled"}))
	entries := f.auditActions(audit.DeviceDenied)
	require.Len(t, entries, 1)
	require.Empty(t, entries[0].UserID)
	require.Equal(t, domain.AuditActorAnonymous, entries[0].ActorType)
	require.Equal(t, "the user cancelled", entries[0].Details["reason"])

	sess := f.aliceSession(t)
	err := f.core.ApproveDeviceAuthorization(ctx, core.DeviceApproval{ID: d.ID, SessionID: sess.Session.ID})
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound)

	got, err := f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-2")
	require.NoError(t, err)
	require.Equal(t, domain.DeviceAuthorizationDenied, got.Status, "the device hears access_denied")
}

func TestDeviceAuthorization_Expired(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	d := f.startDevice(t, "device-code-3", "VWXZ-BCDF")
	sess := f.aliceSession(t)
	f.advance(10 * time.Minute)

	_, err := f.core.PendingDeviceAuthorization(ctx, realmA, "VWXZ-BCDF")
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound)
	err = f.core.ApproveDeviceAuthorization(ctx, core.DeviceApproval{ID: d.ID, SessionID: sess.Session.ID})
	require.ErrorIs(t, err, core.ErrDeviceAuthorizationNotFound)
	got, err := f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-3")
	require.NoError(t, err)
	require.True(t, got.Expired(f.now), "the device hears expired_token")
	require.Empty(t, f.auditActions(audit.DeviceApproved))
}

func TestDeviceAuthorization_UserCodeTaken(t *testing.T) {
	f := newCoreFixture(t)
	f.startDevice(t, "device-code-4", "GHJK-LMNP")
	_, err := f.core.StartDeviceAuthorization(context.Background(), core.DeviceRequest{
		RealmID: realmA, ClientRef: clientOIDC, DeviceCode: "device-code-5", UserCode: "GHJK-LMNP",
	})
	require.ErrorIs(t, err, core.ErrDeviceUserCodeTaken)
}

func TestAdminCancelDeviceAuthorization(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	d := f.startDevice(t, "device-code-6", "BCDF-LMNP")
	admin := service.NewAdminService(service.AdminDeps{
		Tx: repository.NoTransaction{}, Clients: f.clients, Audit: f.audit, DeviceAuthorizations: f.devices,
		Now: func() time.Time { return f.now },
	})
	actor := service.AdminActor{UserID: "admin-1", Username: "root"}

	// Another realm's admin route: refused, the request stays pending.
	err := admin.CancelDeviceAuthorization(ctx, actor, &domain.Realm{ID: "realm-b"}, d.ID)
	var ae *service.AdminError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, service.AdminNotFound, ae.Kind)
	_, err = f.core.PendingDeviceAuthorization(ctx, realmA, "BCDF-LMNP")
	require.NoError(t, err)

	require.NoError(t, admin.CancelDeviceAuthorization(ctx, actor, &domain.Realm{ID: realmA}, d.ID))
	got, err := f.core.PollDeviceAuthorization(ctx, realmA, clientOIDC, "device-code-6")
	require.NoError(t, err)
	require.Equal(t, domain.DeviceAuthorizationDenied, got.Status, "the device hears access_denied")
	entries := f.auditActions(audit.DeviceCancelled)
	require.Len(t, entries, 1)
	require.Equal(t, "admin-1", entries[0].UserID)

	err = admin.CancelDeviceAuthorization(ctx, actor, &domain.Realm{ID: realmA}, d.ID)
	require.ErrorAs(t, err, &ae, "decided already")
}
