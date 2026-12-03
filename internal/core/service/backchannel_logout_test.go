package service_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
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

// fakeLogoutOutbox is the logout outbox in memory. Enqueue keeps every
// participant it is given (the client filter is the repository's, tested
// against PostgreSQL).
type fakeLogoutOutbox struct {
	mu       sync.Mutex
	rows     map[string]*domain.BackChannelLogout
	locked   map[string]time.Time
	queued   []*domain.Token
	deadline time.Time
	n        int
}

func newFakeLogoutOutbox() *fakeLogoutOutbox {
	return &fakeLogoutOutbox{rows: map[string]*domain.BackChannelLogout{}, locked: map[string]time.Time{}}
}

func (f *fakeLogoutOutbox) Enqueue(_ context.Context, parts []*domain.Token, _, deadline time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queued = append(f.queued, parts...)
	f.deadline = deadline
	return len(parts), nil
}

func (f *fakeLogoutOutbox) add(row domain.BackChannelLogout) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	row.ID = fmt.Sprintf("row-%d", f.n)
	f.rows[row.ID] = &row
	return row.ID
}

func (f *fakeLogoutOutbox) Claim(_ context.Context, now time.Time, lease time.Duration) (*domain.BackChannelLogout, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.rows))
	for id := range f.rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := f.rows[id]
		if r.NextAttemptAt.After(now) || f.locked[id].After(now) {
			continue
		}
		r.Attempts++
		f.locked[id] = now.Add(lease)
		c := *r
		return &c, nil
	}
	return nil, repository.ErrNotFound
}

func (f *fakeLogoutOutbox) Retry(_ context.Context, id string, next time.Time, lastError string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rows[id]
	r.NextAttemptAt, r.LastError = next, lastError
	delete(f.locked, id)
	return nil
}

func (f *fakeLogoutOutbox) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil { // like a database call
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows, id)
	delete(f.locked, id)
	return nil
}

func (f *fakeLogoutOutbox) get(id string) *domain.BackChannelLogout {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rows[id]
}

func TestSessionService_QueuesBackChannelLogouts(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	sess := f.aliceSession(t).Session

	oidcPart, err := f.core.RegisterSessionParticipant(ctx, core.SessionParticipant{
		SessionID: sess.ID, ClientRef: clientOIDC, Subject: "sub-alice"})
	require.NoError(t, err)
	require.Equal(t, domain.TokenOIDCSession, oidcPart.Type)
	require.Equal(t, sess.ExpiresAt, oidcPart.ExpiresAt, "lives as long as the session")
	again, err := f.core.RegisterSessionParticipant(ctx, core.SessionParticipant{
		SessionID: sess.ID, ClientRef: clientOIDC, Subject: "sub-alice"})
	require.NoError(t, err)
	require.Equal(t, oidcPart.ID, again.ID, "one record per session and client")
	_, err = f.core.RegisterSessionParticipant(ctx, core.SessionParticipant{SessionID: sess.ID,
		ClientRef: clientSAML, Subject: aliceID, SubjectFormat: domain.NameIDFormatPersistent})
	require.NoError(t, err)
	parts, err := f.core.SessionParticipants(ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, parts, 2, "SAML and OIDC records")

	out := newFakeLogoutOutbox()
	woken := 0
	svc := service.NewSessionService(f.sessions, fakeSettingsRepo{}, f.tokens, fakeSessionCache{},
		service.WithClock(func() time.Time { return f.now }),
		service.WithLogoutOutbox(out, func() { woken++ }))

	require.NoError(t, svc.Revoke(ctx, sess.ID, domain.SessionRevokedAdminRevoked))
	require.Len(t, out.queued, 1, "only the OIDC client is queued")
	require.Equal(t, clientOIDC, out.queued[0].ClientRefID)
	require.Equal(t, sess.ID, out.queued[0].SessionID)
	require.Equal(t, "sub-alice", out.queued[0].Subject)
	require.Equal(t, f.now.Add(24*time.Hour), out.deadline)
	require.Equal(t, 1, woken)

	// Revoked with the session: a second pass queues nothing.
	require.NoError(t, svc.Revoke(ctx, sess.ID, domain.SessionRevokedAdminRevoked))
	require.Len(t, out.queued, 1)
}

func TestSessionService_QueuesBackChannelLogoutsOfEveryUserSession(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	s1, s2 := f.aliceSession(t).Session, f.aliceSession(t).Session
	for _, s := range []*domain.Session{s1, s2} {
		_, err := f.core.RegisterSessionParticipant(ctx, core.SessionParticipant{SessionID: s.ID, ClientRef: clientOIDC, Subject: "sub-alice"})
		require.NoError(t, err)
	}
	out := newFakeLogoutOutbox()
	svc := service.NewSessionService(f.sessions, fakeSettingsRepo{}, f.tokens, fakeSessionCache{},
		service.WithClock(func() time.Time { return f.now }), service.WithLogoutOutbox(out, nil))

	// A password reset, a timeout, an admin's "sign out everywhere".
	n, err := svc.RevokeUserSessions(ctx, aliceID, domain.SessionRevokedPasswordReset)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	sids := []string{out.queued[0].SessionID, out.queued[1].SessionID}
	require.ElementsMatch(t, []string{s1.ID, s2.ID}, sids)
}

// fakeLogoutSender records the logouts and fails as told.
type fakeLogoutSender struct {
	mu    sync.Mutex
	sent  []string // "client_id sid sub"
	fails []error  // the next calls' results, in order; then nil
}

func (s *fakeLogoutSender) SendBackChannelLogout(_ context.Context, realm *domain.Realm, c *domain.ClientApp, sid, sub string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, realm.Name+" "+c.ClientID+" "+sid+" "+sub)
	if len(s.fails) > 0 {
		err := s.fails[0]
		s.fails = s.fails[1:]
		return err
	}
	return nil
}

type realmByID struct {
	repository.RealmRepository
	realms map[string]*domain.Realm
}

func (r realmByID) GetByID(_ context.Context, id string) (*domain.Realm, error) {
	if x, ok := r.realms[id]; ok {
		return x, nil
	}
	return nil, repository.ErrNotFound
}

type backChannelFixture struct {
	now    time.Time
	out    *fakeLogoutOutbox
	audit  *fakeAuditRepo
	sender *fakeLogoutSender
	deps   service.BackChannelLogoutDeps
	svc    *service.BackChannelLogoutService
}

func newBackChannelFixture() *backChannelFixture {
	f := &backChannelFixture{now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), out: newFakeLogoutOutbox(),
		audit: &fakeAuditRepo{}, sender: &fakeLogoutSender{}}
	app := func(id, uri string, mod func(*domain.ClientApp)) *domain.ClientApp {
		c := &domain.ClientApp{ID: id, RealmID: realmA, Protocol: domain.ClientAppProtocolOIDC, Status: domain.ClientAppActive,
			ClientID: id + "-id", Name: id, BackchannelLogoutURI: uri}
		if mod != nil {
			mod(c)
		}
		return c
	}
	clients := &fakeClientAppRepo{byID: map[string]*domain.ClientApp{
		"listening": app("listening", "https://app.example/bc", nil),
		"deaf":      app("deaf", "", nil),
		"suspended": app("suspended", "https://s.example/bc", func(c *domain.ClientApp) { c.Status = domain.ClientAppSuspended }),
	}}
	f.deps = service.BackChannelLogoutDeps{
		Outbox: f.out, Clients: clients, Audit: f.audit, Now: func() time.Time { return f.now },
		Realms: realmByID{realms: map[string]*domain.Realm{realmA: {ID: realmA, Name: "acme"}}},
	}
	f.svc = service.NewBackChannelLogoutService(f.deps)
	return f
}

func (f *backChannelFixture) queue(client string) string {
	return f.out.add(domain.BackChannelLogout{RealmID: realmA, ClientRefID: client, SessionID: "sess-1", Subject: "sub-1",
		NextAttemptAt: f.now, Deadline: f.now.Add(24 * time.Hour), CreatedAt: f.now})
}

func (f *backChannelFixture) gaveUp(t *testing.T) []repository.CreateAuditLogParams {
	t.Helper()
	var out []repository.CreateAuditLogParams
	for _, e := range f.audit.entries {
		if e.Action == audit.ClientBackChannelLogoutFailed {
			out = append(out, e)
		}
	}
	return out
}

func TestBackChannelLogout_Delivered(t *testing.T) {
	ctx := context.Background()
	f := newBackChannelFixture()
	id := f.queue("listening")

	n, err := f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, []string{"acme listening-id sess-1 sub-1"}, f.sender.sent)
	require.Nil(t, f.out.get(id), "delivered: gone from the outbox")
	require.Empty(t, f.gaveUp(t))
}

// stopsWhileSending: the server is told to stop while a logout is on the wire,
// which still arrives.
type stopsWhileSending struct{ stop context.CancelFunc }

func (s stopsWhileSending) SendBackChannelLogout(context.Context, *domain.Realm, *domain.ClientApp, string, string) error {
	s.stop()
	return nil
}

func TestBackChannelLogout_DeliveredWhileStoppingIsNotSentAgain(t *testing.T) {
	f := newBackChannelFixture()
	id := f.queue("listening")
	ctx, stop := context.WithCancel(context.Background())

	_, _ = f.svc.DeliverDue(ctx, stopsWhileSending{stop}) // stopping: its error is the context's
	require.Nil(t, f.out.get(id), "gone from the outbox: a restart would send it again")
}

func TestBackChannelLogout_RetriedWithGrowingDelays(t *testing.T) {
	ctx := context.Background()
	f := newBackChannelFixture()
	id := f.queue("listening")
	f.sender.fails = []error{errors.New("connection refused"), errors.New("503")}

	_, err := f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	row := f.out.get(id)
	require.NotNil(t, row)
	require.Equal(t, f.now.Add(10*time.Second), row.NextAttemptAt)
	require.Equal(t, "connection refused", row.LastError)

	_, err = f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Len(t, f.sender.sent, 1, "not due yet")

	f.now = f.now.Add(10 * time.Second)
	_, err = f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Equal(t, f.now.Add(30*time.Second), f.out.get(id).NextAttemptAt, "the second wait is longer")

	f.now = f.now.Add(30 * time.Second)
	_, err = f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Nil(t, f.out.get(id), "the third attempt went through")
	require.Len(t, f.sender.sent, 3)
	require.Empty(t, f.gaveUp(t))
}

func TestBackChannelLogout_GivenUp(t *testing.T) {
	ctx := context.Background()

	t.Run("the client refuses it", func(t *testing.T) {
		f := newBackChannelFixture()
		id := f.queue("listening")
		f.sender.fails = []error{fmt.Errorf("HTTP 400: %w", core.ErrLogoutRejected)}
		_, err := f.svc.DeliverDue(ctx, f.sender)
		require.NoError(t, err)
		require.Nil(t, f.out.get(id))
		entries := f.gaveUp(t)
		require.Len(t, entries, 1)
		require.Equal(t, domain.AuditActorSystem, entries[0].ActorType)
		require.Equal(t, "listening", entries[0].ResourceID)
		require.Equal(t, "listening-id", entries[0].Details["client_id"])
		require.Equal(t, domain.AuditLogFailure, entries[0].Status)
	})

	t.Run("past its deadline", func(t *testing.T) {
		f := newBackChannelFixture()
		id := f.queue("listening")
		f.now = f.now.Add(24 * time.Hour)
		_, err := f.svc.DeliverDue(ctx, f.sender)
		require.NoError(t, err)
		require.Empty(t, f.sender.sent, "not sent any more")
		require.Nil(t, f.out.get(id))
		require.Len(t, f.gaveUp(t), 1)
	})

	t.Run("the next attempt would come too late", func(t *testing.T) {
		f := newBackChannelFixture()
		id := f.queue("listening")
		f.now = f.now.Add(24*time.Hour - 5*time.Second)
		f.sender.fails = []error{errors.New("timeout")}
		_, err := f.svc.DeliverDue(ctx, f.sender)
		require.NoError(t, err)
		require.Nil(t, f.out.get(id))
		require.Len(t, f.gaveUp(t), 1)
	})
}

func TestBackChannelLogout_ClientNoLongerListening(t *testing.T) {
	ctx := context.Background()
	f := newBackChannelFixture()
	ids := []string{f.queue("deaf"), f.queue("suspended"), f.queue("deleted-meanwhile")}

	n, err := f.svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Empty(t, f.sender.sent)
	for _, id := range ids {
		require.Nil(t, f.out.get(id), "dropped")
	}
	require.Empty(t, f.gaveUp(t), "nothing to warn about")
}

// hangingSender: its first call waits for release (a client that does not
// answer); the others go through at once.
type hangingSender struct {
	mu      sync.Mutex
	calls   int
	release chan struct{}
	sent    chan string
}

func (s *hangingSender) SendBackChannelLogout(ctx context.Context, _ *domain.Realm, _ *domain.ClientApp, sid, _ string) error {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if first {
		select {
		case <-s.release:
		case <-ctx.Done():
		}
		return errors.New("timeout")
	}
	s.sent <- sid
	return nil
}

func TestBackChannelLogout_HangingClientDoesNotHoldTheOthers(t *testing.T) {
	f := newBackChannelFixture()
	f.queue("listening")
	f.queue("listening")
	sender := &hangingSender{release: make(chan struct{}), sent: make(chan string, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.svc.Run(ctx, sender, time.Hour)
	}()

	select {
	case <-sender.sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the second logout waited for the hanging one")
	}
	close(sender.release)
	cancel()
	<-done
}

// flakyClients fails its next fail lookups (the database not answering).
type flakyClients struct {
	repository.ClientRepository
	fail int
}

func (c *flakyClients) GetByID(ctx context.Context, id string) (*domain.ClientApp, error) {
	if c.fail > 0 {
		c.fail--
		return nil, errors.New("connection reset by peer")
	}
	return c.ClientRepository.GetByID(ctx, id)
}

func TestBackChannelLogout_LookupFailureKeepsTheRow(t *testing.T) {
	ctx := context.Background()
	f := newBackChannelFixture()
	deps := f.deps
	deps.Clients = &flakyClients{ClientRepository: deps.Clients, fail: 1}
	svc := service.NewBackChannelLogoutService(deps)
	id := f.queue("listening")

	_, err := svc.DeliverDue(ctx, f.sender)
	require.Error(t, err)
	require.NotNil(t, f.out.get(id), "kept: the client may still listen")
	require.Empty(t, f.sender.sent)
	require.Empty(t, f.gaveUp(t))

	f.now = f.now.Add(2 * time.Minute) // its lease ended
	_, err = svc.DeliverDue(ctx, f.sender)
	require.NoError(t, err)
	require.Nil(t, f.out.get(id), "delivered on the next try")
	require.Len(t, f.sender.sent, 1)
}
