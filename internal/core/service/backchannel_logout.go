package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

// OIDC Back-Channel Logout 1.0: when a session ends (sign-out, an admin, a
// timeout, a password reset...), SessionService queues a row in the logout
// outbox for each OIDC client that got an id_token of it and has a
// backchannel_logout_uri. BackChannelLogoutService, run by every idp
// server, delivers them through a core.BackChannelLogoutSender (the OIDC
// adapter signs the logout token and POSTs it).

type BackChannelLogoutDeps struct {
	Outbox  repository.LogoutOutboxRepository
	Clients repository.ClientRepository
	Realms  repository.RealmRepository
	Audit   repository.AuditLogRepository // nil: give-ups are only logged
	Logger  *slog.Logger
	Now     func() time.Time
}

type BackChannelLogoutService struct {
	d    BackChannelLogoutDeps
	wake chan struct{}
}

func NewBackChannelLogoutService(d BackChannelLogoutDeps) *BackChannelLogoutService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &BackChannelLogoutService{d: d, wake: make(chan struct{}, 1)}
}

const (
	// BackChannelLogoutInterval: how often the outbox is looked at when
	// nothing wakes the sender (rows queued by another server).
	BackChannelLogoutInterval = 5 * time.Second
	// backChannelLogoutLease: how long a server holds a row it sends; the
	// sender's HTTP timeout is far below.
	backChannelLogoutLease = time.Minute
	// backChannelLogoutWorkers: deliveries at once per server, so that a
	// client that does not answer (seconds per attempt) does not hold the
	// other clients' logouts back.
	backChannelLogoutWorkers = 4
)

// backChannelLogoutDelays: the wait after the nth failed attempt (the last
// one repeats), until the row's deadline.
var backChannelLogoutDelays = []time.Duration{
	10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour,
}

func backChannelLogoutDelay(attempts int) time.Duration {
	i := min(max(attempts-1, 0), len(backChannelLogoutDelays)-1)
	return backChannelLogoutDelays[i]
}

// Wake makes Run look at the outbox now. It never blocks.
func (s *BackChannelLogoutService) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run delivers the due logouts until ctx ends: every interval, and at once
// after Wake. Several servers may run it: each row goes to one of them.
func (s *BackChannelLogoutService) Run(ctx context.Context, sender core.BackChannelLogoutSender, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var wg sync.WaitGroup
		for range backChannelLogoutWorkers { // Claim gives each row to one of them
			wg.Go(func() {
				if _, err := s.DeliverDue(ctx, sender); err != nil && ctx.Err() == nil {
					s.d.Logger.WarnContext(ctx, "back-channel logout: outbox", "error", err)
				}
			})
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// DeliverDue handles every row due now, one at a time, and tells how many
// it handled (delivered, given up or put back for later).
func (s *BackChannelLogoutService) DeliverDue(ctx context.Context, sender core.BackChannelLogoutSender) (int, error) {
	n := 0
	for ctx.Err() == nil {
		row, err := s.d.Outbox.Claim(ctx, s.d.Now(), backChannelLogoutLease)
		if errors.Is(err, repository.ErrNotFound) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("claim: %w", err)
		}
		n++
		if err := s.deliver(ctx, sender, row); err != nil {
			return n, err
		}
	}
	return n, ctx.Err()
}

// deliver makes one attempt at a claimed row and records the outcome. It
// only returns the errors of the outbox itself.
func (s *BackChannelLogoutService) deliver(ctx context.Context, sender core.BackChannelLogoutSender, row *domain.BackChannelLogout) error {
	log := s.d.Logger.With("logout_id", row.ID, "client_ref", row.ClientRefID, "session_id", row.SessionID)
	if !s.d.Now().Before(row.Deadline) {
		s.giveUp(ctx, row, nil, row.LastError)
		return s.d.Outbox.Delete(ctx, row.ID)
	}
	client, realm, err := s.target(ctx, row)
	if err != nil {
		// Could not tell (the database did not answer): the row stays held
		// until its lease ends, then is tried again.
		return err
	}
	if client == nil {
		// The client was deleted, disabled or no longer asks to be told:
		// nothing to deliver.
		log.DebugContext(ctx, "back-channel logout: client no longer listens, dropped")
		return s.d.Outbox.Delete(ctx, row.ID)
	}

	err = sender.SendBackChannelLogout(ctx, realm, client, row.SessionID, row.Subject)
	if err == nil {
		log.InfoContext(ctx, "back-channel logout delivered", "client_id", client.ClientID, "attempts", row.Attempts)
		// Even while stopping: a row left behind is sent a second time.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return s.d.Outbox.Delete(dctx, row.ID)
	}
	if ctx.Err() != nil {
		// Stopping: the row stays claimed until its lease ends, then
		// another server (or this one, restarted) takes it.
		return nil
	}
	next := s.d.Now().Add(backChannelLogoutDelay(row.Attempts))
	if errors.Is(err, core.ErrLogoutRejected) || !next.Before(row.Deadline) {
		s.giveUp(ctx, row, client, err.Error())
		return s.d.Outbox.Delete(ctx, row.ID)
	}
	log.WarnContext(ctx, "back-channel logout failed, will try again", "client_id", client.ClientID,
		"attempts", row.Attempts, "next_attempt", next, "error", err)
	return s.d.Outbox.Retry(ctx, row.ID, next, err.Error())
}

// target loads what the row is sent to: a nil client when there is nothing
// (left) to send it to, an error when the lookup itself failed.
func (s *BackChannelLogoutService) target(ctx context.Context, row *domain.BackChannelLogout) (*domain.ClientApp, *domain.Realm, error) {
	client, err := s.d.Clients.GetByID(ctx, row.ClientRefID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load client: %w", err)
	}
	if client.IsDeleted() || client.Status != domain.ClientAppActive ||
		client.Protocol != domain.ClientAppProtocolOIDC || client.BackchannelLogoutURI == "" {
		return nil, nil, nil
	}
	realm, err := s.d.Realms.GetByID(ctx, client.RealmID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load realm: %w", err)
	}
	return client, realm, nil
}

// giveUp records that a client could not be signed out: its users may stay
// signed in there until its own session ends. client may be nil (deadline
// passed before the attempt).
func (s *BackChannelLogoutService) giveUp(ctx context.Context, row *domain.BackChannelLogout, client *domain.ClientApp, reason string) {
	details := map[string]interface{}{"session_id": row.SessionID, "attempts": row.Attempts, "error": reason}
	if client != nil {
		details["client_id"] = client.ClientID
		details["name"] = client.Name
	}
	s.d.Logger.WarnContext(ctx, "back-channel logout given up", "logout_id", row.ID, "client_ref", row.ClientRefID,
		"session_id", row.SessionID, "attempts", row.Attempts, "error", reason)
	if s.d.Audit == nil {
		return
	}
	if _, err := s.d.Audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID:      row.RealmID,
		ActorType:    domain.AuditActorSystem,
		Action:       audit.ClientBackChannelLogoutFailed,
		ResourceType: "ClientApp",
		ResourceID:   row.ClientRefID,
		Level:        domain.AuditLogWarning,
		Status:       domain.AuditLogFailure,
		Details:      details,
	}); err != nil {
		s.d.Logger.WarnContext(ctx, "audit: record a back-channel logout given up", "logout_id", row.ID, "error", err)
	}
}
