package entstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/storage/entstore"
)

// failingOutbox: the outbox does not answer.
type failingOutbox struct {
	repository.LogoutOutboxRepository
}

func (failingOutbox) Enqueue(context.Context, []*domain.Token, time.Time, time.Time) (int, error) {
	return 0, errInjected
}

// A session is never revoked without its back-channel logouts queued: when
// the outbox fails, the session stays active, and a retry finds it again.
func TestSessionRevocation_IsOneTransactionWithTheOutbox_Integration(t *testing.T) {
	ctx := context.Background()
	ops := map[string]func(*service.SessionService, *domain.User, *domain.Session) error{
		"Revoke": func(s *service.SessionService, _ *domain.User, sess *domain.Session) error {
			return s.Revoke(ctx, sess.ID, domain.SessionRevokedUserLogout)
		},
		"EndSession": func(s *service.SessionService, _ *domain.User, sess *domain.Session) error {
			return s.EndSession(ctx, sess, domain.SessionRevokedUserLogout, service.LogoutEvent{})
		},
		"RevokeUserSessions": func(s *service.SessionService, u *domain.User, _ *domain.Session) error {
			_, err := s.RevokeUserSessions(ctx, u.ID, domain.SessionRevokedUserLogout)
			return err
		},
		"RevokeOthers": func(s *service.SessionService, u *domain.User, _ *domain.Session) error {
			_, err := s.RevokeOthers(ctx, u.ID, "", domain.SessionRevokedUserLogout)
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			f, drv := newTxFixture(t)
			u, err := f.createUser(f.ctx, "bc-"+f.suffix())
			require.NoError(t, err)
			sess, tok := f.signedIn(u)
			_, err = entstore.NewTokenRepository(f.client).Create(f.ctx, repository.CreateTokenParams{
				SessionID: sess.ID, ClientRefID: tok.ClientRefID, Type: domain.TokenOIDCSession,
				JTI: "jti-" + f.suffix(), ExpiresAt: time.Now().Add(time.Hour), Subject: "sub-" + u.ID,
			})
			require.NoError(t, err)
			svc := func(out repository.LogoutOutboxRepository) *service.SessionService {
				return service.NewSessionService(entstore.NewSessionRepository(f.client),
					entstore.NewInstanceSettingsRepository(f.client), entstore.NewTokenRepository(f.client), noopSessionCache{},
					service.WithLogoutOutbox(out, nil), service.WithTransactor(drv))
			}

			require.ErrorIs(t, op(svc(failingOutbox{}), u, sess), errInjected)
			f.requireSignedIn(sess, tok, true)

			require.NoError(t, op(svc(entstore.NewLogoutOutboxRepository(f.client)), u, sess))
			f.requireSignedIn(sess, tok, false)
		})
	}
}
