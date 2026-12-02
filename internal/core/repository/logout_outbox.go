package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// LogoutOutboxRepository stores the back-channel logouts waiting to be
// delivered (service.BackChannelLogoutService). Several servers work on the
// same rows: Claim hands each due row to one of them at a time.
type LogoutOutboxRepository interface {
	// Enqueue queues one logout per participant record (TokenOIDCSession)
	// whose client has a backchannel_logout_uri: due at now, given up after
	// deadline. A (session, client) already queued is skipped. It returns
	// how many rows it added. In a transaction, it joins it.
	Enqueue(ctx context.Context, participants []*domain.Token, now, deadline time.Time) (int, error)
	// Claim takes one row that is due (next attempt reached, no server
	// holding it) and holds it until now+lease: its attempts grow by one.
	// ErrNotFound when there is none. Rows another server is claiming at
	// the same moment are skipped, never waited for.
	Claim(ctx context.Context, now time.Time, lease time.Duration) (*domain.BackChannelLogout, error)
	// Retry puts the row back in the queue for next, with the error of the
	// attempt.
	Retry(ctx context.Context, id string, next time.Time, lastError string) error
	// Delete removes a row delivered or given up. Unknown id: no error.
	Delete(ctx context.Context, id string) error
}
