package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// DeviceAuthorizationRepository stores the device authorization requests
// (RFC 8628) until they expire.
type DeviceAuthorizationRepository interface {
	// Create fails with ErrConflict when the user code is already taken in
	// the realm.
	Create(ctx context.Context, d *domain.DeviceAuthorization) (*domain.DeviceAuthorization, error)
	// GetByID, GetByUserCode and GetByDeviceCode return ErrNotFound when
	// there is no row, expired or not.
	GetByID(ctx context.Context, id string) (*domain.DeviceAuthorization, error)
	GetByUserCode(ctx context.Context, realmID, userCodeHash string) (*domain.DeviceAuthorization, error)
	GetByDeviceCode(ctx context.Context, deviceCodeHash string) (*domain.DeviceAuthorization, error)
	// Decide approves or denies a request that is still pending and not
	// expired at now: ErrNotFound otherwise (decided meanwhile, or expired).
	Decide(ctx context.Context, id string, d DeviceAuthorizationDecision, now time.Time) error
	// Consume deletes an approved request: false when it is not there or not
	// approved (any more), so only one poll gets the tokens.
	Consume(ctx context.Context, id string) (bool, error)
	// ListPending: the pending requests of a realm not expired at now,
	// oldest first, with their total.
	ListPending(ctx context.Context, realmID string, now time.Time, p Page) ([]*domain.DeviceAuthorization, int, error)
}

// DeviceAuthorizationDecision: Status is approved or denied. The sign-in
// fields are empty for a request denied before anybody signed in.
type DeviceAuthorizationDecision struct {
	Status    domain.DeviceAuthorizationStatus
	UserID    string
	SessionID string
	Subject   string
	AuthTime  time.Time
	AMR       []string
}
