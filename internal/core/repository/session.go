package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

type SessionRepository interface {
	Create(ctx context.Context, p CreateSessionParams) (*domain.Session, error)
	GetByID(ctx context.Context, id string) (*domain.Session, error)
	GetByTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error)
	ListActiveByUser(ctx context.Context, userID string) ([]*domain.Session, error)
	ListRecentByUser(ctx context.Context, userID string, since time.Time, limit int) ([]*domain.Session, error)
	// Touch records activity on an active session. ErrNotFound if the session
	// is not active anymore.
	Touch(ctx context.Context, id string, at time.Time) error
	MarkExpired(ctx context.Context, id string) error
	Revoke(ctx context.Context, id string, reason domain.SessionRevokedReason) error
	// MarkMFAVerified records a successful second-factor verification on an
	// active session. ErrNotFound if the session is not active anymore.
	MarkMFAVerified(ctx context.Context, id string, method string, at time.Time) error
	RevokeAllByUser(ctx context.Context, userID string, reason domain.SessionRevokedReason) ([]*domain.Session, error)
	Delete(ctx context.Context, id string) error
}

type CreateSessionParams struct {
	CreatedAt         time.Time
	RealmID           string
	UserID            string
	ExpiresAt         time.Time
	IPAddress         string
	UserAgent         string
	DeviceFingerprint string
	MFAVerified       bool
	MFAMethodType     string
	MFAVerifiedAt     time.Time
	AuthMethod        string
	RememberMe        bool
	TrustedDevice     bool
	Unproven          bool
	TokenHash         string
	Offline           bool
	ClientRefID       string
}
