package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// UserRepository stores and looks up usernames and e-mail addresses in
// their normalized form (domain.NormalizeIdentifier), whatever it is given.
type UserRepository interface {
	Create(ctx context.Context, p CreateUserParams) (*domain.User, error)
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByRealmAndEmail(ctx context.Context, realmID, email string) (*domain.User, error)
	GetByRealmAndUsername(ctx context.Context, realmID, username string) (*domain.User, error)
	Update(ctx context.Context, id string, p UpdateUserParams) (*domain.User, error)
	Delete(ctx context.Context, id string) error
	CompareAndSwapLockout(ctx context.Context, id string, old, next domain.LockoutState) (bool, error)
	// CompareAndSwapPasswordHash sets the password hash to next only if it
	// still is old, and reports whether it did.
	CompareAndSwapPasswordHash(ctx context.Context, id, old, next string) (bool, error)
}

type CreateUserParams struct {
	RealmID      string
	Username     string
	Email        string
	PasswordHash string
	Status       domain.UserStatus
}

type UpdateUserParams struct {
	Username     *string
	Email        *string
	PasswordHash *string
	// PasswordChangedAt and PasswordHistory go with a new password (not a
	// rehash of the same one): see domain.User.
	PasswordChangedAt *time.Time
	PasswordHistory   *[]string
	Status            *domain.UserStatus
	// MustChangePassword: see domain.User.
	MustChangePassword *bool
	RequiredActions    *[]domain.RequiredAction
	// EmailVerified: true marks the address verified now (kept if it already
	// was), false clears it. Changing Email clears it unless this is set.
	EmailVerified *bool
	// PendingEmail: the address the user asked to switch to; "" cancels.
	// Changing Email cancels it too.
	PendingEmail *string
}
