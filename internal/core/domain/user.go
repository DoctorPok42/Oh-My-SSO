package domain

import (
	"strings"
	"time"
)

// NormalizeIdentifier is the form in which usernames and e-mail addresses
// are stored and looked up: trimmed, in lower case. "Alice@Example.com" and
// "alice@example.com" are one account, whatever the case typed to sign in.
func NormalizeIdentifier(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

type UserStatus string

const (
	UserActive    UserStatus = "active"
	UserInactive  UserStatus = "inactive"
	UserSuspended UserStatus = "suspended"
)

type User struct {
	ID           string
	RealmID      string
	Username     string
	PasswordHash string
	// PasswordChangedAt: when the password last changed (a new password,
	// not a rehash). The realm's password expiry counts from it.
	PasswordChangedAt time.Time
	// PasswordHistory: hashes of the previous passwords, newest first.
	PasswordHistory []string
	Email           string
	// EmailVerifiedAt: when the user proved they read Email (a link e-mailed
	// to it was used), or an administrator said so; nil otherwise. Cleared
	// whenever Email changes. The OIDC claim email_verified.
	EmailVerifiedAt *time.Time
	// PendingEmail: the address the user asked to switch to, until they use
	// the link e-mailed to it; "" when none. Cleared whenever Email changes.
	PendingEmail string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    *time.Time
	Status       UserStatus
	LastLoginAt  *time.Time
	Profile      map[string]interface{}
	Lockout      LockoutState
	// MustChangePassword: an administrator forced a password reset (the
	// required action update_password), until the password changes.
	MustChangePassword bool
	// RequiredActions: the other actions an administrator requires of this
	// account (see Requires). They stay: one is pending while not satisfied.
	RequiredActions []RequiredAction
	// DeletionScheduledAt: the user asked for their account to be deleted
	// (account console); it is deleted for good at this time. Until then,
	// applications refuse it. nil: not asked.
	DeletionScheduledAt *time.Time
}
