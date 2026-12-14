package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// IdentityProviderRepository stores the external identity providers of the
// realms and the accounts they are linked to.
type IdentityProviderRepository interface {
	// Create stores a new provider. p.ID is set by the caller (the secret
	// is sealed with it). ErrConflict when the alias or name is taken.
	Create(ctx context.Context, p *domain.IdentityProvider) error
	Get(ctx context.Context, id string) (*domain.IdentityProvider, error)
	GetByAlias(ctx context.Context, realmID, alias string) (*domain.IdentityProvider, error)
	// ListByRealm: the realm's providers, oldest first.
	ListByRealm(ctx context.Context, realmID string) ([]*domain.IdentityProvider, error)
	// Update saves every field but the alias and the realm.
	Update(ctx context.Context, p *domain.IdentityProvider) (*domain.IdentityProvider, error)
	// Delete removes the provider and the links to it.
	Delete(ctx context.Context, id string) error
	// ClearRedirectByDefault turns redirect_by_default off for the realm's
	// providers but keep ("": all of them).
	ClearRedirectByDefault(ctx context.Context, realmID, keep string) error

	// GetLink finds the user linked to an external subject.
	GetLink(ctx context.Context, providerID, subject string) (*domain.FederatedIdentity, error)
	// CreateLink stores a link. ErrConflict when the subject or the
	// (user, provider) pair is taken.
	CreateLink(ctx context.Context, l *domain.FederatedIdentity) error
	TouchLink(ctx context.Context, id string, at time.Time) error
	// DeleteLink removes one link, DeleteLinks all those of a provider (how many).
	DeleteLink(ctx context.Context, id string) error
	DeleteLinks(ctx context.Context, providerID string) (int, error)
	// LinkedUsers tells which of these users have a link, at any provider.
	LinkedUsers(ctx context.Context, userIDs []string) (map[string]bool, error)
	ListLinksByUser(ctx context.Context, userID string) ([]*domain.FederatedIdentity, error)
}
