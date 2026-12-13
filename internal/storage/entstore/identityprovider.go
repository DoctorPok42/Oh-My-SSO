package entstore

import (
	"context"
	"time"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/federatedidentity"
	"sso.internal/sso/ent/identityprovider"
	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entIdentityProviderRepository struct {
	client *ent.Client
}

func NewIdentityProviderRepository(client *ent.Client) repository.IdentityProviderRepository {
	return &entIdentityProviderRepository{client: client}
}

func conflict(err error) error {
	if err != nil && ent.IsConstraintError(err) {
		return repository.ErrConflict
	}
	return err
}

func (r *entIdentityProviderRepository) Create(ctx context.Context, p *domain.IdentityProvider) error {
	err := r.client.IdentityProvider.Create().
		SetID(p.ID).
		SetRealmID(p.RealmID).
		SetAlias(p.Alias).
		SetName(p.Name).
		SetProtocol(entschema.IdentityProviderOIDC).
		SetKind(entschema.IdentityProviderKind(p.Kind)).
		SetStatus(providerStatus(p.Enabled)).
		SetIssuerURL(p.IssuerURL).
		SetClientID(p.ClientID).
		SetSealedClientSecret(p.SealedClientSecret).
		SetScopesRequested(p.Scopes).
		SetAttributeMapping(claimMappingJSON(p.ClaimMapping)).
		SetAutoProvisioning(p.AutoProvisioning).
		SetDefaultRoles(p.DefaultRoles).
		SetDefaultGroups(p.DefaultGroups).
		SetTrustEmail(p.TrustEmail).
		SetLinkByEmail(p.LinkByEmail).
		SetAllowedDomains(p.AllowedDomains).
		SetAllowedTenants(p.AllowedTenants).
		SetRedirectByDefault(p.RedirectByDefault).
		SetCreatedAt(p.CreatedAt).
		SetUpdatedAt(p.UpdatedAt).
		Exec(ctx)
	return conflict(err)
}

func (r *entIdentityProviderRepository) Get(ctx context.Context, id string) (*domain.IdentityProvider, error) {
	e, err := r.client.IdentityProvider.Get(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainIdentityProvider(e), nil
}

func (r *entIdentityProviderRepository) GetByAlias(ctx context.Context, realmID, alias string) (*domain.IdentityProvider, error) {
	e, err := r.client.IdentityProvider.Query().
		Where(identityprovider.RealmID(realmID), identityprovider.Alias(alias)).Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainIdentityProvider(e), nil
}

func (r *entIdentityProviderRepository) ListByRealm(ctx context.Context, realmID string) ([]*domain.IdentityProvider, error) {
	rows, err := r.client.IdentityProvider.Query().
		Where(identityprovider.RealmID(realmID)).
		Order(ent.Asc(identityprovider.FieldCreatedAt), ent.Asc(identityprovider.FieldID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.IdentityProvider, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainIdentityProvider(e))
	}
	return out, nil
}

func (r *entIdentityProviderRepository) Update(ctx context.Context, p *domain.IdentityProvider) (*domain.IdentityProvider, error) {
	e, err := r.client.IdentityProvider.UpdateOneID(p.ID).
		SetName(p.Name).
		SetStatus(providerStatus(p.Enabled)).
		SetIssuerURL(p.IssuerURL).
		SetClientID(p.ClientID).
		SetSealedClientSecret(p.SealedClientSecret).
		SetScopesRequested(p.Scopes).
		SetAttributeMapping(claimMappingJSON(p.ClaimMapping)).
		SetAutoProvisioning(p.AutoProvisioning).
		SetDefaultRoles(p.DefaultRoles).
		SetDefaultGroups(p.DefaultGroups).
		SetTrustEmail(p.TrustEmail).
		SetLinkByEmail(p.LinkByEmail).
		SetAllowedDomains(p.AllowedDomains).
		SetAllowedTenants(p.AllowedTenants).
		SetRedirectByDefault(p.RedirectByDefault).
		Save(ctx)
	if err != nil {
		return nil, conflict(mapNotFound(err))
	}
	return toDomainIdentityProvider(e), nil
}

func (r *entIdentityProviderRepository) Delete(ctx context.Context, id string) error {
	_, err := r.client.IdentityProvider.Delete().Where(identityprovider.ID(id)).Exec(ctx) // its links: ON DELETE CASCADE
	return err
}

func (r *entIdentityProviderRepository) ClearRedirectByDefault(ctx context.Context, realmID, keep string) error {
	q := r.client.IdentityProvider.Update().
		Where(identityprovider.RealmID(realmID), identityprovider.RedirectByDefault(true))
	if keep != "" {
		q = q.Where(identityprovider.IDNEQ(keep))
	}
	return q.SetRedirectByDefault(false).Exec(ctx)
}

func (r *entIdentityProviderRepository) GetLink(ctx context.Context, providerID, subject string) (*domain.FederatedIdentity, error) {
	e, err := r.client.FederatedIdentity.Query().
		Where(federatedidentity.IdentityProviderID(providerID), federatedidentity.ExternalSubject(subject)).Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainFederatedIdentity(e), nil
}

func (r *entIdentityProviderRepository) CreateLink(ctx context.Context, l *domain.FederatedIdentity) error {
	return conflict(r.client.FederatedIdentity.Create().
		SetID(l.ID).
		SetUserID(l.UserID).
		SetIdentityProviderID(l.IdentityProviderID).
		SetExternalSubject(l.ExternalSubject).
		SetLinkedAt(l.LinkedAt).
		Exec(ctx))
}

func (r *entIdentityProviderRepository) TouchLink(ctx context.Context, id string, at time.Time) error {
	return r.client.FederatedIdentity.UpdateOneID(id).SetLastLoginAt(at).Exec(ctx)
}

func (r *entIdentityProviderRepository) ListLinksByUser(ctx context.Context, userID string) ([]*domain.FederatedIdentity, error) {
	rows, err := r.client.FederatedIdentity.Query().
		Where(federatedidentity.UserID(userID)).
		Order(ent.Asc(federatedidentity.FieldLinkedAt)).All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.FederatedIdentity, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainFederatedIdentity(e))
	}
	return out, nil
}

func (r *entIdentityProviderRepository) DeleteLink(ctx context.Context, id string) error {
	return mapNotFound(r.client.FederatedIdentity.DeleteOneID(id).Exec(ctx))
}

func (r *entIdentityProviderRepository) DeleteLinks(ctx context.Context, providerID string) (int, error) {
	return r.client.FederatedIdentity.Delete().Where(federatedidentity.IdentityProviderID(providerID)).Exec(ctx)
}

func (r *entIdentityProviderRepository) LinkedUsers(ctx context.Context, userIDs []string) (map[string]bool, error) {
	ids, err := r.client.FederatedIdentity.Query().Where(federatedidentity.UserIDIn(userIDs...)).
		Unique(true).Select(federatedidentity.FieldUserID).Strings(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func providerStatus(enabled bool) entschema.IdentityProviderStatus {
	if enabled {
		return entschema.IdentityProviderActive
	}
	return entschema.IdentityProviderInactive
}

func claimMappingJSON(m map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func toDomainIdentityProvider(e *ent.IdentityProvider) *domain.IdentityProvider {
	mapping := map[string]string{}
	for k, v := range e.AttributeMapping {
		if s, ok := v.(string); ok {
			mapping[k] = s
		}
	}
	return &domain.IdentityProvider{
		ID: e.ID, RealmID: e.RealmID, Alias: e.Alias, Name: e.Name, Kind: domain.IdentityProviderKind(e.Kind),
		Enabled:   e.Status == entschema.IdentityProviderActive,
		IssuerURL: e.IssuerURL, ClientID: e.ClientID, SealedClientSecret: e.SealedClientSecret,
		Scopes: e.ScopesRequested, ClaimMapping: mapping,
		AutoProvisioning: e.AutoProvisioning, DefaultRoles: e.DefaultRoles, DefaultGroups: e.DefaultGroups,
		TrustEmail: e.TrustEmail, LinkByEmail: e.LinkByEmail, AllowedDomains: e.AllowedDomains,
		AllowedTenants:    e.AllowedTenants,
		RedirectByDefault: e.RedirectByDefault,
		CreatedAt:         e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
}

func toDomainFederatedIdentity(e *ent.FederatedIdentity) *domain.FederatedIdentity {
	l := &domain.FederatedIdentity{ID: e.ID, UserID: e.UserID, IdentityProviderID: e.IdentityProviderID,
		ExternalSubject: e.ExternalSubject, LinkedAt: e.LinkedAt}
	if !e.LastLoginAt.IsZero() {
		t := e.LastLoginAt
		l.LastLoginAt = &t
	}
	return l
}
