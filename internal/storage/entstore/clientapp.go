package entstore

import (
	"context"
	"time"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/ent/clientgroup"
	"sso.internal/sso/ent/clientrole"
	"sso.internal/sso/ent/clientscopemapping"
	"sso.internal/sso/ent/role"
	entschema "sso.internal/sso/ent/schema"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entClientAppRepository struct {
	client *ent.Client
}

func NewClientRepository(client *ent.Client) repository.ClientRepository {
	return &entClientAppRepository{client: client}
}

func (r *entClientAppRepository) Create(ctx context.Context, p repository.CreateClientAppParams) (*domain.ClientApp, error) {
	e, err := r.client.ClientApp.
		Create().
		SetRealmID(p.RealmID).
		SetName(p.Name).
		SetProtocol(entschema.ClientAppProtocol(p.Protocol)).
		SetNillableOwnerAdminID(nonEmpty(p.OwnerAdminID)).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainClientApp(e), nil
}

func (r *entClientAppRepository) GetByID(ctx context.Context, id string) (*domain.ClientApp, error) {
	e, err := r.client.ClientApp.Get(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainClientApp(e), nil
}

func (r *entClientAppRepository) GetByRealmAndClientID(ctx context.Context, realmID, clientID string) (*domain.ClientApp, error) {
	e, err := r.client.ClientApp.
		Query().
		Where(clientapp.RealmID(realmID), clientapp.ClientID(clientID)).
		Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainClientApp(e), nil
}

func (r *entClientAppRepository) GetByRealmAndEntityID(ctx context.Context, realmID, entityID string) (*domain.ClientApp, error) {
	e, err := r.client.ClientApp.
		Query().
		Where(clientapp.RealmID(realmID), clientapp.EntityID(entityID)).
		Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainClientApp(e), nil
}

func (r *entClientAppRepository) ListByRealm(ctx context.Context, realmID string) ([]*domain.ClientApp, error) {
	rows, err := r.client.ClientApp.
		Query().
		Where(clientapp.RealmID(realmID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ClientApp, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainClientApp(e))
	}
	return out, nil
}

func (r *entClientAppRepository) Update(ctx context.Context, id string, p repository.UpdateClientAppParams) (*domain.ClientApp, error) {
	builder := r.client.ClientApp.UpdateOneID(id)

	if p.ManagedBy != nil {
		builder = builder.SetManagedBy(entschema.ClientAppManagedBy(*p.ManagedBy))
	}
	if p.Name != nil {
		builder = builder.SetName(*p.Name)
	}
	if p.Status != nil {
		builder = builder.SetStatus(entschema.ClientAppStatus(*p.Status))
	}
	builder = builder.SetNillableOwnerAdminID(p.OwnerAdminID)

	builder = builder.SetNillableClientID(p.ClientID)
	builder = builder.SetNillableClientSecretHash(p.ClientSecretHash)
	if p.ClientType != nil {
		builder = builder.SetClientType(entschema.ClientAppType(*p.ClientType))
	}
	if p.RedirectURIs != nil {
		builder = builder.SetRedirectUris(p.RedirectURIs)
	}
	if p.PostLogoutRedirectURIs != nil {
		builder = builder.SetPostLogoutRedirectUris(p.PostLogoutRedirectURIs)
	}
	if p.WebOrigins != nil {
		builder = builder.SetWebOrigins(p.WebOrigins)
	}
	if p.AllowedGrantTypes != nil {
		builder = builder.SetAllowedGrantTypes(p.AllowedGrantTypes)
	}
	if p.AllowedScopes != nil {
		builder = builder.SetAllowedScopes(p.AllowedScopes)
	}
	builder = builder.SetNillableTokenEndpointAuthMethod(p.TokenEndpointAuthMethod)
	builder = builder.SetNillableJwks(p.JWKS)
	builder = builder.SetNillableJwksURI(p.JWKSURI)
	builder = builder.SetNillableBackchannelLogoutURI(p.BackchannelLogoutURI)
	builder = builder.SetNillableFrontchannelLogoutURI(p.FrontchannelLogoutURI)
	builder = builder.SetNillableIDTokenSignedAlg(p.IDTokenSignedAlg)
	builder = builder.SetNillableAccessTokenTTL(p.AccessTokenTTL)
	builder = builder.SetNillableRefreshTokenTTL(p.RefreshTokenTTL)
	builder = builder.SetNillableRefreshTokenReuseInterval(p.RefreshTokenReuseInterval)
	builder = builder.SetNillableIDTokenTTL(p.IDTokenTTL)
	builder = builder.SetNillableRequirePkce(p.RequirePKCE)
	builder = builder.SetNillableRequirePar(p.RequirePAR)
	builder = builder.SetNillableDpopBoundAccessTokens(p.DPoPBoundAccessTokens)

	builder = setSAMLFields(builder, p)

	if p.AttributeMappings != nil {
		builder = builder.SetAttributeMappings(p.AttributeMappings)
	}
	builder = builder.SetNillableRequireConsent(p.RequireConsent)
	builder = builder.SetNillableMetadataURL(p.MetadataURL)
	builder = builder.SetNillableMetadataAutoApply(p.MetadataAutoApply)
	builder = builder.SetNillableMetadataRefreshedAt(p.MetadataRefreshedAt)
	builder = builder.SetNillableMetadataError(p.MetadataError)
	builder = builder.SetNillableMetadataPending(p.MetadataPending)

	if p.SubjectType != nil {
		builder = builder.SetSubjectType(entschema.ClientAppSubjectType(*p.SubjectType))
	}
	builder = builder.SetNillableSectorIdentifier(p.SectorIdentifier)

	if p.MFAPolicy != nil {
		builder = builder.SetMfaPolicy(entschema.ClientAppMFAPolicy(*p.MFAPolicy))
	}
	if p.MFAAllowedMethods != nil {
		builder = builder.SetMfaAllowedMethods(methodsToStrings(p.MFAAllowedMethods))
	}

	e, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainClientApp(e), nil
}

func (r *entClientAppRepository) ListScopes(ctx context.Context, clientRef string) ([]*domain.ClientScope, error) {
	rows, err := r.client.ClientApp.Query().
		Where(clientapp.ID(clientRef)).
		QueryClientScopes().
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ClientScope, 0, len(rows))
	for _, e := range rows {
		out = append(out, toDomainClientScope(e))
	}
	return out, nil
}

// The three grants below check before inserting: the unique index on each
// junction table still refuses a duplicate created by a concurrent call, in
// which case the caller gets that error and can retry (CLI / admin use only).

func (r *entClientAppRepository) GrantRole(ctx context.Context, clientRef, roleID, grantedBy string) error {
	exists, err := r.client.ClientRole.Query().
		Where(clientrole.ClientAppID(clientRef), clientrole.RoleID(roleID)).
		Exist(ctx)
	if err != nil || exists {
		return err
	}
	return r.client.ClientRole.Create().
		SetClientAppID(clientRef).
		SetRoleID(roleID).
		SetNillableGrantedBy(nonEmpty(grantedBy)).
		Exec(ctx)
}

func (r *entClientAppRepository) AddServiceRole(ctx context.Context, clientRef, roleID string) error {
	exists, err := r.client.ClientApp.Query().
		Where(clientapp.ID(clientRef), clientapp.HasServiceRolesWith(role.ID(roleID))).
		Exist(ctx)
	if err != nil || exists {
		return err
	}
	return r.client.ClientApp.UpdateOneID(clientRef).AddServiceRoleIDs(roleID).Exec(ctx)
}

func (r *entClientAppRepository) GrantGroup(ctx context.Context, clientRef, groupID, grantedBy string) error {
	exists, err := r.client.ClientGroup.Query().
		Where(clientgroup.ClientAppID(clientRef), clientgroup.GroupID(groupID)).
		Exist(ctx)
	if err != nil || exists {
		return err
	}
	return r.client.ClientGroup.Create().
		SetClientAppID(clientRef).
		SetGroupID(groupID).
		SetNillableGrantedBy(nonEmpty(grantedBy)).
		Exec(ctx)
}

func (r *entClientAppRepository) MapScope(ctx context.Context, clientRef, clientScopeID string) error {
	exists, err := r.client.ClientScopeMapping.Query().
		Where(clientscopemapping.ClientAppID(clientRef), clientscopemapping.ClientScopeID(clientScopeID)).
		Exist(ctx)
	if err != nil || exists {
		return err
	}
	return r.client.ClientScopeMapping.Create().
		SetClientAppID(clientRef).
		SetClientScopeID(clientScopeID).
		Exec(ctx)
}

func (r *entClientAppRepository) Delete(ctx context.Context, id string) error {
	_, err := r.client.ClientApp.UpdateOneID(id).SetDeletedAt(time.Now()).Save(ctx)
	return err
}

func (r *entClientAppRepository) ClaimMetadataCheck(ctx context.Context, id string, prev *time.Time, now time.Time) (bool, error) {
	same := clientapp.MetadataCheckedAtIsNil()
	if prev != nil {
		same = clientapp.MetadataCheckedAt(*prev)
	}
	n, err := r.client.ClientApp.Update().Where(clientapp.ID(id), same).SetMetadataCheckedAt(now).Save(ctx)
	return n == 1, err
}

func toDomainClientApp(e *ent.ClientApp) *domain.ClientApp {
	return &domain.ClientApp{
		ID:           e.ID,
		RealmID:      e.RealmID,
		ManagedBy:    domain.ClientAppManagedBy(e.ManagedBy),
		Name:         e.Name,
		Protocol:     domain.ClientAppProtocol(e.Protocol),
		Status:       domain.ClientAppStatus(e.Status),
		CreatedAt:    e.CreatedAt,
		UpdatedAt:    e.UpdatedAt,
		DeletedAt:    e.DeletedAt,
		OwnerAdminID: e.OwnerAdminID,

		ClientID:                  e.ClientID,
		ClientSecretHash:          e.ClientSecretHash,
		ClientType:                domain.ClientAppType(e.ClientType),
		RedirectURIs:              e.RedirectUris,
		PostLogoutRedirectURIs:    e.PostLogoutRedirectUris,
		WebOrigins:                e.WebOrigins,
		BackchannelLogoutURI:      e.BackchannelLogoutURI,
		FrontchannelLogoutURI:     e.FrontchannelLogoutURI,
		AllowedGrantTypes:         e.AllowedGrantTypes,
		AllowedScopes:             e.AllowedScopes,
		TokenEndpointAuthMethod:   e.TokenEndpointAuthMethod,
		JWKS:                      e.Jwks,
		JWKSURI:                   e.JwksURI,
		IDTokenSignedAlg:          e.IDTokenSignedAlg,
		AccessTokenTTL:            e.AccessTokenTTL,
		RefreshTokenTTL:           e.RefreshTokenTTL,
		RefreshTokenReuseInterval: e.RefreshTokenReuseInterval,
		IDTokenTTL:                e.IDTokenTTL,
		RequirePKCE:               e.RequirePkce,
		RequirePAR:                e.RequirePar,
		DPoPBoundAccessTokens:     e.DpopBoundAccessTokens,

		EntityID:              e.EntityID,
		ACSURL:                e.AcsURL,
		ACSEndpoints:          acsEndpoints(e.AcsEndpoints),
		SLOURL:                e.SloURL,
		ClientCertificates:    e.ClientCertificates,
		EncryptionCertificate: e.EncryptionCertificate,
		NameIDFormat:          e.NameIDFormat,
		WantAssertionSigned:   e.WantAssertionSigned,
		WantResponseSigned:    e.WantResponseSigned,
		DefaultRelayState:     e.DefaultRelayState,
		IdPInitiatedSSO:       e.IdpInitiatedSSO,

		AttributeMappings: e.AttributeMappings,
		RequireConsent:    e.RequireConsent,
		MetadataURL:       e.MetadataURL,
		MetadataAutoApply: e.MetadataAutoApply, MetadataCheckedAt: e.MetadataCheckedAt,
		MetadataRefreshedAt: e.MetadataRefreshedAt, MetadataError: e.MetadataError, MetadataPending: e.MetadataPending,

		SubjectType:      domain.ClientAppSubjectType(e.SubjectType),
		SectorIdentifier: e.SectorIdentifier,

		MFAPolicy:         domain.ClientAppMFAPolicy(e.MfaPolicy),
		MFAAllowedMethods: stringsToMethods(e.MfaAllowedMethods),
	}
}

// setSAMLFields applies the SAML part of an update.
func setSAMLFields(builder *ent.ClientAppUpdateOne, p repository.UpdateClientAppParams) *ent.ClientAppUpdateOne {
	builder = builder.SetNillableEntityID(p.EntityID)
	builder = builder.SetNillableAcsURL(p.ACSURL)
	if p.ACSEndpoints != nil {
		builder = builder.SetAcsEndpoints(toEntACSEndpoints(p.ACSEndpoints))
	}
	builder = builder.SetNillableSloURL(p.SLOURL)
	if p.ClientCertificates != nil {
		builder = builder.SetClientCertificates(p.ClientCertificates)
	}
	builder = builder.SetNillableEncryptionCertificate(p.EncryptionCertificate)
	builder = builder.SetNillableNameIDFormat(p.NameIDFormat)
	builder = builder.SetNillableWantAssertionSigned(p.WantAssertionSigned)
	builder = builder.SetNillableWantResponseSigned(p.WantResponseSigned)
	builder = builder.SetNillableIdpInitiatedSSO(p.IdPInitiatedSSO)
	return builder.SetNillableDefaultRelayState(p.DefaultRelayState)
}

func toEntACSEndpoints(in []domain.ACSEndpoint) []entschema.ACSEndpoint {
	out := make([]entschema.ACSEndpoint, len(in))
	for i, e := range in {
		out[i] = entschema.ACSEndpoint(e)
	}
	return out
}

func acsEndpoints(in []entschema.ACSEndpoint) []domain.ACSEndpoint {
	out := make([]domain.ACSEndpoint, len(in))
	for i, e := range in {
		out[i] = domain.ACSEndpoint(e)
	}
	return out
}
