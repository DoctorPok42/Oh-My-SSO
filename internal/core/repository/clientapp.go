package repository

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

type ClientRepository interface {
	Create(ctx context.Context, p CreateClientAppParams) (*domain.ClientApp, error)
	GetByID(ctx context.Context, id string) (*domain.ClientApp, error)
	GetByRealmAndClientID(ctx context.Context, realmID, clientID string) (*domain.ClientApp, error)
	GetByRealmAndEntityID(ctx context.Context, realmID, entityID string) (*domain.ClientApp, error)
	ListByRealm(ctx context.Context, realmID string) ([]*domain.ClientApp, error)
	Update(ctx context.Context, id string, p UpdateClientAppParams) (*domain.ClientApp, error)
	Delete(ctx context.Context, id string) error
	// ClaimMetadataCheck records a metadata fetch attempt at now, but only if
	// the last one is still prev (nil: never): of two instances racing, the
	// database lets exactly one win.
	ClaimMetadataCheck(ctx context.Context, id string, prev *time.Time, now time.Time) (bool, error)

	// ListScopes returns the ClientScopes mapped to the client
	// (ClientScopeMapping): the custom scopes it may ask for.
	ListScopes(ctx context.Context, clientRef string) ([]*domain.ClientScope, error)
	// GrantRole and GrantGroup let the members of a role or group use the
	// client (ClientRole / ClientGroup). Granting twice is not an error.
	GrantRole(ctx context.Context, clientRef, roleID, grantedBy string) error
	GrantGroup(ctx context.Context, clientRef, groupID, grantedBy string) error
	// AddServiceRole gives a role to the client's own service account
	// (client_credentials grant). Adding twice is not an error.
	AddServiceRole(ctx context.Context, clientRef, roleID string) error
	// MapScope lets the client ask for a ClientScope (ClientScopeMapping).
	// Mapping twice is not an error.
	MapScope(ctx context.Context, clientRef, clientScopeID string) error
}

type CreateClientAppParams struct {
	RealmID      string
	Name         string
	Protocol     domain.ClientAppProtocol
	OwnerAdminID string
}

type UpdateClientAppParams struct {
	ManagedBy    *domain.ClientAppManagedBy
	Name         *string
	Status       *domain.ClientAppStatus
	OwnerAdminID *string

	ClientID                  *string
	ClientSecretHash          *string
	ClientType                *domain.ClientAppType
	RedirectURIs              []string
	PostLogoutRedirectURIs    []string
	WebOrigins                []string
	BackchannelLogoutURI      *string // "": cleared
	FrontchannelLogoutURI     *string // "": cleared
	AllowedGrantTypes         []string
	AllowedScopes             []string
	TokenEndpointAuthMethod   *string
	JWKS                      *string // "": cleared
	JWKSURI                   *string // "": cleared
	IDTokenSignedAlg          *string
	AccessTokenTTL            *int
	RefreshTokenTTL           *int
	RefreshTokenReuseInterval *int
	IDTokenTTL                *int
	RequirePKCE               *bool
	RequirePAR                *bool
	DPoPBoundAccessTokens     *bool

	EntityID              *string
	ACSURL                *string
	ACSEndpoints          []domain.ACSEndpoint // nil: unchanged; empty: cleared
	SLOURL                *string
	ClientCertificates    []map[string]interface{}
	EncryptionCertificate *string
	NameIDFormat          *string
	WantAssertionSigned   *bool
	WantResponseSigned    *bool
	DefaultRelayState     *string
	IdPInitiatedSSO       *bool

	AttributeMappings map[string]interface{}
	RequireConsent    *bool
	MetadataURL       *string
	MetadataAutoApply *bool
	// Set after a fetch: the time of the last success, the error ("" clears
	// it) and the document waiting for review ("" clears it).
	MetadataRefreshedAt *time.Time
	MetadataError       *string
	MetadataPending     *string

	// Changing either value changes every subject this client receives.
	SubjectType      *domain.ClientAppSubjectType
	SectorIdentifier *string

	MFAPolicy *domain.ClientAppMFAPolicy
	// nil: unchanged. Empty non-nil slice: clear (any method allowed).
	MFAAllowedMethods []domain.MfaMethodType
}
