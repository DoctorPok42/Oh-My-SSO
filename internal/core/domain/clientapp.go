package domain

import (
	"net/url"
	"strings"
	"time"
)

type ClientAppProtocol string

const (
	ClientAppProtocolOIDC  ClientAppProtocol = "oidc"
	ClientAppProtocolSAML2 ClientAppProtocol = "saml2"
)

type ClientAppStatus string

const (
	ClientAppActive    ClientAppStatus = "active"
	ClientAppInactive  ClientAppStatus = "inactive"
	ClientAppSuspended ClientAppStatus = "suspended"
)

type ClientAppManagedBy string

const (
	ClientAppManagedByUI     ClientAppManagedBy = "ui"
	ClientAppManagedByConfig ClientAppManagedBy = "config"
)

type ClientAppType string

const (
	ClientAppTypeConfidential ClientAppType = "confidential"
	ClientAppTypePublic       ClientAppType = "public"
)

// ClientAppSubjectType decides which subject identifier a client receives.
type ClientAppSubjectType string

const (
	// ClientAppSubjectPublic: every client receives User.ID.
	ClientAppSubjectPublic ClientAppSubjectType = "public"
	// ClientAppSubjectPairwise: each sector receives its own, non-correlatable
	// identifier (OIDC Core §8.1).
	ClientAppSubjectPairwise ClientAppSubjectType = "pairwise"
)

// ClientAppMFAPolicy: see ent/schema/clientapp.go. The strictest of the
// realm, client and role policies always wins.
type ClientAppMFAPolicy string

const (
	ClientAppMFAInherit  ClientAppMFAPolicy = "inherit"
	ClientAppMFARequired ClientAppMFAPolicy = "required"
)

type ClientApp struct {
	ID           string
	RealmID      string
	ManagedBy    ClientAppManagedBy
	Name         string
	Protocol     ClientAppProtocol
	Status       ClientAppStatus
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    time.Time
	OwnerAdminID string

	ClientID               string
	ClientSecretHash       string
	ClientType             ClientAppType
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	WebOrigins             []string // CORS origins; empty: those of RedirectURIs
	// BackchannelLogoutURI: where a logout token is POSTed when a session
	// the client took part in ends (OIDC Back-Channel Logout 1.0). "": none.
	BackchannelLogoutURI string
	// FrontchannelLogoutURI: the page loaded in an iframe when the user
	// signs out in the browser (OIDC Front-Channel Logout 1.0). "": none.
	FrontchannelLogoutURI   string
	AllowedGrantTypes       []string
	AllowedScopes           []string
	TokenEndpointAuthMethod string
	// JWKS / JWKSURI: the public keys of a private_key_jwt client (RFC
	// 7523), as a JWKS document or the https URL it publishes them at.
	JWKS             string
	JWKSURI          string
	IDTokenSignedAlg string
	AccessTokenTTL   int
	RefreshTokenTTL  int
	// RefreshTokenReuseInterval: seconds during which an exchanged refresh
	// token may be exchanged again (a lost response) without counting as a
	// replay. 0: never.
	RefreshTokenReuseInterval int
	IDTokenTTL                int
	RequirePKCE               bool
	// RequirePAR: /authorize only through a pushed authorization request
	// (RFC 9126). InstanceSettings.RequirePAR requires it of every client.
	RequirePAR bool
	// DPoPBoundAccessTokens: every token request must carry a DPoP proof
	// (RFC 9449, section 5.2), so the client only gets tokens bound to its key.
	DPoPBoundAccessTokens bool

	EntityID string
	// ACSURL is the default AssertionConsumerService; ACSEndpoints the
	// indexed ones an AuthnRequest may name instead (by URL or index).
	ACSURL             string
	ACSEndpoints       []ACSEndpoint
	SLOURL             string
	ClientCertificates []map[string]interface{}
	// EncryptionCertificate: PEM of the service provider's encryption key.
	// Non-empty: assertions are sent as <EncryptedAssertion>.
	EncryptionCertificate string
	NameIDFormat          string
	WantAssertionSigned   bool
	WantResponseSigned    bool
	DefaultRelayState     string
	// IdPInitiatedSSO: the IdP may sign the user in without an AuthnRequest
	// (unsolicited response to ACSURL), from the account console's portal.
	IdPInitiatedSSO bool

	AttributeMappings map[string]interface{}
	RequireConsent    bool
	MetadataURL       string
	// MetadataAutoApply: the periodic refresh of MetadataURL applies what the
	// provider published; false, it keeps it in MetadataPending for review.
	MetadataAutoApply bool
	// MetadataCheckedAt: last attempt; MetadataRefreshedAt: last success;
	// MetadataError: why the last attempt failed ("": it did not).
	MetadataCheckedAt   *time.Time
	MetadataRefreshedAt *time.Time
	MetadataError       string
	// MetadataPending: the metadata XML fetched but not applied yet.
	MetadataPending string

	SubjectType      ClientAppSubjectType
	SectorIdentifier string // empty: ClientApp.ID is used as the sector

	MFAPolicy         ClientAppMFAPolicy
	MFAAllowedMethods []MfaMethodType // empty: any method
}

func (c *ClientApp) IsDeleted() bool {
	return !c.DeletedAt.IsZero()
}

// AllowedWebOrigins: the origins whose pages may read the client's
// responses (CORS): its WebOrigins, or else the origins of its http(s)
// redirect URIs, which already receive its codes.
func (c *ClientApp) AllowedWebOrigins() []string {
	list := c.WebOrigins
	if len(list) == 0 {
		list = c.RedirectURIs
	}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		if o, ok := WebOriginOf(raw); ok {
			out = append(out, o)
		}
	}
	return out
}

// WebOriginOf returns the origin of an http(s) URL as a browser sends it:
// scheme://host[:port], lower case, without the scheme's default port.
func WebOriginOf(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if p := u.Port(); p != "" && p == map[string]string{"http": "80", "https": "443"}[u.Scheme] {
		host = strings.TrimSuffix(host, ":"+p)
	}
	return u.Scheme + "://" + host, true
}

// ACSEndpoint is an indexed HTTP-POST AssertionConsumerService of a SAML
// service provider.
type ACSEndpoint struct {
	Index int    `json:"index"`
	URL   string `json:"url"`
}
