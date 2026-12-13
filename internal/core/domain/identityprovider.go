package domain

import (
	"slices"
	"strings"
	"time"
)

type IdentityProviderKind string

const (
	IdentityProviderOIDC   IdentityProviderKind = "oidc"
	IdentityProviderGitHub IdentityProviderKind = "github" // OAuth 2, no ID token
	IdentityProviderEntra  IdentityProviderKind = "entra"  // multi-tenant: one issuer per tenant
)

// IdentityProvider is an external identity provider of a realm: the users
// sign in through it ("sign in with the company account"): OIDC, GitHub (OAuth 2) or Entra ID.
type IdentityProvider struct {
	ID      string
	RealmID string
	// Alias: the slug of its sign-in URLs and redirect URI. Never changes.
	Alias string
	// Name: shown on the sign-in button.
	Name    string
	Enabled bool
	// Kind: generic OIDC, GitHub or Entra ID. Never changes.
	Kind IdentityProviderKind

	IssuerURL string // discovery: <IssuerURL>/.well-known/openid-configuration
	ClientID  string
	// SealedClientSecret: encrypted (envelope), bound to ID. "": a public client.
	SealedClientSecret string
	// Scopes asked besides openid (default: profile, email).
	Scopes []string
	// ClaimMapping: the claim to read each attribute from, to override the
	// standard one: username, email, given_name, family_name.
	ClaimMapping map[string]string

	// AutoProvisioning: a first sign-in without matching account creates one (JIT).
	AutoProvisioning bool
	DefaultRoles     []string // role ids given to a created account
	DefaultGroups    []string // group ids
	// TrustEmail: the provider's addresses are verified even without an
	// email_verified claim.
	TrustEmail bool
	// LinkByEmail: link to the existing account with the same verified address.
	LinkByEmail bool
	// AllowedDomains: e-mail domains accepted; empty: any.
	AllowedDomains []string
	// AllowedTenants: Entra ID tenant ids (tid) accepted; empty: any.
	AllowedTenants []string
	// RedirectByDefault: the sign-in page goes straight to it.
	RedirectByDefault bool

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Claim returns the claim an attribute is read from: the one the provider's
// ClaimMapping names, else the standard one (OIDC Core §5.1): the attribute's
// own name, but for the username, preferred_username.
func (p *IdentityProvider) Claim(attr string) string {
	if c := p.ClaimMapping[attr]; c != "" {
		return c
	}
	if attr == "username" {
		return "preferred_username"
	}
	return attr
}

// DomainAllowed tells whether an address is in AllowedDomains.
func (p *IdentityProvider) DomainAllowed(email string) bool {
	if len(p.AllowedDomains) == 0 {
		return true
	}
	_, domain, ok := strings.Cut(NormalizeIdentifier(email), "@")
	return ok && slices.Contains(p.AllowedDomains, domain)
}

// FederatedIdentity links a user to their account at an identity provider.
type FederatedIdentity struct {
	ID                 string
	UserID             string
	IdentityProviderID string
	// ExternalSubject: the provider's "sub" for the user.
	ExternalSubject string
	LinkedAt        time.Time
	LastLoginAt     *time.Time
}
