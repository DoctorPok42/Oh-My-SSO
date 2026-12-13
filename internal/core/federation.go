package core

import (
	"context"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// FederationProvider is what the client needs to talk to an external OIDC
// provider (internal/federation). The secret is in clear: the service
// opens it just before the call.
type FederationProvider struct {
	ID           string
	Kind         domain.IdentityProviderKind
	UpdatedAt    time.Time // a change of the provider makes a new discovery
	IssuerURL    string
	ClientID     string
	ClientSecret string
	Scopes       []string
	// EmailClaim: where the e-mail address is. When the ID token does not have
	// it, the userinfo endpoint is asked.
	EmailClaim string
	// AllowedTenants: for Entra ID, the tenants whose tokens are accepted; empty: any.
	AllowedTenants []string
}

// FederationFlow is the secret state of one sign-in at a provider, kept
// server-side between the redirect and the callback.
type FederationFlow struct {
	State string // returned by the provider; ties the callback to this flow
	Nonce string // in the ID token
	// Verifier is the PKCE code verifier (RFC 7636); the challenge is made from it.
	Verifier string
	// Reauth asks the provider to sign the user in again, and to say when it
	// did (claim auth_time).
	Reauth bool
	// SelectAccount asks the provider to let the user choose an account, even
	// when only one is signed in there. Reauth asks for more.
	SelectAccount bool
}

// FederationClaims are the claims of a verified ID token.
type FederationClaims map[string]any

// FederationClient is the OIDC relying party (internal/federation):
// service.FederationService decides what the claims mean.
type FederationClient interface {
	// AuthURL is where to send the browser to sign in at the provider. It
	// needs no ClientSecret.
	AuthURL(ctx context.Context, p FederationProvider, redirectURI string, f FederationFlow) (string, error)
	// Exchange trades the code for tokens and returns the claims of the
	// verified ID token (signature, issuer, audience, expiry, nonce).
	Exchange(ctx context.Context, p FederationProvider, redirectURI, code string, f FederationFlow) (FederationClaims, error)
}
