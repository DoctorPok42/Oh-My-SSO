package domain

import "time"

type TokenType string

const (
	TokenAccessToken  TokenType = "access_token"
	TokenRefreshToken TokenType = "refresh_token"
	TokenIDToken      TokenType = "id_token"
	TokenSAMLSession  TokenType = "saml_session"
	// TokenOIDCSession records that an OIDC client received an id_token of
	// a session (one per session and client): the clients to tell when the
	// session ends (back- and front-channel logout).
	TokenOIDCSession TokenType = "oidc_session"
)

type Token struct {
	ID          string
	SessionID   string
	ClientRefID string
	Type        TokenType
	JTI         string
	IssuedAt    time.Time
	ExpiresAt   time.Time
	Revoked     bool
	Scopes      []string
	// Audience: API resources (RFC 8707) by identifier. An access token's
	// "aud"; for a refresh token, every resource of the grant. Empty: the
	// token is for the client itself.
	Audience []string

	// TokenHash is the SHA-256 of an opaque token (refresh tokens). Empty
	// for JWT access tokens, which are identified by JTI.
	TokenHash string
	// FamilyID groups the tokens born from one authorization (code exchange
	// and every refresh after it), to revoke them together.
	FamilyID string
	// UsedAt is set when a refresh token was exchanged (rotation). Zero if
	// never used.
	UsedAt time.Time

	// Subject is the identifier the client received for the user (SAML
	// NameID), SubjectFormat its format. Session participants only.
	Subject       string
	SubjectFormat string

	// DPoPJKT: the SHA-256 JWK thumbprint of the key the token is bound to
	// (RFC 9449). Empty: a bearer token.
	DPoPJKT string
}

// IsUsed reports whether a refresh token was already exchanged.
func (t Token) IsUsed() bool { return !t.UsedAt.IsZero() }
