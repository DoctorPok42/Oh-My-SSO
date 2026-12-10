// Package core defines the stable, protocol-agnostic contract between the IdP
// core and the protocol adapters (OIDC, SAML, ...).
//
// Adapters must only depend on this package and on internal/core/domain.
// They never talk to repositories, Ent, Valkey or the KeyManager directly:
// every operation goes through IdentityCore.
//
// Nothing in this package knows what a JWT or a SAML XML document is.
package core

import (
	"context"
	"errors"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// Errors adapters are expected to recognise with errors.Is.
var (
	ErrInvalidCredentials = errors.New("core: invalid credentials")
	ErrAccountNotActive   = errors.New("core: account not active")
	ErrTimeoutActive      = errors.New("core: an active timeout blocks this user or client")
	ErrAccountLocked      = errors.New("core: too many failed sign-ins, try again later")
	// ErrPasswordChangeRequired: the password is right, but an administrator
	// forced a reset. ErrPasswordExpired: it is right, but older than the
	// realm allows. Only for a caller that does not handle the required
	// actions (service.AuthenticateLocalParams); both go away with the 403
	// codes of POST /auth/login. The others get a session and, from
	// IssueIdentityAssertion, a *RequiredActionError.
	ErrPasswordChangeRequired = errors.New("core: an administrator requires a new password")
	ErrPasswordExpired        = errors.New("core: the password has expired")
	// ErrRequiredAction: the user has something to do before any application
	// accepts them (a *RequiredActionError).
	ErrRequiredAction    = errors.New("core: the user has a required action to do first")
	ErrSessionInvalid    = errors.New("core: session invalid")
	ErrForbidden         = errors.New("core: forbidden")
	ErrMFANotImplemented = errors.New("core: mfa verification not configured")
	// ErrMFARequired: a second factor must be verified in this session
	// (step-up, no new login). A user without one gets a *RequiredActionError
	// (configure_mfa).
	ErrMFARequired         = errors.New("core: multi-factor authentication required")
	ErrNoActiveSigningKey  = errors.New("core: no active signing key")
	ErrClientMisconfigured = errors.New("core: client misconfigured")

	ErrClientNotFound      = errors.New("core: client not found")
	ErrInvalidClientSecret = errors.New("core: invalid client credentials")
	ErrTokenInvalid        = errors.New("core: token invalid")
	// ErrTokenReused: a refresh token that was already exchanged came back.
	// Somebody holds a copy: every token of its family has been revoked.
	ErrTokenReused = errors.New("core: refresh token reused, token family revoked")
	// ErrScopeNotGranted: a service account asked for a scope its roles do
	// not give (client_credentials grant).
	ErrScopeNotGranted = errors.New("core: scope not granted to the service account")
	// ErrInvalidTarget: a resource indicator (RFC 8707) names no API
	// resource of the realm, one the client may not ask for, or one outside
	// the grant (OAuth error "invalid_target").
	ErrInvalidTarget = errors.New("core: invalid resource indicator")
	// ErrDPoPRequired: the client takes DPoP-bound tokens only, or the
	// refresh token is bound to a DPoP key (RFC 9449), and the request
	// proved no key, or another one (OAuth error "invalid_dpop_proof").
	ErrDPoPRequired = errors.New("core: a DPoP proof of the bound key is required")

	ErrConsentNotConfigured = errors.New("core: user consent required but not configured")

	// ErrDeviceAuthorizationNotFound: no device authorization request for
	// this code, or not one that can still be used (expired, decided,
	// another client's, already exchanged for tokens).
	ErrDeviceAuthorizationNotFound = errors.New("core: device authorization not found")
	// ErrDeviceUserCodeTaken: the user code drawn is already used in the
	// realm: draw another one.
	ErrDeviceUserCodeTaken = errors.New("core: device user code already taken")

	// ErrAccountDeletionScheduled: the user asked for their account to be
	// deleted. Until it is, or until they cancel from the account console,
	// applications get nothing for it (no assertion, no token).
	ErrAccountDeletionScheduled = errors.New("core: the account is being deleted")
)

// TimeoutError is returned when an administrator's timeout blocks a sign-in
// or a token. errors.Is(err, ErrTimeoutActive) is true. It is only returned
// once the user proved who they are (password, passkey, session): telling
// them their access is suspended reveals nothing to someone else.
//
// Neither the reason nor the end is carried: the reason is written for
// administrators, and the user has no use for it.
type TimeoutError struct {
	// OnClient: the application is suspended (for everybody), not the user.
	OnClient bool
}

func (e *TimeoutError) Error() string {
	if e.OnClient {
		return "core: an active timeout suspends this application"
	}
	return "core: an active timeout suspends this user"
}

// Is makes errors.Is(err, ErrTimeoutActive) true.
func (e *TimeoutError) Is(target error) bool { return target == ErrTimeoutActive }

// TimeoutOnClient reports whether err is a timeout on the application (as
// opposed to one on the user or one of their groups).
func TimeoutOnClient(err error) bool {
	var te *TimeoutError
	return errors.As(err, &te) && te.OnClient
}

type Credentials struct {
	RealmID    string
	Identifier string // username or email
	Password   string
	IPAddress  string
	UserAgent  string
	// ClientRef is the ClientApp.ID the user is logging in for, when known
	// (OIDC/SAML flows). Empty for a direct login on the IdP itself.
	ClientRef string
}

// AuthContext describes how a user authenticated, to create a session.
type AuthContext struct {
	RealmID       string
	IPAddress     string
	UserAgent     string
	AuthMethod    string // RFC 8176 value, e.g. domain.AuthMethodPassword ("pwd")
	MFAVerified   bool
	MFAMethodType string
	// RememberMe asks for a remembered session ("Keep me signed in");
	// ignored when the realm does not offer it.
	RememberMe bool
}

// SessionOptions is what the sign-in page of a realm may offer.
type SessionOptions struct {
	// RememberMe: show "Keep me signed in". A remembered session lasts
	// RememberMeMaxAge at most.
	RememberMe       bool
	RememberMeMaxAge time.Duration
}

// Account is an account shown on the sign-in page ("Pick an account").
type Account struct {
	// ID of the known account ("Forget" needs it). Empty for the account of
	// the current session when it is not remembered on this device.
	ID       string
	Name     string // display name: given + family name, else the username
	Email    string
	Username string
	// Identifier pre-fills the "Username or e-mail" field: the e-mail when
	// the account has one, else the username.
	Identifier string
	// SignedIn: the browser's current session belongs to this account.
	SignedIn bool
	// Methods: how this account can sign in to the application, best first.
	// A click on the tile starts Methods[0]; the others are behind "Try
	// another way". Empty for the signed-in account (it goes on with its
	// session).
	Methods []SignInMethod
}

// SignInMethod is a first step of a sign-in.
type SignInMethod string

const (
	// SignInPasskey: a passkey or a security key with user verification
	// (biometrics or PIN), without password. It counts as two factors.
	SignInPasskey SignInMethod = "passkey"
	// SignInPassword: the password, then a second factor when needed.
	SignInPassword SignInMethod = "password"
)

// AccountQuery asks for the accounts to show on a device.
type AccountQuery struct {
	RealmID string
	// DeviceID is the raw value of the sso_device cookie ("" or malformed:
	// no remembered account).
	DeviceID string
	// Current is the browser's valid session, or nil. Its account comes
	// first, signed in, even when it is not remembered.
	Current *domain.Session
	// ClientRef is the ClientApp.ID of the application the sign-in is for:
	// its MFA policy decides which methods each tile offers.
	ClientRef string
}

// LogoutRequest ends a session at the user's request, and records it in the
// audit log.
type LogoutRequest struct {
	SessionID string
	Via       domain.LogoutVia
	ClientID  string // client_id (OIDC) or entity ID (SAML) that asked, if any
	IPAddress string
	UserAgent string
	// Confirmed: the user answered "Sign out" on the confirmation page.
	Confirmed bool
}

// IssuedSession is returned once, at session creation.
//
// RawToken only exists in memory: the database stores its hash. The caller
// must put it in the session cookie right away; it can never be recovered.
type IssuedSession struct {
	RawToken string
	Session  *domain.Session
}

type MFAChallenge struct {
	Method   string // "totp" or "backup_code"
	Response string // the code typed by the user
}

// RequiredActionError details ErrRequiredAction for the sign-in page: the
// first action the user must do, and what its page shows. Once it is done
// the caller asks again: the next one, or none.
type RequiredActionError struct {
	Action domain.RequiredAction

	// update_password. ByEmail: the password is only replaced through a link
	// sent by e-mail, since whoever holds a stolen password must not be able
	// to replace it. False: it has expired, and the session, which verified a
	// second factor a moment ago, may change it.
	ByEmail           bool
	MinPasswordLength int

	// Username (update_password, configure_mfa): for the browser's password
	// manager, and to sign in again when the session is not recent enough.
	Username string

	// configure_mfa: the factors that satisfy the requirement. nil: any.
	AllowedMethods []domain.MfaMethodType

	// verify_email: the address to confirm.
	Email string

	// complete_profile: the profile keys the user must have, and the names
	// the account has now.
	ProfileFields         []string
	GivenName, FamilyName string
}

func (e *RequiredActionError) Error() string {
	return ErrRequiredAction.Error() + " (" + string(e.Action) + ")"
}

func (e *RequiredActionError) Unwrap() error { return ErrRequiredAction }

// AssertionOptions is what an application asked of the login, on top of
// the realm's, the client's and the roles' MFA policies.
type AssertionOptions struct {
	// RequireMFA: the application demands a verified second factor for
	// this login (OIDC acr_values), even when no policy does. The allowed
	// methods stay those of the policies; the outcome is the same
	// ErrMFARequired (or configure_mfa) as a policy's.
	RequireMFA bool
}

// AssertionOption sets one of the AssertionOptions.
type AssertionOption func(*AssertionOptions)

// RequireMFA makes IssueIdentityAssertion demand a verified second factor.
func RequireMFA() AssertionOption {
	return func(o *AssertionOptions) { o.RequireMFA = true }
}

// IdentityAssertion is the neutral "identity card" handed to adapters.
//
// Every field has an equivalent in both protocols, e.g.
//   - Subject     -> "sub" (OIDC)       / <Subject><NameID> (SAML)
//   - Audience    -> "aud" (OIDC)       / <Audience> (SAML)
//   - AuthTime    -> "auth_time" (OIDC) / AuthnInstant (SAML)
//   - AuthMethods -> "amr" (OIDC)       / AuthnContextClassRef (SAML, mapped)
//
// The OIDC adapter turns it into a signed id_token, the SAML adapter into a
// signed <saml:Assertion>.
type IdentityAssertion struct {
	// Subject is what the client sees as the user's identifier. It is stable
	// and never the email. Depending on ClientApp.SubjectType it is either
	// User.ID ("public") or a per-sector pairwise value ("pairwise").
	Subject   string
	Audience  string // client_id (OIDC) or entity_id (SAML)
	IssuedAt  time.Time
	ExpiresAt time.Time // never later than the session's own expiry
	AuthTime  time.Time // when the user actually logged in (Session.CreatedAt)
	// AuthMethods are RFC 8176 values, ready for the OIDC "amr" claim,
	// e.g. ["pwd"] or ["pwd", "otp", "mfa"].
	AuthMethods []string
	MFAVerified bool
	SessionID   string
	ClientRef   string // ClientApp.ID the assertion was issued for

	// UserID is the internal User.ID, for the adapter's own bookkeeping
	// (tokens, consents). NEVER emit it: use Subject.
	UserID string

	// UserAttributes are the raw user attributes. NEVER emit them as-is:
	// only what the adapter's claim mapping selects may leave the IdP
	// (minimal disclosure, OIDC Core §5.4). Keys:
	//
	//	username, email   string
	//	email_verified    bool, with email: users.email_verified_at is set
	//	updated_at        int64 (Unix seconds)
	//	groups, roles     []string, names of the user's active groups / roles
	//	profile.<key>     every key of User.Profile, e.g. "profile.given_name"
	UserAttributes map[string]any

	// Scopes are the effective client scopes, already filtered by what the
	// client requested (plus the realm's is_default scopes, always kept).
	// Adapters apply each scope's ClaimMappers, which are protocol-specific.
	Scopes []*domain.ClientScope

	// Entitlements: the user's effective permissions on this client,
	// "resource:action", sorted. Computed ONLY for the internal admin client
	// (domain.InternalAdminClientID, the admin console), nil for every other
	// client. The OIDC adapter puts them in the access token's
	// "entitlements" claim (RFC 9068, section 2.2.3.1), so the Admin API
	// authorizes a call without reading the database.
	Entitlements []string
}

// ProtocolClient is a client app as a protocol adapter sees it.
type ProtocolClient struct {
	App *domain.ClientApp
	// Scopes are the ClientScopes mapped to the client (ClientScopeMapping):
	// the custom scopes it may request. The standard OIDC scopes ("openid",
	// "profile", "email"...) are listed in App.AllowedScopes instead.
	Scopes []*domain.ClientScope
}

// TokenRequest describes the tokens to issue for one session and one client.
type TokenRequest struct {
	SessionID string
	ClientRef string // ClientApp.ID
	Scopes    []string
	// Resources: identifiers of the API resources (RFC 8707) of the grant,
	// as CheckResources returned them. The refresh token keeps them all.
	Resources []string
	// Audience: the resources the access token is for, each one of
	// Resources (else ErrInvalidTarget); empty: all of them. An access
	// token with resources keeps only their scopes and the standard OIDC
	// ones.
	Audience []string
	// WithRefreshToken also issues a refresh token, the first of a new
	// token family.
	WithRefreshToken bool
	// DPoPJKT: the thumbprint of the key the request proved (RFC 9449); the
	// access token is bound to it, and so is a public client's refresh
	// token. Empty: bearer tokens, refused to a client that takes DPoP-bound
	// tokens only (ErrDPoPRequired).
	DPoPJKT string
}

// TokenExchange (RFC 8693): a client trades a user's access token for an
// access token of its own, for the same user and session.
type TokenExchange struct {
	SubjectJTI string // the jti of the access token given (subject_token)
	ClientRef  string // the authenticated client asking, ClientApp.ID
	// Scopes of the new token, each one of the subject token's (else
	// ErrScopeNotGranted).
	Scopes []string
	// Resources: the API resources (RFC 8707) of the new token, as
	// CheckResources returned them for the client asking: its audience.
	Resources []string
	DPoPJKT   string // as TokenRequest.DPoPJKT
}

// IssuedTokens is returned once, when tokens are created.
//
// RefreshToken only exists in memory: the database stores its SHA-256. The
// adapter hands it to the client right away; it can never be recovered.
type IssuedTokens struct {
	FamilyID string
	// Access is the access token record: its JTI goes into the JWT "jti"
	// claim and its ExpiresAt into "exp".
	Access *domain.Token
	// RefreshToken is empty when no refresh token was issued.
	RefreshToken string
	Refresh      *domain.Token
}

// Signer signs payloads with one specific key.
//
// It exists because a JWT header (and a SAML SignedInfo block) contains the
// key id and the algorithm, and that header is itself part of the signed
// bytes: an adapter must know KeyID and KeyType BEFORE it signs.
type Signer interface {
	KeyID() string                  // JWT header "kid" / SAML KeyInfo
	KeyType() domain.SigningKeyType // RSA or EC -> adapter picks "RS256" / "ES256"
	// Sign hashes payload with SHA-256 and signs it. EC signatures are
	// ASN.1 DER encoded; JOSE "ES256" needs raw r||s (adapter's job).
	Sign(ctx context.Context, payload []byte) ([]byte, error)
}

type DigestSigner interface {
	Signer
	// SignDigest signs a 32-byte SHA-256 digest (RSA PKCS#1 v1.5 for RSA).
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
	// CertificatePEM is the X.509 certificate of the key, PEM encoded
	// (saml_signing keys). Empty when the key has none (jwt_signing).
	CertificatePEM() string
}

type SessionParticipant struct {
	SessionID string
	ClientRef string // ClientApp.ID
	// Subject / SubjectFormat are what the client received (SAML NameID and
	// its Format URI; OIDC "sub" and no format): a logout message must
	// repeat them exactly.
	Subject       string
	SubjectFormat string
}

type ConsentItem struct {
	Scope       string // stored in Consent.scopes, e.g. "email" or "saml_profile"
	Title       string // plain language, e.g. "Your e-mail address"
	Description string // optional detail under the title
}

// ConsentCheck asks "must this user approve these scopes for this client
// before going on?". It is the isolated, composable step the plan calls
// shouldRequestConsent: today the adapters call it right after the identity
// assertion, a future per-client authentication flow can call it anywhere.
type ConsentCheck struct {
	SessionID string // the session proves who the user is
	ClientRef string // ClientApp.ID
	// Scopes the client is about to receive (names of ConsentItem.Scope).
	// Empty is valid: the client still learns who the user is.
	Scopes []string
	// Force asks for the screen even when the client does not require
	// consent or the user already approved everything (OIDC prompt=consent).
	Force bool
}

// ConsentDecision is the answer of CheckConsent.
type ConsentDecision struct {
	// Required: show the consent screen before issuing anything.
	Required bool
	// Missing are the requested scopes the user has not approved yet, in
	// request order. Missing can be empty while Required is true: first use
	// of a client that only asks for the user's identity, or Force.
	Missing []string
	// Previously is true when the user had approved this client before
	// (some scopes): the screen can say "asks for more than before".
	Previously bool
}

// ConsentGrant records what the user approved on the consent screen.
type ConsentGrant struct {
	SessionID string
	ClientRef string
	// Items exactly as shown to the user. Their Scope names are stored;
	// their Titles go into the "an application can access your account"
	// e-mail.
	Items     []ConsentItem
	IPAddress string
	UserAgent string
}

// ConsentDenial records that the user refused (AuditLog only: nothing is
// stored, the next request asks again).
type ConsentDenial struct {
	SessionID string
	ClientRef string
	Scopes    []string
	IPAddress string
	UserAgent string
}

// DeviceRequest is a device authorization request (RFC 8628) to record.
// The codes are given raw: the core only keeps their SHA-256 hashes.
type DeviceRequest struct {
	RealmID    string
	ClientRef  string // ClientApp.ID
	DeviceCode string
	UserCode   string
	Scopes     []string
	IPAddress  string
	UserAgent  string
}

// DeviceApproval: the user signed in through SessionID approved the
// request. Subject, AuthTime and AMR are those of the sign-in, which the
// device's tokens will carry.
type DeviceApproval struct {
	ID        string
	SessionID string
	Subject   string
	AuthTime  time.Time
	AMR       []string
	IPAddress string
	UserAgent string
}

// DeviceDenial: the request is refused. SessionID: the user who refused,
// empty when nobody signed in. Reason goes to the AuditLog.
type DeviceDenial struct {
	ID        string
	SessionID string
	Reason    string
	IPAddress string
	UserAgent string
}

// IdentityCore is the only entry point adapters use.
type IdentityCore interface {

	// AuthenticateLocal checks credentials, the account status and active
	// timeouts. It records a LoginAttempt in every case.
	AuthenticateLocal(ctx context.Context, c Credentials) (*domain.User, error)
	// VerifyMFA checks (and consumes) a TOTP or backup code of the user.
	// A valid code can never be accepted twice. It does not touch any
	// session: callers decide what a successful verification unlocks.
	VerifyMFA(ctx context.Context, userID string, ch MFAChallenge) (bool, error)

	CreateSession(ctx context.Context, userID string, ac AuthContext) (*IssuedSession, error)
	// ValidateSession is the front-channel check: the browser is there and
	// sends its cookie (raw token). It refreshes the activity timestamp.
	ValidateSession(ctx context.Context, realmID, rawToken string) (*domain.Session, error)
	// GetSession is the back-channel lookup: server-to-server call, no
	// cookie, only the session id. It does NOT refresh activity.
	GetSession(ctx context.Context, sessionID string) (*domain.Session, error)
	// RevokeSession also revokes every token issued for that session.
	RevokeSession(ctx context.Context, sessionID string, reason domain.SessionRevokedReason) error
	// SessionOptions tells the sign-in page what it may offer in a realm.
	SessionOptions(ctx context.Context, realmID string) SessionOptions
	// Logout ends a session the user asked to leave and writes the audit
	// entry. A session that is already over is not an error.
	Logout(ctx context.Context, req LogoutRequest) error

	// KnownAccounts returns the accounts to show on a device: the current
	// session's first, then the remembered ones, most recently used first.
	// Disabled or deleted accounts are never shown.
	KnownAccounts(ctx context.Context, q AccountQuery) ([]Account, error)
	// SessionAccount describes the account of an active session (ID empty,
	// SignedIn false). ErrSessionInvalid if the session is over.
	SessionAccount(ctx context.Context, sessionID string) (*Account, error)

	// IssueIdentityAssertion checks the session, the user's right to access
	// the client, active timeouts, the MFA policy (ErrMFARequired) and
	// the required actions (*RequiredActionError), then builds the neutral
	// assertion.
	// An empty requestedScopes means "all effective scopes". opts add what
	// the application itself asked of the login (RequireMFA).
	IssueIdentityAssertion(ctx context.Context, sessionID, clientRef string, requestedScopes []string, opts ...AssertionOption) (*IdentityAssertion, error)

	CheckConsent(ctx context.Context, c ConsentCheck) (*ConsentDecision, error)
	// GrantConsent stores the approval for the session's user: the new
	// scopes are merged with those approved before (one Consent row per user
	// and client). A revoked consent starts again from these items only.
	GrantConsent(ctx context.Context, g ConsentGrant) (*domain.Consent, error)
	// DenyConsent records a refusal in the AuditLog.
	DenyConsent(ctx context.Context, d ConsentDenial) error

	GetEffectivePermissions(ctx context.Context, userID, clientRef string) ([]*domain.Permission, error)
	IsAuthorizedForClient(ctx context.Context, userID, clientRef string) (bool, error)

	// RevokeToken is idempotent: an unknown jti is not an error.
	RevokeToken(ctx context.Context, jti string) error
	// IsTokenRevoked fails closed: an unknown jti is reported as revoked.
	IsTokenRevoked(ctx context.Context, jti string) (bool, error)

	// IssueTokens records a new access token, and a refresh token when
	// asked, for an active session. The client must be allowed for the user
	// (RBAC, timeouts). Lifetimes come from the client and never go past the
	// session's own expiry. Call it right after IssueIdentityAssertion, which
	// also enforces the MFA policy.
	IssueTokens(ctx context.Context, req TokenRequest) (*IssuedTokens, error)
	// IssueServiceAccountToken records an access token for the client's own
	// service account (client_credentials grant): no session, no refresh
	// token, the client's access token lifetime, Subject = its client_id.
	// The caller has authenticated the client; it must still be an active
	// confidential client allowing the grant (else ErrForbidden), not suspended
	// by a timeout (else a *TimeoutError). Scopes: those
	// its service roles give (see RBACService.ServiceAccountClientScopes),
	// narrowed to the requested ones; a requested scope it does not hold:
	// ErrScopeNotGranted. With resources (RFC 8707), each must share a
	// scope with the service account (else ErrInvalidTarget): they are the
	// token's audience and its scopes are narrowed to theirs. Audited as
	// token.issued. dpopJKT: as TokenRequest.DPoPJKT.
	IssueServiceAccountToken(ctx context.Context, clientRef string, requestedScopes, resources []string, dpopJKT string) (*domain.Token, error)
	// ExchangeToken records the access token of a token exchange (RFC
	// 8693). The subject token must be a live access token of a user (else
	// ErrTokenInvalid); the client, an active confidential client of the
	// session's realm allowing the grant (else ErrForbidden), that the user
	// may still use (RBAC, timeouts, as IssueTokens). The new token keeps
	// the subject token's session and token family, so it is revoked with
	// them, and never outlives the subject token. No refresh token. Never for
	// the admin console's client (ErrForbidden). Audited as token.exchanged,
	// once per client and token family. Call IssueIdentityAssertion and
	// CheckConsent for the client first.
	ExchangeToken(ctx context.Context, req TokenExchange) (*domain.Token, error)
	// InspectRefreshToken returns the record of a raw refresh token without
	// consuming it. Unknown, expired, revoked or not a refresh token:
	// ErrTokenInvalid. Already exchanged: it is a replay, the whole family
	// is revoked and ErrTokenReused returned.
	InspectRefreshToken(ctx context.Context, rawToken string) (*domain.Token, error)
	// RotateRefreshToken exchanges a refresh token exactly once (two
	// concurrent calls: one wins, the other gets ErrTokenReused). It counts
	// as activity on the session, then issues a new access + refresh token
	// pair in the same family. nil scopes: the same scopes as before.
	// audience: as TokenRequest.Audience, among the resources of the grant;
	// one outside it is ErrInvalidTarget and does not consume the token.
	// dpopJKT: as TokenRequest.DPoPJKT; a refresh token bound to a key
	// needs that key (else ErrDPoPRequired, the token is not consumed).
	RotateRefreshToken(ctx context.Context, rawToken, clientRef string, scopes, audience []string, dpopJKT string) (*IssuedTokens, error)
	// LookupToken returns a token record by its jti. Unknown jti:
	// ErrTokenInvalid. It does NOT check revocation or expiry: callers do.
	LookupToken(ctx context.Context, jti string) (*domain.Token, error)
	// RevokeTokenFamily revokes every token of a family. Idempotent.
	RevokeTokenFamily(ctx context.Context, familyID string) error

	// RegisterSessionParticipant records that a client received an
	// assertion (SAML) or an id_token (OIDC) of a session, once per session
	// and client: a SAML record's JTI is the SessionIndex; an OIDC record
	// tells which clients to sign out when the session ends.
	RegisterSessionParticipant(ctx context.Context, p SessionParticipant) (*domain.Token, error)
	// SessionParticipants returns the participant records (SAML and OIDC)
	// of a session that are not revoked yet, oldest first. Call it BEFORE
	// RevokeSession, which revokes them.
	SessionParticipants(ctx context.Context, sessionID string) ([]*domain.Token, error)

	LookupClient(ctx context.Context, realmID string, protocol domain.ClientAppProtocol, protocolID string) (*ProtocolClient, error)
	ClientByRef(ctx context.Context, clientRef string) (*ProtocolClient, error)
	// RealmRequiresPAR: every OIDC client of the realm must push its
	// authorization requests (RFC 9126). A database error is returned.
	RealmRequiresPAR(ctx context.Context, realmID string) (bool, error)
	// DeviceFlowPolicy: how long a device authorization request of the
	// realm waits for the user, and how often the device may poll.
	DeviceFlowPolicy(ctx context.Context, realmID string) (lifetime, interval time.Duration)
	// StartDeviceAuthorization records a device's request, pending until it
	// expires (DeviceFlowPolicy). ErrDeviceUserCodeTaken: draw another code.
	StartDeviceAuthorization(ctx context.Context, r DeviceRequest) (*domain.DeviceAuthorization, error)
	// PendingDeviceAuthorization: the request a user code names, while it is
	// pending; ErrDeviceAuthorizationNotFound otherwise.
	PendingDeviceAuthorization(ctx context.Context, realmID, userCode string) (*domain.DeviceAuthorization, error)
	// ApproveDeviceAuthorization and DenyDeviceAuthorization decide a pending
	// request, once, and write the AuditLog entry.
	// ErrDeviceAuthorizationNotFound: expired or decided meanwhile.
	ApproveDeviceAuthorization(ctx context.Context, a DeviceApproval) error
	DenyDeviceAuthorization(ctx context.Context, d DeviceDenial) error
	// PollDeviceAuthorization is the device asking for its tokens with its
	// device code: the request, whatever its status. An approved one is
	// returned once (it is consumed): the caller issues the tokens.
	// ErrDeviceAuthorizationNotFound: unknown, another client's, or taken.
	PollDeviceAuthorization(ctx context.Context, realmID, clientRef, deviceCode string) (*domain.DeviceAuthorization, error)
	// RealmWebOrigins: the browser origins at least one active OIDC client
	// of the realm allows (ClientApp.AllowedWebOrigins), for a CORS
	// preflight, which names no client.
	RealmWebOrigins(ctx context.Context, realmID string) ([]string, error)
	// AuthenticateClient checks the secret of a confidential client, in
	// constant time. Wrong secret, or a client without a secret (public, or
	// authenticating with private_key_jwt): ErrInvalidClientSecret.
	AuthenticateClient(ctx context.Context, clientRef, secret string) error
	// CheckResources validates the resource indicators (RFC 8707) of an
	// authorization request: each must be an API resource of the realm
	// sharing a scope with held, the client's scopes (else ErrInvalidTarget).
	// It returns them without duplicates, in request order.
	CheckResources(ctx context.Context, realmID string, held []*domain.ClientScope, resources []string) ([]string, error)

	// Signer returns the newest active key of the realm for that purpose.
	// For saml_signing it is also a DigestSigner.
	Signer(ctx context.Context, realmID string, purpose domain.SigningKeyPurpose) (Signer, error)
	PublicKeys(ctx context.Context, realmID string, purpose domain.SigningKeyPurpose) ([]*domain.SigningKey, error)
}
