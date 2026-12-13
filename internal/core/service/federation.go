package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/oidcstore"
)

// Sign-in through an external identity provider (OIDC): the browser goes to
// the provider (Begin), comes back with a code (Complete), and the claims
// of its ID token say which account it is: the one already linked, the one
// with the same verified address (LinkByEmail), or a new one (AutoProvisioning).
// An address the provider does not vouch for gives access to nothing.
// What happens next is the usual: the session is created by the caller, then
// the MFA policy and the required actions apply as for any sign-in.

// federationFlowTTL: how long the user has at the provider.
const federationFlowTTL = 10 * time.Minute

// federationClockSkew: how far the provider's clock (auth_time) may be behind.
const federationClockSkew = 30 * time.Second

// FederationDenied is a sign-in the provider accepted and we refuse. Reason
// is a stable code: the page says what to do about it, the audit log keeps it.
//
// Return is the page the sign-in started from, "" when it is not known.
type FederationDenied struct{ Reason, Return string }

// Identified: the provider did say who the user is; we refuse them. Nothing
// was guessed.
func (e *FederationDenied) Identified() bool {
	return e.Reason != FederationInvalidFlow && e.Reason != FederationProviderFailed
}

func (e *FederationDenied) Error() string { return "federation: denied: " + e.Reason }

const (
	FederationInvalidFlow    = "invalid_flow"    // unknown or used state, other browser, expired
	FederationProviderFailed = "provider_failed" // the provider refused, or cannot be reached
	FederationNoEmail        = "no_email"        // the token has no e-mail address
	FederationDomain         = "domain_not_allowed"
	FederationAccountExists  = "account_exists" // an account has this address, linking is off
	FederationNotVerified    = "email_not_verified"
	FederationNoAccount      = "no_account" // no account, creation is off
	FederationInactive       = "account_inactive"
	FederationUsernameTaken  = "username_taken"
	FederationSuspended      = "suspended"       // an active timeout on the user
	FederationNotReauth      = "reauth_unproven" // a new sign-in was asked for, the provider does not say it was done
)

type FederationDeps struct {
	Providers repository.IdentityProviderRepository
	Users     repository.UserRepository
	// Admin sets the profile, groups and roles of a created account.
	Admin  repository.AdminRepository
	Roles  repository.RoleRepository
	Groups repository.GroupRepository
	// Timeouts should be the same checker given to AuthService. nil means
	// NoActiveTimeouts.
	Timeouts TimeoutChecker
	Tx       repository.Transactor
	// LoginAttempts: the sign-in history of the account, its last sign-in, the
	// counts of the dashboard. Successes only: a refusal goes to Audit. nil: none.
	LoginAttempts repository.LoginAttemptRepository
	Envelope      *EnvelopeService
	Client        core.FederationClient
	// Store keeps the state of a sign-in between the redirect and the callback.
	Store oidcstore.Store
	Audit repository.AuditLogRepository
	// AllowHTTP: a provider may be on http:// (FEDERATION_PRIVATE_NETWORKS).
	AllowHTTP bool
	Logger    *slog.Logger
	Now       func() time.Time
}

type FederationService struct{ d FederationDeps }

func NewFederationService(d FederationDeps) *FederationService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Timeouts == nil {
		d.Timeouts = NoActiveTimeouts{}
	}
	return &FederationService{d: d}
}

// flow is what is kept for one sign-in, under its state.
type flow struct {
	ProviderID string `json:"pid"` // of one realm
	Nonce      string `json:"n"`
	Verifier   string `json:"v"`
	Return     string `json:"ret"`
	// Browser: SHA-256 of the cookie given to the browser that started it;
	// another browser finishing it (login CSRF) is refused.
	Browser string `json:"b"`
	// Reauth: a new sign-in was asked for. StartedAt: auth_time is compared to it.
	Reauth    bool      `json:"ra,omitempty"`
	StartedAt time.Time `json:"at"`
}

func flowKey(state string) string { return "fed:" + state }

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// SafeReturn: where the browser goes back to once signed in. Only a page of
// the realm itself ("/r/<realm>/..."): an open redirect would send a freshly
// signed-in user anywhere. "" is not valid.
func SafeReturn(realmName, ret string) bool {
	return strings.HasPrefix(ret, "/r/"+realmName+"/") && !strings.ContainsAny(ret, "\\\r\n") && !strings.HasPrefix(ret, "//")
}

// FederationBegin: the sign-in starts.
type FederationBegin struct {
	Realm       *domain.Realm
	Alias       string
	Return      string // a path of the realm (SafeReturn)
	RedirectURI string // the provider's callback URL, as registered at the provider
	// Reauth: the user must sign in again at the provider.
	Reauth bool
	// SelectAccount: the user must be able to choose their account there.
	SelectAccount bool
	// BrowserToken is the one the browser already has, "" for none. It is
	// kept, so that sign-ins started in several tabs all end.
	BrowserToken string
}

// Begin answers with where to send the browser, and the browser token to
// put in a cookie (End must be given it back).
func (s *FederationService) Begin(ctx context.Context, in FederationBegin) (authURL, browserToken string, err error) {
	p, err := s.provider(ctx, in.Realm.ID, in.Alias)
	if err != nil {
		return "", "", err
	}
	if !SafeReturn(in.Realm.Name, in.Return) {
		return "", "", &FederationDenied{Reason: FederationInvalidFlow}
	}
	f := core.FederationFlow{State: randomToken(), Nonce: randomToken(), Verifier: randomToken(), Reauth: in.Reauth, SelectAccount: in.SelectAccount}
	if browserToken = in.BrowserToken; browserToken == "" {
		browserToken = randomToken()
	}
	raw, _ := json.Marshal(flow{ProviderID: p.ID, Nonce: f.Nonce, Verifier: f.Verifier,
		Return: in.Return, Browser: hashToken(browserToken), Reauth: in.Reauth, StartedAt: s.d.Now()})
	if err := s.d.Store.Put(ctx, flowKey(f.State), raw, federationFlowTTL); err != nil {
		return "", "", fmt.Errorf("federation: keep the flow: %w", err)
	}
	// Without the client secret: opening it is a KMS call, and anybody can come here.
	u, err := s.d.Client.AuthURL(ctx, coreProvider(p), in.RedirectURI, f)
	if err != nil {
		return "", "", fmt.Errorf("federation: %w", err)
	}
	return u, browserToken, nil
}

// FederationEnd: the browser is back from the provider.
type FederationEnd struct {
	Realm        *domain.Realm
	Alias        string
	RedirectURI  string
	State, Code  string
	ProviderErr  string // the "error" parameter of the callback
	BrowserToken string
	IPAddress    string
	UserAgent    string
}

// FederationResult: who signed in, and where to send them back.
type FederationResult struct {
	User   *domain.User
	Return string
	// Unproven: the provider did not prove that the user had just signed in
	// (domain.Session).
	Unproven bool
}

// End checks the callback and finds or makes the account. A *FederationDenied
// says why a sign-in is refused; any other error is ours.
func (s *FederationService) End(ctx context.Context, in FederationEnd) (*FederationResult, error) {
	p, err := s.provider(ctx, in.Realm.ID, in.Alias)
	if err != nil {
		return nil, err
	}
	var f flow
	deny := func(reason string, u *domain.User) (*FederationResult, error) {
		s.auditFailure(ctx, in, p, u, reason)
		return nil, &FederationDenied{Reason: reason, Return: f.Return}
	}
	raw, err := s.d.Store.Take(ctx, flowKey(in.State)) // once: a replayed callback finds nothing
	if err != nil {
		return nil, fmt.Errorf("federation: take the flow: %w", err)
	}
	if raw == nil || json.Unmarshal(raw, &f) != nil || f.ProviderID != p.ID ||
		subtle.ConstantTimeCompare([]byte(f.Browser), []byte(hashToken(in.BrowserToken))) != 1 {
		f.Return = "" // a page of another browser
		return deny(FederationInvalidFlow, nil)
	}
	if in.ProviderErr != "" || in.Code == "" {
		return deny(FederationProviderFailed, nil)
	}
	cp, err := s.clientProvider(ctx, p)
	if err != nil {
		return nil, err
	}
	claims, err := s.d.Client.Exchange(ctx, cp, in.RedirectURI, in.Code,
		core.FederationFlow{State: in.State, Nonce: f.Nonce, Verifier: f.Verifier})
	if err != nil {
		s.d.Logger.WarnContext(ctx, "federation: exchange failed", "provider", p.Alias, "realm_id", in.Realm.ID, "error", err)
		return deny(FederationProviderFailed, nil)
	}
	subject := claimText(claims, "sub")
	if subject == "" {
		return deny(FederationProviderFailed, nil)
	}
	user, created, reason, err := s.resolve(ctx, in, p, subject, claims)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return deny(reason, user)
	}
	// As after a password (AuthService.AuthenticateLocal). The application's
	// own timeouts are checked when it asks for the user.
	if err := checkTimeout(ctx, s.d.Timeouts, user.ID, ""); errors.Is(err, ErrTimeoutActive) {
		return deny(FederationSuspended, user)
	} else if err != nil {
		return nil, fmt.Errorf("federation: check timeout: %w", err)
	}
	proved := provedSignIn(claims, f.StartedAt, created)
	if f.Reauth && !proved {
		return deny(FederationNotReauth, user)
	}
	s.recordSignIn(ctx, in, user)
	return &FederationResult{User: user, Return: f.Return, Unproven: !proved}, nil
}

// clientProvider: p for the OIDC client, with its secret.
func (s *FederationService) clientProvider(ctx context.Context, p *domain.IdentityProvider) (core.FederationProvider, error) {
	cp := coreProvider(p)
	if p.SealedClientSecret == "" {
		return cp, nil
	}
	secret, err := s.d.Envelope.Open(ctx, p.SealedClientSecret, []byte(p.ID))
	if err != nil {
		return cp, fmt.Errorf("federation: open the client secret of %s: %w", p.Alias, err)
	}
	cp.ClientSecret = string(secret)
	return cp, nil
}

// provedSignIn: every parameter sent through the browser can be changed
// there: only auth_time, signed by the provider, proves a new sign-in since
// the flow started. Without it, an account made just now gets the benefit of
// the doubt: its user could not add a first factor otherwise.
func provedSignIn(claims core.FederationClaims, startedAt time.Time, created bool) bool {
	authTime, _ := claims["auth_time"].(int64)
	return !time.Unix(authTime, 0).Before(startedAt.Add(-federationClockSkew)) || (created && authTime == 0)
}

// recordSignIn: the successful attempt, as after a password.
func (s *FederationService) recordSignIn(ctx context.Context, in FederationEnd, user *domain.User) {
	if s.d.LoginAttempts == nil {
		return
	}
	if _, err := s.d.LoginAttempts.Create(ctx, repository.CreateLoginAttemptParams{
		RealmID: in.Realm.ID, UserID: user.ID, Identifier: user.Username,
		IPAddress: in.IPAddress, UserAgent: in.UserAgent, Status: domain.LoginAttemptSuccess,
	}); err != nil {
		s.d.Logger.WarnContext(ctx, "federation: sign-in not recorded", "user_id", user.ID, "error", err)
	}
}

// linked finds the account of an external subject. repository.ErrNotFound
// when there is none.
func (s *FederationService) linked(ctx context.Context, providerID, subject string) (*domain.User, error) {
	l, err := s.d.Providers.GetLink(ctx, providerID, subject)
	if err != nil {
		return nil, err
	}
	u, err := s.d.Users.GetByID(ctx, l.UserID)
	if err != nil {
		return nil, fmt.Errorf("federation: linked user: %w", err)
	}
	if err := s.d.Providers.TouchLink(ctx, l.ID, s.d.Now()); err != nil {
		s.d.Logger.WarnContext(ctx, "federation: touch link", "error", err)
	}
	return u, nil
}

func inactive(u *domain.User) bool { return u.Status != domain.UserActive || u.DeletedAt != nil }

// resolve finds the account of the claims, links or creates it (created).
// reason "" means user is the account to sign in.
func (s *FederationService) resolve(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, subject string,
	claims core.FederationClaims) (user *domain.User, created bool, reason string, err error) {
	email, err := checkEmail(claimText(claims, p.Claim("email")))
	if err != nil {
		email = "" // none, or not an address
	}
	// Linked accounts too: removing a domain closes the door to its users.
	if len(p.AllowedDomains) > 0 {
		if email == "" {
			return nil, false, FederationNoEmail, nil
		}
		if !p.DomainAllowed(email) {
			return nil, false, FederationDomain, nil
		}
	}

	u, err := s.linked(ctx, p.ID, subject)
	if err == nil {
		if inactive(u) {
			return u, false, FederationInactive, nil
		}
		return u, false, "", nil
	}
	if !errors.Is(err, repository.ErrNotFound) {
		return nil, false, "", fmt.Errorf("federation: find link: %w", err)
	}

	if email == "" {
		return nil, false, FederationNoEmail, nil
	}
	// email_verified is about the "email" claim: it says nothing of an address
	// mapped from another one, which the user may be able to choose.
	verified := p.TrustEmail || (p.Claim("email") == "email" && claimBool(claims, "email_verified"))

	existing, err := s.d.Users.GetByRealmAndEmail(ctx, in.Realm.ID, email)
	switch {
	case err == nil:
		reason, err := s.link(ctx, in, p, existing, subject, verified)
		return existing, false, reason, err
	case !errors.Is(err, repository.ErrNotFound):
		return nil, false, "", fmt.Errorf("federation: find user: %w", err)
	case !p.AutoProvisioning:
		return nil, false, FederationNoAccount, nil
	case !verified:
		return nil, false, FederationNotVerified, nil
	}
	return s.newAccount(ctx, in, p, subject, email, claims)
}

// newAccount provisions the account of a subject no account has, unless its
// username or address is taken.
func (s *FederationService) newAccount(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, subject, email string,
	claims core.FederationClaims) (user *domain.User, created bool, reason string, err error) {
	username := domain.NormalizeIdentifier(claimText(claims, p.Claim("username")))
	if checkUsername(username) != nil {
		username = email
	}
	for _, id := range []string{username, email} {
		taken, err := identifierTaken(ctx, s.d.Users, in.Realm.ID, "", id)
		if err != nil {
			return nil, false, "", fmt.Errorf("federation: identifier: %w", err)
		}
		if taken {
			// Perhaps by this very sign-in, ending in another tab.
			if u, err := s.linked(ctx, p.ID, subject); err == nil && !inactive(u) {
				return u, false, "", nil
			}
			return nil, false, FederationUsernameTaken, nil
		}
	}
	u, err := s.provision(ctx, in, p, subject, username, email, claims)
	if err != nil {
		if other, linkErr := s.linked(ctx, p.ID, subject); linkErr == nil && !inactive(other) {
			return other, false, "", nil // the other tab was faster
		}
		return nil, false, "", err
	}
	return u, true, "", nil
}

// link ties an external subject to the existing account that has its address.
func (s *FederationService) link(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, u *domain.User, subject string,
	verified bool) (reason string, err error) {
	switch {
	case !p.LinkByEmail:
		return FederationAccountExists, nil
	case !verified:
		return FederationNotVerified, nil
	case inactive(u):
		return FederationInactive, nil
	}
	err = s.d.Providers.CreateLink(ctx, &domain.FederatedIdentity{ID: uuid.NewString(), UserID: u.ID,
		IdentityProviderID: p.ID, ExternalSubject: subject, LinkedAt: s.d.Now()})
	if errors.Is(err, repository.ErrConflict) {
		// Linked by the same sign-in in another tab, or to somebody else at
		// this provider: the address changed hands.
		if l, err := s.d.Providers.GetLink(ctx, p.ID, subject); err == nil && l.UserID == u.ID {
			return "", nil
		}
		return FederationAccountExists, nil
	}
	if err != nil {
		return "", fmt.Errorf("federation: link: %w", err)
	}
	s.audit(ctx, in, p, u, audit.FederationLinked, nil)
	return "", nil
}

// provision creates the account (JIT) of a verified address: its profile,
// groups and roles from the provider's settings, and its link, in one
// transaction.
func (s *FederationService) provision(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, subject, username, email string,
	claims core.FederationClaims) (u *domain.User, err error) {
	profile := map[string]interface{}{}
	for _, k := range domain.RequirableProfileFields {
		if v := claimText(claims, p.Claim(k)); v != "" {
			profile[k] = v
		}
	}
	roles, groups, err := s.liveAccess(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("federation: provision: %w", err)
	}
	err = s.d.Tx.InTx(ctx, func(ctx context.Context) error {
		var err error
		u, err = s.d.Users.Create(ctx, repository.CreateUserParams{
			RealmID: in.Realm.ID, Username: username, Email: email, Status: domain.UserActive,
		})
		if err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		verified := true
		if u, err = s.d.Users.Update(ctx, u.ID, repository.UpdateUserParams{EmailVerified: &verified}); err != nil {
			return fmt.Errorf("verify address: %w", err)
		}
		if len(profile) > 0 {
			if err := s.d.Admin.SetUserProfile(ctx, u.ID, profile); err != nil {
				return fmt.Errorf("profile: %w", err)
			}
		}
		if err := s.d.Admin.SetUserGroups(ctx, u.ID, groups); err != nil {
			return fmt.Errorf("groups: %w", err)
		}
		if err := s.d.Admin.SetUserRoles(ctx, u.ID, roles); err != nil {
			return fmt.Errorf("roles: %w", err)
		}
		return s.d.Providers.CreateLink(ctx, &domain.FederatedIdentity{ID: uuid.NewString(), UserID: u.ID,
			IdentityProviderID: p.ID, ExternalSubject: subject, LinkedAt: s.d.Now()})
	})
	if err != nil {
		return nil, fmt.Errorf("federation: provision: %w", err)
	}
	s.audit(ctx, in, p, u, audit.UserProvisioned, map[string]interface{}{"email": email})
	return u, nil
}

// liveAccess: the default roles and groups of p that still exist. One deleted
// since must not stop every new user from signing in.
func (s *FederationService) liveAccess(ctx context.Context, p *domain.IdentityProvider) (roles, groups []string, err error) {
	for _, id := range p.DefaultRoles {
		if _, err := s.d.Roles.GetByID(ctx, id); err == nil {
			roles = append(roles, id)
		} else if !errors.Is(err, repository.ErrNotFound) {
			return nil, nil, fmt.Errorf("default role: %w", err)
		}
	}
	for _, id := range p.DefaultGroups {
		if _, err := s.d.Groups.GetByID(ctx, id); err == nil {
			groups = append(groups, id)
		} else if !errors.Is(err, repository.ErrNotFound) {
			return nil, nil, fmt.Errorf("default group: %w", err)
		}
	}
	return roles, groups, nil
}

// provider: an enabled provider of the realm.
func (s *FederationService) provider(ctx context.Context, realmID, alias string) (*domain.IdentityProvider, error) {
	p, err := s.d.Providers.GetByAlias(ctx, realmID, alias)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && !p.Enabled) {
		return nil, repository.ErrNotFound
	}
	return p, err
}

// SignInProviders: the enabled providers of the realm, for the sign-in page.
func (s *FederationService) SignInProviders(ctx context.Context, realmID string) ([]*domain.IdentityProvider, error) {
	all, err := s.d.Providers.ListByRealm(ctx, realmID)
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, p := range all {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out, nil
}

// coreProvider: p for the OIDC client, without its secret.
func coreProvider(p *domain.IdentityProvider) core.FederationProvider {
	return core.FederationProvider{ID: p.ID, UpdatedAt: p.UpdatedAt, IssuerURL: p.IssuerURL, ClientID: p.ClientID, Scopes: p.Scopes,
		EmailClaim: p.Claim("email")}
}

func (s *FederationService) audit(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, u *domain.User, action string, extra map[string]interface{}) {
	d := map[string]interface{}{"provider": p.Alias}
	for k, v := range extra {
		d[k] = v
	}
	s.write(ctx, in, p, u, repository.CreateAuditLogParams{Action: action, Level: domain.AuditLogInfo, Status: domain.AuditLogSuccess, Details: d})
}

func (s *FederationService) auditFailure(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, u *domain.User, reason string) {
	s.write(ctx, in, p, u, repository.CreateAuditLogParams{Action: audit.AuthLoginFailed, Level: domain.AuditLogWarning, Status: domain.AuditLogFailure,
		Details: map[string]interface{}{"provider": p.Alias, "method": "federation", "reason": reason}})
}

// write records e, about p, with the realm, the user and the browser of in.
func (s *FederationService) write(ctx context.Context, in FederationEnd, p *domain.IdentityProvider, u *domain.User, e repository.CreateAuditLogParams) {
	if s.d.Audit == nil {
		return
	}
	e.RealmID, e.ResourceType, e.ResourceID = in.Realm.ID, "IdentityProvider", p.ID
	e.IPAddress, e.UserAgent = in.IPAddress, in.UserAgent
	if u != nil {
		e.UserID = u.ID
	}
	if _, err := s.d.Audit.Create(ctx, e); err != nil {
		s.d.Logger.WarnContext(ctx, "federation: audit write failed", "action", e.Action, "error", err)
	}
}

// claimText reads a claim as trimmed text, "" when it is not a string.
func claimText(c core.FederationClaims, name string) string {
	v, _ := c[name].(string)
	return strings.TrimSpace(v)
}

func claimBool(c core.FederationClaims, name string) bool {
	switch v := c[name].(type) {
	case bool:
		return v
	case string: // some providers send "true"
		return v == "true"
	}
	return false
}
