package httpserver

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/adapters/accountui"
	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/clientip"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/health"
	"sso.internal/sso/internal/i18n"
	"sso.internal/sso/internal/logging"
	"sso.internal/sso/internal/ratelimit"
)

type Server struct {
	securityContact string // SECURITY_CONTACT: served as /.well-known/security.txt
	router          *chi.Mux
	ipResolver      clientip.Resolver
	auth            *service.AuthService
	sessions        *service.SessionService
	authz           Authorizer
	realms          repository.RealmRepository
	clients         repository.ClientRepository
	rateLimiter     ratelimit.Limiter
	// protocolLimits: of the OIDC client endpoints and SAML (protocol_limits.go).
	protocolLimits ProtocolLimits

	// realmCache: the realms found by name, for a minute (realm_cache.go).
	realmCache realmCache

	publicKeys PublicKeySource

	mfa *service.MFAService

	// Account console (account_console.go).
	account      *service.AccountService
	accountPages *accountui.Pages
	loginPages   *loginui.Pages

	// actions: the required actions (required_actions_handler.go).
	actions *service.RequiredActionService

	oidc OIDCProvider

	saml SAMLProvider

	passwordReset  *service.PasswordResetService
	forgotPassword bool
	// emailVerify: the address verification page (email_verification_handler.go).
	emailVerify *service.EmailVerificationService

	accounts *service.KnownAccountService

	// networks: the IP allowlist of each realm, on sign-in (signin_network.go).
	networks SignInNetworks

	// secureCookies: the public URL is https, the security cookies are
	// __Host- ones (session_cookie.go, WithPublicURL).
	secureCookies bool
	// publicURL: the external base URL (WithPublicURL), for the callback URL
	// of the identity providers (federation_handler.go).
	publicURL string

	// federation: sign-in at external identity providers (federation_handler.go).
	federation      *service.FederationService
	federationPages *loginui.Pages

	// i18n: the languages of the pages (i18n.go).
	i18n *i18n.Bundle

	ready []health.Check
}

// OIDCProvider is the OIDC adapter as the router sees it (implemented by
// internal/adapters/oidc).
type OIDCProvider interface {
	// Handler serves /r/{realm}/oidc/*.
	Handler() http.Handler
	// DiscoveryHandler serves /r/{realm}/.well-known/openid-configuration.
	DiscoveryHandler() http.Handler
	// PrepareFrontChannelLogout: called before a sign-out ends sessionID
	// (realm in ctx, oidcadapter.WithRealm); the browser goes to the URL it
	// returns, next or the page telling the OIDC clients first.
	PrepareFrontChannelLogout(ctx context.Context, sessionID, next string) string
}

// SAMLProvider is the SAML adapter as the router sees it (implemented by
// internal/adapters/saml).
type SAMLProvider interface {
	// Handler serves /r/{realm}/saml/*.
	Handler() http.Handler
	// RenderTooManyRequests answers 429 with a page (the rate limit refused
	// the request; Retry-After is set).
	RenderTooManyRequests(w http.ResponseWriter, r *http.Request)
}

// Option configures optional parts of the Server.
type Option func(*Server)

// WithClientIP sets which reverse proxies may tell the client's address
// (TRUSTED_PROXIES, see internal/clientip). Without it, the address is
// always the TCP peer and X-Forwarded-For is ignored.
func WithClientIP(res clientip.Resolver) Option {
	return func(s *Server) { s.ipResolver = res }
}

// WithReadiness sets what GET /readyz checks (the database, Valkey...).
// GET /health only says that the process runs.
func WithReadiness(checks ...health.Check) Option {
	return func(s *Server) { s.ready = checks }
}

// WithSecurityContact serves GET /.well-known/security.txt (RFC 9116) with this
// contact (an address, a mailto: or an https: URL). Empty: the route is not mounted.
func WithSecurityContact(contact string) Option {
	return func(s *Server) { s.securityContact = contact }
}

// WithKnownAccounts mounts POST /r/{realm}/auth/accounts/forget, the
// "Forget" button of "Pick an account".
func WithKnownAccounts(k *service.KnownAccountService) Option {
	return func(s *Server) { s.accounts = k }
}

// WithJWKS mounts GET /r/{realm}/.well-known/jwks.json.
func WithJWKS(src PublicKeySource) Option {
	return func(s *Server) { s.publicKeys = src }
}

// WithMFA turns on the second factor: login challenge, step-up, account
// MFA routes, and step-up on sensitive admin routes.
func WithMFA(mfa *service.MFAService) Option {
	return func(s *Server) { s.mfa = mfa }
}

func WithOIDC(p OIDCProvider) Option {
	return func(s *Server) { s.oidc = p }
}

func WithSAML(p SAMLProvider) Option {
	return func(s *Server) { s.saml = p }
}

func WithPasswordReset(p *service.PasswordResetService) Option {
	return func(s *Server) { s.passwordReset = p }
}

// WithForgotPassword also mounts the "forgot password" page and endpoint,
// which send a reset link by e-mail. Only when e-mails can leave the server.
func WithForgotPassword(enabled bool) Option {
	return func(s *Server) { s.forgotPassword = enabled }
}

func New(
	auth *service.AuthService,
	sessions *service.SessionService,
	authz Authorizer,
	realms repository.RealmRepository,
	clients repository.ClientRepository,
	rateLimiter ratelimit.Limiter,
	opts ...Option,
) *Server {
	s := &Server{
		router:         chi.NewRouter(),
		auth:           auth,
		sessions:       sessions,
		authz:          authz,
		realms:         realms,
		clients:        clients,
		rateLimiter:    rateLimiter,
		protocolLimits: DefaultProtocolLimits,
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.i18n == nil {
		s.i18n = i18n.MustDefault()
	}

	s.router.Use(logging.RequestID)
	// Not middleware.RealIP: it believes X-Forwarded-For from anyone, so a
	// client could choose its own address (rate limits, audit log).
	s.router.Use(s.ipResolver.Middleware)
	s.router.Use(accessLog) // before Recoverer: a panic is logged with its 500
	s.router.Use(logging.Recoverer)

	s.router.Get("/health", s.handleHealth)
	s.router.Method(http.MethodGet, "/readyz", health.Handler(s.ready...))
	s.mountSecurityTxt()
	s.mountOGImage()

	s.router.Route("/r/{realmName}", func(r chi.Router) {
		r.Use(s.realmMiddleware)
		s.mountAuth(r)
		if s.passwordReset != nil {
			s.mountPasswordReset(r)
		}
		if s.mfa != nil {
			s.mountMFA(r)
			if s.mfa.PasskeysEnabled() {
				s.mountWebAuthn(r)
			}
			if s.account != nil {
				s.mountAccount(r)
				if s.actions != nil {
					s.mountRequiredActions(r)
				}
			}
		}
		if s.publicKeys != nil {
			s.mountJWKS(r)
		}
		if s.oidc != nil {
			s.mountOIDC(r)
		}
		if s.saml != nil {
			s.mountSAML(r)
		}
		if s.federation != nil {
			s.mountFederation(r)
		}
	})

	return s
}

func (s *Server) Router() *chi.Mux {
	return s.router
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}
