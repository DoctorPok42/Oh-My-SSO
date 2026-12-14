package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/i18n"
	"sso.internal/sso/internal/ratelimit"
	"sso.internal/sso/internal/ssocookie"
)

// Sign-in at an external identity provider (service.FederationService):
//
//	GET /r/{realm}/federation/{alias}/start?return=<page>   to the provider
//	GET /r/{realm}/federation/{alias}/callback             back from the provider
//
// The callback creates the session, then sends the browser back to the page
// that offered the button: the OIDC or SAML sign-in goes on from there with
// the usual checks (second factor, required actions, consent).

const federationCookieName = ssocookie.Federation

// WithFederation mounts the sign-in at external identity providers. Needs
// WithPublicURL: the providers call back there.
func WithFederation(f *service.FederationService) Option {
	return func(s *Server) { s.federation = f }
}

// FederationProviders is the list of buttons of the sign-in pages (the
// "Sign in with..." ones) of a realm.
func FederationProviders(f *service.FederationService) loginui.ProviderSource {
	if f == nil {
		return nil
	}
	return func(ctx context.Context, realmID string) []loginui.Provider {
		ps, err := f.SignInProviders(ctx, realmID)
		if err != nil {
			slog.WarnContext(ctx, "federation: list the providers of the sign-in page", "realm_id", realmID, "error", err)
			return nil
		}
		out := make([]loginui.Provider, 0, len(ps))
		for _, p := range ps {
			out = append(out, loginui.Provider{Alias: p.Alias, Name: p.Name, Default: p.RedirectByDefault})
		}
		return out
	}
}

func (s *Server) mountFederation(r chi.Router) {
	pages, err := loginui.New(nil, s.i18n)
	if err != nil {
		panic("httpserver: federation pages: " + err.Error()) // embedded templates: a bug, not a runtime error
	}
	s.federationPages = pages
	r.Route("/federation/{alias}", func(r chi.Router) {
		r.Use(s.requireFederationNetwork)
		r.Get("/start", s.handleFederationStart)
		r.Get("/callback", s.handleFederationCallback)
	})
}

// requireFederationNetwork is requireSignInNetwork for these routes: a browser
// is there, it gets a page.
func (s *Server) requireFederationNetwork(next http.Handler) http.Handler {
	if s.networks == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realm := realmFromContext(r)
		ok, err := s.networks.Allows(r.Context(), realm.ID, clientIP(r))
		if err != nil { // an unreadable list must not open the realm
			s.federationError(w, r, realm, fmt.Errorf("IP allowlist: %w", err), "")
			return
		}
		if !ok {
			s.federationMessage(w, r, realm, http.StatusForbidden, federationMessages["network"])
			return
		}
		next.ServeHTTP(w, r)
	})
}

func federationCookiePath(realmName string) string { return "/r/" + realmName + "/federation" }

// federationBrowserToken: the cookie of the browser, "" when it has none (or
// not one of ours). It stays after a sign-in: other tabs may be in the middle
// of theirs. The state, used once, is what ends a sign-in.
func federationBrowserToken(r *http.Request) string {
	c, err := r.Cookie(federationCookieName)
	if err != nil || len(c.Value) < 20 || len(c.Value) > 64 {
		return ""
	}
	return c.Value
}

// reserveFederation counts a request under key. Over the limit it answers a
// page, with Retry-After, and returns false.
func (s *Server) reserveFederation(w http.ResponseWriter, r *http.Request, realm *domain.Realm, what string, rule RateRule) (ratelimit.Reservation, bool) {
	res, err := s.rateLimiter.Reserve(r.Context(), rule.on(ratelimit.Key(routeFederation, realm.ID, what, clientIP(r))))
	if err != nil {
		s.federationError(w, r, realm, fmt.Errorf("rate limit: %w", err), "")
		return res, false
	}
	if !res.OK {
		w.Header().Set("Retry-After", strconv.Itoa(ratelimit.RetryAfterSeconds(res.RetryAfter)))
		s.federationMessage(w, r, realm, http.StatusTooManyRequests, federationMessages["too_many"])
		return res, false
	}
	return res, true
}

func (s *Server) federationRedirectURI(realmName, alias string) string {
	return service.FederationCallbackURL(s.publicURL, realmName, alias)
}

func (s *Server) handleFederationStart(w http.ResponseWriter, r *http.Request) {
	realm := realmFromContext(r)
	alias := chi.URLParam(r, "alias")
	// Anybody can call it, and each one is kept until the user comes back.
	if _, ok := s.reserveFederation(w, r, realm, "start", s.protocolLimits.FederationPerIP); !ok {
		return
	}
	q := r.URL.Query()
	authURL, browser, err := s.federation.Begin(r.Context(), service.FederationBegin{
		Realm: realm, Alias: alias, Return: q.Get("return"), RedirectURI: s.federationRedirectURI(realm.Name, alias),
		Reauth: q.Get("reauth") == "1", SelectAccount: q.Get("select") == "1", BrowserToken: federationBrowserToken(r),
	})
	if err != nil {
		ret := q.Get("return")
		if !service.SafeReturn(realm.Name, ret) {
			ret = ""
		}
		s.federationError(w, r, realm, err, ret)
		return
	}
	s.setCookie(w, &http.Cookie{
		Name: federationCookieName, Value: browser, Path: federationCookiePath(realm.Name),
		MaxAge: int((10 * time.Minute).Seconds()), HttpOnly: true, Secure: true,
		// Lax: the provider sends the browser back with a cross-site GET.
		SameSite: http.SameSiteLaxMode,
	}, realm.Name)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleFederationCallback(w http.ResponseWriter, r *http.Request) {
	realm := realmFromContext(r)
	alias := chi.URLParam(r, "alias")
	// Like the failed sign-ins of an address, but with a count of their own:
	// trouble at the provider must not close the password form to an office.
	attempt, ok := s.reserveFederation(w, r, realm, "failed", s.protocolLimits.LoginFailuresPerIP)
	if !ok {
		return
	}
	q := r.URL.Query()
	res, err := s.federation.End(r.Context(), service.FederationEnd{
		Realm: realm, Alias: alias, RedirectURI: s.federationRedirectURI(realm.Name, alias),
		State: q.Get("state"), Code: q.Get("code"), ProviderErr: q.Get("error"), BrowserToken: federationBrowserToken(r),
		IPAddress: clientIP(r), UserAgent: r.UserAgent(),
	})
	var denied *service.FederationDenied
	isDenied := errors.As(err, &denied)
	if !isDenied || denied.Identified() {
		s.releaseLogin(r, attempt)
	}
	if err != nil {
		ret := ""
		if isDenied {
			ret = denied.Return
		}
		s.federationError(w, r, realm, err, ret)
		return
	}

	device := service.DeviceFingerprint(s.ensureDeviceCookie(w, r, realm.Name))
	trusted := s.mfa != nil && s.mfa.DeviceTrusted(r.Context(), service.BeginLoginInput{
		User: res.User, IPAddress: clientIP(r), UserAgent: r.UserAgent(), DeviceFingerprint: device,
	})
	rawToken, sess, err := s.sessions.Create(r.Context(), service.CreateSessionInput{
		RealmID: realm.ID, UserID: res.User.ID, IPAddress: clientIP(r), UserAgent: r.UserAgent(),
		AuthMethod: domain.AuthMethodFederated, DeviceFingerprint: device, Unproven: res.Unproven, TrustedDevice: trusted,
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "federation: create the session", "user_id", res.User.ID, "error", err)
		s.federationError(w, r, realm, err, res.Return)
		return
	}
	s.endPreviousSession(r, sess)
	s.setSessionCookie(w, realm.Name, rawToken, sess)
	rememberRealm(w, r, realm.Name)
	s.rememberLocale(w, r, res.User)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, res.Return, http.StatusFound)
}

// hasDefaultProvider: the sign-in page sends the browser to a provider by itself.
func (s *Server) hasDefaultProvider(ctx context.Context, realmID string) bool {
	src := FederationProviders(s.federation)
	return src != nil && slices.ContainsFunc(src(ctx, realmID), func(p loginui.Provider) bool { return p.Default })
}

// otherWay is the button back to the sign-in page the user comes from, which
// stays there (local=1) even when a provider is the default one.
func otherWay(ret string) *loginui.BackLink {
	u, err := url.Parse(ret)
	if ret == "" || err != nil {
		return nil
	}
	q := u.Query()
	q.Set("local", "1")
	u.RawQuery = q.Encode()
	return &loginui.BackLink{URL: u.String(), Label: i18n.M("message.federation.other_way", "Sign in another way")}
}

// federationError shows why a sign-in at a provider ends here. ret: the page
// it started from (service.SafeReturn), "" when it is not known.
func (s *Server) federationError(w http.ResponseWriter, r *http.Request, realm *domain.Realm, err error, ret string) {
	var denied *service.FederationDenied
	status, m := http.StatusInternalServerError, federationMessages["error"]
	switch {
	case errors.Is(err, repository.ErrNotFound):
		status, m = http.StatusNotFound, federationMessages["unavailable"]
	case errors.As(err, &denied):
		status = http.StatusForbidden
		if m = federationMessages[denied.Reason]; m.Title.Key == "" {
			m = federationMessages["error"]
		}
	default:
		slog.ErrorContext(r.Context(), "federation: sign-in failed", "realm", realm.Name, "error", err)
	}
	m.Back = otherWay(ret)
	s.federationMessage(w, r, realm, status, m)
}

// federationMessage shows m on a page that looks like the sign-in page.
func (s *Server) federationMessage(w http.ResponseWriter, r *http.Request, realm *domain.Realm, status int, m loginui.Message) {
	s.federationPages.RenderMessage(w, r, status, m, "/r/"+realm.Name+"/oidc/assets")
}

var federationMessages = map[string]loginui.Message{
	"error": {Title: i18n.M("message.federation.error.title", "Sign-in failed"),
		Text: i18n.M("message.federation.error.text", "Something went wrong while signing you in. Go back to the application and try again.")},
	"network": {Title: i18n.M("message.federation.network.title", "Sign-in not allowed from here"),
		Text: i18n.M("login.js.error.network_not_allowed", "Your organization does not allow signing in from this network. Connect from an authorized network (office, VPN), or contact your administrator.")},
	"too_many": {Title: i18n.M("message.federation.too_many.title", "Too many attempts"),
		Text: i18n.M("message.federation.too_many.text", "Wait a few minutes, then go back to the application and try again.")},
	"unavailable": {Title: i18n.M("message.federation.unavailable.title", "This sign-in is not available"),
		Text: i18n.M("message.federation.unavailable.text", "This way of signing in does not exist or is turned off. Go back to the application and use another way.")},
	service.FederationInvalidFlow: {Title: i18n.M("message.federation.flow.title", "This sign-in has expired"),
		Text: i18n.M("message.federation.flow.text", "For your security, a sign-in must be finished in the browser that started it, within ten minutes. Go back to the application and start again.")},
	service.FederationProviderFailed: {Title: i18n.M("message.federation.provider.title", "The provider did not sign you in"),
		Text: i18n.M("message.federation.provider.text", "The sign-in was cancelled or refused, or the provider could not be reached. Go back to the application and try again.")},
	service.FederationNoEmail: {Title: i18n.M("message.federation.no_email.title", "No e-mail address"),
		Text: i18n.M("message.federation.no_email.text", "The provider did not give an e-mail address, which is needed to find your account. Contact your administrator.")},
	service.FederationDomain: {Title: i18n.M("message.federation.domain.title", "This account is not allowed here"),
		Text: i18n.M("message.federation.domain.text", "The e-mail address of this account is not in a domain accepted for this sign-in. Contact your administrator.")},
	service.FederationAccountExists: {Title: i18n.M("message.federation.exists.title", "An account already exists"),
		Text: i18n.M("message.federation.exists.text", "An account already uses this e-mail address, and it cannot be linked automatically. Sign in the usual way, or contact your administrator.")},
	service.FederationNotVerified: {Title: i18n.M("message.federation.unverified.title", "E-mail address not verified"),
		Text: i18n.M("message.federation.unverified.text", "The provider did not confirm your e-mail address, so it cannot be used to sign you in here. Contact your administrator.")},
	service.FederationNoAccount: {Title: i18n.M("message.federation.no_account.title", "No account for you here"),
		Text: i18n.M("message.federation.no_account.text", "Accounts are not created at first sign-in. Ask your administrator to create yours.")},
	service.FederationInactive: {Title: i18n.M("message.federation.inactive.title", "This account is disabled"),
		Text: i18n.M("message.federation.inactive.text", "Contact your administrator.")},
	service.FederationSuspended: {Title: i18n.M("message.federation.suspended.title", "Access suspended"),
		Text: i18n.M("message.federation.suspended.text", "Your access is temporarily suspended. Contact your administrator.")},
	service.FederationNotReauth: {Title: i18n.M("message.federation.reauth.title", "Sign in again first"),
		Text: i18n.M("message.federation.reauth.text", "This needs a recent sign-in, and the provider did not confirm that you just signed in again. Try again, or contact your administrator.")},
	service.FederationUsernameTaken: {Title: i18n.M("message.federation.username.title", "Your account cannot be created"),
		Text: i18n.M("message.federation.username.text", "Your user name is already used by another account. Contact your administrator.")},
}
