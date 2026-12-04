package saml

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/i18n"
	"sso.internal/sso/internal/oidcstore"
	"sso.internal/sso/internal/ssocookie"
)

// Config of the adapter. Everything comes from the server's environment.
type Config struct {
	// PublicURL is the external base URL of the IdP, e.g.
	// "https://sso.example.com" (same value as for OIDC). It is configured,
	// never taken from the Host header: the entity ID and every URL we sign
	// derive from it.
	PublicURL string
	// AllowInsecureHTTP accepts an http:// PublicURL (development only).
	AllowInsecureHTTP bool
	// SessionCookieName is the SSO session cookie (httpserver.SessionCookieName).
	// Like DeviceCookieName, it is the base name: over https the cookie is
	// a __Host- one, which the server puts under this name (internal/ssocookie).
	SessionCookieName string
	// DeviceCookieName identifies the browser (httpserver.DeviceCookieName):
	// the accounts of "Pick an account" are remembered per device.
	DeviceCookieName string
	// PasskeysEnabled shows the passkey buttons on the sign-in page.
	PasskeysEnabled bool
	// AccountConsole links to the Security page of the account console
	// (/r/{realm}/account/security) when a factor must be enrolled first.
	AccountConsole bool
	PasswordReset  bool
	// I18n: the languages of the pages (nil: the embedded ones).
	I18n *i18n.Bundle
	// Now is the clock (tests). nil: time.Now.
	Now func() time.Time
	// Logger: nil means slog.Default().
	Logger *slog.Logger
}

// Adapter is the SAML 2.0 Identity Provider. Mount Handler() on
// /r/{realm}/saml/*, after putting the realm in the request context
// (WithRealm).
type Adapter struct {
	cfg     Config
	base    string // PublicURL without trailing slash
	core    core.IdentityCore
	store   oidcstore.Store
	logger  *slog.Logger
	now     func() time.Time
	pages   *loginui.Pages
	handler http.Handler
	// secureCookies: PublicURL is https, the binding cookie is a __Host- one.
	secureCookies bool
}

// New builds the adapter.
func New(cfg Config, idp core.IdentityCore, store oidcstore.Store) (*Adapter, error) {
	base, err := checkPublicURL(cfg.PublicURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if cfg.SessionCookieName == "" {
		cfg.SessionCookieName = ssocookie.Session
	}
	if cfg.DeviceCookieName == "" {
		cfg.DeviceCookieName = ssocookie.Device
	}
	a := &Adapter{cfg: cfg, base: base, core: idp, store: store, logger: cfg.Logger, now: cfg.Now,
		secureCookies: ssocookie.Secure(base)}
	if a.logger == nil {
		a.logger = slog.Default()
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.pages, err = loginui.New(a.logger, cfg.I18n); err != nil {
		return nil, err
	}
	a.handler = a.routes()
	return a, nil
}

// Handler serves /r/{realm}/saml/*. It expects to be mounted in a chi
// router under /r/{realmName} (it routes on the remaining path).
func (a *Adapter) Handler() http.Handler { return a.handler }

func (a *Adapter) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(a.requireRealm, securityHeaders)
	r.Get("/saml/metadata", a.handleMetadata)
	r.Get("/saml/sso", a.handleSSO)
	r.Post("/saml/sso", a.handleSSO)
	r.Get("/saml/idp-init", a.handleIdPInit)
	r.Get("/saml/login", a.handleLogin)
	r.Post("/saml/consent", a.handleConsent)
	r.Get("/saml/slo", a.handleSLO)
	r.Post("/saml/slo", a.handleSLO)
	r.Get("/saml/logged-out", a.handleLoggedOut)
	r.Get("/saml/assets/{file}", func(w http.ResponseWriter, r *http.Request) {
		loginui.Asset(w, r, chi.URLParam(r, "file"))
	})
	return r
}

func (a *Adapter) realmBase(realm Realm) string {
	return a.base + "/r/" + url.PathEscape(realm.Name) + "/saml"
}

// entityID is the IdP's name in SAML messages: the URL of its metadata, the
// usual convention (SimpleSAMLphp, crewjam). It must never change once
// service providers are configured: it is in every assertion they verify.
func (a *Adapter) entityID(realm Realm) string { return a.realmBase(realm) + "/metadata" }
func (a *Adapter) ssoURL(realm Realm) string   { return a.realmBase(realm) + "/sso" }
func (a *Adapter) sloURL(realm Realm) string   { return a.realmBase(realm) + "/slo" }

// assets is a path (same origin), used by the pages.
func assets(realm Realm) string { return "/r/" + realm.Name + "/saml/assets" }

func checkPublicURL(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("saml: PUBLIC_URL %q must be an absolute URL such as https://sso.example.com", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("saml: PUBLIC_URL %q must not have a query, fragment or user info", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	default:
		return "", fmt.Errorf("saml: PUBLIC_URL %q must use https (http is only allowed in development)", raw)
	}
	return u.String(), nil
}

// Realm is what the adapter needs to know about the realm of a request. The
// HTTP server resolves it from /r/{realm} and puts it in the context with
// WithRealm before calling the handlers.
type Realm struct {
	ID          string
	Name        string
	DisplayName string
}

type realmKey struct{}

// WithRealm returns a context that carries the realm of the request.
func WithRealm(ctx context.Context, r Realm) context.Context {
	return context.WithValue(ctx, realmKey{}, r)
}

func realmFrom(ctx context.Context) (Realm, bool) {
	r, ok := ctx.Value(realmKey{}).(Realm)
	return r, ok && r.ID != "" && r.Name != ""
}

func (a *Adapter) requireRealm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := realmFrom(r.Context()); !ok {
			a.logger.ErrorContext(r.Context(), "saml: handler called without a realm in the context")
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders for every SAML response. The pages set their own CSP.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// URLs carry SAML messages and request ids: never leak them.
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type message = loginui.Message

// The messages are translated when shown (package i18n). The ones shared
// with the OIDC adapter use the same keys.
var (
	msgExpired = message{Title: i18n.M("message.expired.title", "This sign-in link has expired"),
		Text: i18n.M("message.expired.text", "Go back to the application and start the sign-in again.")}
	msgOtherBrowser = message{Title: i18n.M("message.other_browser.title", "Sign-in started in another browser"),
		Text: i18n.M("message.other_browser.text", "For your security, a sign-in must be finished in the browser that started it. Go back to the application and start again here.")}
	msgBadRequest = message{Title: i18n.M("saml.message.bad_request.title", "This sign-in request was refused"),
		Text: i18n.M("saml.message.bad_request.text", "The application sent a request that this server cannot accept. Its administrator can find the reason in the server logs.")}
	msgUnknownApp = message{Title: i18n.M("saml.message.unknown_app.title", "Unknown application"),
		Text: i18n.M("saml.message.unknown_app.text", "This application is not registered on this server, or it is disabled.")}
	msgLoggedOut = message{Title: i18n.M("message.logged_out.title", "You are signed out"),
		Text: i18n.M("message.logged_out.text", "You can close this window.")}
	msgLogoutRefused = message{Title: i18n.M("saml.message.logout_refused.title", "This sign-out request was refused"),
		Text: i18n.M("saml.message.logout_refused.text", "The application sent a sign-out request that this server cannot accept. Its administrator can find the reason in the server logs.")}
	msgLogoutExpired = message{Title: i18n.M("message.logout_expired.title", "This sign-out has expired"),
		Text: i18n.M("saml.message.logout_expired.text", "You are signed out of this server. Some applications may still have you signed in: sign out of them directly.")}
	msgIdPInitStopped = message{Title: i18n.M("saml.message.idp_init_stopped.title", "The application was not opened"),
		Text: i18n.M("saml.message.idp_init_stopped.text", "You were not signed in to this application. If you did not cancel, its administrator can find the reason in the server logs.")}
	msgNoKey = message{Title: i18n.M("saml.message.no_key.title", "Single sign-on is not ready"),
		Text: i18n.M("saml.message.no_key.text", "This server has no SAML signing key yet. Its administrator must create one.")}
)

// msgTooManyRequests: shared with the HTTP server's other pages.
var msgTooManyRequests = message{Title: i18n.M("message.too_many_requests.title", "Too many requests"),
	Text: i18n.M("message.too_many_requests.text", "Too many requests came from your network. Wait a few minutes, then try again.")}

// RenderTooManyRequests answers 429 with a page, for a request the rate limit
// refused (the caller sets Retry-After). Nothing is looked up: no link back
// to the application, a refused request must cost nothing.
func (a *Adapter) RenderTooManyRequests(w http.ResponseWriter, r *http.Request) {
	realm, _ := realmFrom(r.Context())
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	a.pages.RenderMessage(w, r, http.StatusTooManyRequests, msgTooManyRequests, assets(realm))
}

func (a *Adapter) renderMessage(w http.ResponseWriter, r *http.Request, status int, m message) {
	realm, _ := realmFrom(r.Context())
	m.Back = a.backLink(r)
	a.pages.RenderMessage(w, r, status, m, assets(realm))
}

// backLink: the way back to the service provider of the page, when it can be
// told: its pending request ("id"), or the entity ID named by the login URL
// or the consent form ("client") once the request expired. Nothing for an
// application that is unknown, disabled or has no address a browser can open.
func (a *Adapter) backLink(r *http.Request) *loginui.BackLink {
	ctx := r.Context()
	realm, ok := realmFrom(ctx)
	if !ok {
		return nil
	}
	get := r.URL.Query().Get
	if r.Form != nil { // a form already read (consent): query and body
		get = r.Form.Get
	}
	entityID, used := get("client"), ""
	if id := get("id"); id != "" {
		var p pendingRequest
		if err := a.getJSON(ctx, pendingKey(id), &p, false); err == nil && p.RealmID == realm.ID {
			entityID, used = p.EntityID, p.ACSURL
		}
	}
	if entityID == "" {
		return nil
	}
	pc, err := a.core.LookupClient(ctx, realm.ID, domain.ClientAppProtocolSAML2, entityID)
	if err != nil {
		return nil
	}
	return loginui.NewBackLink(firstNonEmpty(pc.App.Name, pc.App.EntityID), used, pc.App.ACSURL)
}

func (a *Adapter) handleLoggedOut(w http.ResponseWriter, r *http.Request) {
	a.renderMessage(w, r, http.StatusOK, msgLoggedOut)
}

// currentSession is the valid SSO session of the browser, or nil.
func (a *Adapter) currentSession(r *http.Request, realm Realm) *domain.Session {
	c, err := r.Cookie(a.cfg.SessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, err := a.core.ValidateSession(r.Context(), realm.ID, c.Value)
	if err != nil {
		return nil
	}
	return sess
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
