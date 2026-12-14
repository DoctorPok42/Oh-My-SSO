package loginui

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"sso.internal/sso/internal/adapters/uikit"
	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/i18n"
)

//go:embed web/*.html web/*.js web/*.css
var webFS embed.FS

// PageCSP is the Content-Security-Policy of the pages: only our own script,
// style and fonts (the design system's, see uikit), requests only to
// ourselves, no framing (clickjacking).
const PageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; " +
	"img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Pages renders the templates, in the language of each request (see
// package i18n: the templates call {{t "key" "English text"}}).
type Pages struct {
	t      map[string]*template.Template // one set per language
	i18n   *i18n.Bundle
	logger *slog.Logger
}

// New parses the embedded templates, once per language of the bundle.
// logger may be nil (slog.Default()), bundle too (the embedded languages).
func New(logger *slog.Logger, bundle *i18n.Bundle) (*Pages, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if bundle == nil {
		bundle = i18n.MustDefault()
	}
	p := &Pages{t: map[string]*template.Template{}, i18n: bundle, logger: logger}
	for _, l := range bundle.Languages() {
		t, err := template.New("").Funcs(bundle.Get(l.Tag).FuncMap()).ParseFS(webFS, "web/*.html")
		if err != nil {
			return nil, err
		}
		p.t[l.Tag] = t
	}
	return p, nil
}

// Loc returns the texts of the request's language, for what the caller
// writes into a page (a notice, the lines of the consent page...).
func (p *Pages) Loc(r *http.Request) *i18n.Localizer { return p.i18n.For(r.Context()) }

// Login is the data of the sign-in page.
type Login struct {
	RealmDisplay string
	// ClientName: "to continue to <ClientName>". Empty (the account
	// console): Subtitle instead, if any.
	ClientName string
	Subtitle   string
	// Notice: one sentence above the form ("For your security, ...").
	Notice string
	// ClientParam and ClientID tell the page how to name the application to
	// the JSON API, so that its MFA policy applies right away: "client_id"
	// (OIDC) or "entity_id" (SAML), and its value.
	ClientParam string
	ClientID    string
	Base        string // "/r/<realm>", prefix of the JSON API
	Assets      string // where Asset is mounted, e.g. "/r/<realm>/oidc/assets"
	Mode        string // login | pick | stepup, or a domain.RequiredAction (SetRequiredAction)
	Passkeys    bool
	LoginHint   string
	// LoginHintMethods: the sign-in methods of the LoginHint account, best
	// first ("passkey,password"), when it is the browser's signed-in account
	// asked to sign in again (prompt=login, max_age, ForceAuthn): the form
	// starts with the first one, like its tile would. A passkey alone is
	// enough, no password before it. LoginHintAccount: its tile's ID ("" if
	// not remembered on this device).
	LoginHintMethods string
	LoginHintAccount string
	// CancelURL: the link at the bottom ("" = no link), with CancelText
	// ("" = "Cancel and go back to the application").
	CancelURL  string
	CancelText string
	// Action: what the page of a required action shows (SetRequiredAction).
	Action            *core.RequiredActionError
	ForgotPasswordURL string
	// RememberMe shows "Keep me signed in" under the password, for at
	// most RememberMeDays days.
	RememberMe     bool
	RememberMeDays int

	// Providers: the external identity providers of the realm, as buttons
	// under the form. The Default one is where the page sends the browser at
	// once (unless the address says local=1: the way back to the password).
	Providers []Provider
	// Reauth: the user must prove who they are now: the provider is asked to
	// sign them in again, not to answer from its own session.
	Reauth bool
	// SelectAccount: the application asked to choose an account
	// (prompt=select_account): the provider must ask too.
	SelectAccount bool

	// "Pick an account" (Mode "pick"): the accounts of this device, the
	// signed-in one first.
	Accounts []Account
	// ContinueURL and ContinueToken let the signed-in tile go on with its
	// session (OIDC prompt=select_account). Empty when no tile is signed in.
	ContinueURL   string
	ContinueToken string
	RequestID     string
}

// Provider is a "Sign in with ..." button: the provider's Alias in
// /r/<realm>/federation/<alias>/start, its Name on the button.
type Provider struct {
	Alias   string
	Name    string
	Default bool
}

// ProviderSource lists the buttons of a realm's sign-in page: nil, or an
// empty list, when it has no external provider.
type ProviderSource func(ctx context.Context, realmID string) []Provider

// SetProviders puts the realm's buttons on the page (none without a source).
func (l *Login) SetProviders(ctx context.Context, src ProviderSource, realmID string) {
	if src != nil {
		l.Providers = src(ctx, realmID)
	}
}

// Account is one tile of "Pick an account".
type Account struct {
	ID         string // "": not remembered, no "Forget" button
	Name       string
	Label      string // second line: e-mail, else username
	Identifier string // pre-fills the username field
	Initials   string
	SignedIn   bool
	// Methods: the sign-in methods of the account, best first, comma
	// separated ("passkey,password"). A click on the tile starts the first.
	Methods string
}

// AccountsFrom turns the core's accounts into tiles.
func AccountsFrom(in []core.Account) []Account {
	out := make([]Account, 0, len(in))
	for _, a := range in {
		label := a.Email
		if label == "" || label == a.Name {
			label = a.Username
		}
		if label == a.Name {
			label = ""
		}
		methods := make([]string, 0, len(a.Methods))
		for _, m := range a.Methods {
			methods = append(methods, string(m))
		}
		out = append(out, Account{
			ID: a.ID, Name: a.Name, Label: label, Identifier: a.Identifier,
			Initials: initials(a.Name), SignedIn: a.SignedIn,
			Methods: strings.Join(methods, ","),
		})
	}
	return out
}

// SetReauthAccount pre-fills the form with the signed-in account that must
// sign in again, and starts it with that account's best method.
func (l *Login) SetReauthAccount(a core.Account) {
	l.LoginHint = a.Identifier
	methods := make([]string, 0, len(a.Methods))
	for _, m := range a.Methods {
		methods = append(methods, string(m))
	}
	l.LoginHintMethods = strings.Join(methods, ",")
	l.LoginHintAccount = a.ID
}

// SetRequiredAction turns the page into the one of a required action. Once
// the action is done the page reloads, and the server tells what comes next.
func (l *Login) SetRequiredAction(e *core.RequiredActionError) {
	l.Mode, l.Action = string(e.Action), e
	l.Reauth = true // adding a factor takes a recent sign-in
}

// OffersFactor: configure_mfa may add a factor of this type: it satisfies the
// requirement, and this server can check it (login.html).
func (l Login) OffersFactor(method string) bool {
	m := domain.MfaMethodType(method)
	return (l.Passkeys || m == domain.MfaMethodTOTP) && (len(l.Action.AllowedMethods) == 0 || slices.Contains(l.Action.AllowedMethods, m))
}

// NeedsField: complete_profile requires this profile key (login.html).
func (l Login) NeedsField(key string) bool { return slices.Contains(l.Action.ProfileFields, key) }

// initials: first letter of the first two words ("Alice Martin" -> "AM").
func initials(name string) string {
	var out []rune
	for _, w := range strings.Fields(name) {
		for _, r := range w {
			out = append(out, unicode.ToUpper(r))
			break
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// LogoutConfirm is the "Sign out of <realm>?" page: an application asked to
// end a session that is not the one of this browser (OIDC RP-Initiated
// Logout 1.0, section 2: the OP must ask in that case).
type LogoutConfirm struct {
	RealmDisplay string
	ClientName   string
	Account      string // e-mail or username of the session's account
	Action       string // form action
	RequestID    string
	Token        string // one-time anti-CSRF token
	// NoHint: the application did not say which session (no id_token_hint).
	NoHint bool
	Assets string
}

// FrontChannelLogout is the "Signing you out" page (OIDC Front-Channel
// Logout 1.0): it loads each application's frontchannel_logout_uri in a
// hidden iframe, then goes to Next.
type FrontChannelLogout struct {
	RealmDisplay string
	// Frames: absolute http(s) URLs (iss and sid already added).
	Frames []string
	// Next: where the browser goes afterwards (an application's
	// post_logout_redirect_uri, or a page of ours).
	Next   string
	Assets string
}

type ForgotPassword struct {
	RealmDisplay string
	Base         string // "/r/<realm>", prefix of the JSON API
	Assets       string
}

type ResetPassword struct {
	RealmDisplay string
	Base         string
	Assets       string
	MinLength    int // the realm's min_password_length, shown and checked in the browser
	MaxLength    int
}

// VerifyEmail is the page of the link of a "confirm your address" e-mail.
type VerifyEmail struct {
	RealmDisplay string
	Base         string // "/r/<realm>": the JSON call, and the account console
	Assets       string
}

type Consent struct {
	// Client: the public id of the application (OIDC client_id, SAML entity
	// ID), sent back with the answer: if the request expired meanwhile, the
	// message page still knows where to send the user back.
	Client       string
	RealmDisplay string
	ClientName   string
	// ClientHost is where the browser goes after the answer (host of the
	// redirect URI or ACS URL): a user can spot a look-alike application.
	ClientHost string
	Username   string // who is signed in
	Items      []ConsentLine
	// MoreThanBefore: the user approved this application before and it now
	// asks for more (the new lines are marked).
	MoreThanBefore bool
	Action         string // form action, e.g. "/r/<realm>/oidc/consent"
	RequestID      string
	Token          string // one-time anti-CSRF token, checked by the adapter
	Assets         string

	// Device: the approval of a device's sign-in (RFC 8628), once, not
	// remembered. The page warns that it must be the user's own device.
	Device bool
}

// Device is the page where the user types the code a device shows
// (RFC 8628): a TV, a command line.
type Device struct {
	RealmDisplay string
	Action       string // the form's action: "/r/<realm>/oidc/device"
	UserCode     string // typed, or from the verification_uri_complete link
	Error        bool   // the code is wrong, expired or already used
	Assets       string
}

// ConsentLine is one item of the consent page.
type ConsentLine struct {
	Title       string
	Description string
	New         bool // not approved before
}

// ConsentText is the line of a standard scope, to translate.
type ConsentText struct {
	Title, Text i18n.Text
}

// ConsentLines turns the items of a consent into lines, in the reader's
// language. standard: the protocol's own lines by scope; an item keeps its
// text (a scope description written by an administrator) unless it is one
// of them. isNew marks the items not approved before.
func ConsentLines(loc *i18n.Localizer, items []core.ConsentItem, standard map[string]ConsentText, isNew func(core.ConsentItem) bool) []ConsentLine {
	out := make([]ConsentLine, 0, len(items))
	for _, it := range items {
		line := ConsentLine{Title: it.Title, Description: it.Description, New: isNew(it)}
		if st, ok := standard[it.Scope]; ok && it.Title == st.Title.Default {
			line.Title = loc.Text(st.Title)
			if it.Description == st.Text.Default && st.Text.Key != "" {
				line.Description = loc.Text(st.Text)
			}
		}
		out = append(out, line)
	}
	return out
}

// Message is a short page with a title and one sentence, translated when
// it is rendered.
type Message struct {
	Title i18n.Text
	Text  i18n.Text
	// Back: a button back to the application that started the flow, when it
	// is known and has a page a browser can open.
	Back *BackLink
}

// BackLink is the way back to an application from a message page ("This
// sign-in link has expired"...): starting again from there is what the
// message asks.
type BackLink struct {
	URL  string // AppHome of the application
	Name string
	// Label replaces "Back to <Name>" on the button.
	Label i18n.Text
}

// AccountDeletionMessage is what an application's sign-in shows while the
// account waits for the deletion its owner asked for: applications refuse
// it until the deletion is cancelled, on accountURL (account console).
func AccountDeletionMessage(loc *i18n.Localizer, accountURL string) Message {
	return Message{
		Title: i18n.M("message.deletion.title", "This account is being deleted"),
		Text: i18n.M("message.deletion.text",
			"You asked for this account to be deleted: applications can no longer use it. To keep it, cancel the deletion from your account."),
		Back: &BackLink{URL: accountURL, Name: loc.T("message.deletion.account", "your account")},
	}
}

// NewBackLink: nil when the application has no address a browser can open.
func NewBackLink(name string, urls ...string) *BackLink {
	home := AppHome(urls...)
	if home == "" || name == "" {
		return nil
	}
	return &BackLink{URL: home, Name: name}
}

// AppHome is the address of an application: the scheme and host of the
// first of its registered URLs (redirect URI, ACS URL) that a browser can
// open, https or http on localhost (development). "" when there is none: a
// native app (custom scheme) has no page to go back to. Only URLs an
// administrator registered are passed here, so the button cannot be turned
// into an open redirect.
func AppHome(urls ...string) string {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil {
			continue
		}
		switch host := u.Hostname(); {
		case u.Scheme == "https",
			u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"):
			return u.Scheme + "://" + u.Host + "/"
		}
	}
	return ""
}

// AutoPost is a form that the browser submits by itself to Action (SAML
// HTTP-POST binding). Fields are hidden inputs.
type AutoPost struct {
	Action string
	Fields []Field
	Assets string
	// Title and Text are shown while the form submits (and stay visible
	// without JavaScript, next to a "Continue" button).
	Title i18n.Text
	Text  i18n.Text
}

// Field is one hidden input of an AutoPost form.
type Field struct {
	Name  string
	Value string
}

// RememberMeOffer turns the session options of a realm into the two
// remember-me fields of Login: show "Keep me signed in", for how many days.
func RememberMeOffer(o core.SessionOptions) (show bool, days int) {
	days = int(o.RememberMeMaxAge / (24 * time.Hour))
	return o.RememberMe && days > 0, days
}

// RenderLogin writes the sign-in page.
func (p *Pages) RenderLogin(w http.ResponseWriter, r *http.Request, status int, data Login) {
	if data.ClientParam == "" {
		data.ClientParam = "client_id"
	}
	p.render(w, r, status, "login.html", PageCSP, data)
}

// RenderForgotPassword writes the "forgot password" page.
func (p *Pages) RenderForgotPassword(w http.ResponseWriter, r *http.Request, data ForgotPassword) {
	p.render(w, r, http.StatusOK, "forgot.html", PageCSP, data)
}

// RenderResetPassword writes the "choose a new password" page. The token is
// not in the data: it stays in the URL fragment (#token=...), which the
// browser never sends to the server; password.js reads it.
func (p *Pages) RenderResetPassword(w http.ResponseWriter, r *http.Request, data ResetPassword) {
	p.render(w, r, http.StatusOK, "reset.html", PageCSP, data)
}

// RenderVerifyEmail writes the address verification page. Like the reset
// page, the token stays in the URL fragment; password.js reads it and sends
// it when the user confirms.
func (p *Pages) RenderVerifyEmail(w http.ResponseWriter, r *http.Request, data VerifyEmail) {
	p.render(w, r, http.StatusOK, "verify.html", PageCSP, data)
}

// RenderConsent writes the consent page (no script). After the answer the
// browser is redirected to the application (OIDC: its redirect_uri, another
// site). Browsers apply form-action to the redirects that follow a form
// submission, so PageCSP's form-action 'self' blocked "Allow" and "Deny" in
// Chromium: the page uses redirectCSP. The form itself has a fixed action
// on this server.
func (p *Pages) RenderConsent(w http.ResponseWriter, r *http.Request, data Consent) {
	p.render(w, r, http.StatusOK, "consent.html", redirectCSP, data)
}

// RenderDevice writes the page of a device's code. The form posts to this
// server, which redirects to the sign-in page, on this server too.
func (p *Pages) RenderDevice(w http.ResponseWriter, r *http.Request, status int, data Device) {
	p.render(w, r, status, "device.html", PageCSP, data)
}

// RenderLogoutConfirm writes the sign-out confirmation page. After the
// answer the browser leaves for the application (its registered
// post_logout_redirect_uri): like the auto-post form, the page has no
// form-action rule, which browsers also apply to the redirects that follow
// a submission. The form itself only posts to this server (fixed action).
func (p *Pages) RenderLogoutConfirm(w http.ResponseWriter, r *http.Request, data LogoutConfirm) {
	p.render(w, r, http.StatusOK, "logout.html", redirectCSP, data)
}

// RenderFrontChannelLogout writes the "Signing you out" page. Its CSP lets
// it frame the applications' origins only, and nothing else.
func (p *Pages) RenderFrontChannelLogout(w http.ResponseWriter, r *http.Request, data FrontChannelLogout) error {
	var origins []string
	for _, f := range data.Frames {
		u, err := url.Parse(f)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("loginui: front-channel URL %q is not an http(s) URL", f)
		}
		if o := u.Scheme + "://" + u.Host; !slices.Contains(origins, o) {
			origins = append(origins, o)
		}
	}
	csp := PageCSP
	if len(origins) > 0 {
		csp += "; frame-src " + strings.Join(origins, " ")
	}
	p.render(w, r, http.StatusOK, "frontchannel.html", csp, data)
	return nil
}

// RenderMessage writes a message page. assets: where Asset is mounted.
func (p *Pages) RenderMessage(w http.ResponseWriter, r *http.Request, status int, m Message, assets string) {
	p.render(w, r, status, "message.html", PageCSP, struct {
		Message
		Assets string
	}{m, assets})
}

// autoPostCSP is PageCSP without its form-action rule. The form must leave
// for another site, and browsers also apply form-action to the redirects
// that follow a submission: a service provider whose ACS redirects to
// another host would be blocked. The action itself is checked by the caller
// (a registered ACS URL) and escaped by html/template.
var autoPostCSP = strings.Replace(PageCSP, " form-action 'self';", "", 1)

// redirectCSP: the same rule for our own forms whose answer redirects to an
// application (consent, sign-out confirmation).
var redirectCSP = autoPostCSP

// RenderAutoPost writes a self-submitting form to f.Action, which must be an
// absolute http(s) URL.
func (p *Pages) RenderAutoPost(w http.ResponseWriter, r *http.Request, f AutoPost) error {
	u, err := url.Parse(f.Action)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("loginui: auto-post action %q is not an http(s) URL", f.Action)
	}
	p.render(w, r, http.StatusOK, "autopost.html", autoPostCSP, f)
	return nil
}

func (p *Pages) render(w http.ResponseWriter, r *http.Request, status int, name, csp string, data any) {
	lang := p.i18n.Pick(i18n.PrefsFrom(r.Context()))
	t, ok := p.t[lang]
	if !ok {
		t = p.t[i18n.English]
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Language", lang)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		p.logger.ErrorContext(r.Context(), "loginui: render page", "page", name, "error", err)
	}
}

// Asset serves login.js, login.css, autopost.js, frontchannel.js and
// password.js, and the design system's files (uikit: omsso.css and its
// fonts). name is the file name (the last path segment of the request).
func Asset(w http.ResponseWriter, r *http.Request, name string) {
	if uikit.HasAsset(name) {
		uikit.Asset(w, r, name)
		return
	}
	var ctype string
	switch path.Ext(name) {
	case ".js":
		ctype = "text/javascript; charset=utf-8"
	case ".css":
		ctype = "text/css; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := webFS.ReadFile("web/" + path.Base(name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	uikit.Serve(w, r, "loginui/"+path.Base(name), data, ctype, uikit.StaticCache)
}
