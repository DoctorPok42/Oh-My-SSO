package saml

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"strings"

	samllib "github.com/crewjam/saml"

	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

func (a *Adapter) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)

	var p pendingRequest
	if err := a.getJSON(ctx, pendingKey(r.URL.Query().Get("id")), &p, false); err != nil {
		if !errors.Is(err, errNotFound) {
			a.logger.ErrorContext(ctx, "saml: load pending request", "error", err)
		}
		a.renderMessage(w, r, http.StatusBadRequest, msgExpired)
		return
	}
	if p.RealmID != realm.ID {
		a.renderMessage(w, r, http.StatusBadRequest, msgExpired)
		return
	}
	if !browserMatches(r, &p) {
		a.renderMessage(w, r, http.StatusBadRequest, msgOtherBrowser)
		return
	}
	if r.URL.Query().Get("cancel") == "1" {
		a.sendError(w, r, &p, samllib.StatusResponder, statusAuthnFailed, "the user cancelled the sign-in")
		return
	}

	pc, err := a.core.LookupClient(ctx, realm.ID, domain.ClientAppProtocolSAML2, p.EntityID)
	if err != nil || pc.App.ID != p.ClientRef {
		a.sendError(w, r, &p, samllib.StatusResponder, statusRequestDenied, "the application is not available")
		return
	}
	app := pc.App

	sess := a.currentSession(r, realm)
	if sess == nil || (p.ForceAuthn && !sess.ProvedSince(p.CreatedAt)) {
		// ForceAuthn: a login that happens during THIS request (a session
		// created after the request arrived is one).
		if p.IsPassive {
			a.sendError(w, r, &p, samllib.StatusResponder, statusNoPassive, "the user is not signed in")
			return
		}
		a.renderLogin(w, r, &p, app, "login")
		return
	}

	as, err := a.core.IssueIdentityAssertion(ctx, sess.ID, app.ID, nil)
	var action *core.RequiredActionError
	switch {
	case err == nil:
	case errors.As(err, &action):
		if p.IsPassive {
			a.sendError(w, r, &p, samllib.StatusResponder, statusNoPassive, "the user has something to do on the sign-in page first")
			return
		}
		page := a.loginPage(r, &p, app, "")
		page.SetRequiredAction(action)
		a.pages.RenderLogin(w, r, http.StatusOK, page)
		return
	case errors.Is(err, core.ErrMFARequired):
		if p.IsPassive {
			a.sendError(w, r, &p, samllib.StatusResponder, statusNoPassive, "a second factor is required")
			return
		}
		a.renderLogin(w, r, &p, app, "stepup")
		return
	case errors.Is(err, core.ErrSessionInvalid):
		a.renderLogin(w, r, &p, app, "login")
		return
	case core.TimeoutOnClient(err):
		a.sendError(w, r, &p, samllib.StatusResponder, statusRequestDenied, "this application is temporarily suspended by the administrator")
		return
	case errors.Is(err, core.ErrTimeoutActive):
		a.sendError(w, r, &p, samllib.StatusResponder, statusRequestDenied, "the access of this user is temporarily suspended")
		return
	case errors.Is(err, core.ErrAccountDeletionScheduled):
		if p.IsPassive {
			a.sendError(w, r, &p, samllib.StatusResponder, statusRequestDenied, "the account is being deleted")
			return
		}
		// The page says why, and leads to where the deletion is cancelled.
		a.pages.RenderMessage(w, r, http.StatusForbidden, loginui.AccountDeletionMessage(a.pages.Loc(r), "/r/"+realm.Name+"/account/data"),
			assets(realm))
		return
	case errors.Is(err, core.ErrForbidden):
		a.sendError(w, r, &p, samllib.StatusResponder, statusRequestDenied, "the user is not allowed to use this application")
		return
	default:
		a.logger.ErrorContext(ctx, "saml: identity assertion failed", "error", err, "entity_id", app.EntityID)
		a.sendError(w, r, &p, samllib.StatusResponder, "", "")
		return
	}

	if !a.consentStep(w, r, &p, app, sess, as) {
		return
	}

	// The pending request is consumed exactly once: a reload of this page,
	// or a second tab, cannot produce a second assertion.
	var taken pendingRequest
	if err := a.getJSON(ctx, pendingKey(p.ID), &taken, true); err != nil {
		a.renderMessage(w, r, http.StatusBadRequest, msgExpired)
		return
	}

	key, err := a.signingKey(ctx, realm)
	if err != nil {
		a.logger.ErrorContext(ctx, "saml: signing key", "error", err)
		a.renderMessage(w, r, http.StatusServiceUnavailable, msgNoKey)
		return
	}

	format := nameIDFormatOf(app)
	nameID, err := nameIDValue(format, as)
	if err != nil {
		a.logger.WarnContext(ctx, "saml: cannot build the NameID", "error", err, "entity_id", app.EntityID)
		a.sendError(w, r, &p, samllib.StatusResponder, statusInvalidNameIDPolicy, err.Error())
		return
	}
	// One record per (session, service provider): its JTI is the
	// SessionIndex, and Single Logout reads it back.
	part, err := a.core.RegisterSessionParticipant(ctx, core.SessionParticipant{
		SessionID: sess.ID, ClientRef: app.ID, Subject: nameID, SubjectFormat: format,
	})
	if err != nil {
		a.logger.ErrorContext(ctx, "saml: register session participant", "error", err)
		a.sendError(w, r, &p, samllib.StatusResponder, "", "")
		return
	}

	out, err := a.assertionResponse(ctx, key, assertionInput{
		realm:        realm,
		app:          app,
		req:          &p,
		as:           as,
		sessionEnd:   sess.ExpiresAt,
		nameID:       part.Subject, // a transient NameID stays the same for the whole session
		nameIDFormat: format,
		sessionIndex: part.JTI,
	})
	if err != nil {
		a.logger.ErrorContext(ctx, "saml: build response", "error", err)
		a.renderMessage(w, r, http.StatusInternalServerError, msgBadRequest)
		return
	}
	a.logger.InfoContext(ctx, "saml: assertion issued", "entity_id", app.EntityID, "session_id", sess.ID,
		"idp_initiated", p.RequestID == "")
	a.postToACS(w, r, &p, out)
}

var errNoEmail = errors.New("the user has no e-mail address, required by this service provider's NameID format")

func nameIDValue(format string, as *core.IdentityAssertion) (string, error) {
	switch format {
	case domain.NameIDFormatEmail:
		email, _ := as.UserAttributes["email"].(string)
		if strings.TrimSpace(email) == "" {
			return "", errNoEmail
		}
		return email, nil
	case domain.NameIDFormatTransient:
		// Random; RegisterSessionParticipant keeps the first one of the
		// session.
		return "_" + rand.Text(), nil
	default: // persistent, unspecified
		return as.Subject, nil
	}
}

func (a *Adapter) loginPage(r *http.Request, p *pendingRequest, app *domain.ClientApp, mode string) loginui.Login {
	realm, _ := realmFrom(r.Context())
	base := "/r/" + realm.Name
	page := loginui.Login{
		RealmDisplay: firstNonEmpty(realm.DisplayName, realm.Name),
		ClientName:   firstNonEmpty(app.Name, app.EntityID),
		ClientParam:  "entity_id",
		ClientID:     app.EntityID,
		Base:         base,
		Assets:       assets(realm),
		Mode:         mode,
		Passkeys:     a.cfg.PasskeysEnabled,
		CancelURL:    base + "/saml/login?id=" + url.QueryEscape(p.ID) + "&cancel=1",
	}
	if a.cfg.PasswordReset {
		page.ForgotPasswordURL = base + "/auth/forgot-password"
	}
	page.RememberMe, page.RememberMeDays = loginui.RememberMeOffer(a.core.SessionOptions(r.Context(), realm.ID))
	page.SetProviders(r.Context(), a.cfg.Providers, realm.ID)
	page.Reauth = p.ForceAuthn
	return page
}

func (a *Adapter) renderLogin(w http.ResponseWriter, r *http.Request, p *pendingRequest, app *domain.ClientApp, mode string) {
	page := a.loginPage(r, p, app, mode)
	if mode == "login" {
		realm, _ := realmFrom(r.Context())
		var reauth *core.Account
		page.LoginHint, reauth, page.Accounts = a.signInChoices(r, realm, app.ID)
		if reauth != nil {
			page.SetReauthAccount(*reauth)
		}
		if len(page.Accounts) > 0 {
			page.Mode = "pick"
		}
	}
	a.pages.RenderLogin(w, r, http.StatusOK, page)
}

// signInChoices: with a session (ForceAuthn), its account pre-filled and
// starting with its best method (a passkey alone signs in, no password
// first); without one, the accounts remembered on this device ("Pick an
// account").
func (a *Adapter) signInChoices(r *http.Request, realm Realm, clientRef string) (string, *core.Account, []loginui.Account) {
	ctx := r.Context()
	var device string
	if c, err := r.Cookie(a.cfg.DeviceCookieName); err == nil {
		device = c.Value
	}
	if sess := a.currentSession(r, realm); sess != nil {
		accounts, err := a.core.KnownAccounts(ctx, core.AccountQuery{RealmID: realm.ID, DeviceID: device, Current: sess, ClientRef: clientRef})
		if err == nil && len(accounts) > 0 && accounts[0].SignedIn {
			return accounts[0].Identifier, &accounts[0], nil
		}
		if acc, err := a.core.SessionAccount(ctx, sess.ID); err == nil {
			return acc.Identifier, nil, nil
		}
		return "", nil, nil
	}
	accounts, err := a.core.KnownAccounts(ctx, core.AccountQuery{RealmID: realm.ID, DeviceID: device, ClientRef: clientRef})
	if err != nil {
		a.logger.WarnContext(ctx, "saml: known accounts", "error", err)
		return "", nil, nil
	}
	return "", nil, loginui.AccountsFrom(accounts)
}
