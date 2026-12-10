package httpserver_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	samllib "github.com/crewjam/saml"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"sso.internal/sso/ent/auditlog"
	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/passkey/passkeytest"
)

// Required actions at sign-in: nothing leaves for an application, and the
// session opens nothing else, until each one is done.
func TestRequiredActions_Integration(t *testing.T) {
	e := setupOIDCTestEnv(t)
	web := e.oauth(webClientID, e.webSecret, webRedirectURI, "offline_access")
	pkce := func() oauth2.AuthCodeOption { return oauth2.S256ChallengeOption(oauth2.GenerateVerifier()) }
	action := func(b *oidcBrowser, name string, body map[string]any) (int, any) {
		status, out := b.postJSON(e.realmURL+"/auth/required-actions/"+name, body)
		return status, out["error"]
	}
	signIn := func(b *oidcBrowser, password string) (int, map[string]any) {
		return b.postJSON(e.realmURL+"/auth/login", map[string]any{
			"identifier": "alice", "password": password, "client_id": webClientID, "required_actions": true})
	}
	shows := func(b *oidcBrowser, u, mode string) string {
		t.Helper()
		resp, page := b.page(u)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Contains(t, page, `data-mode="`+mode+`"`)
		return page
	}

	// Tokens from before.
	verifier := oauth2.GenerateVerifier()
	old := e.newBrowser(t)
	tok, err := web.Exchange(e.ctx(), e.loginAndGetCode(t, old, web, "alice", oauth2.S256ChallengeOption(verifier)), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	status, _ := e.userinfo(t, tok.AccessToken)
	require.Equal(t, http.StatusOK, status)

	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetMustChangePassword(true).ClearEmailVerifiedAt().
		SetRequiredActions([]string{"verify_email", "complete_profile"}).
		SetProfile(map[string]interface{}{"given_name": "Alice"}).Exec(e.ctx()))

	status, _ = e.userinfo(t, tok.AccessToken)
	require.Equal(t, http.StatusForbidden, status, "the tokens already out stop working")
	_, err = e.refresh(web, tok.RefreshToken)
	require.ErrorContains(t, err, "invalid_grant")

	// A client that does not know the actions: the refusal of 1.1, no session.
	b := e.newBrowser(t)
	status, out := b.postJSON(e.realmURL+"/auth/login", map[string]any{"identifier": "alice", "password": oidcPassword})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "password_change_required", out["error"])
	status, _ = action(b, "update_password", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, status)

	// 1. A new password. Without a second factor, only through the e-mail.
	loginURL := b.get(web.AuthCodeURL("s1", pkce())).Request.URL.String()
	status, out = signIn(b, oidcPassword)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Contains(t, shows(b, loginURL, "update_password"), `id="password-by-email"`)
	require.Equal(t, "interaction_required",
		errorFromRedirect(t, b.get(web.AuthCodeURL("s2", pkce(), oauth2.SetAuthURLParam("prompt", "none"))), webRedirectURI))
	status, code := action(b, "update_password", map[string]any{"current": oidcPassword, "new": "a stolen password must not do this"})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "email_link_required", code)
	// Nor can the session add a factor to get there, read the account, or
	// skip to the next action.
	status, out = b.postJSON(e.realmURL+"/account/mfa/totp", map[string]any{"name": "mine"})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "required_action", out["error"])
	status, _ = b.postJSON(e.realmURL+"/account/mfa/webauthn/register/options", map[string]any{})
	require.Equal(t, http.StatusForbidden, status)
	for _, path := range []string{"/account", "/account/security", "/account/security/totp", "/account/sessions"} {
		shows(b, e.realmURL+path, "update_password")
	}
	status, code = action(b, "complete_profile", map[string]any{"given_name": "A", "family_name": "B"})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "action_not_pending", code)

	// 2. The address.
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetMustChangePassword(false).Exec(e.ctx()))
	require.Contains(t, shows(b, loginURL, "verify_email"), "alice@acme.test")
	status, _ = action(b, "verify_email", map[string]any{})
	require.Equal(t, http.StatusNoContent, status)
	status, code = action(b, "verify_email", map[string]any{})
	require.Equal(t, http.StatusTooManyRequests, status)
	require.Equal(t, "verification_too_soon", code)
	mails := e.mails.kinds(domain.NotificationEmailVerification)
	require.Len(t, mails, 1)
	_, err = e.verify.Verify(e.ctx(), e.realm.ID, mails[0].ResetToken, "", "")
	require.NoError(t, err)

	// 3. The profile, then the application.
	require.Contains(t, shows(b, loginURL, "complete_profile"), `value="Alice"`)
	status, _ = action(b, "complete_profile", map[string]any{"given_name": "Alice", "family_name": " "})
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = action(b, "complete_profile", map[string]any{"given_name": "Alice", "family_name": "Martin"})
	require.Equal(t, http.StatusNoContent, status)
	codeFromRedirect(t, b.get(loginURL), webRedirectURI, "s1")
	_, err = e.refresh(web, tok.RefreshToken)
	require.NoError(t, err, "a refresh refused meanwhile did not use the token up")

	// 4. Forced again, on an account that has a second factor by now: the
	// thief may have added it, so it does not open the way to a new password.
	status, out = b.postJSON(e.realmURL+"/account/mfa/totp", map[string]any{"name": "phone"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	secret := out["secret"].(string)
	status, out = b.postJSON(e.realmURL+"/account/mfa/totp/"+out["method_id"].(string)+"/confirm", map[string]any{"code": e.totpCode(t, secret)})
	require.Equal(t, http.StatusOK, status, "%v", out)
	const next = "quiet otters borrow umbrellas"
	withFactor := func(state string) (*oidcBrowser, string) {
		e.clock.Advance(30 * time.Second)
		b := e.newBrowser(t)
		loginURL := b.get(web.AuthCodeURL(state, pkce())).Request.URL.String()
		_, out := signIn(b, oidcPassword)
		require.Equal(t, "mfa_required", out["status"])
		status, out := b.postJSON(e.realmURL+"/auth/mfa/verify", map[string]any{"method": "totp", "code": e.totpCode(t, secret)})
		require.Equal(t, http.StatusOK, status, "%v", out)
		return b, loginURL
	}
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetMustChangePassword(true).Exec(e.ctx()))
	thief, loginURL := withFactor("s3")
	require.Contains(t, shows(thief, loginURL, "update_password"), `id="password-by-email"`)
	status, code = action(thief, "update_password", map[string]any{"current": oidcPassword, "new": next})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "email_link_required", code)

	// 5. An expired password, on the other hand, is replaced on the spot.
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetMustChangePassword(false).SetPasswordChangedAt(time.Now().AddDate(0, 0, -31)).Exec(e.ctx()))
	require.NoError(t, e.ent.InstanceSettings.Create().SetRealmID(e.realm.ID).SetPasswordExpiryDays(30).Exec(e.ctx()))
	e.clock.Advance(2 * time.Minute) // past the settings cache
	b2, loginURL := withFactor("s4")
	page := shows(b2, loginURL, "update_password")
	require.Contains(t, page, `id="new-password-form"`)
	require.Contains(t, page, `autocomplete="username" value="alice"`, "for the password manager")

	status, code = action(b2, "update_password", map[string]any{"current": "not this one", "new": next})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "wrong_current_password", code)
	status, code = action(b2, "update_password", map[string]any{"current": oidcPassword, "new": "short"})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "password_too_short", code)
	status, code = action(b2, "update_password", map[string]any{"current": oidcPassword, "new": next})
	require.Equal(t, http.StatusNoContent, status, "%v", code)
	codeFromRedirect(t, b2.get(loginURL), webRedirectURI, "s4")

	status, _ = signIn(e.newBrowser(t), oidcPassword)
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = signIn(e.newBrowser(t), next)
	require.Equal(t, http.StatusOK, status)
}

// The session of someone who gave up on an action does not hold the browser,
// and policies that contradict each other do not shut the account console.
func TestRequiredActions_Integration_WaysOut(t *testing.T) {
	e := setupOIDCTestEnv(t)
	web := e.oauth(webClientID, e.webSecret, webRedirectURI)
	authorize := func(state string) string {
		return web.AuthCodeURL(state, oauth2.S256ChallengeOption(oauth2.GenerateVerifier()))
	}
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetRequiredActions([]string{"complete_profile"}).
		SetProfile(map[string]interface{}{}).Exec(e.ctx()))
	b := e.newBrowser(t)
	loginURL := b.get(authorize("s1")).Request.URL.String()
	status, _ := b.postJSON(e.realmURL+"/auth/login", map[string]any{"identifier": "alice", "password": oidcPassword, "required_actions": true})
	require.Equal(t, http.StatusOK, status)
	for _, u := range []string{loginURL, e.realmURL + "/account"} {
		_, page := b.page(u)
		require.Contains(t, page, `data-mode="complete_profile"`)
		require.Contains(t, page, `id="switch-account"`)
	}
	status, _ = b.postJSON(e.realmURL+"/auth/logout", nil) // what the button does
	require.Equal(t, http.StatusNoContent, status)
	_, page := b.page(loginURL)
	require.NotContains(t, page, `data-mode="complete_profile"`)
	require.NotContains(t, page, `id="switch-account"`)
	require.Contains(t, page, `id="password-form"`)

	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetRequiredActions([]string{}).Exec(e.ctx()))
	b = e.newBrowser(t)
	e.loginAndGetCode(t, b, web, "alice", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()))
	for name, method := range map[string]string{"apps-only": "totp", "keys-only": "passkey"} {
		role, err := e.ent.Role.Create().SetRealmID(e.realm.ID).SetName(name).Save(e.ctx())
		require.NoError(t, err)
		require.NoError(t, e.ent.MfaPolicy.Create().SetRealmID(e.realm.ID).SetRoleID(role.ID).SetAllowedMethods([]string{method}).Exec(e.ctx()))
		require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).AddRoleIDs(role.ID).Exec(e.ctx()))
	}
	resp, page := b.page(e.realmURL + "/account")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	require.NotNil(t, csrf, "the console, with its sign-out form")
	b.postForm(e.realmURL+"/account/signout", url.Values{"csrf": {csrf[1]}})
	_, page = b.page(e.realmURL + "/account")
	require.Contains(t, page, `id="password-form"`, "signed out")
}

func TestRequiredActions_SAMLIntegration(t *testing.T) {
	env := setupSAMLTestEnv(t)
	sp := env.newSP(t, spOpts{name: "payroll", allow: true})
	require.NoError(t, env.ent.User.UpdateOneID(env.alice.ID).SetProfile(map[string]interface{}{}).
		SetRequiredActions([]string{"complete_profile"}).Exec(context.Background()))

	b := env.browser(t)
	u, _ := sp.redirectRequest(nil)
	resp, _ := b.get(u)
	loginURL := resp.Request.URL.String()
	b.login("alice")
	_, body := b.get(loginURL)
	require.Contains(t, body, `data-mode="complete_profile"`)
	require.NotContains(t, body, "SAMLResponse")

	require.NoError(t, env.ent.User.UpdateOneID(env.alice.ID).SetRequiredActions([]string{"configure_mfa"}).Exec(context.Background()))
	_, body = b.get(loginURL)
	require.Contains(t, body, `data-enroll="totp"`, "a second factor is added here too")

	yes := true
	u, _ = sp.redirectRequest(func(r *samllib.AuthnRequest) { r.IsPassive = &yes })
	_, body = b.get(u)
	_, fields := autoPost(t, body)
	_, second := statusOf(t, fields["SAMLResponse"])
	require.Equal(t, "urn:oasis:names:tc:SAML:2.0:status:NoPassive", second, "no page can be shown")
}

func TestAdmin_Integration_RequiredActions(t *testing.T) {
	e, at := userImportEnv(t)
	ctx := context.Background()
	alice, bob := e.activated(t, at, "alice"), e.invite(t, at, "bob")
	live := e.session(t, alice, "203.0.113.7")
	change := func(id string, add, remove []string) (int, map[string]any) {
		return e.call(t, at, http.MethodPatch, "/api/v1/realms/demo/users/"+id+"/required-actions", map[string]any{"add": add, "remove": remove})
	}
	entries := func(action string) int {
		n, err := e.ent.AuditLog.Query().Where(auditlog.Action(action)).Count(ctx)
		require.NoError(t, err)
		return n
	}

	status, out := change(alice, []string{"complete_profile", "verify_email", "complete_profile"}, nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, []any{"verify_email", "complete_profile"}, out["required_actions"], "in the order they are done")
	require.Equal(t, 1, entries(audit.UserRequiredActionSet))
	status, _ = change(alice, []string{"verify_email"}, []string{"configure_mfa"})
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, entries(audit.UserRequiredActionSet), "nothing changed, nothing logged")
	_, err := e.sessions.GetActive(ctx, live.ID)
	require.NoError(t, err)

	// A new password is the forced reset: signed out, and the link e-mailed.
	status, out = change(alice, []string{"update_password"}, nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, true, out["must_change_password"])
	require.Equal(t, []any{"update_password", "verify_email", "complete_profile"}, out["required_actions"])
	_, err = e.sessions.GetActive(ctx, live.ID)
	require.Error(t, err)
	require.Len(t, e.notifier.kinds(domain.NotificationPasswordResetRequired), 1)
	require.Equal(t, 1, entries(audit.UserPasswordResetForced))
	require.Equal(t, 1, entries(audit.UserRequiredActionSet), "one action, one entry")

	// Another administrator, with the page open since before: their change
	// does not take the forced reset back.
	status, out = change(alice, []string{"configure_mfa"}, []string{"verify_email"})
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []any{"update_password", "configure_mfa", "complete_profile"}, out["required_actions"])
	status, out = e.postIdP(t, "/r/demo/auth/login", map[string]any{"identifier": "alice", "password": adminPassword})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "password_change_required", out["error"])

	// Taken back on purpose.
	status, out = change(alice, nil, []string{"update_password", "configure_mfa", "complete_profile"})
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, out["required_actions"])
	require.Equal(t, false, out["must_change_password"])

	status, out = change(alice, []string{"dance"}, nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "actions", out["field"])
	status, out = change(bob, []string{"complete_profile", "update_password"}, nil)
	require.Equal(t, http.StatusConflict, status, "an invited account chooses its first password anyway")
	require.Equal(t, "no_password", out["error"])
	_, out = e.call(t, at, http.MethodGet, "/api/v1/realms/demo/users/"+bob, nil)
	require.Empty(t, out["required_actions"], "refused: nothing changed")

	// The rules of the whole realm.
	const settings = "/api/v1/realms/demo/settings"
	status, out = e.call(t, at, http.MethodPatch, settings, map[string]any{"require_verified_email": true, "required_profile_fields": []string{"family_name"}})
	require.Equal(t, http.StatusOK, status, "%v", out)
	status, out = e.call(t, at, http.MethodGet, settings, nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, true, out["require_verified_email"])
	require.Equal(t, []any{"family_name"}, out["required_profile_fields"])
	status, out = e.call(t, at, http.MethodPatch, settings, map[string]any{"required_profile_fields": []string{"department"}})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "required_profile_fields", out["field"])
}

// Without e-mail, the user could do neither.
func TestAdmin_Integration_RequiredActionsWithoutEmail(t *testing.T) {
	e, at := userImportEnv(t, func(d *service.AdminDeps) { d.EmailEnabled = false })
	alice := e.activated(t, at, "alice")
	for _, action := range []string{"verify_email", "update_password"} {
		status, out := e.call(t, at, http.MethodPatch, "/api/v1/realms/demo/users/"+alice+"/required-actions", map[string]any{"add": []string{action}})
		require.Equal(t, http.StatusConflict, status, action)
		require.Equal(t, "email_disabled", out["error"])
	}
	status, _ := e.call(t, at, http.MethodPatch, "/api/v1/realms/demo/settings", map[string]any{"require_verified_email": true})
	require.Equal(t, http.StatusBadRequest, status)
}

// configure_mfa is done on the sign-in page, with the factors the
// application accepts, then the sign-in goes on.
func TestRequiredActions_Integration_AddFactor(t *testing.T) {
	e := setupOIDCTestEnv(t)
	payroll := e.oauth(payrollClientID, e.payrollSecret, payrollRedirectURI)
	start := func(b *oidcBrowser, state string) string {
		return b.get(payroll.AuthCodeURL(state, oauth2.S256ChallengeOption(oauth2.GenerateVerifier()))).Request.URL.String()
	}
	login := map[string]any{"identifier": "alice", "password": oidcPassword, "client_id": payrollClientID, "required_actions": true, "remember_me": true}

	// The application requires the factor, the realm only an address: the
	// factor comes first, and may be added.
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetRequiredActions([]string{"verify_email"}).ClearEmailVerifiedAt().Exec(e.ctx()))
	b := e.newBrowser(t)
	loginURL := start(b, "s1")
	b.postJSON(e.realmURL+"/auth/login", login)
	_, page := b.page(loginURL)
	require.Contains(t, page, `data-mode="configure_mfa"`)
	require.Contains(t, page, `data-username="alice"`)

	status, out := b.postJSON(e.realmURL+"/account/mfa/totp", map[string]any{})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	status, out = b.postJSON(e.realmURL+"/account/mfa/totp/"+out["method_id"].(string)+"/confirm", map[string]any{"code": e.totpCode(t, out["secret"].(string))})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.NotEmpty(t, out["backup_codes"])
	_, page = b.page(loginURL)
	require.Contains(t, page, `data-mode="verify_email"`, "the next action")
	require.NoError(t, e.ent.User.UpdateOneID(e.alice.ID).SetRequiredActions([]string{}).Exec(e.ctx()))
	codeFromRedirect(t, b.get(loginURL), payrollRedirectURI, "s1")

	// Now the application takes passkeys only: nothing else is offered.
	require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(payrollClientID)).SetMfaAllowedMethods([]string{"passkey"}).Exec(e.ctx()))
	loginURL = start(b, "s2")
	_, page = b.page(loginURL)
	require.Contains(t, page, `data-enroll="passkey"`)
	require.NotContains(t, page, `data-enroll="totp"`)
	require.NotContains(t, page, `data-enroll="security_key"`)
	e.registerPasskey(t, b, passkeytest.New(passkeyTestOrigin), "passkey")
	codeFromRedirect(t, b.get(loginURL), payrollRedirectURI, "s2")

	// Pages left open for too long: the two answers the page handles, with the
	// password again (bob has no factor) or a factor of the account.
	bob := e.newBrowser(t)
	login["identifier"] = "bob"
	bob.postJSON(e.realmURL+"/auth/login", login)
	e.clock.Advance(11 * time.Minute)
	for browser, want := range map[*oidcBrowser]string{bob: "recent_login_required", b: "step_up_required"} {
		status, out = browser.postJSON(e.realmURL+"/account/mfa/totp", map[string]any{})
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, want, out["error"])
	}
}
