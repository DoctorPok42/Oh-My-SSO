package httpserver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/httpserver"
	"sso.internal/sso/internal/storage/entstore"
)

// stubFederation stands for the external provider: the OIDC exchange itself
// is tested in internal/federation, here the browser's side is.
type stubFederation struct {
	claims core.FederationClaims
}

func (s *stubFederation) AuthURL(_ context.Context, _ core.FederationProvider, redirectURI string, f core.FederationFlow) (string, error) {
	return "https://upstream.example/authorize?state=" + url.QueryEscape(f.State) + "&redirect_uri=" + url.QueryEscape(redirectURI), nil
}

func (s *stubFederation) Exchange(_ context.Context, _ core.FederationProvider, _, code string, _ core.FederationFlow) (core.FederationClaims, error) {
	if code != "good" {
		return nil, context.DeadlineExceeded
	}
	return s.claims, nil
}

// An identity provider, end to end: set up through the Admin API, then a
// browser goes to it and comes back signed in.
func TestFederation_Integration_SignIn(t *testing.T) {
	e, at := userImportEnv(t)
	const realm = "/api/v1/realms/demo"
	call := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		return e.call(t, at, method, realm+path, body)
	}

	// The setup refuses what cannot work.
	for name, body := range map[string]map[string]any{
		"alias":  {"alias": "Bad Alias!", "name": "Entra", "issuer_url": "https://login.example/t/v2.0", "client_id": "c"},
		"issuer": {"alias": "entra", "name": "Entra", "issuer_url": "http://insecure.example", "client_id": "c", "client_secret": "s"},
		"scopes": {"alias": "entra", "name": "Entra", "issuer_url": "https://login.example/t", "client_id": "c", "scopes": []string{"bad scope"}},
		"roles":  {"alias": "entra", "name": "Entra", "issuer_url": "https://login.example/t", "client_id": "c", "default_roles": []string{"nope"}},
	} {
		status, out := call(http.MethodPost, "/identity-providers", body)
		if name == "issuer" {
			// AllowHTTP is on in this harness (as FEDERATION_PRIVATE_NETWORKS): http is fine here.
			require.Equal(t, http.StatusCreated, status, "%s: %v", name, out)
			require.Equal(t, http.StatusNoContent, func() int { s, _ := call(http.MethodDelete, "/identity-providers/"+out["id"].(string), nil); return s }())
			continue
		}
		require.GreaterOrEqual(t, status, 400, "%s: %v", name, out)
		require.Less(t, status, 500, "%s: %v", name, out)
	}

	status, out := call(http.MethodPost, "/identity-providers", map[string]any{
		"alias": "entra", "name": "Microsoft", "issuer_url": "https://login.example/t/v2.0", "client_id": "cid", "client_secret": "s3cret",
		"auto_provisioning": true, "trust_email": true, "allowed_domains": []string{"Corp.Example"}, "redirect_by_default": true,
	})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	id := out["id"].(string)
	require.Equal(t, true, out["has_secret"])
	require.NotContains(t, out, "client_secret", "never shown")
	require.Equal(t, e.idp.URL+"/r/demo/federation/entra/callback", out["redirect_uri"])
	require.Equal(t, []any{"corp.example"}, out["allowed_domains"])
	status, out = call(http.MethodPost, "/identity-providers", map[string]any{
		"alias": "entra", "name": "Other", "issuer_url": "https://login.example/t", "client_id": "c"})
	require.Equal(t, http.StatusConflict, status, "the alias is unique: %v", out)

	// One default per realm, the last one; and a realm only reaches its own.
	for _, m := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
		status, _ = e.call(t, at, m, "/api/v1/realms/master/identity-providers/"+id, map[string]any{"name": "stolen"})
		require.Equal(t, http.StatusNotFound, status, "%s from another realm", m)
	}
	isDefault := func(id string) any {
		t.Helper()
		status, out := call(http.MethodGet, "/identity-providers/"+id, nil)
		require.Equal(t, http.StatusOK, status, "%v", out)
		return out["redirect_by_default"]
	}
	status, out = call(http.MethodPost, "/identity-providers", map[string]any{
		"alias": "second", "name": "Second", "issuer_url": "https://second.example", "client_id": "c", "redirect_by_default": true})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	second := out["id"].(string)
	require.Equal(t, []any{false, true}, []any{isDefault(id), isDefault(second)}, "at creation")
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"redirect_by_default": true})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, []any{true, false}, []any{isDefault(id), isDefault(second)}, "at update")
	status, out = call(http.MethodDelete, "/identity-providers/"+second, nil)
	require.Equal(t, http.StatusNoContent, status, "%v", out)

	browser := func() *http.Client {
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		c := *e.idp.Client()
		c.Jar = jar
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &c
	}
	get := func(c *http.Client, path string) *http.Response {
		t.Helper()
		resp, err := c.Get(e.idp.URL + path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	stateOf := func(resp *http.Response) string {
		t.Helper()
		require.Equal(t, http.StatusFound, resp.StatusCode)
		u, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "upstream.example", u.Host)
		return u.Query().Get("state")
	}

	e.fedClient.claims = core.FederationClaims{"sub": "ext-1", "email": "Wanda@Corp.example", "preferred_username": "wanda", "given_name": "Wanda"}
	b := browser()
	state := stateOf(get(b, "/r/demo/federation/entra/start?return="+url.QueryEscape("/r/demo/account/")))
	resp := get(b, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state))
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/r/demo/account/", resp.Header.Get("Location"), "back to the page that offered the button")
	var session bool
	for _, c := range resp.Cookies() {
		session = session || (c.Name == "sso_session" && c.Value != "")
	}
	require.True(t, session, "a session cookie")
	realmRow, err := entstore.NewRealmRepository(e.ent).GetByName(context.Background(), "demo")
	require.NoError(t, err)
	u, err := e.users.GetByRealmAndEmail(context.Background(), realmRow.ID, "wanda@corp.example")
	require.NoError(t, err, "created at first sign-in")
	require.Equal(t, domain.UserActive, u.Status)
	require.NotNil(t, u.EmailVerifiedAt)

	// The refusals.
	state = stateOf(get(browser(), "/r/demo/federation/entra/start?return=/r/demo/account/"))
	other := browser() // another browser finishes it: login CSRF
	require.Equal(t, http.StatusForbidden, get(other, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state)).StatusCode)
	require.Equal(t, http.StatusForbidden, get(b, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state)).StatusCode, "the state is used once")
	require.Equal(t, http.StatusForbidden, get(browser(), "/r/demo/federation/entra/start?return=https://evil.example/").StatusCode, "no open redirect")
	require.Equal(t, http.StatusNotFound, get(browser(), "/r/demo/federation/nope/start?return=/r/demo/account/").StatusCode)

	e.fedClient.claims["email"] = "mallory@evil.example"
	e.fedClient.claims["sub"] = "ext-2"
	b2 := browser()
	state = stateOf(get(b2, "/r/demo/federation/entra/start?return=/r/demo/account/"))
	require.Equal(t, http.StatusForbidden, get(b2, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state)).StatusCode, "domain not accepted")

	// The issuer is fixed: the linked ids are only valid there.
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"issuer_url": "https://other.example"})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)
	require.Equal(t, "issuer_url", out["field"])
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"issuer_url": "https://login.example/t/v2.0", "name": "Microsoft"})
	require.Equal(t, http.StatusOK, status, "the same one, as the console sends it: %v", out)

	// The provider made Wanda's account again: refused, until an administrator
	// removes the link.
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"link_by_email": true})
	require.Equal(t, http.StatusOK, status, "%v", out)
	again := func(sub string) int {
		t.Helper()
		e.fedClient.claims = core.FederationClaims{"sub": sub, "email": "wanda@corp.example"}
		c := browser()
		st := stateOf(get(c, "/r/demo/federation/entra/start?return=/r/demo/account/"))
		return get(c, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(st)).StatusCode
	}
	linkOf := func() map[string]any {
		t.Helper()
		status, out := call(http.MethodGet, "/users/"+u.ID, nil)
		require.Equal(t, http.StatusOK, status, "%v", out)
		require.Len(t, out["linked_accounts"], 1)
		return out["linked_accounts"].([]any)[0].(map[string]any)
	}
	require.Equal(t, http.StatusForbidden, again("ext-1-new"))
	link := linkOf()
	status, out = call(http.MethodGet, "/users?q=corp.example", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Len(t, out["items"], 1)
	row := out["items"].([]any)[0].(map[string]any)
	require.Equal(t, []any{false, true}, []any{row["has_password"], row["linked"]}, "not an invitation")
	require.Equal(t, "Microsoft", link["provider_name"])
	require.Equal(t, "ext-1", link["subject"])
	status, out = call(http.MethodPost, "/users", map[string]any{"email": "yan@corp.example"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	status, _ = call(http.MethodDelete, "/users/"+out["user"].(map[string]any)["id"].(string)+"/linked-accounts/"+link["id"].(string), nil)
	require.Equal(t, http.StatusNotFound, status, "the link of another user")
	status, out = call(http.MethodDelete, "/users/"+u.ID+"/linked-accounts/"+link["id"].(string), nil)
	require.Equal(t, http.StatusNoContent, status, "%v", out)
	require.Equal(t, http.StatusFound, again("ext-1-new"))
	require.Equal(t, "ext-1-new", linkOf()["subject"])

	// Another client id: every user is named anew.
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"client_id": "cid-2", "remove_links": true})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, http.StatusFound, again("ext-1"))
	require.Equal(t, "ext-1", linkOf()["subject"])

	// Two tabs at once: both end.
	e.fedClient.claims = core.FederationClaims{"sub": "ext-1", "email": "wanda@corp.example"}
	s1 := stateOf(get(b, "/r/demo/federation/entra/start?return=/r/demo/account/"))
	s2 := stateOf(get(b, "/r/demo/federation/entra/start?return=/r/demo/account/"))
	for _, st := range []string{s1, s2} {
		require.Equal(t, http.StatusFound, get(b, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(st)).StatusCode)
	}

	// A suspended user gets no session.
	status, out = call(http.MethodPost, "/timeouts", map[string]any{"target_type": "user", "target_id": u.ID, "reason": "investigation"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	state = stateOf(get(b, "/r/demo/federation/entra/start?return=/r/demo/account/"))
	resp = get(b, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state))
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	for _, c := range resp.Cookies() {
		require.NotEqual(t, "sso_session", c.Name)
	}

	// A default role deleted since: the new users still come in, and the form
	// can be saved.
	status, out = call(http.MethodPost, "/roles", map[string]any{"name": "short-lived"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	role := out["id"].(string)
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"default_roles": []string{role}})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, []any{role}, out["default_roles"])
	status, out = call(http.MethodDelete, "/roles/"+role, nil)
	require.Equal(t, http.StatusNoContent, status, "%v", out)
	e.fedClient.claims = core.FederationClaims{"sub": "ext-3", "email": "xena@corp.example"}
	b3 := browser()
	state = stateOf(get(b3, "/r/demo/federation/entra/start?return=/r/demo/account/"))
	require.Equal(t, http.StatusFound, get(b3, "/r/demo/federation/entra/callback?code=good&state="+url.QueryEscape(state)).StatusCode)
	status, out = call(http.MethodGet, "/identity-providers/"+id, nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, []any{}, out["default_roles"])

	// Off: the button and the route are gone, and it is no longer the default.
	require.Equal(t, true, out["redirect_by_default"])
	status, out = call(http.MethodPatch, "/identity-providers/"+id, map[string]any{"enabled": false, "redirect_by_default": true})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, false, out["redirect_by_default"])
	require.Equal(t, http.StatusNotFound, get(browser(), "/r/demo/federation/entra/start?return=/r/demo/account/").StatusCode)
	status, out = call(http.MethodDelete, "/identity-providers/"+id, nil)
	require.Equal(t, http.StatusNoContent, status, "%v", out)
}

// An account without password nor second factor, left signed in: what changes
// how it signs in needs a sign-in the provider proves, not one it answers
// from its own session.
func TestFederation_Integration_SignInAgain(t *testing.T) {
	env := setupAccountTestEnv(t)
	realm, b := fedTab(t, env, nil)
	const page = "/account/security/totp"
	signIn := func(query string) int {
		t.Helper()
		resp, _ := b.get("/federation/entra/start?" + query + "return=" + url.QueryEscape("/r/"+realm.Name+page))
		require.Equal(t, http.StatusFound, resp.StatusCode)
		u, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		resp, _ = b.get("/federation/entra/callback?code=good&state=" + url.QueryEscape(u.Query().Get("state")))
		return resp.StatusCode
	}
	const asked = `data-mode="login"`

	env.fedClient.claims = core.FederationClaims{"sub": "ext-1", "email": "wanda@corp.example"}
	require.Equal(t, http.StatusFound, signIn(""))
	_, body := b.get(page)
	require.NotContains(t, body, asked, "just created: a first factor may be added")

	env.clock.Advance(5 * time.Minute)
	_, _ = b.get("/account")
	env.clock.Advance(6 * time.Minute)
	_, body = b.get(page)
	require.Contains(t, body, asked)
	require.Contains(t, body, "/federation/entra/start?reauth=1&amp;", "no password to type: the provider's button")

	require.Equal(t, http.StatusFound, signIn(""), "reauth=1 taken off the address")
	_, body = b.get(page)
	require.Contains(t, body, asked, "a silent sign-in changes nothing")
	require.Equal(t, http.StatusForbidden, signIn("reauth=1&"), "asked, not proved")

	env.fedClient.claims["auth_time"] = env.clock.Now().Unix()
	require.Equal(t, http.StatusFound, signIn("reauth=1&"))
	_, body = b.get(page)
	require.NotContains(t, body, asked)
}

// fedTab: a realm with a default identity provider, and a browser.
func fedTab(t *testing.T, env *accountTestEnv, mutate func(*domain.IdentityProvider)) (*domain.Realm, *tab) {
	t.Helper()
	ctx := context.Background()
	realm, err := env.realms.Create(ctx, repository.CreateRealmParams{Name: "fed-" + uuid.NewString()[:8]})
	require.NoError(t, err)
	p := &domain.IdentityProvider{ID: uuid.NewString(), RealmID: realm.ID, Alias: "entra", Name: "Entra", Enabled: true,
		IssuerURL: "https://login.example", ClientID: "c", AutoProvisioning: true, TrustEmail: true, LinkByEmail: true,
		RedirectByDefault: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if mutate != nil {
		mutate(p)
	}
	require.NoError(t, env.providers.Create(ctx, p))
	return realm, env.newTab(t, realm.Name)
}

// federate signs the browser in at the provider, back to the account console.
func (b *tab) federate(code string) (*http.Response, string) {
	b.t.Helper()
	resp, _ := b.get("/federation/entra/start?return=" + url.QueryEscape(strings.TrimPrefix(b.base, b.root)+"/account"))
	require.Equal(b.t, http.StatusFound, resp.StatusCode)
	u, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(b.t, err)
	return b.get("/federation/entra/callback?code=" + code + "&state=" + url.QueryEscape(u.Query().Get("state")))
}

// The second factor of an account is asked after the provider too, then the
// sign-in shows in the history.
func TestFederation_Integration_SecondFactor(t *testing.T) {
	env := setupAccountTestEnv(t)
	realm, b := fedTab(t, env, nil)
	const pw = "Correct-Horse-9-Battery"
	hash, err := service.HashPassword(pw)
	require.NoError(t, err)
	_, err = env.users.Create(context.Background(), repository.CreateUserParams{RealmID: realm.ID, Username: "bob", Email: "bob@corp.example",
		PasswordHash: hash, Status: domain.UserActive})
	require.NoError(t, err)
	b.login("bob", pw)
	status, raw := b.api(http.MethodPost, "/account/mfa/totp", map[string]any{})
	require.Equal(t, http.StatusCreated, status, string(raw))
	var totp struct {
		MethodID string `json:"method_id"`
		Secret   string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal(raw, &totp))
	status, raw = b.api(http.MethodPost, "/account/mfa/totp/"+totp.MethodID+"/confirm", map[string]any{"code": env.code(t, totp.Secret)})
	require.Equal(t, http.StatusOK, status, string(raw))

	env.clock.Advance(30 * time.Second) // the next code
	thief := env.newTab(t, realm.Name)
	env.fedClient.claims = core.FederationClaims{"sub": "ext-bob", "email": "bob@corp.example"}
	resp, _ := thief.federate("good")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	for _, page := range []string{"/account", "/account/history", "/account/sessions"} {
		_, body := thief.get(page)
		require.Contains(t, body, `data-mode="stepup"`, page)
		require.NotContains(t, body, "bob@corp.example", page)
	}
	status, raw = thief.api(http.MethodPost, "/auth/step-up", map[string]any{"method": "totp", "code": env.code(t, totp.Secret)})
	require.Equal(t, http.StatusOK, status, string(raw))
	_, body := thief.get("/account")
	require.Contains(t, body, "bob@corp.example")

	// Trusted through a password sign-in, the device skips it here too.
	env.clock.Advance(30 * time.Second)
	desk := env.newTab(t, realm.Name)
	desk.login("bob", pw)
	status, raw = desk.api(http.MethodPost, "/auth/mfa/verify", map[string]any{"method": "totp", "code": env.code(t, totp.Secret), "trust_device": true})
	require.Equal(t, http.StatusOK, status, string(raw))
	resp, _ = desk.federate("good")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	_, body = desk.get("/account")
	require.NotContains(t, body, `data-mode="stepup"`)
}

func TestFederation_Integration_SignOutAndHistory(t *testing.T) {
	env := setupAccountTestEnv(t)
	_, b := fedTab(t, env, nil)
	env.fedClient.claims = core.FederationClaims{"sub": "ext-1", "email": "wanda@corp.example"}
	resp, _ := b.federate("good")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	_, body := b.get("/account/history")
	require.Contains(t, body, "127.0.0.1", "the sign-in is in the history")
	_, body = b.get("/account/security")
	require.Contains(t, body, "you sign in with Entra.", "no invitation to look for")

	_, body = b.get("/account")
	resp, _ = b.post("/account/signout", url.Values{"csrf": {csrfOf(t, body)}}, nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	require.True(t, strings.HasSuffix(resp.Header.Get("Location"), "/account?local=1"), "not straight back to the provider")
}

// Refusals at the provider do not close the password form to an office.
func TestFederation_Integration_RefusalsKeepTheirOwnCount(t *testing.T) {
	env := setupAccountTestEnv(t)
	realm, b := fedTab(t, env, func(p *domain.IdentityProvider) { p.AllowedDomains = []string{"corp.example"} })
	const pw = "Correct-Horse-9-Battery"
	hash, err := service.HashPassword(pw)
	require.NoError(t, err)
	_, err = env.users.Create(context.Background(), repository.CreateUserParams{RealmID: realm.ID, Username: "bob", Email: "bob@corp.example",
		PasswordHash: hash, Status: domain.UserActive})
	require.NoError(t, err)
	env.fedClient.claims = core.FederationClaims{"sub": "ext-x", "email": "x@elsewhere.example"}
	for range httpserver.DefaultProtocolLimits.LoginFailuresPerIP.Max + 1 {
		resp, body := b.federate("good")
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "identified, refused: never counted")
		require.Contains(t, body, "/r/"+realm.Name+"/account?local=1", "a way back to the password")
	}
	for range httpserver.DefaultProtocolLimits.LoginFailuresPerIP.Max {
		resp, _ := b.federate("bad")
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
	}
	resp, body := b.federate("bad")
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.Contains(t, body, "Too many attempts", "a page")
	require.NotEmpty(t, resp.Header.Get("Retry-After"))
	b.login("bob", pw) // checks that it works
}
