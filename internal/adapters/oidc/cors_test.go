package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

// corsCore: the two IdentityCore calls the CORS decision makes.
type corsCore struct {
	core.IdentityCore
	clients         map[string]*core.ProtocolClient
	origins         []string
	originsErr      error
	lookups         int
	originsCalls    int
	lastLookupRealm string
}

func (c *corsCore) LookupClient(_ context.Context, realmID string, _ domain.ClientAppProtocol, clientID string) (*core.ProtocolClient, error) {
	c.lookups++
	c.lastLookupRealm = realmID
	if pc, ok := c.clients[clientID]; ok {
		return pc, nil
	}
	return nil, core.ErrClientNotFound
}

func (c *corsCore) RealmWebOrigins(context.Context, string) ([]string, error) {
	c.originsCalls++
	return c.origins, c.originsErr
}

func corsAdapter(fc *corsCore, now *time.Time) *Adapter {
	a := &Adapter{core: fc, logger: quiet, now: func() time.Time { return *now }}
	a.storage = &storage{a: a}
	return a
}

// corsRequest: a request as it reaches the library, realm and memo set.
func corsRequest(method, path, body, origin string) *http.Request {
	r := httptest.NewRequest(method, "/r/acme"+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	ctx := WithRealm(r.Context(), Realm{ID: "realm-1", Name: "acme"})
	return r.WithContext(context.WithValue(ctx, clientMemoKey{}, &clientMemo{}))
}

func TestCORS_PerClient(t *testing.T) {
	spa := testClient(func(app *domain.ClientApp) {
		app.ClientID, app.ClientType = "spa", domain.ClientAppTypePublic
		app.RedirectURIs = []string{"https://spa.example/cb"} // no web origins: its redirect origins
	})
	api := testClient(func(app *domain.ClientApp) {
		app.ClientID = "api"
		app.WebOrigins = []string{"https://console.example"}
	})
	now := time.Now()
	fc := &corsCore{clients: map[string]*core.ProtocolClient{"spa": spa, "api": api}}
	a := corsAdapter(fc, &now)
	allowed := func(r *http.Request) bool {
		ok, vary := a.allowOrigin(r, r.Header.Get("Origin"))
		require.Nil(t, vary)
		return ok
	}

	r := corsRequest(http.MethodPost, "/oidc/token", "client_id=spa&code=x", "https://spa.example")
	require.True(t, allowed(r), "an origin of the client's redirect URIs")
	require.Equal(t, "realm-1", fc.lastLookupRealm)
	pc, err := a.storage.lookupClient(r.Context(), "spa")
	require.NoError(t, err)
	require.Same(t, spa, pc)
	require.Equal(t, 1, fc.lookups, "the library reuses the lookup of the CORS decision")

	require.False(t, allowed(corsRequest(http.MethodPost, "/oidc/token", "client_id=spa", "https://evil.example")))
	require.False(t, allowed(corsRequest(http.MethodPost, "/oidc/token", "client_id=api", "https://spa.example")),
		"another client's origin")
	require.False(t, allowed(corsRequest(http.MethodPost, "/oidc/token", "client_id=nobody", "https://spa.example")))
	require.False(t, allowed(corsRequest(http.MethodPost, "/oidc/token", "code=x", "https://spa.example")), "no client")

	// Explicit web origins replace the redirect origins.
	basic := corsRequest(http.MethodPost, "/oidc/introspect", "token=t", "https://console.example")
	basic.SetBasicAuth("api", "secret")
	require.True(t, allowed(basic))
	basic = corsRequest(http.MethodPost, "/oidc/revoke", "token=t", "https://app.example")
	basic.SetBasicAuth("api", "secret")
	require.False(t, allowed(basic), "its redirect origin no longer counts")

	// A client_assertion proved before names the client.
	asserted := corsRequest(http.MethodPost, "/oidc/token", "client_id=spa", "https://console.example")
	asserted = asserted.WithContext(context.WithValue(asserted.Context(), assertedClientKey{}, "api"))
	require.True(t, allowed(asserted))

	// An endpoint without CORS, or a call without Origin: nothing looked up.
	before := fc.lookups
	require.False(t, allowed(corsRequest(http.MethodGet, "/oidc/authorize?client_id=spa", "", "https://spa.example")))
	require.False(t, allowed(corsRequest(http.MethodPost, "/oidc/token", "client_id=spa", "")))
	require.Equal(t, before, fc.lookups)
}

func TestCORS_Preflight(t *testing.T) {
	now := time.Now()
	fc := &corsCore{origins: []string{"https://spa.example"}}
	a := corsAdapter(fc, &now)
	preflight := func(origin string) bool {
		r := corsRequest(http.MethodOptions, "/oidc/userinfo", "", origin)
		r.Header.Set("Access-Control-Request-Method", http.MethodGet)
		ok, _ := a.allowOrigin(r, origin)
		return ok
	}

	require.True(t, preflight("https://spa.example"), "an origin of a client of the realm")
	require.False(t, preflight("https://evil.example"))
	require.Equal(t, 1, fc.originsCalls, "cached")
	require.Zero(t, fc.lookups, "a preflight names no client")

	fc.origins = []string{"https://new.example"}
	now = now.Add(webOriginsTTL)
	require.True(t, preflight("https://new.example"), "reloaded after the TTL")
	require.Equal(t, 2, fc.originsCalls)

	fc.originsErr = errors.New("db down")
	now = now.Add(webOriginsTTL)
	require.False(t, preflight("https://new.example"), "an error refuses")
	require.False(t, preflight("https://new.example"))
	require.Equal(t, 4, fc.originsCalls, "an error is not cached")
}

func TestRequestClient(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetBasicAuth(url.QueryEscape("my app:1"), "s")
	id, withSecret, err := RequestClient(req)
	require.NoError(t, err)
	require.Equal(t, "my app:1", id)
	require.True(t, withSecret)

	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("client_id=web&client_secret=s&code=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id, withSecret, err = RequestClient(req)
	require.NoError(t, err)
	require.Equal(t, "web", id)
	require.True(t, withSecret)
	body, _ := io.ReadAll(req.Body)
	require.Empty(t, body, "the form was read once")
	require.Equal(t, "x", req.Form.Get("code"), "and stays readable by the library")

	// A public client: its client_id, no secret.
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("client_id=spa&code=x&code_verifier=v"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id, withSecret, err = RequestClient(req)
	require.NoError(t, err)
	require.Equal(t, "spa", id)
	require.False(t, withSecret)

	// private_key_jwt: an assertion counts as a secret, under its "iss" when
	// the client_id is not sent.
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"batch","sub":"batch"}`))
	assertion := "eyJhbGciOiJSUzI1NiJ9." + payload + ".c2ln"
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("grant_type=client_credentials&client_assertion="+assertion))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id, withSecret, err = RequestClient(req)
	require.NoError(t, err)
	require.Equal(t, "batch", id)
	require.True(t, withSecret)
	require.Empty(t, assertionIssuer("not-a-jwt"))
}

func TestAllowedWebOrigins(t *testing.T) {
	app := &domain.ClientApp{RedirectURIs: []string{"https://App.example:443/cb", "http://localhost:8080/cb", "com.example.app:/cb"}}
	require.Equal(t, []string{"https://app.example", "http://localhost:8080"}, app.AllowedWebOrigins(),
		"the origins of the http(s) redirect URIs, as a browser sends them")
	app.WebOrigins = []string{"https://spa.example"}
	require.Equal(t, []string{"https://spa.example"}, app.AllowedWebOrigins())
}
