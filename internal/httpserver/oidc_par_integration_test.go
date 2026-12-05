package httpserver_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/ent/instancesettings"
)

// Pushed authorization requests (RFC 9126): the client posts its request to
// /par, the browser comes to /authorize with the request_uri only, once.
func TestOIDC_Integration_PAR(t *testing.T) {
	e := setupOIDCTestEnv(t)
	web := e.oauth(webClientID, e.webSecret, webRedirectURI, "profile")
	require.Equal(t, e.realmURL+"/oidc/par", e.disc.PAREndpoint)
	require.False(t, e.disc.RequirePAR)

	// request: the parameters of an authorization request of cfg.
	request := func(cfg *oauth2.Config, state, verifier string) url.Values {
		u, err := url.Parse(cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)))
		require.NoError(t, err)
		return u.Query()
	}
	// push posts form to /par, with the web client's secret if withSecret.
	push := func(t *testing.T, form url.Values, withSecret bool) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, e.disc.PAREndpoint, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if withSecret {
			req.SetBasicAuth(webClientID, e.webSecret)
		}
		resp, err := e.ts.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	pushed := func(t *testing.T, form url.Values, withSecret bool) string {
		t.Helper()
		status, body := push(t, form, withSecret)
		require.Equal(t, http.StatusCreated, status, "%v", body)
		require.EqualValues(t, 60, body["expires_in"])
		uri, _ := body["request_uri"].(string)
		require.True(t, strings.HasPrefix(uri, "urn:ietf:params:oauth:request_uri:"), uri)
		return uri
	}
	authorize := func(clientID, requestURI string) string {
		return e.disc.AuthorizationEndpoint + "?" + url.Values{"client_id": {clientID}, "request_uri": {requestURI}}.Encode()
	}
	// signIn: from the login page /authorize led to, back to the application.
	signIn := func(t *testing.T, b *oidcBrowser, resp *http.Response, clientID string) *http.Response {
		t.Helper()
		require.Equal(t, http.StatusOK, resp.StatusCode, "expected the login page")
		loginURL := resp.Request.URL.String()
		status, body := b.postJSON(e.realmURL+"/auth/login", map[string]any{
			"identifier": "alice", "password": oidcPassword, "client_id": clientID})
		require.Equal(t, http.StatusOK, status, "login: %v", body)
		return b.get(loginURL)
	}

	t.Run("pushed request, then the code flow with its request_uri", func(t *testing.T) {
		verifier := oauth2.GenerateVerifier()
		uri := pushed(t, request(web, "s1", verifier), true)
		b := e.newBrowser(t)
		code := codeFromRedirect(t, signIn(t, b, b.get(authorize(webClientID, uri)), webClientID), webRedirectURI, "s1")
		_, err := web.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
	})

	t.Run("a request_uri works once, for its client only", func(t *testing.T) {
		uri := pushed(t, request(web, "s", oauth2.GenerateVerifier()), true)
		require.Equal(t, http.StatusBadRequest, e.newBrowser(t).get(authorize(spaClientID, uri)).StatusCode, "another client")
		uri = pushed(t, request(web, "s", oauth2.GenerateVerifier()), true)
		require.Equal(t, http.StatusOK, e.newBrowser(t).get(authorize(webClientID, uri)).StatusCode)
		require.Equal(t, http.StatusBadRequest, e.newBrowser(t).get(authorize(webClientID, uri)).StatusCode, "used")
		require.Equal(t, http.StatusBadRequest, e.newBrowser(t).get(authorize(webClientID, "urn:ietf:params:oauth:request_uri:nope")).StatusCode)
	})

	t.Run("refused pushes", func(t *testing.T) {
		form := request(web, "s", oauth2.GenerateVerifier())
		status, body := push(t, form, false)
		require.Equal(t, http.StatusUnauthorized, status, "confidential client without its secret: %v", body)
		require.Equal(t, "invalid_client", body["error"])

		bad := request(web, "s", oauth2.GenerateVerifier())
		bad.Set("redirect_uri", "https://evil.example.test/cb")
		status, body = push(t, bad, true)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_request", body["error"])

		withURI := request(web, "s", oauth2.GenerateVerifier())
		withURI.Set("request_uri", "urn:ietf:params:oauth:request_uri:x")
		status, _ = push(t, withURI, true)
		require.Equal(t, http.StatusBadRequest, status)

		other := request(web, "s", oauth2.GenerateVerifier())
		other.Set("client_id", spaClientID)
		status, _ = push(t, other, true)
		require.Equal(t, http.StatusBadRequest, status, "client_id of another client")
	})

	t.Run("a public client pushes without a secret", func(t *testing.T) {
		spa := e.oauth(spaClientID, "", spaRedirectURI, "profile")
		verifier := oauth2.GenerateVerifier()
		uri := pushed(t, request(spa, "s2", verifier), false)
		b := e.newBrowser(t)
		code := codeFromRedirect(t, signIn(t, b, b.get(authorize(spaClientID, uri)), spaClientID), spaRedirectURI, "s2")
		_, err := spa.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
	})

	t.Run("PAR required by the client", func(t *testing.T) {
		require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(webClientID)).SetRequirePar(true).Exec(e.ctx()))
		t.Cleanup(func() {
			_ = e.ent.ClientApp.Update().Where(clientapp.ClientID(webClientID)).SetRequirePar(false).Exec(e.ctx())
		})
		plain := e.newBrowser(t).get(web.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		require.Equal(t, "invalid_request", errorFromRedirect(t, plain, webRedirectURI))
		uri := pushed(t, request(web, "s", oauth2.GenerateVerifier()), true)
		require.Equal(t, http.StatusOK, e.newBrowser(t).get(authorize(webClientID, uri)).StatusCode)
	})

	t.Run("PAR required by the realm", func(t *testing.T) {
		n, err := e.ent.InstanceSettings.Update().Where(instancesettings.RealmID(e.realm.ID)).SetRequirePar(true).Save(e.ctx())
		require.NoError(t, err)
		if n == 0 {
			require.NoError(t, e.ent.InstanceSettings.Create().SetRealmID(e.realm.ID).SetRequirePar(true).Exec(e.ctx()))
		}
		e.clock.Advance(time.Minute + time.Second) // past the settings cache
		spa := e.oauth(spaClientID, "", spaRedirectURI, "profile")
		plain := e.newBrowser(t).get(spa.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		require.Equal(t, "invalid_request", errorFromRedirect(t, plain, spaRedirectURI))
		uri := pushed(t, request(spa, "s", oauth2.GenerateVerifier()), false)
		require.Equal(t, http.StatusOK, e.newBrowser(t).get(authorize(spaClientID, uri)).StatusCode)

		resp, err := e.ts.Client().Get(e.realmURL + "/.well-known/openid-configuration")
		require.NoError(t, err)
		defer resp.Body.Close()
		var disc discoveryDoc
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&disc))
		require.True(t, disc.RequirePAR, "announced by discovery")
	})
}
