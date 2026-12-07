package httpserver_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"sso.internal/sso/ent/auditlog"
	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/ent/schema"
	"sso.internal/sso/internal/core/audit"
)

const (
	tokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType    = "urn:ietf:params:oauth:token-type:access_token"
)

// Token exchange (RFC 8693): payroll, a service called with alice's webapp
// token, trades it for a token of its own to act on her behalf.
func TestOIDC_Integration_TokenExchange(t *testing.T) {
	e := setupOIDCTestEnv(t)
	ctx := e.ctx()
	allow := func(t *testing.T, clientID string) {
		t.Helper()
		require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(clientID)).
			SetAllowedGrantTypes([]string{"authorization_code", tokenExchangeGrant}).Exec(ctx))
	}
	cfg := e.oauth(webClientID, e.webSecret, webRedirectURI, "profile", "email", "offline_access")
	login := func(t *testing.T, cfg *oauth2.Config) *oauth2.Token {
		t.Helper()
		verifier := oauth2.GenerateVerifier()
		code := e.loginAndGetCode(t, e.newBrowser(t), cfg, "alice", oauth2.S256ChallengeOption(verifier))
		tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		return tok
	}
	post := func(t *testing.T, endpoint, clientID, secret string, form url.Values) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, secret)
		resp, err := e.ts.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out) // /revoke answers an empty 200
		return resp.StatusCode, out
	}
	exchange := func(t *testing.T, clientID, secret, subjectToken string, extra url.Values) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {tokenExchangeGrant}, "subject_token": {subjectToken}, "subject_token_type": {accessTokenType}}
		for k, v := range extra {
			form[k] = v
		}
		return post(t, e.disc.TokenEndpoint, clientID, secret, form)
	}
	introspect := func(t *testing.T, token string) map[string]any {
		t.Helper()
		_, out := post(t, e.disc.IntrospectionEndpoint, payrollClientID, e.payrollSecret, url.Values{"token": {token}})
		return out
	}

	t.Run("discovery announces the grant", func(t *testing.T) {
		require.Contains(t, e.disc.GrantTypes, tokenExchangeGrant)
	})

	t.Run("a client without the grant", func(t *testing.T) {
		status, body := exchange(t, payrollClientID, e.payrollSecret, login(t, cfg).AccessToken, nil)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "unauthorized_client", body["error"])
	})

	allow(t, payrollClientID)

	t.Run("the MFA policy of the client asking applies", func(t *testing.T) {
		status, body := exchange(t, payrollClientID, e.payrollSecret, login(t, cfg).AccessToken, nil)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"], "payroll requires a second factor alice did not give")
	})

	require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(payrollClientID)).
		SetMfaPolicy(schema.ClientAppMFAInherit).SetAllowedScopes([]string{"openid", "profile", "email"}).Exec(ctx))

	t.Run("a token of payroll for alice, revoked with the subject token's grant", func(t *testing.T) {
		subject := login(t, cfg)
		status, body := exchange(t, payrollClientID, e.payrollSecret, subject.AccessToken, url.Values{"scope": {"openid email"}})
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, accessTokenType, body["issued_token_type"])
		require.Equal(t, "Bearer", body["token_type"])
		require.Equal(t, "openid email", body["scope"])
		require.Nil(t, body["refresh_token"])

		access := body["access_token"].(string)
		got, src := e.verifyJWT(t, access), e.verifyJWT(t, subject.AccessToken)
		require.Equal(t, e.realmURL, got["iss"])
		require.Equal(t, src["sub"], got["sub"])
		require.Equal(t, payrollClientID, got["client_id"])
		require.Equal(t, []any{payrollClientID}, got["aud"])
		require.Equal(t, src["sid"], got["sid"], "the same session")
		require.LessOrEqual(t, got["exp"].(float64), src["exp"].(float64), "never outlives the subject token")

		res := introspect(t, access)
		require.Equal(t, true, res["active"])
		require.Equal(t, payrollClientID, res["client_id"])
		n, err := e.ent.AuditLog.Query().Where(auditlog.Action(audit.TokenExchanged), auditlog.TargetUserID(e.alice.ID)).Count(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)

		// webapp revokes its grant: the exchanged token goes with it.
		status, _ = post(t, e.disc.RevocationEndpoint, webClientID, e.webSecret,
			url.Values{"token": {subject.RefreshToken}, "token_type_hint": {"refresh_token"}})
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, false, introspect(t, access)["active"])
		status, body = exchange(t, payrollClientID, e.payrollSecret, subject.AccessToken, nil)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_request", body["error"], "a revoked subject token")
	})

	t.Run("no scope beyond the subject token's", func(t *testing.T) {
		profileOnly := e.oauth(webClientID, e.webSecret, webRedirectURI, "profile")
		status, body := exchange(t, payrollClientID, e.payrollSecret, login(t, profileOnly).AccessToken, url.Values{"scope": {"openid email"}})
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_scope", body["error"])
	})

	t.Run("a client that asks for consent needs the user's", func(t *testing.T) {
		allow(t, partnerClientID)
		status, body := exchange(t, partnerClientID, e.partnerSecret, login(t, cfg).AccessToken, nil)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"], "%v", body)
	})
}
