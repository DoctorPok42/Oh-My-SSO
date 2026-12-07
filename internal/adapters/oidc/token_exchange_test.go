package oidc

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// The requests refused before the subject token reaches the core; the
// exchange itself needs the real core: oidc_token_exchange_integration_test.go.
func TestTokenExchange_Refusals(t *testing.T) {
	h := newDeviceHarness(t)
	exchange := func(mod func(url.Values)) (int, string) {
		form := url.Values{
			"grant_type": {string(oidc.GrantTypeTokenExchange)}, "client_id": {"webapp"}, "client_secret": {"s3cret"},
			"subject_token": {"not-a-jwt"}, "subject_token_type": {string(oidc.AccessTokenType)},
		}
		if mod != nil {
			mod(form)
		}
		w := h.do(http.MethodPost, "/oidc/token", form)
		return w.Code, oauthError(t, w)
	}

	code, e := exchange(nil)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "unauthorized_client", e, "a client without the grant")

	h.fc.clients["webapp"].App.AllowedGrantTypes = []string{string(oidc.GrantTypeTokenExchange)}
	code, e = exchange(func(f url.Values) { f.Set("client_secret", "wrong") })
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_client", e)

	for name, mod := range map[string]func(url.Values){
		"no subject_token":         func(f url.Values) { f.Del("subject_token") },
		"an ID token as subject":   func(f url.Values) { f.Set("subject_token_type", string(oidc.IDTokenType)) },
		"a refresh token asked":    func(f url.Values) { f.Set("requested_token_type", string(oidc.RefreshTokenType)) },
		"an actor token":           func(f url.Values) { f.Set("actor_token", "x"); f.Set("actor_token_type", string(oidc.AccessTokenType)) },
		"a subject token not ours": nil,
	} {
		code, e = exchange(mod)
		require.Equal(t, http.StatusBadRequest, code, name)
		require.Equal(t, "invalid_request", e, name)
	}
}
