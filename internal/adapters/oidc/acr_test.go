package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestAcrFor(t *testing.T) {
	require.Equal(t, acrSFA, acrFor([]string{"pwd"}))
	require.Equal(t, acrSFA, acrFor(nil))
	require.Equal(t, acrMFA, acrFor([]string{"pwd", "otp", "mfa"}))
	require.Equal(t, acrMFA, acrFor([]string{"hwk", "mfa"}), "passwordless passkey")
}

func TestRequiresMFA(t *testing.T) {
	claims := func(t *testing.T, raw string) *claimsRequest {
		t.Helper()
		ctx := context.WithValue(context.Background(), claimsParamKey{}, raw)
		cr, err := parseClaimsParam(ctx)
		require.NoError(t, err)
		return cr
	}

	for _, tc := range []struct {
		name   string
		acr    []string
		claims string
		want   bool
	}{
		{name: "nothing asked", want: false},
		{name: "mfa only", acr: []string{acrMFA}, want: true},
		{name: "sfa accepted", acr: []string{acrMFA, acrSFA}, want: false},
		{name: "unknown values ignored", acr: []string{"urn:example:gold"}, want: false},
		{name: "mfa among unknown values", acr: []string{"urn:example:gold", acrMFA}, want: true},
		{name: "claims acr wins over acr_values", acr: []string{acrMFA},
			claims: `{"id_token":{"acr":{"values":["` + acrSFA + `"]}}}`, want: false},
		{name: "claims acr value", claims: `{"id_token":{"acr":{"essential":true,"value":"` + acrMFA + `"}}}`, want: true},
		{name: "claims acr without values falls back", acr: []string{acrMFA},
			claims: `{"id_token":{"acr":null}}`, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cr *claimsRequest
			if tc.claims != "" {
				cr = claims(t, tc.claims)
			}
			got, err := requiresMFA(tc.acr, cr)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	t.Run("essential acr nobody supports", func(t *testing.T) {
		_, err := requiresMFA(nil, claims(t, `{"id_token":{"acr":{"essential":true,"values":["urn:example:gold"]}}}`))
		var oerr *oidc.Error
		require.True(t, errors.As(err, &oerr))
		require.Equal(t, oidc.AccessDenied, oerr.ErrorType)
	})
	t.Run("voluntary acr nobody supports", func(t *testing.T) {
		got, err := requiresMFA(nil, claims(t, `{"id_token":{"acr":{"values":["urn:example:gold"]}}}`))
		require.NoError(t, err)
		require.False(t, got)
	})
}

func TestParseClaimsParam(t *testing.T) {
	cr, err := parseClaimsParam(context.Background())
	require.NoError(t, err)
	require.Nil(t, cr, "no parameter")

	_, err = parseClaimsParam(context.WithValue(context.Background(), claimsParamKey{}, "{not json"))
	var oerr *oidc.Error
	require.True(t, errors.As(err, &oerr))
	require.Equal(t, oidc.InvalidRequest, oerr.ErrorType)

	cr, err = parseClaimsParam(context.WithValue(context.Background(), claimsParamKey{},
		`{"id_token":{"email":{"essential":true},"acr":null,"groups":null},"userinfo":{"name":null}}`))
	require.NoError(t, err)
	require.Equal(t, []string{"email", "groups"}, idTokenClaimNames(cr), "acr aside, sorted")
	require.Nil(t, idTokenClaimNames(nil))

	// "value" and "values" may be any JSON type (OIDC Core, section 5.5.1).
	cr, err = parseClaimsParam(context.WithValue(context.Background(), claimsParamKey{},
		`{"id_token":{"email_verified":{"value":true},"age":{"values":[18,21]},
		  "acr":{"values":[3,"`+acrMFA+`"]}},"userinfo":{"email_verified":{"value":true}}}`))
	require.NoError(t, err)
	require.Equal(t, []string{acrMFA}, cr.IDToken["acr"].wanted(), "only the strings")
	require.Equal(t, []string{"age", "email_verified"}, idTokenClaimNames(cr))
}

func TestReadClaimsParam(t *testing.T) {
	var got any
	h := readClaimsParam(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Context().Value(claimsParamKey{})
	}))

	raw := `{"id_token":{"email":null}}`
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/oidc/authorize?claims="+url.QueryEscape(raw), nil))
	require.Equal(t, raw, got, "query string")

	req := httptest.NewRequest(http.MethodPost, "/oidc/authorize", strings.NewReader("claims="+url.QueryEscape(raw)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(httptest.NewRecorder(), req)
	require.Equal(t, raw, got, "form post")

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil))
	require.Nil(t, got, "absent")
}

func TestAddRequestedClaims(t *testing.T) {
	idToken := map[string]any{"email": "a@example.org"}
	granted := map[string]any{"email": "other", "groups": []string{"staff"}, "name": "Alice"}

	addRequestedClaims(idToken, granted, []string{"email", "groups", "phone_number"})

	require.Equal(t, map[string]any{
		"email":  "a@example.org",   // already there: left alone
		"groups": []string{"staff"}, // granted at /userinfo: moved into the id_token
	}, idToken, "phone_number is not granted, name was not asked for")
}

func TestAuthRequestACRAndOptions(t *testing.T) {
	ar := &authRequest{AMR: []string{"pwd"}}
	require.Equal(t, acrSFA, ar.GetACR())
	require.Nil(t, ar.assertionOptions())

	ar = &authRequest{AMR: []string{"pwd", "otp", "mfa"}, RequireMFA: true}
	require.Equal(t, acrMFA, ar.GetACR())
	require.Len(t, ar.assertionOptions(), 1)
}
