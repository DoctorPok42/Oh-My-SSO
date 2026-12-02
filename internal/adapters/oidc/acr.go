package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"sso.internal/sso/internal/core/domain"
)

// Authentication Context Class References (OIDC Core, section 2, "acr"):
// the REFEDS profiles, the same vocabulary the SAML adapter uses for
// AuthnContextClassRef.
const (
	// acrSFA: one factor (a password, a passkey used as a password...).
	acrSFA = "https://refeds.org/profile/sfa"
	// acrMFA: a verified second factor.
	acrMFA = "https://refeds.org/profile/mfa"
)

// acrValuesSupported, weakest first, as announced by discovery.
var acrValuesSupported = []string{acrSFA, acrMFA}

// acrFor is the "acr" of a login, from its RFC 8176 "amr" values.
func acrFor(amr []string) string {
	if slices.Contains(amr, domain.AuthMethodMFA) {
		return acrMFA
	}
	return acrSFA
}

// claimsRequest is the "claims" parameter (OIDC Core, section 5.5). Its
// "userinfo" member is not read: /userinfo already answers with every claim
// the granted scopes disclose.
type claimsRequest struct {
	IDToken map[string]*claimRequest `json:"id_token"`
}

// claimRequest is one requested claim. JSON null (nil here) asks for the
// claim in the default manner. "value" and "values" may hold any JSON type
// (section 5.5.1).
type claimRequest struct {
	Essential bool  `json:"essential"`
	Value     any   `json:"value"`
	Values    []any `json:"values"`
}

// wanted: the string values asked for, "value" first.
func (c *claimRequest) wanted() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, v := range append([]any{c.Value}, c.Values...) {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

type claimsParamKey struct{}

// readClaimsParam keeps the raw "claims" parameter of /authorize: the
// library does not read it. CreateAuthRequest parses it, so that a malformed
// one is answered with an error sent back to the application.
func readClaimsParam(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() == nil && r.Form.Has("claims") {
			r = r.WithContext(context.WithValue(r.Context(), claimsParamKey{}, r.Form.Get("claims")))
		}
		next.ServeHTTP(w, r)
	})
}

// parseClaimsParam: nil when the request has no "claims" parameter.
func parseClaimsParam(ctx context.Context) (*claimsRequest, error) {
	raw, ok := ctx.Value(claimsParamKey{}).(string)
	if !ok {
		return nil, nil
	}
	var cr claimsRequest
	if err := json.Unmarshal([]byte(raw), &cr); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("the claims parameter is not a valid JSON object")
	}
	return &cr, nil
}

// requiresMFA tells whether the application demands a second factor.
//
// acr_values (voluntary, section 3.1.2.1) or an "acr" claim requested in
// the id_token (section 5.5.1.1, which takes precedence) list acceptable
// values; unknown ones are ignored. A second factor is required when every
// known value is acrMFA. An essential "acr" with no known value cannot be
// satisfied: the login fails with access_denied.
func requiresMFA(acrValues []string, cr *claimsRequest) (bool, error) {
	asked, essential := acrValues, false
	if cr != nil {
		if c, ok := cr.IDToken["acr"]; ok && len(c.wanted()) > 0 {
			asked, essential = c.wanted(), c.Essential
		}
	}
	known := slices.DeleteFunc(slices.Clone(asked), func(v string) bool {
		return !slices.Contains(acrValuesSupported, v)
	})
	if len(known) == 0 {
		if essential {
			return false, oidc.ErrAccessDenied().WithDescription("none of the requested acr values is supported")
		}
		return false, nil
	}
	return !slices.Contains(known, acrSFA), nil
}

// idTokenClaimNames: the claims the application asked for in the id_token,
// "acr" aside (it is always there).
func idTokenClaimNames(cr *claimsRequest) []string {
	if cr == nil {
		return nil
	}
	names := make([]string, 0, len(cr.IDToken))
	for name := range cr.IDToken {
		if name != "acr" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// addRequestedClaims copies into the id_token claims the requested ones
// the grant already discloses at /userinfo: the claims parameter moves a
// claim into the id_token, it never discloses more than the consented
// scopes (minimal disclosure). Claims already present are left alone.
func addRequestedClaims(idToken, granted map[string]any, names []string) {
	for _, name := range names {
		if _, ok := idToken[name]; ok {
			continue
		}
		if v, ok := granted[name]; ok {
			idToken[name] = v
		}
	}
}
