package oidc

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"sso.internal/sso/internal/core"
)

// Token exchange (RFC 8693). A service that received a user's access token
// (an API called by an application) trades it at /oidc/token for an access
// token of its own, to call another API on behalf of that user. The client
// authenticates as for any grant and must be a confidential client allowed
// this one: the administrator trusts it to act for the users of the realm
// who may use it (RBAC, MFA policy and consent are those of the client
// asking). The new token:
//   - is the client's (client_id, its "sub" for the user, its claims), for
//     the subject token's session: it ends with it, and with its grant;
//   - keeps the subject token's scopes the client may ask for (or some of
//     them, "scope"), for the API resources asked ("resource", "audience");
//   - never outlives the subject token. No refresh token, no ID token.
//
// The library has its own token exchange, but it only authenticates clients
// by secret: like the device grant, this one is served before it.
//
// shortcut: any live user token of the realm may be exchanged, not only one
// whose audience is the client asking (Keycloak's rule): an API resource
// would need to name its client. Add it when an exchanger is not fully
// trusted.
// shortcut: no actor_token and no "act" claim (delegation chains): add them
// when an API needs to know every service on the way.

// tokenExchangeGrant serves the token exchange grant of /oidc/token; every
// other grant goes on to the library.
func (a *Adapter) tokenExchangeGrant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() == nil && r.PostForm.Get("grant_type") == string(oidc.GrantTypeTokenExchange) {
			a.handleTokenExchange(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Adapter) handleTokenExchange(w http.ResponseWriter, r *http.Request) {
	realm, _ := realmFrom(r.Context())
	// The new token's "iss", and the one the subject token must have.
	r = r.WithContext(op.ContextWithIssuer(r.Context(), a.issuer(realm.Name)))
	resp, err := a.exchangeToken(r)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (a *Adapter) exchangeToken(r *http.Request) (*oidc.TokenExchangeResponse, error) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	pc, err := a.parClient(r)
	if err != nil {
		return nil, err
	}
	if !hasGrant(pc, oidc.GrantTypeTokenExchange) {
		return nil, oidc.ErrUnauthorizedClient().WithDescription("the client may not use the token exchange grant")
	}
	form := r.PostForm
	switch {
	case form.Get("subject_token") == "":
		return nil, oidc.ErrInvalidRequest().WithDescription("subject_token is required")
	case form.Get("subject_token_type") != string(oidc.AccessTokenType):
		return nil, oidc.ErrInvalidRequest().WithDescription("subject_token_type must be " + string(oidc.AccessTokenType))
	case form.Get("requested_token_type") != "" && form.Get("requested_token_type") != string(oidc.AccessTokenType):
		return nil, oidc.ErrInvalidRequest().WithDescription("only an access token can be requested")
	case form.Has("actor_token") || form.Has("actor_token_type"):
		return nil, oidc.ErrInvalidRequest().WithDescription("actor_token is not supported")
	}

	// A token this realm signed, still live: not revoked, its session and
	// the user's rights to its client still hold. A DPoP-bound one too: the
	// API it was sent to checked the proof, and the client proves itself.
	claims, err := op.VerifyAccessToken[*oidc.AccessTokenClaims](ctx, form.Get("subject_token"), a.provider.AccessTokenVerifier(ctx))
	if err != nil {
		return nil, errSubjectToken()
	}
	subject, _, _, err := a.storage.activeAccessToken(ctx, claims.JWTID, claims.Subject)
	if err != nil {
		return nil, errSubjectToken()
	}
	asked := strings.Fields(form.Get("scope"))
	if len(asked) == 0 {
		asked = subject.Scopes
	}
	scopes := grantedScopes(pc, asked)
	// "audience" is the logical name of the target service (RFC 8693,
	// section 2.1): here too, an API resource of the realm.
	resources, err := a.core.CheckResources(ctx, realm.ID, pc.Scopes, slices.Concat(resourcesFrom(ctx), form["audience"]))
	if err != nil {
		return nil, toTokenError(err)
	}
	// Before anything is recorded: the client's rules for this user, then
	// the user's consent to it (a client that asks for one).
	as, err := a.core.IssueIdentityAssertion(ctx, subject.SessionID, pc.App.ID, scopes)
	if err != nil {
		return nil, toTokenError(err)
	}
	consent, err := a.core.CheckConsent(ctx, core.ConsentCheck{
		SessionID: subject.SessionID, ClientRef: pc.App.ID, Scopes: itemScopes(consentItems(&authRequest{Scopes: scopes}, as)),
	})
	if err != nil {
		return nil, toTokenError(err)
	}
	if consent.Required {
		return nil, oidc.ErrInvalidGrant().WithDescription("the user has not consented to this client")
	}
	tok, err := a.core.ExchangeToken(ctx, core.TokenExchange{
		SubjectJTI: subject.JTI, ClientRef: pc.App.ID, Scopes: scopes, Resources: resources, DPoPJKT: dpopKeyFrom(ctx),
	})
	if err != nil {
		return nil, toTokenError(err)
	}

	client, err := a.storage.GetClientByClientID(ctx, pc.App.ClientID)
	if err != nil {
		return nil, err
	}
	req := &exchangeRequest{assertion: as, client: pc, issued: issuedAccess{token: tok}}
	accessToken, _, validity, err := op.CreateAccessToken(ctx, req, client.AccessTokenType(), a.provider, client, "")
	if err != nil {
		return nil, err
	}
	return &oidc.TokenExchangeResponse{
		AccessToken:     accessToken,
		IssuedTokenType: oidc.AccessTokenType,
		TokenType:       oidc.BearerToken, // DPoP when bound: dpopTokenType
		ExpiresIn:       uint64(validity.Seconds()),
		Scopes:          tok.Scopes,
	}, nil
}

// errSubjectToken: RFC 8693, section 2.2.2 asks for invalid_request.
func errSubjectToken() *oidc.Error {
	return oidc.ErrInvalidRequest().WithDescription("subject_token is invalid, expired or revoked")
}
