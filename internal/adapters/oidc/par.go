package oidc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"sso.internal/sso/internal/core"
)

// Pushed authorization requests (RFC 9126). The client posts the parameters
// of an authorization request to /oidc/par, authenticated as at /token, and
// gets a request_uri. The browser then comes to /authorize with client_id and
// request_uri only: pushedRequest puts the pushed parameters back, and the
// library handles the request like any other, every check included. The
// pushed request is checked first as well, so that the client hears of an
// error before it sends the user anywhere.

const (
	// parLifetime: a request_uri must be used, once, within this time.
	parLifetime  = 60 * time.Second
	parURIPrefix = "urn:ietf:params:oauth:request_uri:"
)

type pushedKey struct{}

// pushedFrom: the authorization request came through a request_uri.
func pushedFrom(ctx context.Context) bool {
	v, _ := ctx.Value(pushedKey{}).(bool)
	return v
}

// pushedRequestKey: a pushed request in the store, under its realm: a
// request_uri does not work in another realm.
func pushedRequestKey(realmID, id string) string { return "par:" + realmID + ":" + id }

// handlePAR is the pushed authorization request endpoint (RFC 9126, section 2).
func (a *Adapter) handlePAR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	realm, _ := realmFrom(r.Context())
	// The issuer: the id_token_hint check needs it.
	r = r.WithContext(op.ContextWithIssuer(r.Context(), a.issuer(realm.Name)))
	params, err := a.pushedParams(r)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	id := rand.Text()
	if err := a.store.Put(r.Context(), pushedRequestKey(realm.ID, id), []byte(params.Encode()), parLifetime); err != nil {
		op.RequestError(w, r, oidc.ErrServerError().WithParent(err), a.logger)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int    `json:"expires_in"`
	}{parURIPrefix + id, int(parLifetime / time.Second)})
}

// pushedParams authenticates the client and checks its request as /authorize
// would. It returns the parameters to keep: the request's, with the client's
// client_id and without its credentials. The claims and resource parameters
// are only checked at /authorize (RFC 9126, section 2.1, allows it).
func (a *Adapter) pushedParams(r *http.Request) (url.Values, error) {
	ctx := r.Context()
	pc, err := a.parClient(r)
	if err != nil {
		return nil, err
	}
	switch {
	case r.Form.Has("request_uri"):
		return nil, oidc.ErrInvalidRequest().WithDescription("request_uri is not allowed in a pushed authorization request")
	case r.Form.Has("request"):
		return nil, oidc.ErrRequestNotSupported()
	case r.Form.Has("client_id") && r.Form.Get("client_id") != pc.App.ClientID:
		return nil, oidc.ErrInvalidRequest().WithDescription("client_id is not the authenticated client")
	}
	params := url.Values{}
	for k, v := range r.Form {
		if k != "client_secret" && k != "client_assertion" && k != "client_assertion_type" {
			params[k] = v
		}
	}
	params.Set("client_id", pc.App.ClientID)
	// RFC 9449, section 10.1: a DPoP proof at /par binds the code to its key.
	if jkt := dpopKeyFrom(ctx); jkt != "" {
		if params.Has("dpop_jkt") && params.Get("dpop_jkt") != jkt {
			return nil, errDPoPProof("dpop_jkt is not the key of the DPoP proof")
		}
		params.Set("dpop_jkt", jkt)
	}

	req := new(oidc.AuthRequest)
	if err := a.provider.Decoder().Decode(req, params); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("cannot parse the request").WithParent(err)
	}
	cl, err := a.storage.GetClientByClientID(ctx, pc.App.ClientID)
	if err != nil {
		return nil, err
	}
	if _, err := op.ValidateAuthRequestClient(ctx, req, cl, a.provider.IDTokenHintVerifier(ctx)); err != nil {
		return nil, err
	}
	if err := checkAuthorizePolicy(pc, req); err != nil {
		return nil, err
	}
	return params, nil
}

// parClient authenticates the client like /token: a client_assertion
// (private_key_jwt, verified before by clientAssertion), a secret (HTTP Basic
// or client_secret_post), or nothing for a public client.
func (a *Adapter) parClient(r *http.Request) (*core.ProtocolClient, error) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("cannot parse form").WithParent(err)
	}
	clientID, asserted := assertedClientFrom(ctx)
	secret := ""
	if !asserted {
		var err error
		if clientID, secret, err = clientSecretOf(r); err != nil {
			return nil, err
		}
	}
	if clientID == "" {
		return nil, oidc.ErrInvalidClient().WithDescription("client_id is required")
	}
	pc, err := a.storage.lookupClient(ctx, clientID)
	if err != nil {
		return nil, oidc.ErrInvalidClient().WithParent(err)
	}
	switch {
	case secret != "":
		if err := op.AuthorizeClientIDSecret(ctx, clientID, secret, a.storage); err != nil {
			return nil, err
		}
	case !asserted && !isPublic(pc.App):
		return nil, oidc.ErrInvalidClient().WithDescription("client authentication is required")
	}
	return pc, nil
}

// clientSecretOf: the client_id and secret of HTTP Basic (both form-encoded,
// RFC 6749, section 2.3.1), else of the form.
func clientSecretOf(r *http.Request) (id, secret string, err error) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return r.Form.Get("client_id"), r.Form.Get("client_secret"), nil
	}
	if id, err = url.QueryUnescape(user); err == nil {
		secret, err = url.QueryUnescape(pass)
	}
	if err != nil {
		return "", "", oidc.ErrInvalidClient().WithDescription("invalid basic auth header")
	}
	return id, secret, nil
}

// pushedRequest: an authorization request with a request_uri (RFC 9126,
// section 4) becomes the request pushed under it, used once. The other
// parameters sent with it are ignored; its client_id must match. The URL
// is left as it came: the pushed parameters stay out of the access logs.
func (a *Adapter) pushedRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || !r.Form.Has("request_uri") {
			next.ServeHTTP(w, r)
			return
		}
		params, err := a.takePushed(r)
		if err != nil {
			// Not sent back to the application: its redirect_uri is in the
			// pushed request.
			op.AuthRequestError(w, r, nil, err, a.provider)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), pushedKey{}, true)) // a copy: the caller's request keeps its form
		r.Form, r.PostForm = params, url.Values{}
		next.ServeHTTP(w, r)
	})
}

// takePushed returns the parameters pushed under the request's request_uri,
// and forgets them.
func (a *Adapter) takePushed(r *http.Request) (url.Values, error) {
	unknown := &oidc.Error{ErrorType: "invalid_request_uri", Description: "the request_uri is unknown, expired or already used"}
	id, ok := strings.CutPrefix(r.Form.Get("request_uri"), parURIPrefix)
	if !ok || id == "" {
		return nil, unknown
	}
	realm, _ := realmFrom(r.Context())
	raw, err := a.store.Take(r.Context(), pushedRequestKey(realm.ID, id))
	if err != nil {
		// Logged here, not attached: the error page shows it as plain text.
		a.logger.ErrorContext(r.Context(), "oidc: read a pushed request", "error", err)
		return nil, oidc.ErrServerError()
	}
	if raw == nil {
		return nil, unknown
	}
	params, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, unknown
	}
	if params.Get("client_id") != r.Form.Get("client_id") {
		return nil, oidc.ErrInvalidRequest().WithDescription("client_id is not the one of the request_uri")
	}
	return params, nil
}
