package oidc

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// CORS of the OIDC endpoints: a page may read a response only from an
// origin of the client the request names (ClientApp.AllowedWebOrigins, the
// "web origins" of Keycloak), never with cookies.
//
// The headers only decide whether the page may READ the response: the
// library still authenticates the client. So the decision trusts the client
// the request CLAIMS, unverified: a false claim fails there, and the page
// reads an error, never a token. Nothing is checked twice, and the client
// lookup is the one the library makes next (memoized per request, storage.go).

// webOriginsTTL: how long a realm's origins stay cached for preflights. A
// new origin works at once on actual requests, after at most this on
// preflights.
const webOriginsTTL = 30 * time.Second

// corsClient: per endpoint, the client a request names. An endpoint left
// out never answers cross-origin.
var corsClient = map[string]func(a *Adapter, r *http.Request) string{
	"/oidc/token":      formClient,
	"/oidc/par":        formClient,
	"/oidc/introspect": formClient,
	"/oidc/revoke":     formClient,
	"/oidc/userinfo":   tokenClient,
}

// allowOrigin is the rs/cors decision (AllowOriginVaryRequestFunc). It is
// called for every request: without Origin, nothing is looked up.
func (a *Adapter) allowOrigin(r *http.Request, origin string) (bool, []string) {
	i := strings.LastIndex(r.URL.Path, "/oidc/")
	if origin == "" || i < 0 {
		return false, nil
	}
	claimed, ok := corsClient[r.URL.Path[i:]]
	realm, inRealm := realmFrom(r.Context())
	if !ok || !inRealm {
		return false, nil
	}
	if r.Method == http.MethodOptions { // preflight: no client yet
		return a.origins.allows(r.Context(), a, realm.ID, origin), nil
	}
	clientID := claimed(a, r)
	if clientID == "" {
		return false, nil
	}
	pc, err := a.storage.lookupClient(r.Context(), clientID)
	return err == nil && slices.Contains(pc.App.AllowedWebOrigins(), origin), nil
}

// formClient: the client of /token, /introspect and /revoke. A
// client_assertion proved before (clientAssertion) wins.
func formClient(_ *Adapter, r *http.Request) string {
	if id, ok := assertedClientFrom(r.Context()); ok {
		return id
	}
	id, _, _ := RequestClient(r)
	return id
}

// tokenClient: the client of /userinfo, the "client_id" of its access
// token (a JWT), read as the library reads the token.
func tokenClient(a *Adapter, r *http.Request) string {
	tok, err := op.ParseUserinfoRequest(r, a.provider.Decoder())
	if scheme, dpopToken, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, dpopScheme) {
		tok, err = dpopToken, nil // before dpopUserinfo makes it a bearer one
	}
	if err != nil {
		return ""
	}
	var claims struct {
		ClientID string `json:"client_id"`
	}
	if _, err := oidc.ParseToken(tok, &claims); err != nil {
		return ""
	}
	return claims.ClientID
}

// RequestClient: the client_id the request claims and whether it sends a
// secret, as the OIDC library reads them (HTTP Basic, form-encoded per RFC
// 6749 2.3.1, else client_id and client_secret in the form). A
// client_assertion (private_key_jwt) counts as a secret, under its client_id
// or else its unverified "iss": only to count, the adapter verifies it. It
// parses the form: the library reuses it.
func RequestClient(r *http.Request) (clientID string, withSecret bool, err error) {
	if err := r.ParseForm(); err != nil { // grant_type is read from it too
		return "", false, err
	}
	if user, _, ok := r.BasicAuth(); ok {
		if id, err := url.QueryUnescape(user); err == nil {
			return id, true, nil
		}
		return user, true, nil
	}
	if assertion := r.Form.Get("client_assertion"); assertion != "" {
		if id := r.Form.Get("client_id"); id != "" {
			return id, true, nil
		}
		return assertionIssuer(assertion), true, nil
	}
	return r.Form.Get("client_id"), r.Form.Get("client_secret") != "", nil
}

// assertionIssuer: the "iss" of a JWT, NOT verified. "" when unreadable.
func assertionIssuer(jwt string) string {
	var claims struct {
		Issuer string `json:"iss"`
	}
	if _, err := oidc.ParseToken(jwt, &claims); err != nil {
		return ""
	}
	return claims.Issuer
}

// realmOrigins caches RealmWebOrigins per realm (preflights). One entry per
// realm: requireRealm only lets existing realms in.
type realmOrigins struct {
	mu     sync.Mutex
	realms map[string]originSet
}

type originSet struct {
	set   map[string]bool
	until time.Time
}

func (c *realmOrigins) allows(ctx context.Context, a *Adapter, realmID, origin string) bool {
	now := a.now()
	c.mu.Lock()
	s, ok := c.realms[realmID]
	c.mu.Unlock()
	if !ok || !now.Before(s.until) {
		list, err := a.core.RealmWebOrigins(ctx, realmID)
		if err != nil {
			a.logger.ErrorContext(ctx, "oidc: cors: realm web origins", "error", err)
			return false
		}
		s = originSet{set: make(map[string]bool, len(list)), until: now.Add(webOriginsTTL)}
		for _, o := range list {
			s.set[o] = true
		}
		c.mu.Lock()
		if c.realms == nil {
			c.realms = map[string]originSet{}
		}
		c.realms[realmID] = s
		c.mu.Unlock()
	}
	return s.set[origin]
}
