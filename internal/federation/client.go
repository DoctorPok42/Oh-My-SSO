// Package federation is the OIDC relying party that signs users in at
// external identity providers (core.FederationClient);
// service.FederationService decides what the answer means.
package federation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	oidcadapter "sso.internal/sso/internal/adapters/oidc"
	"sso.internal/sso/internal/core"
)

// timeout of one call to a provider (discovery, token endpoint, keys).
const timeout = 10 * time.Second

type nonceKey struct{}

type cached struct {
	rp rp.RelyingParty
	// exchange is the OAuth configuration with the client secret, made at the
	// first code exchange: AuthURL is called without the secret.
	exchange *oauth2.Config
	// key: what the relying party was made from; a different one (the
	// provider was edited, the redirect URI moved) makes a new one.
	key string
}

// Client talks to the providers. A relying party is kept per provider: its
// discovery and keys are fetched once, not at every sign-in.
type Client struct {
	http *http.Client

	mu  sync.Mutex
	rps map[string]*cached
}

// New: allowPrivate lets a provider be on a private address
// (FEDERATION_PRIVATE_NETWORKS). Never a proxy, never a redirect.
func New(allowPrivate bool) *Client {
	return &Client{http: oidcadapter.NewOutboundHTTPClient(timeout, allowPrivate), rps: map[string]*cached{}}
}

func (c *Client) relyingParty(ctx context.Context, p core.FederationProvider, redirectURI string) (*cached, error) {
	key := fmt.Sprint(p.UpdatedAt.UnixNano(), "|", redirectURI)
	c.mu.Lock()
	hit, ok := c.rps[p.ID]
	c.mu.Unlock()
	if ok && hit.key == key {
		return hit, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	scopes := append([]string{oidc.ScopeOpenID}, p.Scopes...)
	r, err := rp.NewRelyingPartyOIDC(ctx, p.IssuerURL, p.ClientID, "", redirectURI, scopes,
		rp.WithHTTPClient(c.http),
		rp.WithVerifierOpts(rp.WithNonce(func(ctx context.Context) string {
			n, _ := ctx.Value(nonceKey{}).(string)
			return n
		})))
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p.IssuerURL, err)
	}
	made := &cached{rp: r, key: key}
	c.mu.Lock()
	c.rps[p.ID] = made
	c.mu.Unlock()
	return made, nil
}

// withConfig is a relying party that exchanges codes with another OAuth
// configuration: the one that has the client secret.
type withConfig struct {
	rp.RelyingParty
	config *oauth2.Config
}

func (w withConfig) OAuthConfig() *oauth2.Config { return w.config }

func (c *Client) withSecret(m *cached, secret string) rp.RelyingParty {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m.exchange == nil {
		base := m.rp.OAuthConfig()
		m.exchange = &oauth2.Config{ClientID: base.ClientID, ClientSecret: secret, Endpoint: base.Endpoint,
			RedirectURL: base.RedirectURL, Scopes: base.Scopes}
	}
	return withConfig{RelyingParty: m.rp, config: m.exchange}
}

func (c *Client) AuthURL(ctx context.Context, p core.FederationProvider, redirectURI string, f core.FederationFlow) (string, error) {
	r, err := c.relyingParty(ctx, p, redirectURI)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(f.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	params := []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", f.Nonce)}
	if f.Reauth {
		// prompt=login asks for it; max_age and claims (OIDC Core 3.1.2.1, 5.5)
		// for auth_time, without which nothing proves it was done.
		params = append(params, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"),
			oauth2.SetAuthURLParam("claims", `{"id_token":{"auth_time":{"essential":true}}}`))
	} else if f.SelectAccount {
		params = append(params, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return rp.AuthURL(f.State, r.rp, rp.WithCodeChallenge(challenge), func() []oauth2.AuthCodeOption { return params }), nil
}

func (c *Client) Exchange(ctx context.Context, p core.FederationProvider, redirectURI, code string, f core.FederationFlow) (core.FederationClaims, error) {
	r, err := c.relyingParty(ctx, p, redirectURI)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, nonceKey{}, f.Nonce), timeout)
	defer cancel()
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, code, c.withSecret(r, p.ClientSecret), rp.WithCodeVerifier(f.Verifier))
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	claims := core.FederationClaims{}
	for k, v := range tokens.IDTokenClaims.Claims { // the claims that are not standard
		claims[k] = v
	}
	u := tokens.IDTokenClaims
	claims["sub"], claims["email"], claims["email_verified"] = u.Subject, u.Email, bool(u.EmailVerified)
	claims["preferred_username"], claims["given_name"], claims["family_name"], claims["name"] =
		u.PreferredUsername, u.GivenName, u.FamilyName, u.Name
	if u.AuthTime > 0 {
		claims["auth_time"] = int64(u.AuthTime)
	}
	if v, _ := claims[p.EmailClaim].(string); v == "" && r.rp.UserinfoEndpoint() != "" {
		// Not fatal: a linked account does not need its address.
		if err := addUserinfo(ctx, claims, tokens, r.rp); err != nil {
			slog.WarnContext(ctx, "federation: userinfo", "issuer", p.IssuerURL, "error", err)
		}
	}
	return claims, nil
}

// addUserinfo completes the claims of the ID token with those of the userinfo
// endpoint, where a provider may put the profile and the address (OIDC Core
// 5.4). What the ID token says is kept.
func addUserinfo(ctx context.Context, claims core.FederationClaims, tokens *oidc.Tokens[*oidc.IDTokenClaims], r rp.RelyingParty) error {
	info, err := rp.Userinfo[*oidc.UserInfo](ctx, tokens.AccessToken, tokens.Type(), tokens.IDTokenClaims.Subject, r)
	if err != nil {
		return err
	}
	if claims["email"] == "" { // email_verified goes with its address
		claims["email_verified"] = bool(info.EmailVerified)
	}
	for k, v := range info.Claims {
		// auth_time proves a new sign-in: only the signed token can say it.
		if cur, ok := claims[k]; k != "auth_time" && (!ok || cur == "") {
			claims[k] = v
		}
	}
	return nil
}
