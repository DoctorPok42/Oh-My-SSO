package federation_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/federation"
)

// fakeOP is an OpenID provider that answers one authorization code: it
// checks the PKCE verifier and signs an ID token with the nonce it was given.
type fakeOP struct {
	*httptest.Server
	key       *rsa.PrivateKey
	challenge string
	nonce     string
	audience  string // the ID token's audience; "" = the client id
	signedBy  *rsa.PrivateKey
	authTime  int64 // the auth_time claim; 0: none
	// thin: the ID token has no profile nor address; userinfo: what the
	// endpoint answers (nil: it refuses).
	userinfo map[string]any
	thin     bool
	asked    int // calls to userinfo
	// iss: the ID token's issuer ("" = the URL); extra: more claims in it.
	iss   string
	extra map[string]any
}

func newFakeOP(t *testing.T) *fakeOP {
	t.Helper()
	op := &fakeOP{}
	var err error
	op.key, err = rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mux := http.NewServeMux()
	op.Server = httptest.NewServer(mux)
	t.Cleanup(op.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": op.URL, "authorization_endpoint": op.URL + "/authorize", "token_endpoint": op.URL + "/token",
			"userinfo_endpoint": op.URL + "/userinfo", "jwks_uri": op.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	// Entra ID's "common": the issuer of every tenant, "{tenantid}" as it is.
	mux.HandleFunc("/common/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": op.URL + "/{tenantid}/v2.0", "authorization_endpoint": op.URL + "/authorize", "token_endpoint": op.URL + "/token",
			"jwks_uri": op.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"pairwise"},
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		op.asked++
		if op.userinfo == nil || r.Header.Get("Authorization") != "Bearer at" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(op.userinfo)
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &op.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) { op.token(t, w, r) })
	return op
}

func (op *fakeOP) token(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if _, secret, _ := r.BasicAuth(); secret != "s3cret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	w.Header().Set("Content-Type", "application/json")
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if r.Form.Get("code") != "code-1" || base64.RawURLEncoding.EncodeToString(sum[:]) != op.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: op.signingKey(), KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(op.idTokenClaims()).Serialize()
	require.NoError(t, err)
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": raw})
}

// idTokenClaims: the claims of the ID token, as the fields of op ask.
func (op *fakeOP) idTokenClaims() map[string]any {
	aud := op.audience
	if aud == "" {
		aud = "client-1"
	}
	now := time.Now()
	iss := op.iss
	if iss == "" {
		iss = op.URL
	}
	claims := map[string]any{
		"iss": iss, "sub": "ext-42", "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"nonce": op.nonce, "email": "alice@corp.example", "email_verified": true, "preferred_username": "alice",
		"given_name": "Alice", "tid": "tenant-9",
	}
	if op.thin {
		for _, k := range []string{"email", "email_verified", "preferred_username", "given_name"} {
			delete(claims, k)
		}
	}
	if op.authTime != 0 {
		claims["auth_time"] = op.authTime
	}
	for k, v := range op.extra {
		claims[k] = v
	}
	return claims
}

func (op *fakeOP) signingKey() *rsa.PrivateKey {
	if op.signedBy != nil {
		return op.signedBy
	}
	return op.key
}

func provider(op *fakeOP) core.FederationProvider {
	return core.FederationProvider{ID: "p1", UpdatedAt: time.Unix(1, 0), IssuerURL: op.URL, ClientID: "client-1", ClientSecret: "s3cret",
		Scopes: []string{"profile", "email"}, EmailClaim: "email"}
}

const redirectURI = "https://sso.example/r/acme/federation/x/callback"

// begin asks for the authorization URL and plays the provider's side of it.
func begin(t *testing.T, c *federation.Client, op *fakeOP, f core.FederationFlow) url.Values {
	t.Helper()
	p := provider(op)
	p.ClientSecret = "" // not needed here
	raw, err := c.AuthURL(t.Context(), p, redirectURI, f)
	require.NoError(t, err)
	u, err := url.Parse(raw)
	require.NoError(t, err)
	q := u.Query()
	require.Equal(t, "/authorize", u.Path)
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, "client-1", q.Get("client_id"))
	require.Equal(t, redirectURI, q.Get("redirect_uri"))
	require.Equal(t, f.State, q.Get("state"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.Contains(t, q.Get("scope"), "openid")
	require.Contains(t, q.Get("scope"), "email")
	op.challenge, op.nonce = q.Get("code_challenge"), q.Get("nonce")
	require.NotEmpty(t, op.challenge)
	require.Equal(t, f.Nonce, op.nonce)
	return q
}

func TestClient_SignInAndClaims(t *testing.T) {
	op := newFakeOP(t)
	c := federation.New(true) // the provider is on 127.0.0.1
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}
	begin(t, c, op, f)

	claims, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", f)
	require.NoError(t, err)
	require.Equal(t, "ext-42", claims["sub"])
	require.Equal(t, "alice@corp.example", claims["email"])
	require.Equal(t, true, claims["email_verified"])
	require.Equal(t, "alice", claims["preferred_username"])
	require.Equal(t, "Alice", claims["given_name"])
	require.NotContains(t, claims, "auth_time")
	require.Zero(t, op.asked, "the ID token says it all")
	require.Equal(t, "tenant-9", claims["tid"], "the claims that are not standard are kept")
}

// Signing in again: the provider is asked, and its auth_time is read.
func TestClient_Reauth(t *testing.T) {
	op := newFakeOP(t)
	c := federation.New(true)
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}
	q := begin(t, c, op, f)
	require.False(t, q.Has("prompt"), "no need: the provider's own session is fine")
	f.Reauth = true
	q = begin(t, c, op, f)
	require.Equal(t, "login", q.Get("prompt"))
	require.Equal(t, "0", q.Get("max_age"))
	require.JSONEq(t, `{"id_token":{"auth_time":{"essential":true}}}`, q.Get("claims"))
	op.authTime = 1_700_000_000
	claims, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", f)
	require.NoError(t, err)
	require.Equal(t, int64(1_700_000_000), claims["auth_time"])
}

func TestClient_SelectAccount(t *testing.T) {
	op := newFakeOP(t)
	c := federation.New(true)
	f := core.FederationFlow{State: "st", Nonce: "n", Verifier: "v", SelectAccount: true}
	require.Equal(t, "select_account", begin(t, c, op, f).Get("prompt"))
	f.Reauth = true
	require.Equal(t, "login", begin(t, c, op, f).Get("prompt"))
}

// A provider may keep the address for its userinfo endpoint (OIDC Core 5.4).
func TestClient_Userinfo(t *testing.T) {
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}
	exchange := func(t *testing.T, info map[string]any) core.FederationClaims {
		op := newFakeOP(t)
		op.thin, op.userinfo = true, info
		c := federation.New(true)
		begin(t, c, op, f)
		claims, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", f)
		require.NoError(t, err)
		require.Equal(t, 1, op.asked)
		require.Equal(t, "ext-42", claims["sub"])
		return claims
	}
	claims := exchange(t, map[string]any{"sub": "ext-42", "email": "alice@corp.example", "email_verified": true, "given_name": "Alice",
		"auth_time": 1_900_000_000, "tid": "another"})
	require.Equal(t, "alice@corp.example", claims["email"])
	require.Equal(t, true, claims["email_verified"])
	require.Equal(t, "Alice", claims["given_name"])
	require.Equal(t, "tenant-9", claims["tid"], "the ID token wins")
	require.NotContains(t, claims, "auth_time", "only the signed token proves a sign-in")

	require.Empty(t, exchange(t, map[string]any{"sub": "somebody-else", "email": "mallory@corp.example", "email_verified": true})["email"])
	require.Empty(t, exchange(t, nil)["email"], "it refuses: no address, no error")
}

func TestClient_RefusesWhatIsNotRight(t *testing.T) {
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}

	t.Run("a wrong PKCE verifier", func(t *testing.T) {
		op := newFakeOP(t)
		c := federation.New(true)
		begin(t, c, op, f)
		bad := f
		bad.Verifier = "another-verifier-which-is-long-enough-for-pkce-012345"
		_, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", bad)
		require.Error(t, err)
	})
	t.Run("a nonce that is not ours", func(t *testing.T) {
		op := newFakeOP(t)
		c := federation.New(true)
		begin(t, c, op, f)
		bad := f
		bad.Nonce = "replayed-from-another-flow"
		_, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", bad)
		require.Error(t, err)
	})
	t.Run("a token for another client", func(t *testing.T) {
		op := newFakeOP(t)
		op.audience = "someone-else"
		c := federation.New(true)
		begin(t, c, op, f)
		_, err := c.Exchange(t.Context(), provider(op), redirectURI, "code-1", f)
		require.Error(t, err)
	})
	t.Run("a token signed by an unknown key", func(t *testing.T) {
		op := newFakeOP(t)
		var err error
		op.signedBy, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		c := federation.New(true)
		begin(t, c, op, f)
		_, err = c.Exchange(t.Context(), provider(op), redirectURI, "code-1", f)
		require.Error(t, err)
	})
	t.Run("a private address is refused by default", func(t *testing.T) {
		op := newFakeOP(t)
		_, err := federation.New(false).AuthURL(t.Context(), provider(op), redirectURI, f)
		require.Error(t, err)
	})
}

func entraProvider(op *fakeOP, tenants ...string) core.FederationProvider {
	p := provider(op)
	p.Kind, p.IssuerURL, p.AllowedTenants = domain.IdentityProviderEntra, "https://login.microsoftonline.com/common/v2.0", tenants
	return p
}

// Entra ID multi-tenant: discovery at "common", one issuer per tenant.
func TestClient_Entra(t *testing.T) {
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}
	exchange := func(t *testing.T, op *fakeOP, p core.FederationProvider) (core.FederationClaims, error) {
		c := federation.New(true)
		c.SetBaseURLs("", "", op.URL)
		raw, err := c.AuthURL(t.Context(), p, redirectURI, f)
		require.NoError(t, err)
		u, err := url.Parse(raw)
		require.NoError(t, err)
		op.challenge, op.nonce = u.Query().Get("code_challenge"), u.Query().Get("nonce")
		return c.Exchange(t.Context(), p, redirectURI, "code-1", f)
	}
	tenant := func(t *testing.T) *fakeOP {
		op := newFakeOP(t)
		op.iss = op.URL + "/tenant-9/v2.0" // the fake's tid
		return op
	}

	op := tenant(t)
	claims, err := exchange(t, op, entraProvider(op))
	require.NoError(t, err)
	require.Equal(t, "ext-42", claims["sub"])
	require.Equal(t, "alice@corp.example", claims["email"])
	require.Equal(t, false, claims["email_verified"], "any tenant can set the address (nOAuth)")

	op = tenant(t)
	op.extra = map[string]any{"xms_edov": true}
	claims, err = exchange(t, op, entraProvider(op, "TENANT-9"))
	require.NoError(t, err, "an allowed tenant")
	require.Equal(t, true, claims["email_verified"], "the domain is the tenant's")

	t.Run("a tenant that is not allowed", func(t *testing.T) {
		op := tenant(t)
		_, err := exchange(t, op, entraProvider(op, "tenant-1"))
		require.Error(t, err)
	})
	t.Run("a tid that is not the issuer's", func(t *testing.T) {
		op := tenant(t)
		op.extra = map[string]any{"tid": "tenant-1"}
		_, err := exchange(t, op, entraProvider(op))
		require.Error(t, err)
	})
	t.Run("an issuer that is not a tenant", func(t *testing.T) {
		op := newFakeOP(t)
		_, err := exchange(t, op, entraProvider(op))
		require.Error(t, err)
	})
}

// fakeGitHub answers one authorization code, then its REST API.
type fakeGitHub struct {
	*httptest.Server
	challenge string
	emails    []map[string]any // nil: refused (no scope user:email)
	user      int              // the status of /user
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	gh := &fakeGitHub{user: http.StatusOK, emails: []map[string]any{
		{"email": "old@corp.example", "primary": false, "verified": true},
		{"email": "octo@corp.example", "primary": true, "verified": true}}}
	mux := http.NewServeMux()
	gh.Server = httptest.NewServer(mux)
	t.Cleanup(gh.Close)
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, secret, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("code") != "code-1" || secret != "s3cret" || base64.RawURLEncoding.EncodeToString(sum[:]) != gh.challenge {
			_, _ = w.Write([]byte("error=bad_verification_code"))
			return
		}
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded") // as GitHub, without Accept: json
		_, _ = w.Write([]byte("access_token=gho_1&scope=read%3Auser%2Cuser%3Aemail&token_type=bearer"))
	})
	api := func(path string, body func() any, status func() int) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer gho_1" || status() != http.StatusOK {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(body())
		})
	}
	api("/user", func() any {
		return map[string]any{"id": 583231, "login": "octocat", "name": "The Octocat", "email": "public@corp.example"}
	},
		func() int { return gh.user })
	api("/user/emails", func() any { return gh.emails }, func() int {
		if gh.emails == nil {
			return http.StatusForbidden
		}
		return http.StatusOK
	})
	return gh
}

func TestClient_GitHub(t *testing.T) {
	f := core.FederationFlow{State: "st", Nonce: "nonce-1", Verifier: "verifier-1-which-is-long-enough-for-pkce-0123456789"}
	p := core.FederationProvider{ID: "gh", Kind: domain.IdentityProviderGitHub, UpdatedAt: time.Unix(1, 0), IssuerURL: "https://github.com",
		ClientID: "client-1", ClientSecret: "s3cret", Scopes: []string{"read:user", "user:email"}, EmailClaim: "email"}
	signIn := func(t *testing.T, gh *fakeGitHub, f core.FederationFlow) (url.Values, core.FederationClaims, error) {
		c := federation.New(true)
		c.SetBaseURLs(gh.URL, gh.URL, "")
		raw, err := c.AuthURL(t.Context(), p, redirectURI, f)
		require.NoError(t, err)
		u, err := url.Parse(raw)
		require.NoError(t, err)
		require.Equal(t, "/login/oauth/authorize", u.Path)
		q := u.Query()
		gh.challenge = q.Get("code_challenge")
		claims, err := c.Exchange(t.Context(), p, redirectURI, "code-1", f)
		return q, claims, err
	}

	gh := newFakeGitHub(t)
	q, claims, err := signIn(t, gh, f)
	require.NoError(t, err)
	require.Equal(t, "read:user user:email", q.Get("scope"), "no openid")
	require.False(t, q.Has("nonce"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.Equal(t, "583231", claims["sub"], "the id: a login can be renamed")
	require.Equal(t, "octocat", claims["preferred_username"])
	require.Equal(t, "The Octocat", claims["name"])
	require.Equal(t, "octo@corp.example", claims["email"], "the primary address")
	require.Equal(t, true, claims["email_verified"])

	f.SelectAccount = true
	q, _, err = signIn(t, gh, f)
	require.NoError(t, err)
	require.Equal(t, "select_account", q.Get("prompt"))
	f.SelectAccount = false

	gh.emails = []map[string]any{{"email": "octo@corp.example", "primary": true, "verified": false}}
	_, claims, err = signIn(t, gh, f)
	require.NoError(t, err)
	require.Empty(t, claims["email"], "an address GitHub did not verify")

	gh.emails = nil
	_, claims, err = signIn(t, gh, f)
	require.NoError(t, err, "without user:email: no address, no error")
	require.Empty(t, claims["email"])
	require.Equal(t, false, claims["email_verified"])

	gh.user = http.StatusUnauthorized
	_, _, err = signIn(t, gh, f)
	require.Error(t, err)

	bad := f
	bad.Verifier = "another-verifier-which-is-long-enough-for-pkce-012345"
	gh = newFakeGitHub(t)
	c := federation.New(true)
	c.SetBaseURLs(gh.URL, gh.URL, "")
	raw, err := c.AuthURL(t.Context(), p, redirectURI, f)
	require.NoError(t, err)
	u, _ := url.Parse(raw)
	gh.challenge = u.Query().Get("code_challenge")
	_, err = c.Exchange(t.Context(), p, redirectURI, "code-1", bad)
	require.Error(t, err, "a wrong PKCE verifier")
}
