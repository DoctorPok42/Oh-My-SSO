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
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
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
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": op.idToken(t)})
	})
	return op
}

// idToken: the ID token the token endpoint answers, as the fields of op say.
func (op *fakeOP) idToken(t *testing.T) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: op.signingKey(), KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	aud := op.audience
	if aud == "" {
		aud = "client-1"
	}
	now := time.Now()
	claims := map[string]any{
		"iss": op.URL, "sub": "ext-42", "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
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
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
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
