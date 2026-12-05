package httpserver_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"sso.internal/sso/ent/clientapp"
)

// dpopKey: a client's DPoP key (RFC 9449).
type dpopKey struct {
	t   *testing.T
	e   *oidcTestEnv
	key *ecdsa.PrivateKey
}

func newDPoPKey(t *testing.T, e *oidcTestEnv) *dpopKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &dpopKey{t: t, e: e, key: k}
}

// jkt: the key's thumbprint, as dpop_jkt and the tokens' cnf.jkt say it.
func (k *dpopKey) jkt() string {
	sum, err := (&jose.JSONWebKey{Key: &k.key.PublicKey}).Thumbprint(crypto.SHA256)
	require.NoError(k.t, err)
	return base64.RawURLEncoding.EncodeToString(sum)
}

// proof for a request; token: the access token it presents ("ath").
func (k *dpopKey) proof(method, target, token string) string {
	claims := map[string]any{"jti": rand.Text(), "htm": method, "htu": target, "iat": k.e.clock.Now().Unix()}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.key},
		(&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
	require.NoError(k.t, err)
	payload, _ := json.Marshal(claims)
	obj, err := signer.Sign(payload)
	require.NoError(k.t, err)
	out, err := obj.CompactSerialize()
	require.NoError(k.t, err)
	return out
}

// post sends form to endpoint with HTTP Basic if secret, else client_id in
// the form, and the given DPoP proof ("": none).
func (e *oidcTestEnv) post(t *testing.T, endpoint, clientID, secret string, form url.Values, proof string) (int, map[string]any) {
	t.Helper()
	if secret == "" {
		form.Set("client_id", clientID)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := e.ts.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// userinfoWith calls /userinfo with an Authorization header and a DPoP proof ("": none).
func (e *oidcTestEnv) userinfoWith(t *testing.T, authorization, proof string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.disc.UserinfoEndpoint, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", authorization)
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := e.ts.Client().Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

func TestOIDC_Integration_DPoP(t *testing.T) {
	e := setupOIDCTestEnv(t)
	require.Contains(t, e.disc.DPoPAlgs, "ES256")
	spa := e.oauth(spaClientID, "", spaRedirectURI, "profile", "offline_access")
	web := e.oauth(webClientID, e.webSecret, webRedirectURI, "profile")
	token := e.disc.TokenEndpoint

	// code: a code of cfg for alice, with its verifier; opts add parameters.
	code := func(t *testing.T, cfg *oauth2.Config, opts ...oauth2.AuthCodeOption) (string, string) {
		verifier := oauth2.GenerateVerifier()
		return e.loginAndGetCode(t, e.newBrowser(t), cfg, "alice", append(opts, oauth2.S256ChallengeOption(verifier))...), verifier
	}
	exchange := func(c, verifier string, cfg *oauth2.Config) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {c}, "redirect_uri": {cfg.RedirectURL}, "code_verifier": {verifier}}
	}

	t.Run("public client: bound access and refresh tokens", func(t *testing.T) {
		key := newDPoPKey(t, e)
		c, verifier := code(t, spa)
		status, body := e.post(t, token, spaClientID, "", exchange(c, verifier, spa), key.proof("POST", token, ""))
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, "DPoP", body["token_type"])
		at, rt := body["access_token"].(string), body["refresh_token"].(string)
		require.Equal(t, map[string]any{"jkt": key.jkt()}, e.verifyJWT(t, at)["cnf"])

		// /userinfo: with a proof of the key and the token's hash only.
		require.Equal(t, http.StatusOK, e.userinfoWith(t, "DPoP "+at, key.proof("GET", e.disc.UserinfoEndpoint, at)))
		require.Equal(t, http.StatusUnauthorized, e.userinfoWith(t, "DPoP "+at, ""), "no proof")
		require.Equal(t, http.StatusUnauthorized, e.userinfoWith(t, "DPoP "+at, key.proof("GET", e.disc.UserinfoEndpoint, "other")))
		require.Equal(t, http.StatusForbidden, e.userinfoWith(t, "Bearer "+at, ""), "a bound token as a bearer one")
		other := newDPoPKey(t, e)
		require.Equal(t, http.StatusForbidden, e.userinfoWith(t, "DPoP "+at, other.proof("GET", e.disc.UserinfoEndpoint, at)), "another key")

		// /introspect tells a resource server the token's key.
		info := e.postToken(t, e.disc.IntrospectionEndpoint, webClientID, e.webSecret, at)
		require.Equal(t, true, info["active"])
		require.Equal(t, "DPoP", info["token_type"])
		require.Equal(t, map[string]any{"jkt": key.jkt()}, info["cnf"])

		// The refresh token works with the same key only, and is not used up otherwise.
		refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
		status, body = e.post(t, token, spaClientID, "", refresh, other.proof("POST", token, ""))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_dpop_proof", body["error"])
		status, body = e.post(t, token, spaClientID, "", refresh, "")
		require.Equal(t, "invalid_dpop_proof", body["error"], "no proof: %d", status)
		status, body = e.post(t, token, spaClientID, "", refresh, key.proof("POST", token, ""))
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, map[string]any{"jkt": key.jkt()}, e.verifyJWT(t, body["access_token"].(string))["cnf"])
	})

	t.Run("no proof: bearer tokens, as before", func(t *testing.T) {
		c, verifier := code(t, web)
		status, body := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), "")
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, "Bearer", body["token_type"])
		at := body["access_token"].(string)
		require.NotContains(t, e.verifyJWT(t, at), "cnf")
		require.Equal(t, http.StatusOK, e.userinfoWith(t, "Bearer "+at, ""))
		key := newDPoPKey(t, e)
		require.Equal(t, http.StatusForbidden, e.userinfoWith(t, "DPoP "+at, key.proof("GET", e.disc.UserinfoEndpoint, at)),
			"a bearer token as a DPoP one")
	})

	t.Run("a browser app can read the DPoP errors (CORS)", func(t *testing.T) {
		const origin = "http://127.0.0.1:5173" // the SPA's, from its redirect URI
		key := newDPoPKey(t, e)
		c, verifier := code(t, spa)
		proof := key.proof("POST", token, "")
		status, body := e.post(t, token, spaClientID, "", exchange(c, verifier, spa), proof)
		require.Equal(t, http.StatusOK, status, "%v", body)
		at := body["access_token"].(string)

		form := exchange(c, verifier, spa)
		form.Set("client_id", spaClientID)
		req, err := http.NewRequest(http.MethodPost, token, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		req.Header.Set("DPoP", proof) // replayed
		resp, err := e.ts.Client().Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Equal(t, origin, resp.Header.Get("Access-Control-Allow-Origin"), "/token")

		req, err = http.NewRequest(http.MethodGet, e.disc.UserinfoEndpoint, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "DPoP "+at) // no proof
		req.Header.Set("Origin", origin)
		resp, err = e.ts.Client().Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.Equal(t, origin, resp.Header.Get("Access-Control-Allow-Origin"), "/userinfo")
	})

	t.Run("a proof is used once", func(t *testing.T) {
		key := newDPoPKey(t, e)
		proof := key.proof("POST", token, "")
		c, verifier := code(t, web)
		status, _ := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), proof)
		require.Equal(t, http.StatusOK, status)
		c, verifier = code(t, web)
		status, body := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), proof)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_dpop_proof", body["error"])
	})

	t.Run("dpop_jkt binds the code to a key", func(t *testing.T) {
		key := newDPoPKey(t, e)
		c, verifier := code(t, web, oauth2.SetAuthURLParam("dpop_jkt", key.jkt()))
		_, body := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), newDPoPKey(t, e).proof("POST", token, ""))
		require.Equal(t, "invalid_dpop_proof", body["error"], "another key")

		c, verifier = code(t, web, oauth2.SetAuthURLParam("dpop_jkt", key.jkt()))
		status, body := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), key.proof("POST", token, ""))
		require.Equal(t, http.StatusOK, status, "%v", body)

		bad := e.newBrowser(t).get(web.AuthCodeURL("s", oauth2.SetAuthURLParam("dpop_jkt", "not-a-thumbprint"),
			oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		require.Equal(t, "invalid_request", errorFromRedirect(t, bad, webRedirectURI))
	})

	t.Run("a proof at /par binds the code to its key", func(t *testing.T) {
		key := newDPoPKey(t, e)
		verifier := oauth2.GenerateVerifier()
		u, err := url.Parse(spa.AuthCodeURL("s", oauth2.S256ChallengeOption(verifier)))
		require.NoError(t, err)
		status, body := e.post(t, e.disc.PAREndpoint, spaClientID, "", u.Query(), key.proof("POST", e.disc.PAREndpoint, ""))
		require.Equal(t, http.StatusCreated, status, "%v", body)
		authorize := e.disc.AuthorizationEndpoint + "?" + url.Values{
			"client_id": {spaClientID}, "request_uri": {body["request_uri"].(string)}}.Encode()
		b := e.newBrowser(t)
		resp := b.get(authorize)
		loginURL := resp.Request.URL.String()
		status, login := b.postJSON(e.realmURL+"/auth/login", map[string]any{
			"identifier": "alice", "password": oidcPassword, "client_id": spaClientID})
		require.Equal(t, http.StatusOK, status, "%v", login)
		c := codeFromRedirect(t, b.get(loginURL), spaRedirectURI, "s")

		_, body = e.post(t, token, spaClientID, "", exchange(c, verifier, spa), "")
		require.Equal(t, "invalid_dpop_proof", body["error"], "the code needs the key of the push")
	})

	t.Run("a client that takes DPoP-bound tokens only", func(t *testing.T) {
		require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(webClientID)).SetDpopBoundAccessTokens(true).Exec(e.ctx()))
		t.Cleanup(func() {
			_ = e.ent.ClientApp.Update().Where(clientapp.ClientID(webClientID)).SetDpopBoundAccessTokens(false).Exec(e.ctx())
		})
		c, verifier := code(t, web)
		status, body := e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), "")
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_dpop_proof", body["error"])

		c, verifier = code(t, web)
		status, body = e.post(t, token, webClientID, e.webSecret, exchange(c, verifier, web), newDPoPKey(t, e).proof("POST", token, ""))
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, "DPoP", body["token_type"])
	})

	t.Run("client_credentials: a bound service account token", func(t *testing.T) {
		_, secret := e.newMachineClient(t, machineClientID)
		key := newDPoPKey(t, e)
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"reports.read"}}

		// A machine client that takes DPoP-bound tokens only gets none without a proof.
		require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(machineClientID)).SetDpopBoundAccessTokens(true).Exec(e.ctx()))
		status, body := e.post(t, token, machineClientID, secret, form, "")
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_dpop_proof", body["error"])

		status, body = e.post(t, token, machineClientID, secret, form, key.proof("POST", token, ""))
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, "DPoP", body["token_type"])
		at := body["access_token"].(string)
		require.Equal(t, map[string]any{"jkt": key.jkt()}, e.verifyJWT(t, at)["cnf"])
		info := e.postToken(t, e.disc.IntrospectionEndpoint, webClientID, e.webSecret, at)
		require.Equal(t, true, info["active"])
		require.Equal(t, "DPoP", info["token_type"])
		require.Equal(t, map[string]any{"jkt": key.jkt()}, info["cnf"])
	})
}
