package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/oidcstore"
)

const dpopTestTokenURL = "https://sso.example.test/r/acme/oidc/token"

func dpopTestAdapter(now *time.Time) *Adapter {
	clock := func() time.Time { return *now }
	return &Adapter{base: "https://sso.example.test", store: oidcstore.NewMemory(clock), logger: quiet, now: clock}
}

func dpopTestRequest(method, path string, proofs ...string) *http.Request {
	r := httptest.NewRequest(method, "/r/acme"+path, nil)
	for _, p := range proofs {
		r.Header.Add("DPoP", p)
	}
	return r.WithContext(WithRealm(r.Context(), Realm{ID: "realm-1", Name: "acme"}))
}

// signProof signs claims as a DPoP proof: typ dpop+jwt, the public key in
// the jwk header. opts may change the header (typ, jwk).
func signProof(t *testing.T, key any, alg jose.SignatureAlgorithm, claims map[string]any, opts *jose.SignerOptions) string {
	t.Helper()
	if opts == nil {
		opts = (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	obj, err := signer.Sign(payload)
	require.NoError(t, err)
	out, err := obj.CompactSerialize()
	require.NoError(t, err)
	return out
}

func thumbprint(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sum)
}

func TestVerifyDPoPProof(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := dpopTestAdapter(&now)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	claims := func(mod ...func(map[string]any)) map[string]any {
		c := map[string]any{"jti": rand.Text(), "htm": "POST", "htu": dpopTestTokenURL, "iat": now.Unix()}
		for _, m := range mod {
			m(c)
		}
		return c
	}
	set := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	verify := func(r *http.Request, accessToken string) (string, string) {
		jkt, oe := a.verifyDPoPProof(r, "/oidc/token", accessToken)
		if oe != nil {
			require.Equal(t, "invalid_dpop_proof", string(oe.ErrorType))
			return jkt, oe.Description
		}
		return jkt, ""
	}

	t.Run("a valid proof gives its key's thumbprint, once", func(t *testing.T) {
		proof := signProof(t, ec, jose.ES256, claims(), nil)
		jkt, msg := verify(dpopTestRequest("POST", "/oidc/token", proof), "")
		require.Empty(t, msg)
		require.Equal(t, thumbprint(t, &ec.PublicKey), jkt)
		require.True(t, validJKT(jkt))

		_, msg = verify(dpopTestRequest("POST", "/oidc/token", proof), "")
		require.Contains(t, msg, "already used")
	})

	t.Run("no proof: nothing to bind", func(t *testing.T) {
		jkt, msg := verify(dpopTestRequest("POST", "/oidc/token"), "")
		require.Empty(t, jkt)
		require.Empty(t, msg)
	})

	t.Run("htu: query, case and default port do not matter", func(t *testing.T) {
		for _, htu := range []string{dpopTestTokenURL + "?x=1#f", "HTTPS://SSO.example.test:443/r/acme/oidc/token"} {
			_, msg := verify(dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("htu", htu)), nil)), "")
			require.Empty(t, msg, htu)
		}
	})

	t.Run("ath binds the proof to the access token", func(t *testing.T) {
		proof := signProof(t, ec, jose.ES256, claims(set("ath", tokenHash("at-1"))), nil)
		_, msg := verify(dpopTestRequest("POST", "/oidc/token", proof), "at-1")
		require.Empty(t, msg)
		proof = signProof(t, ec, jose.ES256, claims(set("ath", tokenHash("at-1"))), nil)
		_, msg = verify(dpopTestRequest("POST", "/oidc/token", proof), "at-2")
		require.Contains(t, msg, "not for this access token")
	})

	short := testRSA(t, 1024)
	privateJWK := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", jose.JSONWebKey{Key: ec})
	refused := map[string]*http.Request{
		"two proofs": dpopTestRequest("POST", "/oidc/token",
			signProof(t, ec, jose.ES256, claims(), nil), signProof(t, ec, jose.ES256, claims(), nil)),
		"not a JWS":            dpopTestRequest("POST", "/oidc/token", "garbage"),
		"typ JWT":              dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(), (&jose.SignerOptions{EmbedJWK: true}).WithType("JWT"))),
		"HMAC":                 dpopTestRequest("POST", "/oidc/token", signProof(t, []byte("0123456789abcdef0123456789abcdef"), jose.HS256, claims(), (&jose.SignerOptions{}).WithType("dpop+jwt"))),
		"no jwk":               dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(), (&jose.SignerOptions{}).WithType("dpop+jwt"))),
		"private key in jwk":   dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(), privateJWK)),
		"RSA under 2048 bits":  dpopTestRequest("POST", "/oidc/token", signProof(t, short, jose.RS256, claims(), nil)),
		"other method":         dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("htm", "GET")), nil)),
		"other URL":            dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("htu", "https://sso.example.test/r/other/oidc/token")), nil)),
		"other endpoint":       dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("htu", "https://sso.example.test/r/acme/oidc/par")), nil)),
		"too old":              dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("iat", now.Add(-2*time.Minute).Unix())), nil)),
		"from the future":      dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("iat", now.Add(time.Minute).Unix())), nil)),
		"no jti":               dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(set("jti", "")), nil)),
		"no ath at a resource": dpopTestRequest("POST", "/oidc/token", signProof(t, ec, jose.ES256, claims(), nil)),
		"tampered payload":     dpopTestRequest("POST", "/oidc/token", tamper(signProof(t, ec, jose.ES256, claims(), nil))),
	}
	for name, r := range refused {
		token := ""
		if name == "no ath at a resource" {
			token = "at-1"
		}
		jkt, msg := verify(r, token)
		require.NotEmpty(t, msg, name)
		require.Empty(t, jkt, name)
	}
}

// tamper replaces the payload of a compact JWS, keeping its signature.
func tamper(jws string) string {
	parts := strings.Split(jws, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"x","htm":"POST","htu":"` + dpopTestTokenURL + `","iat":1800000000}`))
	return strings.Join(parts, ".")
}

func TestDPoPTokenType(t *testing.T) {
	answer := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	run := func(h http.Handler, bound bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/token", nil)
		if bound {
			r = r.WithContext(context.WithValue(r.Context(), dpopKey{}, "jkt"))
		}
		rec := httptest.NewRecorder()
		dpopTokenType(h).ServeHTTP(rec, r)
		return rec
	}
	tokens := `{"access_token":"at","token_type":"Bearer","expires_in":300}`

	rec := run(answer(http.StatusOK, tokens), true)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "DPoP", got["token_type"])
	require.Equal(t, "at", got["access_token"])

	require.JSONEq(t, tokens, run(answer(http.StatusOK, tokens), false).Body.String(), "no proof: a bearer token")
	errBody := `{"error":"invalid_grant"}`
	rec = run(answer(http.StatusBadRequest, errBody), true)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.JSONEq(t, errBody, rec.Body.String())
}

func TestDPoPUserinfo(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := dpopTestAdapter(&now)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var seenAuth, seenKey string
	h := a.dpopUserinfo(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth, seenKey = r.Header.Get("Authorization"), dpopKeyFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func(auth string, proofs ...string) *httptest.ResponseRecorder {
		r := dpopTestRequest("GET", "/oidc/userinfo", proofs...)
		r.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	proof := func(token string) string {
		return signProof(t, ec, jose.ES256, map[string]any{"jti": rand.Text(), "htm": "GET",
			"htu": "https://sso.example.test/r/acme/oidc/userinfo", "iat": now.Unix(), "ath": tokenHash(token)}, nil)
	}

	rec := call("DPoP at-1", proof("at-1"))
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, "Bearer at-1", seenAuth, "the library reads a bearer token")
	require.Equal(t, thumbprint(t, &ec.PublicKey), seenKey)

	rec = call("Bearer at-1")
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Empty(t, seenKey, "a bearer token: storage refuses it if it is bound")

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no proof":            call("DPoP at-1"),
		"proof of another AT": call("DPoP at-1", proof("at-2")),
	} {
		require.Equal(t, http.StatusUnauthorized, rec.Code, name)
		require.True(t, strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), `DPoP error="invalid_dpop_proof"`), name)
	}
}
