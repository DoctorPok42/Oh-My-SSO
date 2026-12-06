package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"sso.internal/sso/internal/core/domain"
)

// DPoP (RFC 9449): the client signs, for each request, a proof with a key of
// its own (the "DPoP" header). Its tokens are bound to that key: the access
// token carries "cnf": {"jkt": thumbprint}, a public client's refresh token
// works with that key only, so a stolen token is useless without the key.
// The library knows nothing of it: the middlewares below check the proofs on
// /token, /par and /userinfo, and storage binds the tokens.

const (
	// dpopProofMaxAge: a proof is used within seconds; its jti is remembered
	// that long (plus the skew) to refuse a replay.
	dpopProofMaxAge = time.Minute
	dpopClockSkew   = 30 * time.Second // no server nonce: a device clock a little ahead still works
	dpopScheme      = "DPoP"           // token type and authorization scheme
)

// dpopAlgs: the asymmetric algorithms a proof may use (never "none" or HMAC).
var dpopAlgs = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512, jose.EdDSA,
}

func dpopAlgNames() []string {
	out := make([]string, len(dpopAlgs))
	for i, alg := range dpopAlgs {
		out[i] = string(alg)
	}
	return out
}

func errDPoPProof(description string) *oidc.Error {
	return &oidc.Error{ErrorType: "invalid_dpop_proof", Description: description}
}

type dpopKey struct{}

// dpopKeyFrom: the thumbprint of the key the request's DPoP proof proved;
// "" without a proof.
func dpopKeyFrom(ctx context.Context) string {
	jkt, _ := ctx.Value(dpopKey{}).(string)
	return jkt
}

// dpopProof verifies the DPoP proof of a request to endpoint (the path after
// the issuer) and puts its key in the context. No proof: nothing to do, the
// core refuses bearer tokens to a client that takes bound ones only.
func (a *Adapter) dpopProof(endpoint string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jkt, err := a.verifyDPoPProof(r, endpoint, "")
			if err != nil {
				op.RequestError(w, r, err, a.logger)
				return
			}
			if jkt != "" {
				r = r.WithContext(context.WithValue(r.Context(), dpopKey{}, jkt))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// dpopTokenType: the library always answers "token_type": "Bearer"; tokens
// issued with a proof are bound to its key, of type DPoP (RFC 9449, section 5).
func dpopTokenType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dpopKeyFrom(r.Context()) == "" {
			next.ServeHTTP(w, r)
			return
		}
		rec := &bufferedResponse{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		body := rec.body.Bytes()
		var resp map[string]json.RawMessage
		if rec.status == http.StatusOK && json.Unmarshal(body, &resp) == nil && resp["access_token"] != nil {
			resp["token_type"] = json.RawMessage(`"` + dpopScheme + `"`)
			if out, err := json.Marshal(resp); err == nil {
				body = out
			}
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(body)
	})
}

// bufferedResponse holds the body back; headers go straight to the client's.
type bufferedResponse struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) WriteHeader(status int)      { b.status = status }
func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }

// dpopUserinfo: /userinfo with "Authorization: DPoP <token>" needs a proof
// of the token's key, with its hash ("ath"); the library then reads the
// token as a bearer one. SetUserinfoFromToken checks the token is bound to
// that key, and that a bound token never comes as a bearer one.
func (a *Adapter) dpopUserinfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, dpopScheme) {
			next.ServeHTTP(w, r)
			return
		}
		jkt, err := a.verifyDPoPProof(r, "/oidc/userinfo", token)
		if err == nil && jkt == "" {
			err = errDPoPProof("a DPoP token needs a DPoP proof")
		}
		if err != nil {
			if err.ErrorType == oidc.ServerError {
				a.logger.ErrorContext(r.Context(), "oidc: DPoP proof", "error", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error="%s", error_description="%s", algs="%s"`,
				err.ErrorType, err.Description, strings.Join(dpopAlgNames(), " ")))
			http.Error(w, err.Description, http.StatusUnauthorized)
			return
		}
		r = r.Clone(context.WithValue(r.Context(), dpopKey{}, jkt))
		r.Header.Set("Authorization", oidc.PrefixBearer+token)
		next.ServeHTTP(w, r)
	})
}

// verifyDPoPProof checks the request's DPoP proof (RFC 9449, section 4.3)
// and returns the SHA-256 thumbprint of its key; "" without a proof.
// accessToken: the token the proof must name ("ath"), at a resource.
func (a *Adapter) verifyDPoPProof(r *http.Request, endpoint, accessToken string) (string, *oidc.Error) {
	proofs := r.Header.Values("DPoP")
	switch {
	case len(proofs) == 0:
		return "", nil
	case len(proofs) > 1:
		return "", errDPoPProof("one DPoP header at most")
	}
	key, payload, oe := openDPoPProof(proofs[0])
	if oe != nil {
		return "", oe
	}
	var claims struct {
		JTI string  `json:"jti"`
		HTM string  `json:"htm"`
		HTU string  `json:"htu"`
		IAT float64 `json:"iat"`
		ATH string  `json:"ath"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.JTI == "" || claims.IAT == 0 {
		return "", errDPoPProof("the DPoP proof needs jti, htm, htu and iat claims")
	}
	realm, _ := realmFrom(r.Context())
	now := a.now()
	iat := time.Unix(int64(claims.IAT), 0)
	switch {
	case claims.HTM != r.Method:
		return "", errDPoPProof("the DPoP proof is for another HTTP method")
	case !sameEndpoint(claims.HTU, a.issuer(realm.Name)+endpoint):
		return "", errDPoPProof("the DPoP proof is for another URL")
	case iat.Before(now.Add(-dpopProofMaxAge)) || iat.After(now.Add(dpopClockSkew)):
		return "", errDPoPProof("the DPoP proof is too old, or from the future")
	case accessToken != "" && claims.ATH != tokenHash(accessToken):
		return "", errDPoPProof("the DPoP proof is not for this access token")
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", errDPoPProof("the DPoP key has no thumbprint")
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	first, err := a.store.PutIfAbsent(r.Context(), "oidc:dpop:"+sha256Hex(realm.ID+"\x00"+jkt+"\x00"+claims.JTI),
		[]byte{1}, dpopProofMaxAge+2*dpopClockSkew)
	if err != nil {
		return "", oidc.ErrServerError().WithParent(err)
	}
	if !first {
		return "", errDPoPProof("this DPoP proof was already used")
	}
	return jkt, nil
}

// openDPoPProof parses a proof, checks its type and public key, and its
// signature by that key; it returns the key and the claims.
func openDPoPProof(proof string) (*jose.JSONWebKey, []byte, *oidc.Error) {
	jws, err := jose.ParseSignedCompact(proof, dpopAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, nil, errDPoPProof("the DPoP proof must be a compact JWS signed with an asymmetric algorithm")
	}
	header := jws.Signatures[0].Protected
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "dpop+jwt" {
		return nil, nil, errDPoPProof("the DPoP proof must be of type dpop+jwt")
	}
	key := header.JSONWebKey
	if key == nil || !key.IsPublic() || !key.Valid() {
		return nil, nil, errDPoPProof("the DPoP proof must carry a public key in its jwk header")
	}
	if rsaKey, ok := key.Key.(*rsa.PublicKey); ok && rsaKey.N.BitLen() < minClientRSABits {
		return nil, nil, errDPoPProof(fmt.Sprintf("the DPoP key must have %d bits at least", minClientRSABits))
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, nil, errDPoPProof("the DPoP proof signature is invalid")
	}
	return key, payload, nil
}

// sameEndpoint compares htu with the endpoint's URL, without its query and
// fragment, scheme and host in any case, default port or none (RFC 9449,
// section 4.3, item 9).
func sameEndpoint(htu, endpoint string) bool {
	u, err := url.Parse(htu)
	if err != nil {
		return false
	}
	want, _ := url.Parse(endpoint)
	host := strings.ToLower(u.Host)
	if port := u.Port(); (port == "443" && strings.EqualFold(u.Scheme, "https")) || (port == "80" && strings.EqualFold(u.Scheme, "http")) {
		host = strings.ToLower(u.Hostname())
	}
	return strings.EqualFold(u.Scheme, want.Scheme) && host == strings.ToLower(want.Host) && u.EscapedPath() == want.EscapedPath()
}

// tokenHash: the "ath" of a proof, base64url(SHA-256(access token)).
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type dpopJKTParamKey struct{}

// readDPoPJKT keeps the dpop_jkt parameter of /authorize (RFC 9449,
// section 10): the code it gives only works with a proof of that key. The
// library does not read it. A pushed request (PAR) carries it too.
func readDPoPJKT(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() == nil && r.Form.Get("dpop_jkt") != "" {
			r = r.WithContext(context.WithValue(r.Context(), dpopJKTParamKey{}, r.Form.Get("dpop_jkt")))
		}
		next.ServeHTTP(w, r)
	})
}

func dpopJKTParamFrom(ctx context.Context) string {
	jkt, _ := ctx.Value(dpopJKTParamKey{}).(string)
	return jkt
}

// validJKT: an unpadded base64url SHA-256 thumbprint.
func validJKT(jkt string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(jkt)
	return err == nil && len(raw) == sha256.Size
}

// withCnf binds an access token's claims (JWT, introspection) to its key.
func withCnf(claims map[string]any, jkt string) {
	if jkt != "" {
		claims["cnf"] = map[string]any{"jkt": jkt}
	}
}

// introspectDPoP: a DPoP-bound token says so, with its key (RFC 9449,
// section 6.2).
func introspectDPoP(resp *oidc.IntrospectionResponse, tok *domain.Token) {
	if tok.DPoPJKT == "" {
		return
	}
	resp.TokenType = dpopScheme
	if resp.Claims == nil {
		resp.Claims = map[string]any{}
	}
	withCnf(resp.Claims, tok.DPoPJKT)
}
