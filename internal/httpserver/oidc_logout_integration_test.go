package httpserver_test

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
)

// backChannelApp is an application's backchannel_logout_uri: it records the
// logout tokens it receives and answers status.
type backChannelApp struct {
	ts     *httptest.Server
	mu     sync.Mutex
	tokens []string
	status int
}

func newBackChannelApp(t *testing.T) *backChannelApp {
	a := &backChannelApp{status: http.StatusOK}
	a.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		require.NoError(t, r.ParseForm())
		a.mu.Lock()
		defer a.mu.Unlock()
		a.tokens = append(a.tokens, r.PostForm.Get("logout_token"))
		w.WriteHeader(a.status)
	}))
	t.Cleanup(a.ts.Close)
	return a
}

func (a *backChannelApp) received() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.tokens...)
}

func TestOIDC_Integration_BackChannelLogout(t *testing.T) {
	e := setupOIDCTestEnv(t)
	ctx := context.Background()
	app := newBackChannelApp(t)
	require.NoError(t, e.ent.ClientApp.UpdateOneID(e.web.ID).SetBackchannelLogoutURI(app.ts.URL+"/bc").Exec(ctx))

	cfg := e.oauth(webClientID, e.webSecret, webRedirectURI)
	login := func(t *testing.T, b *oidcBrowser) map[string]any {
		verifier := oauth2.GenerateVerifier()
		code := e.loginAndGetCode(t, b, cfg, "alice", oauth2.S256ChallengeOption(verifier))
		tok, err := cfg.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		idToken := tok.Extra("id_token").(string)
		claims := e.verifyJWT(t, idToken)
		claims["raw"] = idToken
		return claims
	}
	deliver := func(t *testing.T) int {
		n, err := e.backLogout.DeliverDue(ctx, e.adapter)
		require.NoError(t, err)
		return n
	}

	t.Run("an admin revokes the sessions: the application gets a logout token", func(t *testing.T) {
		before := len(app.received())
		idClaims := login(t, e.newBrowser(t))
		require.NotEmpty(t, idClaims["sid"])

		_, err := e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedAdminRevoked)
		require.NoError(t, err)
		require.Equal(t, 1, deliver(t))
		got := app.received()
		require.Len(t, got, before+1)

		raw := got[len(got)-1]
		jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
		require.NoError(t, err)
		require.Equal(t, "logout+jwt", jws.Signatures[0].Header.ExtraHeaders["typ"], "explicit typing (section 2.4)")
		claims := e.verifyJWT(t, raw)
		require.Equal(t, e.realmURL, claims["iss"])
		require.Equal(t, []any{webClientID}, claims["aud"])
		require.Equal(t, idClaims["sub"], claims["sub"])
		require.Equal(t, idClaims["sid"], claims["sid"], "the session the application knows")
		require.Contains(t, claims["events"], "http://schemas.openid.net/event/backchannel-logout")
		require.NotEmpty(t, claims["jti"])
		require.NotNil(t, claims["iat"])
		require.Greater(t, claims["exp"].(float64), claims["iat"].(float64))
		require.NotContains(t, claims, "nonce", "section 2.4: a logout token has no nonce")

		require.Zero(t, deliver(t), "delivered once, gone from the outbox")
		_, err = e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedAdminRevoked)
		require.NoError(t, err)
		require.Zero(t, deliver(t), "a session ends once")
	})

	t.Run("RP-initiated logout tells the application too", func(t *testing.T) {
		before := len(app.received())
		b := e.newBrowser(t)
		idClaims := login(t, b)
		q := url.Values{"id_token_hint": {idClaims["raw"].(string)}, "post_logout_redirect_uri": {webLogoutURI}}
		resp := b.get(e.disc.EndSessionEndpoint + "?" + q.Encode())
		require.Equal(t, http.StatusFound, resp.StatusCode)

		require.Equal(t, 1, deliver(t))
		got := app.received()
		require.Len(t, got, before+1)
		require.Equal(t, idClaims["sid"], e.verifyJWT(t, got[len(got)-1])["sid"])
	})

	t.Run("an application that refuses the token is given up and audited", func(t *testing.T) {
		app.mu.Lock()
		app.status = http.StatusBadRequest
		app.mu.Unlock()
		t.Cleanup(func() { app.mu.Lock(); app.status = http.StatusOK; app.mu.Unlock() })

		login(t, e.newBrowser(t))
		_, err := e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedPasswordReset)
		require.NoError(t, err)
		require.Equal(t, 1, deliver(t))
		require.Zero(t, deliver(t), "not tried again")

		logs, err := e.audit.ListByResource(ctx, "ClientApp", e.web.ID)
		require.NoError(t, err)
		var failed []*domain.AuditLog
		for _, l := range logs {
			if l.Action == audit.ClientBackChannelLogoutFailed {
				failed = append(failed, l)
			}
		}
		require.Len(t, failed, 1)
		require.Equal(t, domain.AuditActorSystem, failed[0].ActorType)
		require.Equal(t, domain.AuditLogFailure, failed[0].Status)
	})

	setStatus := func(t *testing.T, code int) {
		app.mu.Lock()
		app.status = code
		app.mu.Unlock()
		t.Cleanup(func() { app.mu.Lock(); app.status = http.StatusOK; app.mu.Unlock() })
	}
	gaveUp := func(t *testing.T) int {
		logs, err := e.audit.ListByResource(ctx, "ClientApp", e.web.ID)
		require.NoError(t, err)
		n := 0
		for _, l := range logs {
			if l.Action == audit.ClientBackChannelLogoutFailed {
				n++
			}
		}
		return n
	}

	t.Run("an application that is down is tried again", func(t *testing.T) {
		setStatus(t, http.StatusServiceUnavailable)
		failedBefore, before := gaveUp(t), len(app.received())
		login(t, e.newBrowser(t))
		_, err := e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedAdminRevoked)
		require.NoError(t, err)
		require.Equal(t, 1, deliver(t))
		require.Zero(t, deliver(t), "queued for later, not now")
		require.Equal(t, failedBefore, gaveUp(t), "not given up")

		setStatus(t, http.StatusOK)
		e.clock.Advance(15 * time.Second)
		require.Equal(t, 1, deliver(t), "the next attempt")
		require.Len(t, app.received(), before+2, "sent twice: the 503, then the 200")
		require.Zero(t, deliver(t))
	})

	t.Run("a redirect is given up at once: the URI needs correcting", func(t *testing.T) {
		setStatus(t, http.StatusFound)
		failedBefore := gaveUp(t)
		login(t, e.newBrowser(t))
		_, err := e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedAdminRevoked)
		require.NoError(t, err)
		require.Equal(t, 1, deliver(t))
		require.Equal(t, failedBefore+1, gaveUp(t))
		e.clock.Advance(15 * time.Second)
		require.Zero(t, deliver(t), "not tried again")
	})

	t.Run("an application without a back-channel URI is not queued", func(t *testing.T) {
		require.NoError(t, e.ent.ClientApp.UpdateOneID(e.web.ID).ClearBackchannelLogoutURI().Exec(ctx))
		t.Cleanup(func() {
			require.NoError(t, e.ent.ClientApp.UpdateOneID(e.web.ID).SetBackchannelLogoutURI(app.ts.URL+"/bc").Exec(ctx))
		})
		before := len(app.received())
		login(t, e.newBrowser(t))
		_, err := e.sessions.RevokeUserSessions(ctx, e.alice.ID, domain.SessionRevokedAdminRevoked)
		require.NoError(t, err)
		require.Zero(t, deliver(t))
		require.Len(t, app.received(), before)
	})
}

// Found by the OpenID conformance suite (oidcc-refresh-token).
func TestOIDC_Integration_TokenResponsesAreNotCached(t *testing.T) {
	e := setupOIDCTestEnv(t)
	cfg := e.oauth(webClientID, e.webSecret, webRedirectURI, "offline_access")
	verifier := oauth2.GenerateVerifier()
	code := e.loginAndGetCode(t, e.newBrowser(t), cfg, "alice", oauth2.S256ChallengeOption(verifier))
	tok, err := cfg.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
	require.NoError(t, err)

	for name, form := range map[string]url.Values{
		"refresh": {"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}},
		"error":   {"grant_type": {"refresh_token"}, "refresh_token": {"unknown"}},
	} {
		req, _ := http.NewRequest(http.MethodPost, e.disc.TokenEndpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(webClientID, e.webSecret)
		resp, err := e.ts.Client().Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"), name)
		require.Equal(t, "no-cache", resp.Header.Get("Pragma"), name)
	}
}

func TestOIDC_Integration_FrontChannelLogout(t *testing.T) {
	e := setupOIDCTestEnv(t)
	ctx := context.Background()
	const fcURI = "https://app.example.test/front-logout?app=web"
	require.NoError(t, e.ent.ClientApp.UpdateOneID(e.web.ID).SetFrontchannelLogoutURI(fcURI).Exec(ctx))

	t.Run("the discovery announces both channels with sid", func(t *testing.T) {
		resp, err := e.ts.Client().Get(e.realmURL + "/.well-known/openid-configuration")
		require.NoError(t, err)
		defer resp.Body.Close()
		doc := map[string]any{}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
		for _, k := range []string{"backchannel_logout_supported", "backchannel_logout_session_supported",
			"frontchannel_logout_supported", "frontchannel_logout_session_supported"} {
			require.Equal(t, true, doc[k], k)
		}
		require.Equal(t, e.disc.EndSessionEndpoint, doc["end_session_endpoint"], "the library's fields are still there")
	})

	t.Run("RP-initiated logout goes through the applications' iframes", func(t *testing.T) {
		cfg := e.oauth(webClientID, e.webSecret, webRedirectURI)
		b := e.newBrowser(t)
		verifier := oauth2.GenerateVerifier()
		code := e.loginAndGetCode(t, b, cfg, "alice", oauth2.S256ChallengeOption(verifier))
		tok, err := cfg.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		idToken := tok.Extra("id_token").(string)
		sid := e.verifyJWT(t, idToken)["sid"].(string)

		q := url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {webLogoutURI}, "state": {"bye"}}
		resp, body := b.page(e.disc.EndSessionEndpoint + "?" + q.Encode())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "/r/"+oidcRealm+"/oidc/logout/frontchannel", resp.Request.URL.Path)
		require.Contains(t, resp.Header.Get("Content-Security-Policy"), "frame-src https://app.example.test")
		require.Contains(t, resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")

		frame := "https://app.example.test/front-logout?app=web&iss=" + url.QueryEscape(e.realmURL) + "&sid=" + sid
		require.Contains(t, body, `data-src="`+html.EscapeString(frame)+`"`)
		require.Contains(t, body, `data-href="`+html.EscapeString(webLogoutURI+"?state=bye")+`"`)

		// The session is over all the same.
		resp = b.get(cfg.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		require.Contains(t, resp.Request.URL.Path, "/oidc/login")
	})

	t.Run("signing out in the account console goes through the iframes too", func(t *testing.T) {
		cfg := e.oauth(webClientID, e.webSecret, webRedirectURI)
		b := e.newBrowser(t)
		verifier := oauth2.GenerateVerifier()
		code := e.loginAndGetCode(t, b, cfg, "alice", oauth2.S256ChallengeOption(verifier))
		tok, err := cfg.Exchange(e.ctx(), code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		sid := e.verifyJWT(t, tok.Extra("id_token").(string))["sid"].(string)

		_, page := b.page(e.realmURL + "/account")
		resp, err := b.c.PostForm(e.realmURL+"/account/signout", url.Values{"csrf": {csrfOf(t, page)}})
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.Equal(t, "/r/"+oidcRealm+"/oidc/logout/frontchannel", resp.Request.URL.Path, "the realm reached the adapter")
		frame := "https://app.example.test/front-logout?app=web&iss=" + url.QueryEscape(e.realmURL) + "&sid=" + sid
		require.Contains(t, string(body), `data-src="`+html.EscapeString(frame)+`"`)
		require.Contains(t, string(body), `data-href="/r/`+oidcRealm+`/account"`)
	})

	t.Run("an unknown page id goes to the signed-out page", func(t *testing.T) {
		resp := e.newBrowser(t).get(e.realmURL + "/oidc/logout/frontchannel?id=nope")
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "/r/"+oidcRealm+"/oidc/logged-out", resp.Request.URL.Path)
	})
}
