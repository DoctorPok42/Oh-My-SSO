package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/oidcstore"
)

// deviceCore: the IdentityCore calls of the device flow, up to the tokens
// (those need the real core: oidc_device_integration_test.go).
type deviceCore struct {
	core.IdentityCore
	clients  map[string]*core.ProtocolClient
	started  []core.DeviceRequest
	pending  *domain.DeviceAuthorization // what the user code of started[0] names
	poll     *domain.DeviceAuthorization
	pollErr  error
	denials  []core.DeviceDenial
	approved []core.DeviceApproval
}

func (c *deviceCore) LookupClient(_ context.Context, _ string, _ domain.ClientAppProtocol, clientID string) (*core.ProtocolClient, error) {
	if pc, ok := c.clients[clientID]; ok {
		return pc, nil
	}
	return nil, core.ErrClientNotFound
}

func (c *deviceCore) ClientByRef(_ context.Context, ref string) (*core.ProtocolClient, error) {
	for _, pc := range c.clients {
		if pc.App.ID == ref {
			return pc, nil
		}
	}
	return nil, core.ErrClientNotFound
}

func (c *deviceCore) DeviceFlowPolicy(context.Context, string) (time.Duration, time.Duration) {
	return 10 * time.Minute, 5 * time.Second
}

func (c *deviceCore) StartDeviceAuthorization(_ context.Context, r core.DeviceRequest) (*domain.DeviceAuthorization, error) {
	c.started = append(c.started, r)
	c.pending = &domain.DeviceAuthorization{ID: "dev-1", RealmID: r.RealmID, ClientRefID: r.ClientRef, Scopes: r.Scopes,
		Status: domain.DeviceAuthorizationPending, ExpiresAt: time.Now().Add(10 * time.Minute)}
	return c.pending, nil
}

func (c *deviceCore) PendingDeviceAuthorization(_ context.Context, _ string, userCode string) (*domain.DeviceAuthorization, error) {
	if c.pending == nil || len(c.started) == 0 || userCode != c.started[0].UserCode {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	return c.pending, nil
}

func (c *deviceCore) PollDeviceAuthorization(context.Context, string, string, string) (*domain.DeviceAuthorization, error) {
	return c.poll, c.pollErr
}

func (c *deviceCore) DenyDeviceAuthorization(_ context.Context, d core.DeviceDenial) error {
	c.denials = append(c.denials, d)
	return nil
}

func (c *deviceCore) ApproveDeviceAuthorization(_ context.Context, a core.DeviceApproval) error {
	c.approved = append(c.approved, a)
	return nil
}

func (c *deviceCore) AuthenticateClient(_ context.Context, ref, secret string) error {
	if ref == "ref-1" && secret == "s3cret" {
		return nil
	}
	return core.ErrInvalidClientSecret
}

func (c *deviceCore) ValidateSession(context.Context, string, string) (*domain.Session, error) {
	return nil, core.ErrSessionInvalid
}

type deviceHarness struct {
	t       *testing.T
	a       *Adapter
	fc      *deviceCore
	now     time.Time
	cookies []*http.Cookie
}

func newDeviceHarness(t *testing.T) *deviceHarness {
	t.Helper()
	cli := testClient(func(app *domain.ClientApp) {
		app.ID, app.ClientID, app.ClientType = "ref-cli", "cli", domain.ClientAppTypePublic
		app.RedirectURIs = nil
		app.AllowedGrantTypes = []string{string(oidc.GrantTypeDeviceCode), "refresh_token"}
	})
	web := testClient(nil) // authorization_code and refresh_token: no device grant
	h := &deviceHarness{t: t, now: time.Now(), fc: &deviceCore{clients: map[string]*core.ProtocolClient{"cli": cli, "webapp": web}}}
	clock := func() time.Time { return h.now }
	a, err := New(Config{PublicURL: "http://sso.example", AllowInsecureHTTP: true, Logger: quiet, Now: clock}, h.fc, oidcstore.NewMemory(clock))
	require.NoError(t, err)
	h.a = a
	return h
}

// do sends a request as the HTTP server would (realm in the context), with
// the cookies the adapter set so far, and keeps the new ones.
func (h *deviceHarness) do(method, target string, form url.Values) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, target, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range h.cookies {
		r.AddCookie(c)
	}
	r = r.WithContext(WithRealm(r.Context(), Realm{ID: "realm-1", Name: "acme"}))
	w := httptest.NewRecorder()
	h.a.Handler().ServeHTTP(w, r)
	h.cookies = append(h.cookies, w.Result().Cookies()...)
	return w
}

func oauthError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &e), w.Body.String())
	return e.Error
}

func TestDevice_AuthorizationEndpoint(t *testing.T) {
	h := newDeviceHarness(t)

	w := h.do(http.MethodPost, "/oidc/device_authorization", url.Values{"client_id": {"cli"}, "scope": {"openid profile offline_access admin:all"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var resp oidc.DeviceAuthorizationResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Regexp(t, `^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`, resp.UserCode)
	require.Equal(t, "http://sso.example/r/acme/oidc/device", resp.VerificationURI)
	require.Equal(t, resp.VerificationURI+"?user_code="+resp.UserCode, resp.VerificationURIComplete)
	require.Equal(t, 5, resp.Interval)
	require.InDelta(t, 600, resp.ExpiresIn, 1)

	require.Len(t, h.fc.started, 1)
	got := h.fc.started[0]
	require.Equal(t, resp.DeviceCode, got.DeviceCode)
	require.Equal(t, strings.ReplaceAll(resp.UserCode, "-", ""), got.UserCode, "the core gets the canonical user code")
	require.Equal(t, "ref-cli", got.ClientRef)
	require.Equal(t, []string{"openid", "profile", "offline_access"}, got.Scopes, "scopes the client may not have are dropped")

	w = h.do(http.MethodPost, "/oidc/device_authorization", url.Values{"client_id": {"webapp"}, "client_secret": {"s3cret"}, "scope": {"openid"}})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Equal(t, "unauthorized_client", oauthError(t, w))
	w = h.do(http.MethodPost, "/oidc/device_authorization", url.Values{"client_id": {"cli"}, "scope": {"profile"}})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Equal(t, "invalid_scope", oauthError(t, w))
}

func TestDevice_CodePageThenCancel(t *testing.T) {
	h := newDeviceHarness(t)
	w := h.do(http.MethodPost, "/oidc/device_authorization", url.Values{"client_id": {"cli"}, "scope": {"openid"}})
	require.Equal(t, http.StatusOK, w.Code)
	var resp oidc.DeviceAuthorizationResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	// The link of verification_uri_complete fills the form in, nothing more.
	w = h.do(http.MethodGet, "/oidc/device?user_code="+url.QueryEscape(resp.UserCode), nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `value="`+resp.UserCode+`"`)

	w = h.do(http.MethodPost, "/oidc/device", url.Values{"user_code": {"BCDF-BCDF"}})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "wrong or has expired")

	// Case and dash do not matter.
	typed := strings.ToLower(strings.ReplaceAll(resp.UserCode, "-", " "))
	w = h.do(http.MethodPost, "/oidc/device", url.Values{"user_code": {typed}})
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "/r/acme/oidc/login", loc.Path)
	id := loc.Query().Get("id")
	ctx := WithRealm(context.Background(), Realm{ID: "realm-1", Name: "acme"})
	ar, err := h.a.loadAuthRequest(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "dev-1", ar.DeviceID)
	require.Equal(t, "cli", ar.ClientID)
	require.Empty(t, ar.RedirectURI)

	// Cancel on the sign-in page: the device's request is denied, nobody
	// is sent to a redirect URI.
	w = h.do(http.MethodGet, "/oidc/login?id="+url.QueryEscape(id)+"&cancel=1", nil)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "Device not signed in")
	require.Len(t, h.fc.denials, 1)
	require.Equal(t, "dev-1", h.fc.denials[0].ID)
	require.Equal(t, "the user cancelled the login", h.fc.denials[0].Reason)
	_, err = h.a.loadAuthRequest(ctx, id)
	require.ErrorIs(t, err, errAuthRequestNotFound, "a reload cannot decide again")
}

func TestDevice_TokenPolling(t *testing.T) {
	h := newDeviceHarness(t)
	poll := func() *httptest.ResponseRecorder {
		h.now = h.now.Add(6 * time.Second) // past the interval
		return h.do(http.MethodPost, "/oidc/token", url.Values{
			"grant_type": {string(oidc.GrantTypeDeviceCode)}, "client_id": {"cli"}, "device_code": {"dc-1"},
		})
	}
	pending := &domain.DeviceAuthorization{ID: "dev-1", Status: domain.DeviceAuthorizationPending, ExpiresAt: h.now.Add(time.Hour)}

	h.fc.poll = pending
	w := poll()
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Equal(t, "authorization_pending", oauthError(t, w))

	w = h.do(http.MethodPost, "/oidc/token", url.Values{
		"grant_type": {string(oidc.GrantTypeDeviceCode)}, "client_id": {"cli"}, "device_code": {"dc-1"},
	})
	require.Equal(t, "slow_down", oauthError(t, w), "polled again within the interval")

	h.fc.poll = &domain.DeviceAuthorization{ID: "dev-1", Status: domain.DeviceAuthorizationDenied, ExpiresAt: h.now.Add(time.Hour)}
	require.Equal(t, "access_denied", oauthError(t, poll()))

	h.fc.poll = &domain.DeviceAuthorization{ID: "dev-1", Status: domain.DeviceAuthorizationPending, ExpiresAt: h.now}
	require.Equal(t, "expired_token", oauthError(t, poll()))

	h.fc.poll, h.fc.pollErr = nil, core.ErrDeviceAuthorizationNotFound
	require.Equal(t, "invalid_grant", oauthError(t, poll()))

	w = h.do(http.MethodPost, "/oidc/token", url.Values{
		"grant_type": {string(oidc.GrantTypeDeviceCode)}, "client_id": {"webapp"}, "client_secret": {"s3cret"}, "device_code": {"dc-1"},
	})
	require.Equal(t, "unauthorized_client", oauthError(t, w), "a client without the grant gets nothing")
}

func TestCanonicalUserCode(t *testing.T) {
	require.Equal(t, "BCDFGHJK", canonicalUserCode("bcdf-ghjk"))
	require.Equal(t, "BCDFGHJK", canonicalUserCode(" BCDF GHJK "))
	require.Equal(t, "", canonicalUserCode("0000"))
}
