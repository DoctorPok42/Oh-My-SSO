package httpserver_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/ent/auditlog"
	"sso.internal/sso/ent/clientapp"
	"sso.internal/sso/ent/instancesettings"
	"sso.internal/sso/internal/core/audit"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// Device authorization grant (RFC 8628): the device gets a code, the user
// types it in a browser, signs in and approves; the device polls /token.
func TestOIDC_Integration_DeviceFlow(t *testing.T) {
	e := setupOIDCTestEnv(t)
	ctx := e.ctx()
	// The SPA (public, profile + offline_access) may also sign devices in.
	require.NoError(t, e.ent.ClientApp.Update().Where(clientapp.ClientID(spaClientID)).
		SetAllowedGrantTypes([]string{"authorization_code", "refresh_token", deviceGrant}).Exec(ctx))
	// One poll per second: the slow_down marker lives in Valkey, in real time.
	n, err := e.ent.InstanceSettings.Update().Where(instancesettings.RealmID(e.realm.ID)).SetDevicePollIntervalSeconds(1).Save(ctx)
	require.NoError(t, err)
	if n == 0 {
		require.NoError(t, e.ent.InstanceSettings.Create().SetRealmID(e.realm.ID).SetDevicePollIntervalSeconds(1).Exec(ctx))
	}
	e.clock.Advance(time.Minute + time.Second) // past the settings cache

	post := func(t *testing.T, endpoint string, form url.Values) (int, map[string]any) {
		t.Helper()
		resp, err := e.ts.Client().PostForm(endpoint, form)
		require.NoError(t, err)
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	start := func(t *testing.T) (deviceCode, userCode, complete string) {
		t.Helper()
		status, body := post(t, e.realmURL+"/oidc/device_authorization", url.Values{
			"client_id": {spaClientID}, "scope": {"openid profile offline_access"}})
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.Equal(t, e.realmURL+"/oidc/device", body["verification_uri"])
		require.EqualValues(t, 1, body["interval"])
		require.EqualValues(t, 600, body["expires_in"])
		return body["device_code"].(string), body["user_code"].(string), body["verification_uri_complete"].(string)
	}
	poll := func(t *testing.T, deviceCode string) (int, map[string]any) {
		t.Helper()
		time.Sleep(1100 * time.Millisecond) // the interval
		return post(t, e.realmURL+"/oidc/token", url.Values{
			"grant_type": {deviceGrant}, "client_id": {spaClientID}, "device_code": {deviceCode}})
	}
	// approve: the user types the code, signs in, then answers the device's
	// consent page; it returns the last page.
	approve := func(t *testing.T, complete, userCode, decision string) string {
		t.Helper()
		b := e.newBrowser(t)
		_, page := b.page(complete)
		require.Contains(t, page, `value="`+userCode+`"`, "the link fills the code in")
		resp, _ := b.postForm(e.realmURL+"/oidc/device", url.Values{"user_code": {strings.ToLower(userCode)}})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		loginURL := resp.Request.URL.String()
		require.True(t, strings.HasPrefix(loginURL, e.realmURL+"/oidc/login?id="), loginURL)
		status, body := b.postJSON(e.realmURL+"/auth/login", map[string]any{
			"identifier": "alice", "password": oidcPassword, "client_id": spaClientID})
		require.Equal(t, http.StatusOK, status, "login: %v", body)
		_, consent := b.page(loginURL)
		require.Contains(t, consent, "A device asks to sign in", "always asked, with the warning")
		action, form := consentForm(t, consent)
		form.Set("decision", decision)
		_, last := b.postForm(e.ts.URL+action, form)
		return last
	}
	count := func(action string) int {
		n, err := e.ent.AuditLog.Query().Where(auditlog.Action(action)).Count(ctx)
		require.NoError(t, err)
		return n
	}

	t.Run("discovery announces the endpoint and the grant", func(t *testing.T) {
		resp, err := e.ts.Client().Get(e.realmURL + "/.well-known/openid-configuration")
		require.NoError(t, err)
		defer resp.Body.Close()
		var disc map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&disc))
		require.Equal(t, e.realmURL+"/oidc/device_authorization", disc["device_authorization_endpoint"])
		require.Contains(t, disc["grant_types_supported"], deviceGrant)
	})

	t.Run("approved: tokens once, then a working refresh token", func(t *testing.T) {
		deviceCode, userCode, complete := start(t)
		status, body := poll(t, deviceCode)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "authorization_pending", body["error"])
		_, body = post(t, e.realmURL+"/oidc/token", url.Values{
			"grant_type": {deviceGrant}, "client_id": {spaClientID}, "device_code": {deviceCode}})
		require.Equal(t, "slow_down", body["error"], "polled again within the interval")

		consentsBefore := count(audit.ConsentGranted)
		require.Contains(t, approve(t, complete, userCode, "allow"), "Device signed in")
		require.Equal(t, 1, count(audit.DeviceApproved))
		require.Equal(t, consentsBefore, count(audit.ConsentGranted), "a device's approval is not a stored consent")

		status, body = poll(t, deviceCode)
		require.Equal(t, http.StatusOK, status, "%v", body)
		require.NotEmpty(t, body["access_token"])
		require.NotEmpty(t, body["id_token"])
		refresh, _ := body["refresh_token"].(string)
		require.NotEmpty(t, refresh, "offline_access")

		status, body = poll(t, deviceCode)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"], "one set of tokens per approval")

		status, body = post(t, e.realmURL+"/oidc/token", url.Values{
			"grant_type": {"refresh_token"}, "client_id": {spaClientID}, "refresh_token": {refresh}})
		require.Equal(t, http.StatusOK, status, "%v", body)
	})

	t.Run("denied on the consent page", func(t *testing.T) {
		deviceCode, userCode, complete := start(t)
		require.Contains(t, approve(t, complete, userCode, "deny"), "Device not signed in")
		require.Equal(t, 1, count(audit.DeviceDenied))
		status, body := poll(t, deviceCode)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "access_denied", body["error"])
	})

	t.Run("a wrong code, and a client without the grant", func(t *testing.T) {
		b := e.newBrowser(t)
		resp, page := b.postForm(e.realmURL+"/oidc/device", url.Values{"user_code": {"BCDF-GHJK"}})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Contains(t, page, "wrong or has expired")

		req, err := http.NewRequest(http.MethodPost, e.realmURL+"/oidc/device_authorization",
			strings.NewReader(url.Values{"scope": {"openid"}}.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(webClientID, e.webSecret)
		r, err := e.ts.Client().Do(req)
		require.NoError(t, err)
		defer r.Body.Close()
		require.Equal(t, http.StatusBadRequest, r.StatusCode)
	})
}
