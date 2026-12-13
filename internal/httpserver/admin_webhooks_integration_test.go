package httpserver_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/webhook"
)

// receiver is an endpoint that records the webhooks it gets.
type receiver struct {
	mu     sync.Mutex
	got    []*http.Request
	bodies [][]byte
	status int
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.got = append(rc.got, r)
	rc.bodies = append(rc.bodies, body)
	w.WriteHeader(rc.status)
}

// The webhooks of the audit log in the Admin API, end to end: an entry
// written by the console is posted, signed, to the endpoint.
func TestAdmin_Integration_Webhooks(t *testing.T) {
	e, at := userImportEnv(t)
	ctx := context.Background()
	rc := &receiver{status: http.StatusNoContent}
	endpoint := httptest.NewServer(rc)
	t.Cleanup(endpoint.Close)
	const realm = "/api/v1/realms/demo"
	call := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		return e.call(t, at, method, realm+path, body)
	}
	deliver := func() {
		t.Helper()
		_, err := e.webhooks.DeliverDue(ctx, webhook.New(true))
		require.NoError(t, err)
	}

	status, out := call(http.MethodPost, "/webhooks", map[string]any{"url": "ftp://siem.example"})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)
	status, out = call(http.MethodPost, "/webhooks", map[string]any{"url": endpoint.URL, "events": []string{"user.nope"}})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)

	status, out = call(http.MethodPost, "/webhooks", map[string]any{"url": endpoint.URL + "/hook", "events": []string{"user.invited"}})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	id := out["id"].(string)
	secret := out["secret"].(string)
	require.Regexp(t, `^whsec_`, secret)
	status, out = call(http.MethodGet, "/webhooks", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Len(t, out["items"], 1)
	require.NotContains(t, out["items"].([]any)[0], "secret", "shown once")

	// An invitation is posted, signed with the secret.
	status, out = e.call(t, at, http.MethodPost, realm+"/users", map[string]any{"email": "wanda@example.test"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	deliver()
	require.Len(t, rc.got, 1)
	req := rc.got[0]
	require.Equal(t, "/hook", req.URL.Path)
	ts, err := strconv.ParseInt(req.Header.Get("webhook-timestamp"), 10, 64)
	require.NoError(t, err)
	sig, err := service.SignWebhook(secret, req.Header.Get("webhook-id"), ts, rc.bodies[0])
	require.NoError(t, err)
	require.Equal(t, sig, req.Header.Get("webhook-signature"))
	require.Contains(t, string(rc.bodies[0]), `"type":"user.invited"`)

	status, out = call(http.MethodGet, "/webhooks/"+id+"/deliveries", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.EqualValues(t, 1, out["total"])
	first := out["items"].([]any)[0].(map[string]any)
	require.Equal(t, "delivered", first["status"])
	require.EqualValues(t, http.StatusNoContent, first["response_status"])
	require.Equal(t, false, first["can_resend"])

	// The endpoint fails: the delivery waits for its next attempt, and
	// "send again" posts it at once.
	rc.status = http.StatusInternalServerError
	status, out = e.call(t, at, http.MethodPost, realm+"/users", map[string]any{"email": "xena@example.test"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	deliver()
	status, out = call(http.MethodGet, "/webhooks/"+id+"/deliveries", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	failed := out["items"].([]any)[0].(map[string]any)
	require.Equal(t, "pending", failed["status"])
	require.EqualValues(t, http.StatusInternalServerError, failed["response_status"])
	rc.status = http.StatusOK
	status, out = call(http.MethodPost, "/webhooks/"+id+"/deliveries/"+failed["id"].(string)+"/resend", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	deliver()
	status, out = call(http.MethodGet, "/webhooks/"+id+"/deliveries", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "delivered", out["items"].([]any)[0].(map[string]any)["status"])

	// The same entry as a Discord message.
	status, out = call(http.MethodPatch, "/webhooks/"+id, map[string]any{"format": "fax"})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)
	require.Equal(t, "format", out["field"])
	status, out = call(http.MethodPatch, "/webhooks/"+id, map[string]any{"format": "discord"})
	require.Equal(t, http.StatusBadRequest, status, "a Discord message to another address is lost: %v", out)
	require.Equal(t, "url", out["field"])
	status, out = call(http.MethodPatch, "/webhooks/"+id, map[string]any{"format": "teams"})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "teams", out["format"])
	status, out = e.call(t, at, http.MethodPost, realm+"/users", map[string]any{"email": "yuki@example.test"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	deliver()
	require.Contains(t, string(rc.bodies[len(rc.bodies)-1]), `"AdaptiveCard"`)

	// The image of the chat messages: an https address, or nothing.
	const demoSettings = "/api/v1/realms/demo/settings"
	for _, bad := range []string{"http://acme.example/logo.png", "ftp://acme.example/logo.png"} {
		status, out = e.call(t, at, http.MethodPatch, demoSettings, map[string]any{"webhook_image_url": bad})
		require.Equal(t, http.StatusBadRequest, status, "%v", out)
		require.Equal(t, "webhook_image_url", out["field"])
	}
	status, out = e.call(t, at, http.MethodPatch, demoSettings, map[string]any{"webhook_image_url": " https://acme.example/logo.png "})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "https://acme.example/logo.png", out["webhook_image_url"])
	status, out = e.call(t, at, http.MethodPatch, demoSettings, map[string]any{"webhook_image_url": ""})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "", out["webhook_image_url"])

	// The alerts' webhook has a format too, JSON until told otherwise.
	const settings = "/api/v1/realms/master/settings"
	status, out = e.call(t, at, http.MethodGet, settings, nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "json", out["alert_webhook_format"])
	status, out = e.call(t, at, http.MethodPatch, settings, map[string]any{"alert_webhook_format": "discord"})
	require.Equal(t, http.StatusOK, status, "no address yet: %v", out)
	require.Equal(t, "discord", out["alert_webhook_format"])
	status, out = e.call(t, at, http.MethodPatch, settings, map[string]any{"alert_webhook_url": "https://hooks.example.test/x"})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)
	require.Equal(t, "alert_webhook_url", out["field"])

	// A new secret, then off, then gone.
	status, out = call(http.MethodPost, "/webhooks/"+id+"/secret", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.NotEqual(t, secret, out["secret"])
	status, out = call(http.MethodPatch, "/webhooks/"+id, map[string]any{"enabled": false})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, false, out["enabled"])
	status, out = call(http.MethodDelete, "/webhooks/"+id, nil)
	require.Equal(t, http.StatusNoContent, status, "%v", out)
	status, _ = call(http.MethodGet, "/webhooks/"+id, nil)
	require.Equal(t, http.StatusNotFound, status)
}
