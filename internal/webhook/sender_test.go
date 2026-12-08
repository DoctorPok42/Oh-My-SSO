package webhook_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/webhook"
)

func TestSender(t *testing.T) {
	ctx := context.Background()
	var got *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusNoContent)
		case "/moved":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	local := webhook.New(true) // httptest listens on 127.0.0.1

	status, err := local.PostWebhook(ctx, srv.URL+"/ok", map[string]string{"webhook-id": "d-1"}, []byte(`{"type":"x"}`))
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, status)
	require.Equal(t, http.MethodPost, got.Method)
	require.Equal(t, "application/json", got.Header.Get("Content-Type"))
	require.Equal(t, "d-1", got.Header.Get("webhook-id"))
	require.JSONEq(t, `{"type":"x"}`, string(body))

	status, err = local.PostWebhook(ctx, srv.URL+"/fail", nil, nil)
	require.Error(t, err)
	require.Equal(t, http.StatusInternalServerError, status)

	status, err = local.PostWebhook(ctx, srv.URL+"/moved", nil, nil)
	require.Error(t, err, "a redirect is not followed")
	require.Equal(t, http.StatusFound, status)

	// By default the IdP posts to public addresses only. The error does not
	// repeat the URL: its query string may hold a key.
	status, err = webhook.New(false).PostWebhook(ctx, srv.URL+"/ok?api-key=s3cret", nil, nil)
	require.ErrorContains(t, err, "not a public address")
	require.NotContains(t, err.Error(), "s3cret")
	require.Zero(t, status)
}
