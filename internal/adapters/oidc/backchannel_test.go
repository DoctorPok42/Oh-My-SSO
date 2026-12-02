package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A back-channel logout URI is set by a realm administrator: by default it
// must not let them make the IdP post to its private network.
func TestOutboundHTTPClient_PrivateNetworks(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	_, err := newOutboundHTTPClient(time.Second, false).Post(ts.URL, "application/x-www-form-urlencoded", nil)
	require.ErrorContains(t, err, "is not a public address")

	resp, err := newOutboundHTTPClient(time.Second, true).Post(ts.URL, "application/x-www-form-urlencoded", nil)
	require.NoError(t, err, "allowed by the operator (BACKCHANNEL_LOGOUT_PRIVATE_NETWORKS)")
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}
