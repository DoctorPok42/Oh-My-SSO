package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetadataSourceFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("<EntityDescriptor/>"))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", metadataMaxBytes+1)))
		default:
			http.Redirect(w, r, "/ok", http.StatusFound)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	t.Run("public addresses only: the test server is loopback", func(t *testing.T) {
		_, err := NewMetadataSource(false).Fetch(ctx, "https://127.0.0.1:1/ok")
		require.Error(t, err)
	})
	t.Run("http is refused unless private networks are allowed", func(t *testing.T) {
		_, err := NewMetadataSource(false).Fetch(ctx, srv.URL+"/ok")
		require.ErrorContains(t, err, "https")
	})
	src := NewMetadataSource(true)
	t.Run("fetches", func(t *testing.T) {
		data, err := src.Fetch(ctx, srv.URL+"/ok")
		require.NoError(t, err)
		require.Equal(t, "<EntityDescriptor/>", string(data))
	})
	t.Run("too large", func(t *testing.T) {
		_, err := src.Fetch(ctx, srv.URL+"/big")
		require.ErrorContains(t, err, "larger")
	})
	t.Run("no redirect", func(t *testing.T) {
		_, err := src.Fetch(ctx, srv.URL+"/moved")
		require.ErrorContains(t, err, "HTTP 302")
	})
}
