package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/docs/assets"
)

func TestOGImage(t *testing.T) {
	get := func(target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		newLoginGuardServer(&denyingLimiter{}).Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		return rec
	}
	light, err := assets.FS.ReadFile("banner-light.png")
	require.NoError(t, err)
	dark, err := assets.FS.ReadFile("banner-dark.png")
	require.NoError(t, err)

	rec := get("/og-image.png")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "image/png", rec.Header().Get("Content-Type"))
	require.Equal(t, light, rec.Body.Bytes(), "light by default")
	require.Equal(t, dark, get("/og-image.png?theme=dark").Body.Bytes())
	require.Equal(t, light, get("/og-image.png?theme=other").Body.Bytes())

	head := httptest.NewRecorder()
	newLoginGuardServer(&denyingLimiter{}).Router().ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/og-image.png", nil))
	require.Equal(t, http.StatusOK, head.Code)
	require.Equal(t, "image/png", head.Header().Get("Content-Type"))
}
