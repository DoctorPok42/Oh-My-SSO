package httpserver

import (
	"net/http"

	"sso.internal/sso/docs/assets"
	"sso.internal/sso/internal/adapters/uikit"
)

// ogImageCache: the image never changes while the process runs, and a link
// preview crawler fetches it rarely.
const ogImageCache = "public, max-age=86400"

// mountOGImage serves GET /og-image.png, the banner of the README, for an
// og:image / twitter:image tag (<meta property="og:image" content="https://sso.example.com/og-image.png">).
// ?theme=dark gives the dark one, anything else the light one. No page links
// it by itself.
func (s *Server) mountOGImage() {
	// HEAD too: some link preview bots probe with it.
	s.router.MethodFunc(http.MethodGet, "/og-image.png", handleOGImage)
	s.router.MethodFunc(http.MethodHead, "/og-image.png", handleOGImage)
}

func handleOGImage(w http.ResponseWriter, r *http.Request) {
	name := "banner-light.png"
	if r.URL.Query().Get("theme") == "dark" {
		name = "banner-dark.png"
	}
	data, err := assets.FS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	uikit.Serve(w, r, "og/"+name, data, "image/png", ogImageCache)
}
