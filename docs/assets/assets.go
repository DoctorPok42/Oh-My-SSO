// Package assets embeds the banner images of docs/assets in the binaries, so
// that the IdP can serve them (the Open Graph image of a link preview).
package assets

import "embed"

//go:embed banner-light.png banner-dark.png
var FS embed.FS
