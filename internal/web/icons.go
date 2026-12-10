package web

import (
	"embed"
	"io"
	"net/http"
	"path"
	"strconv"
)

// The site's icons: the brand mark as favicon.svg (which follows the browser's light or dark theme), a 32 px PNG,
// the same in an .ico, and a 180 px touch icon. They are made from assets/brand by ui/scripts/build.mjs, which
// also checks them, and are served for every page the process answers (its own pages, the interface, the
// reference pages and the error pages), whether or not the interface is built in. They are same-origin images, so
// the policy's default-src allows them as it stands. They are public files with no secret in them, cached for a day
// (not for a year: the names do not hold a hash).

//go:embed icons
var iconFiles embed.FS

var iconTypes = map[string]string{
	"/favicon.svg":          "image/svg+xml",
	"/favicon-32.png":       "image/png",
	"/favicon.ico":          "image/x-icon",
	"/apple-touch-icon.png": "image/png",
}

// serveIcon answers a GET or HEAD for one of the icons, and reports whether it did.
func serveIcon(w http.ResponseWriter, r *http.Request) bool {
	ct, ok := iconTypes[path.Clean("/"+r.URL.Path)]
	if !ok || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	f, err := iconFiles.Open("icons" + path.Clean("/"+r.URL.Path))
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return false
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method == http.MethodGet {
		w.Write(b)
	}
	return true
}
