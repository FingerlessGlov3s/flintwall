package web

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func sortStrings(s []string) { sort.Strings(s) }

// Headers the web process owns between the browser and the core. Whatever a client sends under these
// names is dropped, and the process sets them itself, so a browser cannot say who it is, which
// channel it came by or what its source address is (A-1532).
const (
	HeaderToken      = "X-Flintwall-Web-Token"
	HeaderBearer     = "X-Flintwall-Web-Bearer"
	HeaderSource     = "X-Flintwall-Web-Source"
	HeaderLocal      = "X-Flintwall-Web-Local"
	HeaderCSRF       = "X-Flintwall-CSRF"
	HeaderBackground = "X-Flintwall-Background"
)

// internalHeaders are removed from every request on its way to the core.
var internalHeaders = []string{"X-Flintwall-Session", "X-Flintwall-Via", HeaderToken, HeaderBearer, HeaderSource, HeaderLocal,
	"Cookie", "Authorization", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded"}

// safeMethod says whether a method changes nothing.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// zoneDecoded is a host with the zone of a bracketed IPv6 address in one spelling: the URL parser gives an
// Origin's zone decoded ([fe80::1%eth0]) and a browser sends the Host's percent-encoded ([fe80::1%25eth0]),
// so the same page's origin is compared as its own (A-5470). Anything else is as it was.
func zoneDecoded(h string) string {
	end := strings.IndexByte(h, ']')
	if !strings.HasPrefix(h, "[") || end < 0 {
		return h
	}
	if i := strings.Index(h[:end], "%25"); i >= 0 {
		return h[:i] + "%" + h[i+3:]
	}
	return h
}

// SameOrigin is the origin check for a request (A-1532). A browser says where a request came from in
// Sec-Fetch-Site and Origin; the request passes if the first says same-origin or none (typed in), or,
// where a browser sends neither, if Origin is the request's own. A client that sends neither is not a
// browser, and the CSRF token, which only a page of ours can know, covers it. same-site is refused
// as well as cross-site, as a sibling name on the same site is not this origin. An upgrade needs an
// Origin that is our own: a WebSocket from another page would otherwise carry the cookie.
func SameOrigin(r *http.Request) bool {
	upgrade := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	site := r.Header.Get("Sec-Fetch-Site")
	origin := r.Header.Get("Origin")
	ownOrigin := func() bool {
		if origin == "" {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return false
		}
		return strings.EqualFold(zoneDecoded(u.Host), zoneDecoded(r.Host))
	}
	if upgrade && !ownOrigin() {
		return false
	}
	switch site {
	case "same-origin":
		return true
	case "none":
		return !upgrade
	case "":
		if origin == "" {
			return true
		}
		return ownOrigin()
	}
	return false
}

// SecurityHeaders are on every response (A-1532). hsts is the Strict-Transport-Security value, empty
// for none. Cache-Control is no-store except on assets the caller marks cacheable by setting it first.
func SecurityHeaders(h http.Header, hsts string) {
	set := func(k, v string) {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
	// connect-src names the event and terminal sockets: a WebSocket of the page's own host is 'self'.
	set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	set("X-Content-Type-Options", "nosniff")
	set("Referrer-Policy", "no-referrer")
	set("Cross-Origin-Opener-Policy", "same-origin")
	set("Cross-Origin-Resource-Policy", "same-origin")
	set("Permissions-Policy", permissionsPolicy)
	set("Cache-Control", "no-store")
	h.Del("Server")
	if hsts != "" {
		h.Set("Strict-Transport-Security", hsts)
	}
}

// permissionsPolicy turns every feature off.
var permissionsPolicy = func() string {
	f := []string{"accelerometer", "autoplay", "camera", "clipboard-read", "display-capture", "encrypted-media", "fullscreen", "geolocation",
		"gyroscope", "hid", "idle-detection", "magnetometer", "microphone", "midi", "payment", "picture-in-picture", "publickey-credentials-get",
		"screen-wake-lock", "serial", "usb", "web-share", "xr-spatial-tracking"}
	slices.Sort(f)
	for i := range f {
		f[i] += "=()"
	}
	return strings.Join(f, ", ")
}()

// CookieName is the session cookie. The __Host- prefix makes a browser refuse it unless it is
// Secure, has Path=/ and names no Domain.
const CookieName = "__Host-flintwall"

// SessionCookie is the cookie that holds a session's token: a browser session cookie, with no
// Max-Age, as the core holds the real limits.
func SessionCookie(token string) *http.Cookie {
	return &http.Cookie{Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

// ClearCookie ends the cookie in the browser.
func ClearCookie() *http.Cookie {
	c := SessionCookie("")
	c.MaxAge = -1
	return c
}

// HSTSValue is the header's value for a max-age in seconds: never includeSubDomains, never preload.
func HSTSValue(seconds int) string {
	if seconds <= 0 {
		return ""
	}
	return "max-age=" + strconv.Itoa(seconds)
}
