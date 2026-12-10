package firewall

import (
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// The web and API services' paths and defaults as the firewall reads them (A-1530). The compiler,
// the simulator, the failsafe and the port check all read the services here, so the port a
// management row opens and the port the listener binds cannot drift apart.
const (
	WebServicePath = "/system/service/web"
	APIServicePath = "/system/service/api"
	// DefaultWebPort is the HTTPS port, and DefaultRedirectPort the redirect's.
	DefaultWebPort      = 443
	DefaultRedirectPort = 80
)

// MgmtServicePath is a management service's path: ssh, web or api. Others have none here.
func MgmtServicePath(name string) string {
	switch name {
	case "ssh":
		return "/system/service/ssh"
	case "web":
		return WebServicePath
	case "api":
		return APIServicePath
	}
	return ""
}

// WebEnabled says whether web or api is on. With no row, the defaults: web on, api off.
func WebEnabled(c *schema.Config, name string) bool {
	if r, ok := c.Row(MgmtServicePath(name), schema.SingletonID); ok {
		if v := r.Get("disabled"); !v.IsZero() {
			return !v.Bool()
		}
	}
	return name == "web"
}

// WebPorts is the TCP ports a management row opens for web or api, sorted: the HTTPS port, and for
// web the redirect's only while http-redirect is on. A service that is off opens none.
func WebPorts(c *schema.Config, name string) []int {
	if !WebEnabled(c, name) {
		return nil
	}
	port := DefaultWebPort
	r, ok := c.Row(MgmtServicePath(name), schema.SingletonID)
	if ok {
		if v := r.Get("port"); !v.IsZero() {
			port = int(v.Int())
		}
	}
	out := []int{port}
	if name == "web" && ok && r.Get("http-redirect").Bool() {
		rp := DefaultRedirectPort
		if v := r.Get("http-port"); !v.IsZero() {
			rp = int(v.Int())
		}
		out = append(out, rp)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ServiceAllowedFrom is a management service's allowed-from items: prefixes and alias names. Empty
// is the whole zone.
func ServiceAllowedFrom(c *schema.Config, name string) []string {
	r, ok := c.Row(MgmtServicePath(name), schema.SingletonID)
	if !ok {
		return nil
	}
	var out []string
	for _, it := range r.Get("allowed-from").Items() {
		out = append(out, it.Str())
	}
	return out
}

// WebRedirectPort is the port the web service's plain redirect listens on, or 0 while it is off.
// ACME's http-01 responder yields that port to it (A-1534).
func WebRedirectPort(c *schema.Config) int {
	ps := WebPorts(c, "web")
	if len(ps) < 2 {
		return 0
	}
	r, _ := c.Row(WebServicePath, schema.SingletonID)
	if v := r.Get("http-port"); !v.IsZero() {
		return int(v.Int())
	}
	return DefaultRedirectPort
}
