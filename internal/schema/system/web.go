package system

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/web/tlsopts"
)

// Paths of the web and API services (A-145, A-1362), and of the API tokens the API needs.
const (
	WebServicePath = "/system/service/web"
	APIServicePath = "/system/service/api"
	APITokenPath   = "/system/user/api-token"
)

var tlsName = schema.Matching(64, `^[A-Za-z0-9_]+$`, "must be a Go TLS name, such as TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 or X25519MLKEM768")

// webService builds one of the two services from one field list: api has no redirect, HSTS, Host
// check or sessions, as a bearer token isn't a session.
func webService(api bool) schema.Object {
	title, path := "Web service", WebServicePath
	help := "The HTTPS web UI, served by its own process. Who can reach it is the firewall zones' management, which this reads."
	disabled := false
	if api {
		title, path, disabled = "API service", APIServicePath, true
		help = "The REST API over HTTPS, for bearer tokens. Who can reach it is the firewall zones' management, which this reads."
	}
	f := func(name string, t schema.Type, def any, grp, h string) schema.Field {
		return schema.Field{Name: name, Type: t, Default: def, Impact: live, Group: grp, Help: h}
	}
	var fields []schema.Field
	add := func(fs ...schema.Field) { fields = append(fields, fs...) }
	add(
		f("disabled", schema.Bool, disabled, general, "Keep the configuration, but don't run it. "+map[bool]string{false: "The web UI is served over HTTPS.", true: "Off by default: with this on, the REST API is not served over HTTPS to bearer tokens. Serving it is refused while no API token exists."}[api]),
		f("port", schema.Int(1, 65535), 443, general, "The HTTPS port. The firewall's management row follows."),
		f("listen-address", schema.Set(AddressOrInterface, 32), nil, general, "Addresses to bind, or interfaces whose addresses it follows. Empty is every address. The firewall still decides who reaches them."),
		f("address-family", schema.Enum("any", "inet", "inet6"), "any", general, "Which families it listens on."),
		f("allowed-from", schema.Set(SourceOrAlias, 64), nil, general, "Prefixes or aliases: narrows who in the allowed zones can reach it and log in, in the firewall's management row and in the login check. Empty is the whole zone."),
	)
	if !api {
		add(f("max-sessions", schema.Int(1, 1000), 20, general, "Logged-in web sessions at once."))
	}
	add(
		f("certificate", schema.Or(schema.Ref(CertPath), Management), Management, "TLS", "The certificate served. management is the box CA's certificate for its names and addresses. A new one applies without a restart."),
		f("tls-version", schema.Enum("1.2", "1.3"), "1.2", "TLS", "The lowest TLS version accepted."),
		f("tls-ciphers", schema.List(tlsName, 32), nil, "TLS", "TLS 1.2 suites, by Go's names. Empty is Go's default. TLS 1.3's aren't configurable, and the order is ignored."),
		f("tls-curves", schema.List(tlsName, 8), nil, "TLS", "Key exchange groups, by Go's names. Empty is Go's default, which includes the post-quantum hybrid. The order is ignored."),
	)
	if !api {
		add(
			f("web-shell", schema.Bool, false, "Sessions", "Let a web session open the root shell in the browser's terminal. Off by default, and turned on only from SSH or the console. It still needs the shell permission, and is audited like a shell from SSH."),
			f("http-redirect", schema.Bool, false, "HTTP", "Listen on http-port only to redirect to HTTPS and answer certificate challenges. It never serves content, and redirects only to a name the Host check accepts."),
			f("http-port", schema.Int(1, 65535), 80, "HTTP", "The redirect's port. The firewall opens it only while http-redirect is on."),
			f("hsts", schema.Bool, false, "HTTP", "Send Strict-Transport-Security. A browser then refuses a certificate it doesn't trust, with no way to click through."),
			f("hsts-max-age", schema.Duration(5*time.Minute, 730*24*time.Hour), "365d", "HTTP", "How long a browser remembers it. Never includeSubDomains, never preload."),
			f("session-lifetime", schema.Duration(5*time.Minute, 7*24*time.Hour), "12h", "Sessions", "The longest a login lasts. The idle limit is the user's inactivity-timeout."),
			f("allowed-hosts", schema.Set(schema.String(253), 32), nil, "HTTP", "Extra names the browser may use for the box, beyond its own names and addresses."),
		)
	}
	if api {
		add(f("mcp", schema.Bool, false, general, "Serve the MCP endpoint at /mcp on the API listener so an AI assistant can use the same tokens and permissions as the REST API. Off by default."))
	}
	add(
		f("max-connections", schema.Int(1, 10000), 256, "Limits", "Open connections, all sources."),
		f("per-source-max-connections", schema.Int(1, 1000), 32, "Limits", "Open connections per source address. An IPv6 source counts by its lockout-ipv6-prefix."),
		f("login-rate", schema.Int(1, 1000).In("count/min"), 10, "Limits", map[bool]string{false: "Failed logins per source per minute before more are refused unchecked, with 429.", true: "Bad bearer tokens per source per minute before more are refused unchecked, with 429."}[api]),
		f("request-log", schema.Enum("none", "refused", "all"), "refused", "Limits", map[bool]string{false: "Which of the web service's requests are written to the log.", true: "Which of the API's requests, REST and MCP, are written to the log."}[api]),
	)
	if api {
		// A-5711: the per-token request rate, REST and MCP together, applied to a token once it is authenticated.
		add(
			f("token-request-rate", schema.Int(0, 100000).In("count/min"), 6000, "Limits", "Requests each API token may make a minute, REST and MCP together, after it is authenticated; more are refused with 429 and the seconds to wait. 0 is no limit. The default is high, so a busy client that worked before still works: lower it for a token driven by an assistant or a script you do not trust to pace itself."),
			f("token-request-burst", schema.Int(1, 100000).In("count"), 1000, "Limits", "Requests a token may make at once, beyond its rate, before the rate holds it."),
		)
	}
	add(
		f("force", schema.Bool, false, general, "Allow the service to run with no zone naming it. Only the local console then reaches a box with every service unbound."),
	)
	str := func(n, h string) schema.StatusField {
		return schema.StatusField{Name: n, Type: schema.String(256), Help: h}
	}
	list := func(n, h string) schema.StatusField {
		return schema.StatusField{Name: n, Type: schema.List(schema.String(256), 0), Help: h}
	}
	status := []schema.StatusField{
		{Name: "state", Type: schema.StateWords("starting=info,running=ok,disabled=off,failed=error"), Help: "starting, running, disabled or failed."},
		list("listening-on", "Addresses and ports open, per family, as the kernel has them."),
		list("allowed-zones", "Zones whose management names the service."),
		{Name: "effective-prefixes", Type: schema.List(schema.String(256), 4096), Help: "What allowed-from leaves, as prefixes (an alias is shown as what it holds now, and as its name when it holds more than 4096), or the words the whole of and the zones when it is not set."},
		{Name: "certificate-expires-at", Type: schema.Time, Help: "When the certificate in use ends. Left out while none is loaded."},
		str("certificate-name", "The name of the certificate served. Left out while none is loaded."),
		str("certificate-fingerprint", "The SHA-256 fingerprint of the certificate served, to check a browser's warning against on first use. Left out while none is loaded."),
		list("certificate-names", "The names and addresses the certificate served is made for. Left out while none is loaded."),
		list("effective-ciphers", "The TLS 1.2 suites that will be offered."),
		list("effective-curves", "The key exchange groups that will be offered."),
		list("urls", "https://<address>:<port>/ for each listening address and the host name."),
		{Name: "refused-host", Type: schema.Counter("count"), Help: "Requests refused for a Host header the service does not answer to, since the web process started. Left out until the process has reported."},
		{Name: "refused-origin", Type: schema.Counter("count"), Help: "Requests refused for an Origin that is not the service's own, since the web process started. Left out until the process has reported."},
		{Name: "refused-csrf", Type: schema.Counter("count"), Help: "Requests refused for a missing or wrong anti-forgery token, since the web process started. Left out until the process has reported."},
		{Name: "refused-rate", Type: schema.Counter("count"), Help: "Requests refused over the login or bad-token rate, since the web process started. Left out until the process has reported."},
		{Name: "refused-connection-limit", Type: schema.Counter("count"), Help: "Connections closed at accept for the open-connection limits, since the web process started. Left out until the process has reported."},
		{Name: "refused-handshake", Type: schema.Counter("count"), Help: "TLS handshakes refused, since the web process started. Left out until the process has reported."},
		{Name: "refused-bad-token", Type: schema.Counter("count"), Help: "Bearer tokens refused as bad, since the web process started. Left out until the process has reported."},
		// A-1565: which values hold this service's sockets and requests, as the web process was given them.
		str("shared-with", "The other service, when the two share their sockets (one port): a handshake then serves both, so their TLS settings and certificate agree, and each request is held to its own service's limits. Left out when this service's sockets are its own."),
		str("effective-tls-version", "The lowest TLS version a handshake on this service's sockets accepts."),
		{Name: "effective-max-connections", Type: schema.Gauge("count"), Help: "The open connections this service holds itself to."},
		{Name: "effective-per-source-max-connections", Type: schema.Gauge("count"), Help: "The open connections per source this service holds itself to: per-source-max-connections, held to a sixteenth of max-connections."},
		{Name: "accept-max-connections", Type: schema.Gauge("count"), Help: "The open connections each of this service's sockets takes before it refuses one at accept: this service's own, or on a socket both services share the larger of the two, as which service a connection is for is not known until its first request."},
		{Name: "accept-per-source-max-connections", Type: schema.Gauge("count"), Help: "The same per source."},
		{Name: "effective-login-rate", Type: schema.Gauge("count/min"), Help: map[bool]string{false: "The failed logins per source a minute this service takes before refusing more unchecked.", true: "The bad tokens per source a minute this service takes before refusing more unchecked."}[api]},
		str("effective-request-log", "Which of this service's requests are written to the log."),
		{Name: "pid", Type: schema.ID, Help: "The web process's id. Left out while none runs."},
		{Name: "uid", Type: schema.ID, Help: "The user id it runs as. Left out while none runs."},
		{Name: "started-at", Type: schema.Time, Help: "When the web process was started. Left out while none runs."},
		{Name: "restarts", Type: schema.Counter("count"), Help: "How many times it has been restarted since the core started."},
	}
	if api {
		status = append(status, schema.StatusField{Name: "refused-token-rate", Type: schema.Counter("count"), Help: "Requests refused because their token was over token-request-rate, all tokens, since the core started. Each token's own count is on the token."})
	}
	if !api {
		status = append(status[:4], append([]schema.StatusField{{Name: "active-sessions", Type: schema.Gauge("count"), Help: "Logged-in web sessions."}}, status[4:]...)...)
		status = append(status, list("effective-hosts", "Every name and address the Host check accepts."))
	}
	return schema.Object{
		Path: path, Title: title, Kind: schema.Singleton, Help: help, Fields: fields, Status: status,
		Actions:  []schema.Action{{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Restart the web process. Sessions are kept, so a browser reconnects without logging in."}},
		Validate: func(c *schema.RowCheck) { validateWeb(c, api) },
	}
}

// WebService and APIService are the two services (A-1530 to A-1534).
var (
	WebService = webService(false)
	APIService = webService(true)
)

func serviceName(api bool) string {
	if api {
		return "api"
	}
	return "web"
}

func validateWeb(c *schema.RowCheck, api bool) {
	svc := serviceName(api)
	on := !c.Get("disabled").Bool()
	// E-WEB-1: only when disabled was set to no, as a fresh box has no zone naming the service yet.
	if v := c.Row.Get("disabled"); !v.IsZero() && !v.Bool() && !c.Get("force").Bool() {
		named := false
		for _, z := range c.Config.Rows(fwschema.ZonePath) {
			named = named || !z.Get("disabled").Bool() && fwschema.ZoneManages(z, svc)
		}
		if !named {
			c.Error("E-WEB-1", "disabled", "no-zone", "no zone's management names "+svc+", so nothing can reach it: name it on a zone, or set force")
		}
	}
	if api && on && !apiTokensExist(c.Config) {
		// A restore whose token rows were removed, as their secrets did not come with a text export, lands
		// here: the API needs a token, or to be off (A-5731).
		c.Error("E-WEB-8", "disabled", "no-token", "no API token exists to authenticate the API: create one in /system/user/api-token first, or set disabled=yes here. A token restored from a plain export has no secret: restore from /export show-secrets or a backup with secrets to keep its original secret, or set secret=auto on it rather than removing it")
	}
	// E-WEB-12 (A-5600): the MCP endpoint rides the API listener, so it needs the API service on.
	if api && c.Get("mcp").Bool() && !on {
		c.Error("E-WEB-12", "mcp", "api-disabled", "mcp needs the API service: set disabled to no on the api service first, or turn mcp off")
	}
	suites := c.Get("tls-ciphers").Items()
	for _, it := range suites {
		if _, insecure, found := tlsopts.Suite(it.Str()); !found {
			c.Error("E-WEB-2", "tls-ciphers", "unknown", it.Str()+" is not a TLS 1.2 suite Go offers: use one of its names, such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
		} else if insecure {
			c.Error("E-WEB-2", "tls-ciphers", "insecure", it.Str()+" is a suite Go lists as insecure")
		}
	}
	curves := c.Get("tls-curves").Items()
	for _, it := range curves {
		if _, ok := tlsopts.Curve(it.Str()); !ok {
			c.Error("E-WEB-2", "tls-curves", "unknown", it.Str()+" is not a key exchange group Go knows: "+strings.Join(tlsopts.CurveNames(), ", "))
		}
	}
	if c.Get("tls-version").Str() == "1.2" {
		for _, it := range suites {
			if _, _, found := tlsopts.Suite(it.Str()); found && !tlsopts.AEAD(it.Str()) {
				c.Warn("W-WEB-1", "tls-ciphers", "non-aead", it.Str()+" is not an authenticated-encryption suite: prefer GCM or ChaCha20")
				break
			}
		}
	}
	if len(curves) > 0 && !slices.ContainsFunc(curves, func(v schema.Value) bool { return tlsopts.PostQuantum(v.Str()) }) {
		c.Warn("W-WEB-5", "tls-curves", "post-quantum", "leaves out every post-quantum hybrid, such as X25519MLKEM768")
	}
	if ref := c.Get("certificate").Str(); ref != Management {
		r, ok := c.Config.Row(CertPath, ref)
		switch {
		case !ok:
			c.Error("E-WEB-3", "certificate", "missing", "no certificate is called "+ref)
		case r.Get("disabled").Bool():
			c.Error("E-WEB-3", "certificate", "disabled", "certificate "+ref+" is disabled")
		case r.Get("trusted").Bool():
			c.Error("E-WEB-3", "certificate", "trusted", "certificate "+ref+" is a trusted CA, with no key to serve")
		case (r.Get("source").Str() == "imported" || r.Get("source").Str() == "csr") && r.Get("private-key").IsZero():
			c.Error("E-WEB-3", "certificate", "no-key", "certificate "+ref+" has no private key, so it can't be served")
		}
	}
	for _, it := range c.Get("allowed-from").Items() {
		if _, err := netip.ParsePrefix(it.Str()); err == nil {
			if pr, _ := netip.ParsePrefix(it.Str()); pr.Bits() == 0 {
				c.Warn("W-WEB-6", "allowed-from", "everywhere", it.Str()+" does nothing beyond the zone")
			}
			continue
		}
		if !aliasNamed(c.Config, it.Str()) {
			c.Error("E-WEB-4", "allowed-from", "alias", "no alias is called "+it.Str())
		}
	}
	for _, it := range c.Get("listen-address").Items() {
		if _, err := netip.ParseAddr(it.Str()); err == nil {
			continue
		}
		if !interfaceNamed(c.Config, it.Str()) {
			c.Warn("W-WEB-4", "listen-address", "no-interface", "no row defines "+it.Str()+", so it listens there only once an interface of this name has addresses")
		}
	}
	if on {
		for _, z := range c.Config.Rows(fwschema.ZonePath) {
			if !z.Get("disabled").Bool() && fwschema.ZoneManages(z, svc) && fwschema.RoleOf(z) == fwschema.RoleWAN {
				c.Warn("W-WEB-2", "disabled", "wan", "zone "+z.Get("name").Str()+" is a wan zone, so the internet can reach the "+svc+" service")
				break
			}
		}
	}
	// E-WEB-5: web and api on one port share its sockets, so they must bind alike.
	otherPath := APIServicePath
	if api {
		otherPath = WebServicePath
	}
	orow := singletonRow(c.Config, otherPath)
	oget := func(n string) schema.Value {
		if v := orow.Get(n); !v.IsZero() {
			return v
		}
		if o := c.Registry.Object(otherPath); o != nil {
			if f := o.Field(n); f != nil {
				return f.DefaultValue()
			}
		}
		return schema.Value{}
	}
	if on && !oget("disabled").Bool() && oget("port").Int() == c.Get("port").Int() {
		// When they share a port they share its sockets, so they bind alike (E-WEB-5). On separate ports each
		// has sockets, TLS settings and a certificate of its own (A-1565).
		if !sameItems(oget("listen-address"), c.Get("listen-address")) || oget("address-family").Str() != c.Get("address-family").Str() {
			c.Error("E-WEB-5", "port", "shared-listener", "web and api share port "+c.Get("port").String()+", so their listen-address and address-family must agree")
		}
		// E-WEB-13 (A-1565): one handshake on a shared socket serves both before the path is known, so the
		// certificate and TLS settings cannot differ there. Raised on the row being checked, naming both values.
		web, other := svc, "api"
		if api {
			other = "web"
		}
		for _, n := range []string{"certificate", "tls-version", "tls-ciphers", "tls-curves"} {
			mine, theirs := c.Get(n), oget(n)
			same := mine.Str() == theirs.Str()
			if n == "tls-ciphers" || n == "tls-curves" {
				same = sameItems(mine, theirs)
			}
			if !same {
				c.Error("E-WEB-13", n, "shared-handshake", fmt.Sprintf("web and api share port %s, where one TLS handshake serves both before the path is known, but %s is %s on %s and %s on %s: set the same on both, or give them separate ports",
					c.Get("port").String(), n, shownValue(mine), web, shownValue(theirs), other))
			}
		}
		// W-WEB-8 (A-5744): the limits differ on a shared listener, where the socket takes the larger of the two at
		// accept and each request is held to its own service's. Said once, on the web row, naming each difference;
		// nothing is refused.
		if !api {
			var diffs []string
			first := ""
			for _, n := range []string{"max-connections", "per-source-max-connections", "login-rate", "request-log"} {
				if mine, theirs := c.Get(n), oget(n); mine.String() != theirs.String() {
					if first == "" {
						first = n
					}
					diffs = append(diffs, fmt.Sprintf("%s is %s on web and %s on api", n, strings.Trim(mine.String(), `"`), strings.Trim(theirs.String(), `"`)))
				}
			}
			if len(diffs) > 0 {
				c.Warn("W-WEB-8", first, "shared-limits", fmt.Sprintf("web and api share port %s, where a connection is taken at the larger of their limits and each request is then held to its own service's, but %s",
					c.Get("port").String(), strings.Join(diffs, "; ")))
			}
		}
	}
	// E-WEB-9: the firewall opens a shared port to the zones of both services, so a zone that names one
	// and not the other would reach the other too: the two name the same zones, or use two ports (A-2061).
	if on && !oget("disabled").Bool() && oget("port").Int() == c.Get("port").Int() {
		if only := zonesNamingOnlyOne(c.Config); len(only) > 0 {
			c.Error("E-WEB-9", "port", "shared-zones", "web and api share port "+c.Get("port").String()+", which the firewall opens to the zones of both, but "+strings.Join(only, ", ")+" names only one of them: name the same zones for both, or give them separate ports")
		}
	}
	if !api {
		if c.Get("http-redirect").Bool() && c.Get("http-port").Int() == c.Get("port").Int() {
			c.Error("E-WEB-6", "http-port", "same-port", "http-port is the same as port: set the redirect to another port")
		}
		for _, it := range c.Get("allowed-hosts").Items() {
			if _, err := schema.HostOrIP.Normalize(it.Str()); err != nil {
				c.Error("E-WEB-7", "allowed-hosts", "name", it.Str()+" must be a DNS name or an IP address")
			}
		}
		if c.Get("hsts").Bool() && c.Get("certificate").Str() == Management {
			c.Warn("W-WEB-3", "hsts", "own-ca", "the certificate is the box CA's, which browsers don't trust until the CA is installed; with HSTS they then refuse the page outright")
		}
	}
	if on {
		for _, it := range c.Get("listen-address").Items() {
			a, err := netip.ParseAddr(it.Str())
			if err != nil || a.IsLoopback() {
				continue
			}
			if !addressInAllowedZones(c.Config, a, svc) {
				c.Warn("W-WEB-7", "listen-address", "no-zone", it.Str()+" is on no interface in a zone that names "+svc+", so nothing can reach it")
			}
		}
	}
}

// shownValue is a setting's value as a message names it: a list joined, and an empty one as Go's default.
func shownValue(v schema.Value) string {
	if items := v.Items(); items != nil || v.IsZero() {
		var out []string
		for _, it := range items {
			out = append(out, it.Str())
		}
		if len(out) == 0 {
			return "empty (Go's default)"
		}
		return strings.Join(out, ",")
	}
	return v.Str()
}

// zonesNamingOnlyOne lists the enabled zones whose management names web or api and not both, as
// "zone NAME (web only)".
func zonesNamingOnlyOne(cfg *schema.Config) []string {
	var out []string
	for _, z := range cfg.Rows(fwschema.ZonePath) {
		if z.Get("disabled").Bool() {
			continue
		}
		w, a := fwschema.ZoneManages(z, "web"), fwschema.ZoneManages(z, "api")
		if w != a {
			only := "web"
			if a {
				only = "api"
			}
			out = append(out, "zone "+z.Get("name").Str()+" ("+only+" only)")
		}
	}
	sort.Strings(out)
	return out
}

func sameItems(a, b schema.Value) bool {
	x, y := a.Items(), b.Items()
	if len(x) != len(y) {
		return false
	}
	for _, i := range x {
		if !slices.ContainsFunc(y, func(v schema.Value) bool { return v.Str() == i.Str() }) {
			return false
		}
	}
	return true
}

// apiTokensExist says whether any API token is configured: the API's only credential.
func apiTokensExist(cfg *schema.Config) bool {
	for _, r := range cfg.Rows(APITokenPath) {
		if !r.Get("disabled").Bool() {
			return true
		}
	}
	return false
}

// addressInAllowedZones says whether an interface in a zone naming the service holds the address.
func addressInAllowedZones(cfg *schema.Config, a netip.Addr, svc string) bool {
	ifs := map[string]bool{}
	for _, z := range cfg.Rows(fwschema.ZonePath) {
		if z.Get("disabled").Bool() || !fwschema.ZoneManages(z, svc) {
			continue
		}
		for _, it := range z.Get("interfaces").Items() {
			ifs[it.Str()] = true
		}
	}
	for _, p := range cfg.Paths() {
		if p != "/ip/address" && p != "/ipv6/address" {
			continue
		}
		for _, r := range cfg.Rows(p) {
			if pr, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && pr.Addr() == a && ifs[r.Get("interface").Str()] {
				return true
			}
		}
	}
	return false
}
