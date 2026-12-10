package ppp

import (
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// L2TPv6MaxMTU is the largest PPP MTU an L2TP tunnel over a 1500-byte IPv6 path carries.
const L2TPv6MaxMTU = 1440

// L2TPv4DefaultMTU is the PPP MTU auto means over an IPv4 underlay, and L2TPv6DefaultMTU over an
// IPv6 one, whose header is 20 bytes bigger (A-730).
const (
	L2TPv4DefaultMTU = 1450
	L2TPv6DefaultMTU = L2TPv4DefaultMTU - 20
)

// L2TPDefaultMTU is max-mtu and max-mru auto for a tunnel over the given family.
func L2TPDefaultMTU(v6 bool) int {
	if v6 {
		return L2TPv6DefaultMTU
	}
	return L2TPv4DefaultMTU
}

// L2TP is an L2TPv2 client with a PPP session inside.
var L2TP = schema.Object{
	Path: L2TPPath, Title: "L2TP clients", Kind: schema.Collection, Key: "name",
	Help:     "An L2TPv2 client over UDP, with the kernel carrying the data and pppd the PPP session inside. Its server's address is looked up on every attempt, and an underlay route keeps the tunnel's own packets out of it.",
	Validate: validateL2TP,
	Fields: concat(
		[]schema.Field{
			req("name", schema.IfName, restart, general, "The PPP interface's name."),
			f("disabled", yesNo, false, restart, general, "Ends the session and the tunnel, with a CDN and a StopCCN, and keeps the config."),
			req("connect-to", schema.HostOrIP, restart, general, "The server: an address, or a name looked up on every attempt."),
			f("connect-family", schema.Enum("any", "ipv4", "ipv6"), "any", restart, general, "Which of a name's addresses to try, each in turn."),
			f("l2tp-udp-port", schema.Int(1, 65535), 1701, restart, general, "The server's UDP port."),
			f("src-address", schema.Canonical(80, canonLocal), nil, restart, "Underlay", "The tunnel socket's source: an address on this box. <interface> and <interface>@<pool> are refused for now."),
			f("underlay-gateway", schema.IP, nil, live, "Underlay", "A host route to the server by this gateway, put in before dialling."),
			f("underlay-interface", schema.IfName, nil, live, "Underlay", "A host route to the server out of this interface."),
			f("underlay-table", routing.TableRef, "main", live, "Underlay", "The host route's table, with underlay-fallback=yes. A strict underlay has a table of its own."),
			f("underlay-distance", distance, 1, live, "Underlay", "The host route's distance."),
			f("underlay-fallback", yesNo, false, live, "Underlay", "no: the host route goes in a managed table of the client's own, underlay-<name>, with a blackhole behind it and a rule for this box's own packets to the server, so the tunnel goes by its underlay or nowhere. yes: the route goes in underlay-table, and with the underlay gone the tunnel may follow another way out."),
			req("user", schema.String(255), restart, "Authentication", "The login."),
			f("password", schema.Secret, nil, restart, "Authentication", "Write-only. Reaches pppd through a pipe, never argv or a file."),
			f("host-name", schema.String(64), "flintwall", restart, general, "Our Host Name AVP. Mandatory in the protocol, and not the system identity, which stays off WAN links."),
			f("hello-interval", schema.Or(seconds, "none"), 60, restart, "Keepalive", "L2TP hellos, which find a dead tunnel and keep NAT mappings alive."),
			f("max-retries", positive, 5, restart, "Keepalive", "Retries of a control message before the tunnel is given up."),
			f("random-source-port", yesNo, true, restart, "Tunnel", "A random UDP source port. Off is 1701, which some servers and NATs insist on."),
			f("retry-timeout", schema.Duration(100*time.Millisecond, time.Minute), "1s", restart, "Tunnel", "The first wait for a control message's ack, doubling on each retry."),
			f("window-size", schema.Int(1, 65535).In("count"), 4, restart, "Tunnel", "Our Receive Window Size AVP: control messages the server may have unacked."),
			f("framing-caps", schema.Set(schema.Enum("sync", "async"), 2), []any{"sync", "async"}, restart, "Tunnel", "Our Framing Capabilities AVP."),
			f("reorder-timeout", schema.Duration(0, time.Minute), "0s", restart, "Tunnel", "How long out-of-order data waits to be put in order, with sequencing. 0 is off."),
		},
		mtuFields("auto", schema.Or(schema.Int(576, 1500).In("bytes"), "auto")),
		lcpFields(30),
		retryFields(),
		authFields(),
		routeFields4(false),
		routeFields6(),
		sessionFields(),
	),
	Status: concatSt(commonStatus(),
		st("peer-host-name", schema.FromNetwork(anyStr), "The server's Host Name AVP, its equivalent of an AC name. Chosen by whoever answers."),
		st("peer-vendor-name", schema.FromNetwork(anyStr), "Its Vendor Name AVP, if sent."),
		st("peer-firmware-revision", anyStr, "Its Firmware Revision AVP, if sent."),
		st("peer-address", schema.LinkIP, "Where the server answers from."),
		st("peer-port", schema.Gauge("count"), "Its UDP port. Left out when it could not be read."),
		st("tunnel-local-address", schema.LinkIP, "The tunnel socket's source."),
		st("tunnel-local-port", schema.Gauge("count"), "Its port. Left out when it could not be read."),
		st("peer-framing-caps", anyStr, "sync, async."),
		st("peer-bearer-caps", anyStr, "digital, analog, if sent."),
		st("peer-receive-window", schema.Gauge("count"), "Its Receive Window Size, 4 if not sent. Left out when it could not be read."),
		st("local-tunnel-id", schema.ID, "Ours. Left out when it could not be read."),
		st("peer-tunnel-id", schema.ID, "The server's. Left out when it could not be read."),
		st("local-session-id", schema.ID, "Ours. Left out when it could not be read."),
		st("peer-session-id", schema.ID, "The server's. Left out when it could not be read."),
		st("control-retransmits", schema.Counter("count"), "Control messages sent again for want of an ack, on the tunnel up now."),
		st("control-rx-dropped", schema.Counter("count"), "Control frames and messages dropped before they were used, on the tunnel up now: another tunnel's id, a sequence number outside the window or seen already, or a message that failed the checks. A count that climbs is a peer that is spoofing, reordering or broken."),
		st("rx-seq-discards", schema.Counter("count"), "Sequence errors, from the kernel."),
		st("rx-oos-packets", schema.Counter("packets"), "Out of sequence, from the kernel."),
		st("send-sequencing", yesNo, "Whether the kernel puts sequence numbers on our data, which follows the server's own."),
		st("recv-sequencing", yesNo, "Whether the kernel drops the server's data without sequence numbers."),
		st("rx-errors", schema.Counter("count"), "From the kernel's L2TP session."),
		st("tx-errors", schema.Counter("count"), "From the kernel's L2TP session."),
		st("last-result-code", schema.FromNetwork(anyStr), "The last StopCCN's or CDN's result, decoded."),
		st("last-error-code", schema.FromNetwork(anyStr), "Its error code, decoded."),
		st("last-error-message", schema.FromNetwork(anyStr), "Its message."),
		st("peer-protocol-version", anyStr, "Its Protocol Version AVP."),
		st("rx-cookie-discards", schema.Counter("count"), "Data with the wrong cookie, from the kernel."),
		st("rx-invalid", schema.Counter("count"), "Data the kernel couldn't take as L2TP."),
		st("resolved-connect-to", anyStr, "The address this attempt used."),
		st("underlay-route-state", anyStr, "off, installed, or withheld with why."),
		st("underlay-mode", anyStr, "strict, with the table the route is in; fallback, with underlay-table; or off, with no underlay-* setting."),
		st("effective-max-mtu", anyStr, "The max-mtu in use, and where it came from: explicit, or the default for the underlay's family."),
		st("effective-max-mru", anyStr, "The max-mru in use, and where it came from."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "monitor", Help: "Returns the status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow},
		schema.Action{Name: "reconnect", Help: "Ends the session and the tunnel, and dials again now.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow},
	},
}

// L2TPSession is the history of L2TP sessions.
var L2TPSession = schema.Object{
	Path: L2TPSessionPath, Title: "L2TP sessions", Kind: schema.Collection, View: true,
	Help: "One row per session of each L2TP client, kept across reboots.",
	Status: concatSt(sessionStatus(),
		st("peer-host-name", schema.FromNetwork(anyStr), "Which server."),
		st("peer-address", schema.LinkIP, "Its address."),
		st("peer-port", schema.Gauge("count"), "Its port. Left out when it could not be read."),
		st("result-code", anyStr, "How it ended, if the protocol said."),
	),
}

func validateL2TP(c *schema.RowCheck) {
	shared(c)
	name := c.Row.Get("name").Str()
	gw, ui := c.Row.Get("underlay-gateway").Str(), c.Row.Get("underlay-interface").Str()
	if ui == name {
		c.Error("E-L2TP-1", "underlay-interface", "itself", "the tunnel's own packets can't go through the tunnel")
	}
	to, literal := netip.ParseAddr(c.Row.Get("connect-to").Str())
	fam := c.Get("connect-family").Str()
	for _, fl := range []string{"underlay-gateway", "src-address"} {
		a, err := netip.ParseAddr(c.Row.Get(fl).Str())
		if err != nil {
			continue
		}
		if literal == nil && a.Is4() != to.Is4() {
			c.Error("E-L2TP-2", fl, "family", fmt.Sprintf("%s is another family from connect-to %s", fl, to))
		}
		if fam == "ipv4" && !a.Is4() || fam == "ipv6" && a.Is4() {
			c.Error("E-L2TP-2", fl, "family", fl+" is another family from what connect-family allows")
		}
	}
	if literal == nil && (fam == "ipv4" && !to.Is4() || fam == "ipv6" && to.Is4()) {
		c.Error("E-L2TP-2", "connect-family", "family", "connect-to is an address of the other family")
	}
	under := gw != "" || ui != ""
	if c.Get("add-default-route").Bool() && !under && c.Get("default-route-table").Str() == "main" {
		c.Warn("W-L2TP-1", "add-default-route", "no-underlay", "a default in main through the tunnel can take the tunnel's own packets, with no underlay route to the server")
	}
	if s := c.Row.Get("src-address").Str(); s != "" && !isLiteral(s) {
		c.Error("E-L2TP-4", "src-address", "form-not-built", "the <interface> and <interface>@<pool> forms aren't resolved for a tunnel's socket yet, so only a literal address is taken")
	} else if s != "" && !addressInConfig(c.Config, s) {
		c.Warn("W-L2TP-2", "src-address", "not-local", "no /ip/address puts "+s+" on the box, so dialling waits for it")
	}
	for _, a := range c.Get("allow").Items() {
		if a.Str() == "pap" {
			c.Warn("W-L2TP-3", "allow", "pap-in-clear", "with pap allowed, the password can cross the underlay in the clear: L2TP has no encryption")
		}
	}
	// Over IPv6 the tunnel costs about 60 bytes: IPv6 40, UDP 8, L2TP up to 8 and PPP's 2 to 4. The
	// default 1450 fits a 1500 path over IPv4 and not over IPv6, where full-size packets are lost
	// (measured against an independent server: 1450-byte DF pings didn't cross, both families).
	if v6 := (literal == nil && to.Is6()) || fam == "ipv6"; v6 {
		for _, fl := range []string{"max-mtu", "max-mru"} {
			if v := c.Get(fl); !v.IsWord("auto") && v.Int() > L2TPv6MaxMTU {
				c.Warn("W-L2TP-5", fl, "ipv6-underlay", fmt.Sprintf("%s %d is too big for an IPv6 underlay of 1500, whose overhead is about 60 bytes: %d fits", fl, v.Int(), L2TPv6MaxMTU))
			}
		}
	}
	hello := c.Get("hello-interval")
	if hello.IsWord("none") && under {
		c.Warn("W-L2TP-4", "hello-interval", "no-hellos", "with no hellos, NAT mappings on the underlay can expire and a dead tunnel goes unnoticed until LCP echoes fail")
	}
	if hello.IsWord("none") && c.Get("keepalive-timeout").IsWord("none") && c.Row.Get("lcp-echo-interval").IsZero() {
		c.Warn("W-L2TP-4", "keepalive-timeout", "nothing-checks", "with no hellos and no LCP echoes, nothing finds a dead link")
	}
	if t := c.Get("underlay-table").Str(); t != "main" && t != "local" && t != "default" {
		if _, ok := c.Config.Row("/routing/table", t); !ok {
			c.Error("E-PPP-8", "underlay-table", "no-such-table", "no /routing/table row "+t)
		}
	}
	if under && !c.Get("underlay-fallback").Bool() && !c.Row.Get("underlay-table").IsZero() {
		c.Warn("W-L2TP-6", "underlay-table", "strict", "with underlay-fallback=no the host route goes in "+UnderlayTableName(name)+", the client's own table, and underlay-table isn't used")
	}
}

// UnderlayTableName is the managed table a strict underlay's host route is in (A-751).
func UnderlayTableName(client string) string { return routing.UnderlayPrefix + client }

// StrictUnderlay says whether an L2TP client's underlay is strict: an underlay-* setting and
// underlay-fallback=no, so its host route has a managed table and a rule of its own (A-751).
func StrictUnderlay(get func(string) schema.Value) bool {
	return (get("underlay-gateway").Str() != "" || get("underlay-interface").Str() != "") && !get("underlay-fallback").Bool()
}

// UnderlayMode is the underlay-mode status: which table the host route is in, and whether the
// tunnel may leave another way with the underlay gone.
func UnderlayMode(get func(string) schema.Value, c *schema.Config) string {
	switch {
	case get("underlay-gateway").Str() == "" && get("underlay-interface").Str() == "":
		return "off"
	case StrictUnderlay(get):
		return "strict, table " + UnderlayTableName(get("name").Str())
	}
	t := get("underlay-table").Str()
	if c != nil {
		if r, ok := c.Row("/routing/table", t); ok {
			t = r.Get("name").Str()
		}
	}
	return "fallback, table " + t
}

// canonLocal takes an address of this box in one of A-107's three forms.
func canonLocal(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", errString("a zone isn't taken here")
		}
		return a.Unmap().String(), nil
	}
	if atPool.MatchString(s) || ifnameRe.MatchString(s) {
		return s, nil
	}
	return "", errString("must be an address, <interface> or <interface>@<pool>")
}

var ifnameRe = regexpMust(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

func addressInConfig(c *schema.Config, s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr() == a {
			return true
		}
	}
	return false
}

func isLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func regexpMust(s string) *regexp.Regexp { return regexp.MustCompile(s) }
