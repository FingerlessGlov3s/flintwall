// Package ppp declares the PPP WAN clients: /interface/pppoe-client and /interface/l2tp-client,
// each with its session history (interfaces-vpn-ppp.md). pppd runs both, so they share most of
// their settings, which are declared once here.
package ppp

import (
	"net/netip"
	"regexp"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

const (
	live    = schema.Live
	restart = schema.Restart
	general = "General"
)

func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

// watchable are the status fields a trigger's condition can watch (settings/triggers.md).
var watchable = map[string]bool{"status": true, "state": true, "mtu": true}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help, Watchable: watchable[name]}
}

func act(name, help string) schema.Action { return schema.Action{Name: name, Help: help} }

// Paths.
const (
	PPPoEPath        = "/interface/pppoe-client"
	PPPoESessionPath = "/interface/pppoe-client/session"
	L2TPPath         = "/interface/l2tp-client"
	L2TPSessionPath  = "/interface/l2tp-client/session"
)

var (
	anyStr   = schema.String(256)
	counter  = schema.Int(0, 1<<62)
	yesNo    = schema.Bool
	seconds  = schema.Int(1, 1<<31-1).In("s")
	positive = schema.Int(1, 1<<31-1)
	distance = schema.Int(1, 255)
	v4       = schema.IPType{Family: "ipv4"}

	timeOfDay  = schema.Or(schema.Matching(5, `^([01][0-9]|2[0-3]):[0-5][0-9]$`, "must be a time of day, HH:MM").WithSample("04:00"), "none")
	ifaceID    = schema.Or(schema.Canonical(39, canonInterfaceID).WithSample("::1:2:3:4"), "auto", "persistent", "from-ipv4")
	endpointRe = `^(null|local:[0-9a-fA-F]{1,40}|IP:[0-9.]{7,15}|MAC:[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}|magic:[0-9a-fA-F]{1,40}|phone:[0-9]{1,20})$`
	endpoint   = schema.Or(schema.Matching(64, endpointRe, "must be one of pppd's endpoint forms: null, local:<hex>, IP:<address>, MAC:<address>, magic:<hex> or phone:<digits>").WithSample("null"), "auto")
	allowT     = schema.Set(schema.Enum("mschap2", "mschap1", "chap", "pap"), 4)
	// PrefSrc6 is an IPv6 address, or <interface>@<pool> (A-106).
	PrefSrc6 = schema.Canonical(80, canonPrefSrc6).WithSample("2001:db8::1")
)

var atPool = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func canonPrefSrc6(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return "", errString("must be an IPv6 address with no zone, or <interface>@<pool>")
		}
		return a.String(), nil
	}
	if atPool.MatchString(s) {
		return s, nil
	}
	return "", errString("must be an IPv6 address, or <interface>@<pool> such as lo0@isp")
}

// canonInterfaceID takes an interface identifier written as an IPv6 address with nothing in
// its top 64 bits, such as ::1:2:3:4, which is how pppd's ipv6 option takes it.
func canonInterfaceID(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return "", errString("must be :: and a 64-bit interface identifier, such as ::1:2:3:4")
	}
	b := a.As16()
	for _, x := range b[:8] {
		if x != 0 {
			return "", errString("an interface identifier is the low 64 bits only, such as ::1:2:3:4")
		}
	}
	if a.IsUnspecified() {
		return "", errString("an interface identifier can't be zero")
	}
	return a.String(), nil
}

type errString string

func (e errString) Error() string { return string(e) }

// pppFields are the settings PPPoE and L2TP share, in the order the catalogue gives them.
func lcpFields(keepalive int) []schema.Field {
	return []schema.Field{
		f("keepalive-timeout", schema.Or(seconds, "none"), keepalive, restart, "Keepalive", "How long an unresponsive session takes to be declared dead: LCP echoes every 5 s. none sends none."),
		f("lcp-echo-interval", seconds, nil, restart, "Keepalive", "With lcp-echo-failure, overrides keepalive-timeout."),
		f("lcp-echo-failure", positive, nil, restart, "Keepalive", "Echoes unanswered before the session is dead."),
		f("lcp-echo-adaptive", yesNo, false, restart, "Keepalive", "Send an echo only when nothing was received since the last."),
		f("lcp-restart", seconds, 1, restart, "LCP", "Seconds between LCP requests. Lower than pppd's 3, so a peer that's back is found quickly."),
		f("lcp-max-configure", positive, nil, restart, "LCP", "Configure-Requests before giving up. Unset leaves the pppd default."),
		f("lcp-max-failure", positive, nil, restart, "LCP", "Configure-Naks before rejecting. Unset leaves the pppd default."),
		f("lcp-max-terminate", schema.Int(1, 1<<31-1), 1, restart, "LCP", "Terminate-Requests to a peer that's probably gone."),
		f("ipcp-restart", seconds, nil, restart, "IPCP", "Seconds between IPCP (IPv4) requests. Unset leaves the pppd default."),
		f("ipcp-max-configure", positive, nil, restart, "IPCP", "IPCP Configure-Requests sent before giving up. Unset leaves the pppd default."),
		f("ipcp-max-failure", positive, nil, restart, "IPCP", "IPCP Configure-Naks accepted before the request is rejected. Unset leaves the pppd default."),
		f("ipcp-max-terminate", positive, nil, restart, "IPCP", "IPCP Terminate-Requests sent to a peer that does not answer. Unset leaves the pppd default."),
		f("ipv6cp-restart", seconds, nil, restart, "IPv6CP", "Seconds between IPv6CP requests: shorter asks a slow concentrator again sooner. Unset leaves the pppd default."),
		f("ipv6cp-max-configure", positive, nil, restart, "IPv6CP", "IPv6CP Configure-Requests sent before giving up. Unset leaves the pppd default."),
		f("ipv6cp-max-failure", positive, nil, restart, "IPv6CP", "IPv6CP Configure-Naks accepted before the request is rejected. Unset leaves the pppd default."),
		f("ipv6cp-max-terminate", positive, nil, restart, "IPv6CP", "IPv6CP Terminate-Requests sent to a peer that does not answer. Unset leaves the pppd default."),
		f("pap-restart", seconds, nil, restart, "Authentication", "How long to wait for an answer to a PAP request. Unset leaves the pppd default."),
		f("pap-max-authreq", positive, nil, restart, "Authentication", "PAP requests before giving up. Unset leaves the pppd default."),
	}
}

// sessionFields are pppd's own limits and compression, and a local address to ask for.
func sessionFields() []schema.Field {
	return []schema.Field{
		f("max-session-time", schema.Or(schema.Duration(time.Second, 365*24*time.Hour), "unlimited"), "unlimited", restart, "Session", "Ends a session that has lasted this long. pppd's maxconnect."),
		f("idle-timeout", schema.Or(schema.Duration(time.Second, 365*24*time.Hour), "unlimited"), "unlimited", restart, "Session", "Ends a session with no traffic for this long. The supervisor then dials again."),
		f("active-filter", schema.String(1024), nil, restart, "Session", "A pcap filter: the packets that count as traffic for idle-timeout."),
		f("use-compression", yesNo, false, restart, "Compression", "Let CCP negotiate deflate or BSD compression. Off sends noccp."),
		f("vj-compression", yesNo, false, restart, "Compression", "Van Jacobson TCP/IP header compression. Off sends novj."),
		f("field-compression", yesNo, true, restart, "Compression", "Address, control and protocol field compression. Off sends noaccomp and nopcomp."),
		f("local-address", v4, nil, restart, "IPv4", "Ask the peer for this IPv4 address. It may give another, which is taken."),
	}
}

func retryFields() []schema.Field {
	return []schema.Field{
		f("reconnect-delay", schema.Duration(0, time.Minute), "1s", live, "Reconnect", "Wait before the first redial."),
		f("reconnect-max-delay", schema.Duration(time.Second, 10*time.Minute), "30s", live, "Reconnect", "The delay doubles on each failure, up to this."),
		f("maxfail", schema.Int(0, 1<<31-1), 0, live, "Reconnect", "Failed attempts before giving up. 0 never gives up."),
		f("reconnect-at", timeOfDay, "none", live, "Reconnect", "Ends the session and dials again at this time each day, so a forced reconnect can be at a quiet hour."),
	}
}

func mtuFields(def any, rng schema.Type) []schema.Field {
	return []schema.Field{
		f("max-mtu", rng, def, restart, "MTU", "pppd's mtu. The interface MTU is the least of this, max-mru and the peer's MRU."),
		f("mss-clamp", schema.Or(schema.Int(536, 65495).In("bytes"), "none", "pmtu"), "none", live, "Firewall", "Shorthand for a clamp in both directions, shown as a mangle row in compile."),
		f("max-mru", rng, def, restart, "MTU", "pppd's mru. Also limits the interface MTU."),
		f("mrru", schema.Or(schema.Int(1500, 65535), "none"), "none", restart, "Multilink", "Multilink reassembly on one link. The peer has to agree, and status says whether it did."),
		f("mp-short-seq", yesNo, false, restart, "Multilink", "12-bit multilink sequence numbers. Only with mrru."),
		f("mp-endpoint", endpoint, "auto", restart, "Multilink", "The endpoint discriminator, in pppd's form. auto leaves pppd's. Only with mrru."),
	}
}

func authFields() []schema.Field {
	return []schema.Field{
		f("allow", allowT, []any{"mschap2", "chap"}, restart, "Authentication", "Methods the peer may ask for. EAP is always refused. The default is the strong two: pap sends the password in clear and mschap1 is broken, so both are a choice to add."),
		f("use-peer-dns", schema.Enum("no", "yes", "exclusively"), "no", live, "DNS", "Whether offered DNS servers are used: yes puts them in /ip/dns/dynamic-server, after /ip/dns servers, while the session is up, and exclusively leaves /ip/dns servers out meanwhile. Offered servers show in dns-offered either way."),
	}
}

func routeFields4(addDefault bool) []schema.Field {
	return []schema.Field{
		f("use-ipv4", schema.Enum("no", "yes", "required"), "yes", restart, "IPv4", "no makes an IPv6-only session. required ends the session if IPCP doesn't open in 30 s."),
		f("peer-address-policy", schema.Enum("require", "optional"), "require", restart, "IPv4", "optional lets a peer that tells no address keep the session, with 10.64.64.64 for it."),
		f("add-default-route", yesNo, addDefault, live, "IPv4", "A default route through the session, as a dynamic /ip/route row."),
		f("default-route-distance", distance, 1, live, "IPv4", "Its distance."),
		f("default-route-table", routing.TableRef, "main", live, "IPv4", "Its table."),
		f("default-route-pref-src", v4, nil, live, "IPv4", "Its preferred source. Without one, the session's own address."),
		f("default-route-check", schema.Ref("/routing/check"), nil, live, "IPv4", "A /routing/check that keeps the default only while it's up, as a route's check does: for a session that stays up while what's past it is dead, which a keepalive doesn't see."),
	}
}

func routeFields6() []schema.Field {
	return []schema.Field{
		f("use-ipv6", schema.Enum("no", "yes", "required"), "yes", restart, "IPv6", "IPv6CP. required ends the session if IPv6CP doesn't open in 30 s."),
		f("peer-address-policy6", schema.Enum("require", "optional"), "require", restart, "IPv6", "optional lets a peer that tells no interface identifier keep the session."),
		f("ipv6-interface-id", ifaceID, "auto", restart, "IPv6", "Our IPv6CP identifier: auto, persistent across reconnects, from-ipv4, or written as ::1:2:3:4."),
		f("add-default-route6", yesNo, false, live, "IPv6", "A default route by the peer's link-local address, for a peer that sends no router advertisement."),
		f("default-route6-table", routing.TableRef, "main", live, "IPv6", "Its table."),
		f("default-route6-distance", distance, 1, live, "IPv6", "Its distance."),
		f("default-route6-pref-src", PrefSrc6, nil, live, "IPv6", "Its preferred source: an address, or <interface>@<pool>, which follows a delegated prefix."),
		f("default-route6-check", schema.Ref("/routing/check"), nil, live, "IPv6", "A /routing/check that keeps this default only while it's up. A default learned from router advertisements has none (see accept-ra-defrtr)."),
		f("accept-ra", yesNo, true, live, "IPv6", "Router advertisements from the peer: accept_ra 2, as forwarding is on, or 0."),
		f("accept-ra-defrtr", yesNo, true, live, "IPv6", "Whether a default route is learned from them."),
		f("ipv6-autoconf", yesNo, true, live, "IPv6", "A SLAAC address from their prefixes."),
		f("ra-default-metric", schema.Int(1, 1<<32-1), 1024, live, "IPv6", "The metric of a default route learned from advertisements."),
	}
}

// PPPoE is a PPPoE client.
var PPPoE = schema.Object{
	Path: PPPoEPath, Title: "PPPoE clients", Kind: schema.Collection, Key: "name",
	Help:     "A PPPoE client on one Ethernet-like interface, run by pppd with the kernel carrying the session. Routes it adds are dynamic rows of /ip/route and /ipv6/route, named for it.",
	Validate: validatePPPoE,
	Fields: concat(
		[]schema.Field{
			req("name", schema.IfName, restart, general, "The PPP interface's name. It vanishes on every disconnect, and config refers to it by name."),
			req("interface", schema.IfName, restart, general, "The Ethernet-like interface the session runs over."),
			f("disabled", yesNo, false, restart, general, "Ends the session, with a PADT, and keeps the config."),
			f("user", schema.String(255), nil, restart, "Authentication", "The login."),
			f("password", schema.Secret, nil, restart, "Authentication", "Write-only. Reaches pppd through a pipe, never argv or a file."),
			f("service-name", schema.String(255), nil, restart, "Discovery", "Empty accepts any service."),
			f("ac-name", schema.String(255), nil, restart, "Discovery", "Empty accepts any concentrator."),
			f("ac-mac", schema.MAC, nil, restart, "Discovery", "Take offers from this concentrator alone."),
			f("host-uniq", schema.Matching(64, `^([0-9a-fA-F]{2})+$`, "must be hex, an even number of digits").WithSample("0a0b"), nil, restart, "Discovery", "The Host-Uniq tag, in hex. Unset is the process id."),
			f("padi-timeout", seconds, 1, restart, "Discovery", "Initial discovery timeout, lower than pppd's 5."),
			f("padi-attempts", positive, 3, restart, "Discovery", "PADIs before an attempt fails."),
			f("vlan-priority", schema.Or(schema.Int(0, 7), "none"), "none", restart, "Discovery", "A priority on every PPPoE frame, through the parent VLAN's egress-qos-map, for ISPs that drop frames without one."),
		},
		mtuFields("auto", schema.Or(schema.Int(576, 1500).In("bytes"), "auto")),
		lcpFields(15),
		sessionFields(),
		retryFields(),
		authFields(),
		routeFields4(true),
		routeFields6(),
	),
	Status: concatSt(commonStatus(),
		st("service-name", schema.FromNetwork(anyStr), "The service accepted, from the PADS."),
		st("ac-name", schema.FromNetwork(anyStr), "The concentrator's name, from the hook's ACNAME."),
		st("ac-mac", anyStr, "The concentrator's MAC."),
		st("session-id", schema.ID, "The PPPoE session id."),
		st("ppp-max-payload", anyStr, "What the concentrator offered for RFC 4638, or none."),
		st("ppp-max-payload-honoured", yesNo, "False means a silent fallback to 1492. Left out when it could not be read."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "monitor", Help: "Returns the status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither},
		{Name: "scan", Shows: schema.ShowsTable, ShowsKey: "offers", Scope: schema.ScopeEither, Help: "Sends one PADI and lists the offers, one for each source address and at most 64, with no session made. more-answered says further sources were left out.", Args: []schema.Field{
			{Name: "timeout", Type: schema.Int(1, 30).In("s"), Help: "How long to wait for offers. 3 if unset."},
		}},
		schema.Action{Name: "reconnect", Help: "Ends the session and dials again now.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeEither},
		schema.Action{Name: "test-mtu", Help: "Finds the largest packet that crosses the session, with do-not-fragment.", Scope: schema.ScopeEither},
	},
}

// commonStatus is what both clients report.
func commonStatus() []schema.StatusField {
	return []schema.StatusField{
		st("status", schema.StateWords("disabled=off,waiting-for-interface=warning,discovering=info,dialing=info,verifying password=info,connected=ok,waiting=warning,disconnected=error,failed=error"), "disabled, waiting-for-interface, discovering, dialing, verifying password, connected, waiting, disconnected or failed."),
		st("uptime", schema.Timespan("s"), "How long the session has been up. Left out while it is not."),
		st("active-links", schema.Gauge("count"), "Always 1. Left out when it could not be read."),
		st("encoding", anyStr, "Compression in use, empty with none."),
		st("mtu", schema.Gauge("bytes-whole"), "The PPP interface's MTU, from the kernel."),
		st("mru", schema.Gauge("bytes-whole"), "The MRU negotiated."),
		st("local-address", schema.LinkIP, "From IPCP."),
		st("remote-address", schema.LinkIP, "From IPCP."),
		st("local-ipv6-address", schema.LinkIP, "Link-local, from IPv6CP."),
		st("remote-ipv6-address", schema.LinkIP, "Link-local, from IPv6CP."),
		st("lcp-state", schema.StateWords("initial=off,req-sent=info,ack-rcvd=info,ack-sent=info,opened=ok,terminating=info"), "initial, req-sent, ack-rcvd, ack-sent, opened or terminating."),
		st("ipcp-state", schema.StateWords("initial=off,req-sent=info,ack-rcvd=info,ack-sent=info,opened=ok,terminating=info,stopped=off,off=off"), "As lcp-state, stopped after the family went down, or off."),
		st("ipv6cp-state", schema.StateWords("initial=off,req-sent=info,ack-rcvd=info,ack-sent=info,opened=ok,terminating=info,stopped=off,off=off"), "As lcp-state, stopped after the family went down, or off."),
		st("auth-method", anyStr, "pap, chap, mschap1, mschap2 or none."),
		st("ppp-peer-name", schema.FromNetwork(anyStr), "The name in the peer's CHAP challenge, another view of who it is. CHAP only."),
		st("negotiated-options", schema.List(anyStr, 64), "MRU, magic number, compression and multilink, from the final ConfAcks."),
		st("multilink", anyStr, "off, negotiated <mrru>, or refused by peer."),
		st("dns-offered", schema.List(anyStr, 4), "DNS servers the peer offered."),
		st("dns-refused", schema.List(anyStr, 4), "Offered DNS servers that were not used, and why: loopback, multicast, link-local, unspecified or the box's own address."),
		st("local-ipv6-interface-id", anyStr, "The low 64 bits of local-ipv6-address."),
		st("remote-ipv6-interface-id", anyStr, "The low 64 bits of remote-ipv6-address."),
		st("lcp-rtt", anyStr, "LCP echo round trips: last, average and worst over 5 minutes, and echoes lost."),
		st("rx-bytes", schema.Counter("bytes"), "From the kernel, for this session."),
		st("tx-bytes", schema.Counter("bytes"), "From the kernel, for this session."),
		st("rx-packets", schema.Counter("packets"), "From the kernel."),
		st("tx-packets", schema.Counter("packets"), "From the kernel."),
		st("last-disconnect-reason", schema.FromNetwork(anyStr), "Why the last session ended, with when."),
		st("last-failure-reason", anyStr, "Why the last attempt that didn't connect failed."),
		st("last-exit-status", anyStr, "pppd's last exit code, with what pppd(8) calls it."),
		st("last-session-duration", schema.Timespan("s"), "How long the last session lasted."),
		st("reconnect-count", schema.Counter("count"), "Sessions since boot."),
		st("retry-state", anyStr, "While down: what the supervisor is doing."),
		st("attempt", schema.Gauge("count"), "The attempt in progress, since the last session."),
		st("next-retry", anyStr, "When it tries next."),
		st("last-down-for", schema.Timespan("s"), "How long the last outage lasted."),
	}
}

// sessionStatus is what both histories hold.
func sessionStatus() []schema.StatusField {
	return []schema.StatusField{
		st("client", anyStr, "The client's name."),
		st("started", schema.Time, "When it came up."),
		st("ended", anyStr, "When it ended. Empty for the current session."),
		st("duration", schema.Timespan("s"), "How long it lasted."),
		st("down-before", anyStr, "How long it was down before."),
		st("end-reason", schema.FromNetwork(anyStr), "Why it ended. May hold text the peer sent."),
		st("exit-status", anyStr, "pppd's exit code, empty when it couldn't be seen."),
		st("local-address", schema.LinkIP, "From IPCP."),
		st("remote-address", schema.LinkIP, "From IPCP."),
		st("local-ipv6-interface-id", anyStr, "From IPv6CP."),
		st("prefix", schema.InterfaceAddress, "The prefix delegated during the session."),
		st("auth-method", anyStr, "How it logged in."),
		st("mtu", schema.Gauge("bytes-whole"), "What was negotiated."),
		st("mru", schema.Gauge("bytes-whole"), "What was negotiated."),
		st("rx-byte", schema.Counter("bytes"), "Bytes received."),
		st("tx-byte", schema.Counter("bytes"), "Bytes sent."),
		st("attempts-before", schema.Counter("count"), "Failed attempts before it connected."),
		st("first-failure-reason", anyStr, "Why the first of those failed."),
	}
}

// PPPoESession is the history of PPPoE sessions.
var PPPoESession = schema.Object{
	Path: PPPoESessionPath, Title: "PPPoE sessions", Kind: schema.Collection, View: true,
	Help: "One row per session of each PPPoE client, kept across reboots.",
	Status: concatSt(sessionStatus(),
		st("ac-name", schema.FromNetwork(anyStr), "Which concentrator."),
		st("ac-mac", anyStr, "Its MAC."),
		st("service-name", schema.FromNetwork(anyStr), "The service."),
		st("session-id", schema.ID, "The PPPoE session id."),
	),
}

func concat(parts ...[]schema.Field) []schema.Field {
	var out []schema.Field
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func concatSt(a []schema.StatusField, b ...schema.StatusField) []schema.StatusField {
	return append(a, b...)
}

// Objects returns this package's objects.
func Objects() []*schema.Object { return []*schema.Object{&PPPoE, &PPPoESession, &L2TP, &L2TPSession} }
