package dhcp

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Paths of the clients and their histories.
const (
	DHCP4ClientPath   = "/ip/dhcp-client"
	LeaseHistoryPath  = "/ip/dhcp-client/lease-history"
	PrefixHistoryPath = "/ipv6/dhcp-client/prefix-history"
)

var (
	hexBytes  = `[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})+`
	clientID  = schema.Matching(400, `^(duid|mac|none|`+hexBytes+`)$`, "must be duid, mac, none, or hex bytes separated by colons, such as 01:00:00:5e:00:53:01").WithSample("duid")
	hostLabel = schema.Matching(63, `^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`, "must be a host name of letters, digits and hyphens")
	servers   = schema.List(schema.PrefixType{Family: "ipv4", AllowBare: true}, 64)
	seconds   = func(max int64) schema.IntType { return schema.Int(0, max).In("s") }
	statusV   = schema.Enum("bound", "renewing", "rebinding", "searching", "stopped", "disabled", "waiting-for-interface")
	strList   = schema.List(anyStr, 1024)
	vendorOpt = schema.Matching(600, `^[0-9]{1,3},[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})+$`, "must be a code and two or more hex bytes, such as 1,01:02: dhcpcd reads one byte alone as text").WithSample("1,01:02")
	optName   = schema.Matching(64, `^[a-z0-9_]+$`, "must be one of dhcpcd's option names, such as ntp_servers")
	aliasRef  = schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be an alias's name").Suggesting("/firewall/alias-list", "name")
)

func clientStatus(extra ...schema.StatusField) []schema.StatusField {
	return append([]schema.StatusField{
		st("status", statusV, "What the client is doing: bound, renewing, rebinding, searching, stopped, disabled or waiting-for-interface."),
		st("expires-after", schema.Timespan("s").OrUnlimited(), "Time left on the lease."),
		st("renew-at", schema.Time, "When the client will ask the server to renew the lease."),
		st("rebind-at", schema.Time, "When the client will ask any server for the lease, if the renewal goes unanswered."),
		st("last-failure-reason", schema.FromNetwork(anyStr), "Why the last attempt failed, from dhcpcd's log or the timers."),
		st("options", strList, "Every option received: code, name, raw hex and decoded value."),
		st("refused", strList, "What the lease offered that wasn't used, and why: a route that would take over the box's own addresses, a next hop or server that can't be one, anything past the limits."),
	}, extra...)
}

// DHCP4Client is a DHCPv4 client on one interface.
var DHCP4Client = schema.Object{
	Path: DHCP4ClientPath, Title: "DHCP client", Kind: schema.Collection, Key: "interface",
	Help:     "A DHCPv4 client on one interface: a WAN's address, routes and servers from a lease. dhcpcd holds the lease, and the control plane applies it.",
	Validate: validateDHCP4,
	Fields: []schema.Field{
		req("interface", schema.IfName, restart, general, "Any interface, including a PPP session's. A change restarts only this client."),
		f("add-default-route", schema.Enum("yes", "no", "special-classless"), "yes", live, "Routes", "yes installs the default route from the lease, no installs none, and special-classless installs only the classless (option 121) default."),
		f("default-route-distance", schema.Int(1, 255), 1, live, "Routes", "Distance (priority) of the default route the lease installs, as on /ip/route."),
		f("default-route-table", routing.TableRef, "main", live, "Routes", "The routing table the lease's default route goes in."),
		f("default-route-pref-src", schema.IPType{Family: "ipv4"}, nil, live, "Routes", "The source address this box's own traffic uses on the lease's default route."),
		f("use-peer-dns", yesNo, false, live, "Options", "Use the lease's option 6 servers as /ip/dns forwarders, in /ip/dns/dynamic-server, while it lasts. Option 6 is always asked for and shown in status."),
		f("use-peer-ntp", yesNo, false, live, "Options", "Use the lease's option 42 servers as NTP sources, dynamic rows of /system/ntp/client/server, while it lasts. Option 42 is always asked for and shown in status."),
		f("use-peer-routes", yesNo, true, restart, "Options", "Ask for option 121, and install its routes. With them, option 3 is ignored, as RFC 3442 says."),
		f("client-id", clientID, "mac", restart, "Identity", "mac sends type 1 with the interface's address, duid RFC 4361's IAID and DUID, none nothing, or hex as written."),
		f("host-name", hostLabel, nil, restart, "Identity", "Option 12: the host name sent to the server. Unset sends none, so the box's name stays off the WAN."),
		f("vendor-class", schema.String(255), nil, restart, "Identity", "Option 60: the vendor class sent to the server. Unset sends none, rather than dhcpcd's own string with the kernel's version."),
		f("user-class", schema.String(255), nil, restart, "Identity", "Option 77: the user class sent to the server."),
		f("accept-servers", servers, nil, restart, "Servers", "Only offers from these server addresses are taken. Unset takes offers from any server."),
		f("reject-servers", servers, nil, restart, "Servers", "Offers from these server addresses are ignored."),
		f("anonymous", yesNo, false, restart, "Identity", "Follow RFC 7844's anonymity profile, which sends as little identifying information as it can. A warning names any of host-name, vendor-class and user-class it overrides."),
		f("last-lease", yesNo, false, restart, "Timers", "After a reboot with no server answering, use the stored lease for as long as it is still within its time."),
		f("request-time", seconds(1<<31-1), 180, restart, "Timers", "Seconds to keep asking before giving up one round and starting again. 0 is for ever."),
		f("reboot-timeout", seconds(1<<31-1), 5, restart, "Timers", "Seconds to try the stored lease after a restart before asking for a new one."),
		f("nodelay", yesNo, true, restart, "Timers", "Skip the random wait before the first request."),
		f("timeout", seconds(1<<31-1), 0, restart, "Timers", "Seconds to keep looking for a lease before giving up. 0 keeps looking for ever."),
		f("use-peer-mtu", yesNo, false, restart, "Options", "Ask for option 26, and set the interface's MTU from it."),
		f("vendor-specific", schema.List(vendorOpt, 32), nil, restart, "Identity", "Option 43, each as code,value with the value in hex bytes, such as 1,01:02."),
		f("fqdn", schema.Enum("no", "none", "ptr", "both"), "no", restart, "Identity", "Option 81, with host-name: no sends no FQDN option. none sends it and asks for no DNS updates; ptr and both say which DNS records the server should make: the reverse record only, or both."),
		f("use-broadcast", yesNo, false, restart, "Options", "Ask the server to broadcast its answers, for a link that loses unicast before an address is up."),
		f("allow-reconfigure", yesNo, false, restart, "Options", "Accept FORCERENEW from the server with no authentication, which lets anything on the link make the client renew."),
		f("request-address", schema.IPType{Family: "ipv4"}, nil, restart, "Options", "Option 50: ask for this address."),
		f("lease-time-request", seconds(1<<32-1), nil, restart, "Timers", "Option 51: ask for a lease this many seconds long. The server decides."),
		f("request-options", schema.Set(optName, 64), nil, restart, "Options", "More options to ask the server for, by dhcpcd's option names."),
		f("require-options", schema.Set(optName, 64), nil, restart, "Options", "Take no offer that lacks these options, by dhcpcd's option names."),
		f("reject-options", schema.Set(optName, 64), nil, restart, "Options", "Drop these options from what the server sends before anything uses them, by dhcpcd's option names."),
		f("auth-protocol", schema.Enum("none", "delayed", "delayedrealm"), "none", restart, "Authentication", "RFC 3118 delayed authentication. With one set, unauthenticated offers are refused unless allow-reconfigure is on."),
		f("auth-realm", schema.String(255), nil, restart, "Authentication", "The authentication realm, for auth-protocol delayedrealm."),
		f("auth-secret-id", schema.Int(0, 1<<32-1), 0, restart, "Authentication", "The id of the authentication key, as RFC 3118 sends it."),
		f("auth-secret", schema.Secret, nil, restart, "Authentication", "The key. Write-only."),
		f("default-route-check", schema.Ref("/routing/check"), nil, live, "Routes", "A /routing/check that keeps the default route only while it's up, as a route's check does. A PPP client's default-route-check is the same setting."),
	},
	Status: clientStatus(
		st("address", schema.InterfaceAddress, "The leased address, with its prefix length."),
		st("netmask", anyStr, "The subnet mask the lease gave."),
		st("gateway", anyStr, "The routers the lease gave."),
		st("dhcp-server", anyStr, "The address the server identified itself by (option 54)."),
		st("lease-acquired", anyStr, "When the lease began."),
		st("lease-time", anyStr, "The lease's length in seconds, as the server gave it."),
		st("last-renew", schema.Time, "When it last renewed."),
		st("renew-failures", schema.Counter("count"), "Renewal times that passed with no renewal, since the last one that worked."),
		st("primary-dns", anyStr, "The first DNS server in option 6."),
		st("secondary-dns", anyStr, "The second DNS server in option 6."),
		st("primary-ntp", anyStr, "The first NTP server in option 42."),
		st("secondary-ntp", anyStr, "The second NTP server in option 42."),
		st("client-id-sent", anyStr, "The identifier actually sent, which client-id came to."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "renew", Help: "Asks the lease's server to renew the lease now, as at the renewal time: a request to that server for the address held. The address is kept while the server agrees, so it is safe to run. It waits up to 10 seconds for the answer and says it: renewed, refused by the server, or no answer; a refusal or no answer counts in renew-failures and is logged. With no lease, asks for one at once. Refused when the client is not running.", Primary: true, Scope: schema.ScopeRow},
		schema.Action{Name: "release", Help: "Releases the lease, then asks for a new one. This is the only way a release is sent.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow},
	},
}

// LeaseHistory is one row per lease.
var LeaseHistory = schema.Object{
	Path: LeaseHistoryPath, Title: "DHCP client lease history", Kind: schema.Collection, View: true,
	Help: "One row per lease of every DHCPv4 client, kept across restarts and reboots.",
	Status: []schema.StatusField{
		st("interface", schema.IfName, "Which DHCPv4 client the lease belonged to."),
		st("acquired", anyStr, "When the lease began."),
		st("ended", anyStr, "When the lease ended. Empty for the current lease."),
		st("duration", schema.Timespan("s"), "How long it lasted, renewals included."),
		st("down-before", anyStr, "How long there was no lease before it."),
		st("end-reason", anyStr, "Why the lease ended."),
		st("address", schema.InterfaceAddress, "The leased address and its network length."),
		st("gateway", anyStr, "The routers the lease gave."),
		st("server", anyStr, "The server that gave the lease."),
		st("lease-time", anyStr, "The lease's length in seconds, as the server gave it."),
		st("renewals", schema.Counter("count"), "How many times the lease was renewed."),
	},
}

// DHCP6Client is a DHCPv6 client for addresses and prefix delegation.
var DHCP6Client = schema.Object{
	Path: DHCP6ClientPath, Title: "DHCPv6 client", Kind: schema.Collection, Key: "interface",
	Help:     "A DHCPv6 client on one interface: an address, and a delegated prefix fed to an /ipv6/pool. Router advertisements are the kernel's.",
	Validate: validateDHCP6,
	Fields: []schema.Field{
		req("interface", schema.IfName, restart, general, "Any interface, including a PPP session's."),
		f("request", schema.Set(schema.Enum("address", "prefix"), 2), []any{"address", "prefix"}, restart, general, "What to ask for: an address (IA_NA), a delegated prefix (IA_PD), or both."),
		f("prefix-length", schema.Int(1, 64), 56, restart, general, "The length of prefix to ask for, as a hint: the server decides."),
		f("pool-name", schema.String(63).Suggesting("/ipv6/pool", "name"), nil, live, general, "The /ipv6/pool the delegated prefix feeds."),
		f("delegation-min-length", schema.Int(1, 64), 48, live, general, "The shortest delegated prefix taken. A shorter one is refused and shown in refused. The default, 48, is the widest block an access network gives one customer; a delegation is also refused when it overlaps an address the box has, the destination of a static route, a longer delegation to another client, or any prefix the kernel holds on a link or in a routing table from any source (router advertisements, PPP, a routing protocol, another WAN), and the refusal says which. A route that reaches nothing and is wider than the delegation is an aggregate guard and does not count, nor do the routes the box made for this client's own delegation."),
		f("delegation-max-length", schema.Int(1, 64), 64, live, general, "The longest delegated prefix taken. A longer one is refused and shown in refused."),
		f("iaid", schema.Or(schema.Int(0, 1<<32-1), "auto"), "auto", restart, "Identity", "The identity association id sent. auto is made from this row's permanent id, and kept."),
		f("duid-type", schema.Enum("ll", "lt", "uuid"), "lt", restart, "Identity", "Which DUID type to make: ll, lt or uuid. Used only for the first DUID made. After that the stored one is used."),
		f("custom-duid", schema.Matching(400, `^`+hexBytes+`$`, "must be hex bytes separated by colons").WithSample("00:01:02:03"), nil, restart, "Identity", "A DUID of your own, as hex bytes separated by colons, kept with the config in place of the one made."),
		f("rapid-commit", yesNo, false, restart, "Options", "Option 14: ask the server for a two-message exchange. Harmless if the server doesn't support it."),
		f("use-peer-dns", yesNo, false, live, "Options", "Use the reply's option 23 servers as /ip/dns forwarders, in /ip/dns/dynamic-server, while the lease lasts. Option 23 is always asked for and shown in status."),
		f("use-peer-domain", yesNo, true, restart, "Options", "Ask for option 24, the domain search list, and show what comes back as the client's domain-search status. The resolver is not given it."),
		f("use-peer-ntp", yesNo, false, live, "Options", "Use the reply's option 56 and 31 servers as NTP sources, dynamic rows of /system/ntp/client/server, while the lease lasts. Both are always asked for and shown in status."),
		f("anonymous", yesNo, false, restart, "Identity", "RFC 7844's anonymity profile."),
		f("prefix-hint", schema.PrefixType{Family: "ipv6"}, nil, restart, general, "The prefix asked for, as a hint, such as the one held before."),
		f("custom-iana-id", schema.Int(0, 1<<32-1), nil, restart, "Identity", "The IA_NA's IAID, in place of iaid's."),
		f("custom-iapd-id", schema.Int(0, 1<<32-1), nil, restart, "Identity", "The IA_PD's IAID, in place of iaid's."),
		f("allow-reconfigure", yesNo, false, restart, "Options", "Accept RECONFIGURE from the server with no authentication, which lets anything on the link make the client renew."),
		f("prefix-aliases", schema.Set(aliasRef, 32), nil, live, general, "/firewall/alias-list rows the delegated prefix joins, while it's held."),
	},
	Status: clientStatus(
		st("duid", anyStr, "The client DUID sent."),
		st("iaid", anyStr, "The IAID sent."),
		st("address", schema.LinkIP, "The IA_NA address."),
		st("prefix", schema.InterfaceAddress, "The delegated prefix."),
		st("prefix-length", anyStr, "Its length."),
		st("valid-lifetime", schema.Timespan("s").OrUnlimited(), "What's left of its valid lifetime."),
		st("preferred-lifetime", schema.Timespan("s").OrUnlimited(), "What's left of its preferred lifetime."),
		st("t1", anyStr, "When the server said to renew, as it gave it."),
		st("t2", anyStr, "When the server said to rebind, as it gave it."),
		st("dns-servers", strList, "From option 23."),
		st("domain-search", strList, "From option 24."),
		st("ntp-servers", strList, "From options 56 and 31."),
		st("server-duid", anyStr, "The server's DUID."),
		st("server-address", schema.LinkIP, "Where the last reply came from."),
		st("last-status-code", anyStr, "The server's last status code, such as NoPrefixAvail."),
		// A-5491: the renew action counts in renew-failures, which only the DHCPv4 client showed.
		st("last-renew", schema.Time, "When it last renewed or rebound, the address, the prefix or both."),
		st("renew-failures", schema.Counter("count"), "Renewals that had no answer, since the last one that worked."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "renew", Help: "Asks the server the lease came from to renew it now, with the address and prefix held, as at the renewal time. They are kept while the server agrees, so it is safe to run. It waits up to 10 seconds for the answer and says it: renewed, the lease dropped, or no answer; no answer counts in renew-failures and is logged. With no lease, asks for one at once. Refused when the client is not running.", Primary: true, Scope: schema.ScopeRow},
		schema.Action{Name: "release", Help: "Releases, then asks again. The only way a release is sent.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow},
	},
}

// PrefixHistory is one row per delegated prefix.
var PrefixHistory = schema.Object{
	Path: PrefixHistoryPath, Title: "Delegated prefix history", Kind: schema.Collection, View: true,
	Help: "One row per delegated prefix of every DHCPv6 client, kept across restarts and reboots.",
	Status: []schema.StatusField{
		st("interface", schema.IfName, "Which DHCPv6 client it was."),
		st("prefix", schema.InterfaceAddress, "The prefix."),
		st("pool", anyStr, "The /ipv6/pool it fed."),
		st("acquired", anyStr, "When it was delegated."),
		st("ended", anyStr, "When it ended. Empty for the current one."),
		st("duration", schema.Timespan("s"), "How long it lasted."),
		st("end-reason", anyStr, "Why the delegation ended."),
		st("t1", anyStr, "The last T1 the server gave."),
		st("t2", anyStr, "The last T2 the server gave."),
		st("valid-lifetime", schema.Timespan("s").OrUnlimited(), "The last valid lifetime given."),
		st("preferred-lifetime", schema.Timespan("s").OrUnlimited(), "The last preferred lifetime given."),
		st("renewals", schema.Counter("count"), "How many times it was renewed."),
		st("server-duid", anyStr, "The server's DUID."),
	},
}

func onInterface(c *schema.RowCheck, path, code string) {
	in := c.Row.Get("interface").Str()
	for _, r := range c.Config.Rows(path) {
		if r.ID != c.Row.ID && r.Get("interface").Str() == in {
			c.Error(code, "interface", "two-clients", "another client is on "+in)
			return
		}
	}
}

func validateDHCP4(c *schema.RowCheck) {
	onInterface(c, DHCP4ClientPath, "E-DHCP-32")
	in := c.Row.Get("interface").Str()
	accept := map[string]bool{}
	for _, v := range c.Get("accept-servers").Items() {
		accept[v.Str()] = true
	}
	for _, v := range c.Get("reject-servers").Items() {
		if accept[v.Str()] {
			c.Error("E-DHCP-33", "reject-servers", "both", v.Str()+" is in accept-servers as well")
		}
	}
	for _, a := range ipfam.Addresses(c.Config) {
		if a.Get("interface").Str() == in && !strings.Contains(a.Get("address").Str(), ":") {
			c.Warn("W-DHCP-11", "interface", "static-address", in+" has a static IPv4 address as well, and the kernel uses both")
			break
		}
	}
	for _, n := range []string{"vendor-class", "user-class", "auth-realm"} {
		if strings.Contains(c.Row.Get(n).Str(), "@@secret(") {
			c.Error("E-DHCP-29", n, "placeholder", n+" can't hold @@secret(: it is where the box fills in a secret, and free text is never one")
		}
	}
	if c.Get("anonymous").Bool() {
		for _, n := range []string{"host-name", "vendor-class", "user-class"} {
			if !c.Row.Get(n).IsZero() {
				c.Warn("W-DHCP-13", n, "anonymous", "anonymous leaves "+n+" out")
			}
		}
	}
	if p := c.Get("auth-protocol").Str(); p != "none" && c.Row.Get("auth-secret").IsZero() {
		c.Error("E-DHCP-34", "auth-secret", "needs-secret", "auth-protocol "+p+" needs auth-secret")
	}
	if m := c.Get("fqdn").Str(); m != "no" && c.Row.Get("host-name").IsZero() {
		c.Warn("W-DHCP-14", "fqdn", "needs-host-name", "fqdn sends option 81 with the host name, and there's none")
	}
	if !ifaceInConfig(c.Config, in) {
		c.Warn("W-DHCP-12", "interface", "missing", in+" isn't in the config. The client waits for it")
	}
}

func validateDHCP6(c *schema.RowCheck) {
	onInterface(c, DHCP6ClientPath, "E-DHCP6-1")
	wantsPrefix := false
	for _, v := range c.Get("request").Items() {
		if v.Str() == "prefix" {
			wantsPrefix = true
		}
	}
	if c.Get("delegation-min-length").Int() > c.Get("delegation-max-length").Int() {
		c.Error("E-DHCP6-5", "delegation-min-length", "range", "delegation-min-length is longer than delegation-max-length, so no delegation could be taken")
	}
	pool := c.Row.Get("pool-name").Str()
	if wantsPrefix && pool == "" {
		c.Error("E-DHCP6-2", "pool-name", "needs-pool", "a delegated prefix goes to a pool, so request prefix needs pool-name")
	}
	if pool != "" {
		found := false
		for _, p := range c.Config.Rows(PoolPath) {
			if p.Get("name").Str() != pool {
				continue
			}
			found = true
			length := int64(64)
			if v := p.Get("prefix-length"); !v.IsZero() {
				length = v.Int()
			}
			if c.Get("prefix-length").Int() > length {
				c.Warn("W-DHCP6-1", "prefix-length", "no-whole-piece", fmt.Sprintf("a /%d holds no whole piece of /%d", c.Get("prefix-length").Int(), length))
			}
		}
		if !found {
			c.Error("E-DHCP6-2", "pool-name", "no-such-pool", "no /ipv6/pool is called "+pool)
		}
	}
	if d := c.Row.Get("custom-duid").Str(); d != "" {
		if n := strings.Count(d, ":") + 1; n < 3 || n > 130 {
			c.Error("E-DHCP6-3", "custom-duid", "length", fmt.Sprintf("a DUID is 3 to 130 bytes, and this is %d", n))
		}
	}
	for _, a := range c.Get("prefix-aliases").Items() {
		found := false
		for _, r := range c.Config.Rows("/firewall/alias-list") {
			if r.Get("name").Str() == a.Str() {
				found = true
			}
		}
		if !found {
			c.Error("E-DHCP6-4", "prefix-aliases", "no-such-alias", "no /firewall/alias-list is called "+a.Str())
		}
	}
	if c.Get("rapid-commit").Bool() {
		c.Notice("W-DHCP6-2", "rapid-commit", "server-support", "harmless if the server doesn't support it, as the client falls back")
	}
}

// ifaceInConfig is whether some interface row has this name. A PPP client's interface counts.
func ifaceInConfig(c *schema.Config, name string) bool {
	for _, path := range []string{"/interface/ethernet", "/interface/vlan", "/interface/bridge", "/interface/bond", "/interface/loopback", "/interface/veth", "/interface/usb-tether",
		"/interface/wireguard", "/interface/gre", "/interface/ipip", "/interface/sit", "/interface/vxlan", "/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, r := range c.Rows(path) {
			if r.Get("name").Str() == name || r.Get("default-name").Str() == name {
				return true
			}
		}
	}
	return false
}
