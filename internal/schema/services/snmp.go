package services

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Paths of SNMP's objects.
const (
	SNMPPath       = "/system/snmp"
	SNMPUserPath   = "/system/snmp/user"
	SNMPTargetPath = "/system/snmp/trap-target"
)

// snmpSecret is a password or community: snmpd's minimum is 8 (E-SNMP-5).
var snmpSecret = schema.SecretType{Check: CheckSNMPSecret}

// CheckSNMPSecret is the rule for a community or password, and the writer applies it again to what
// it reads back, so a value stored before the rule existed is not written (A-1010). No whitespace,
// control character, quote, backslash or # is allowed: each can end or change a word or a line in
// snmpd.conf, and what a backslash or # does inside quotes depends on the daemon's version.
func CheckSNMPSecret(p []byte) error {
	if len(p) < 8 {
		return errors.New("E-SNMP-5: must be 8 characters or more, snmpd's minimum")
	}
	for _, r := range string(p) {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || strings.ContainsRune("\"'\\#", r) {
			return errors.New("E-SNMP-5: can't hold whitespace, a control character, a quote, a backslash or #, as each can change the meaning of a line in snmpd.conf")
		}
	}
	return nil
}

// snmpText is sysContact and sysLocation. snmpd takes the rest of the line as the value, so there
// is no quoting; a trailing backslash could join the next line. Control characters are refused by
// every string already.
var snmpText = schema.Matching(255, `^(?:.*[^\\])?$`, "must not end in a backslash, which snmpd.conf reads as a line continuation")

// ListenAddr is one listen-address: an address with an optional port, or an interface's name.
var ListenAddr = schema.Canonical(64, func(s string) (string, error) {
	if a, p, ok := SplitListen(s); ok {
		if p == 0 {
			return a.String(), nil
		}
		return netip.AddrPortFrom(a, uint16(p)).String(), nil
	}
	if strings.Contains(s, "@") {
		return "", errors.New("an interface@pool form waits for prefix pools")
	}
	if regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`).MatchString(s) {
		return s, nil
	}
	return "", errors.New("must be an address, an address with a port, or an interface's name")
})

// SplitListen reads an address with an optional port: 192.0.2.1, 192.0.2.1:1161, 2001:db8::1 or
// [2001:db8::1]:1161. A zone is refused, as snmpd binds no scoped address.
func SplitListen(s string) (netip.Addr, int, bool) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), 0, true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" && ap.Port() != 0 {
		return ap.Addr().Unmap(), int(ap.Port()), true
	}
	return netip.Addr{}, 0, false
}

var engineID = schema.Canonical(66, func(s string) (string, error) {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if !regexp.MustCompile(`^([0-9a-f]{2}){5,32}$`).MatchString(s) {
		return "", errors.New("must be 5 to 32 bytes in hex")
	}
	return s, nil
}).WithSample("8000000001020304")

// ExtendPrograms are the status programs /system/snmp extend can name, and all it can: each is a
// fixed, read-only script the control plane writes, never a command a user gives.
var ExtendPrograms = []string{"conntrack", "version", "pool-health", "alarms", "update-state", "ntp-offset", "ha-role"}

var oid = schema.Matching(256, `^\.?[0-9]+(\.[0-9]+)*$`, "must be a numeric OID, such as .1.3.6.1.2.1.2").WithSample(".1.3.6.1.2.1.2")

// HiddenOIDs are kept out of every view unless a user names them: process arguments and installed
// software, HOST-RESOURCES-MIB's hrSWRun, hrSWRunPerf and hrSWInstalled.
var HiddenOIDs = []string{".1.3.6.1.2.1.25.4", ".1.3.6.1.2.1.25.5", ".1.3.6.1.2.1.25.6"}

// SNMP is the agent.
var SNMP = schema.Object{
	Path: SNMPPath, Title: "SNMP", Kind: schema.Singleton,
	Help: "The SNMP agent, snmpd, off by default. Who reaches it is each zone's management naming snmp, narrowed to the users' allowed-from.",
	Fields: []schema.Field{
		f("disabled", schema.Bool, true, restart, general, "Keep the configuration, but don't run it. Off by default: with this on, snmpd, the SNMP agent, does not run. Running it needs listen-address. A change restarts snmpd."),
		f("contact", snmpText, nil, restart, general, "The contact person for this box, as the agent reports it (sysContact). Applies when snmpd restarts."),
		f("location", snmpText, nil, restart, general, "Where the box is, as the agent reports it (sysLocation). Applies when snmpd restarts."),
		f("listen-address", schema.Set(ListenAddr, 32), nil, restart, general, "Addresses, each with an optional port, or interfaces, whose addresses are used: those in /ip/address, or, for an interface with a DHCP client, the address it holds, read when snmpd is configured and again when the lease changes. Required when enabled, so the agent is never on every address by default."),
		f("engine-id", engineID, nil, restart, general, "The SNMPv3 engine ID, in hex. Unset generates one once and keeps it. Changing it means managers have to learn the new ID."),
		f("engine-id-type", schema.Enum("generated", "mac"), "generated", restart, general, "How the engine id is made when engine-id is empty: generated is random and kept, as it has been; mac has snmpd build it from the MAC address of engine-id-interface, which follows that interface's card. Either way it changes what v3 clients have cached."),
		f("engine-id-interface", schema.IfName, nil, restart, general, "With engine-id-type=mac, the interface whose MAC address the engine id is built from. Empty lets snmpd choose one."),
		f("sys-object-id", oid, nil, restart, general, "sysObjectID, the agent's own object id, which a poller may use to tell what a box is. Empty is snmpd's own."),
		f("interface-fadeout", schema.Int(0, 31536000).In("s"), 300, restart, general, "Seconds an interface that is gone is still listed, with its counters, before it leaves the interface table. A tunnel or PPP link that comes and goes keeps its row for this long."),
		f("max-getbulk-repeats", schema.Int(1, 1000000), nil, restart, general, "The most repetitions one GETBULK request is answered for, however many it asks. Empty is no limit."),
		f("max-getbulk-responses", schema.Int(1, 1000000), 100, restart, general, "The most values one GETBULK answer holds. The rest is asked for again from where it stopped."),
		f("sys-descr", snmpText, nil, restart, general, "sysDescr. Empty is snmpd's own, with the kernel's name and version."),
		f("temperature", schema.Bool, false, restart, general, "Serve the hottest of the box's thermal zones, in thousandths of a degree Celsius, at .1.3.6.1.4.1.32473.1.1.1.0. A box with no thermal zone serves nothing there."),
		f("extend", schema.Set(schema.Enum(ExtendPrograms...), 8), nil, restart, general, "Status programs Flintwall provides, whose one line of output a poller reads in NET-SNMP-EXTEND-MIB, by the name: conntrack is the connection table's size and limit, version the kernel and the release, pool-health each ZFS pool's health, alarms the alarms raised and how many of them are acknowledged, update-state the update flow's state, ntp-offset the clock's offset from true time in seconds, and ha-role this box's role in a pair. The last four are read from the control plane every ten seconds, and say none when it has not said for a minute or has nothing to say. A poller can run nothing else."),
		f("traps", schema.Set(schema.Enum("link-up-down", "auth-failure", "alarm"), 3), []any{"link-up-down", "auth-failure"}, restart, "Notifications", "What's sent to each trap target, beside the cold start snmpd always sends as it starts. Links are looked at every 10 s. alarm sends a trap for each alarm raised or cleared, with its kind, severity and cause."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,disabled=off,failed=error").Detailed(), "running, disabled or failed."),
		st("engine-id", anyStr, "As snmpd was started with it."),
		st("listening-on", anyList, "The UDP sockets snmpd has open."),
		st("allowed-zones", anyList, "Zones whose management names snmp."),
		st("effective-sources", anyList, "What the firewall's snmp row lets in."),
		st("auth-failures", anyStr, "From snmpd's log since it started: a count, and the last user named."),
		st("usm-errors", schema.TextTable(8), "A line for each of snmpd's own USM counters, its name and its count: unknown users, wrong digests, decryption errors, not in time window, unsupported levels, unknown engine ids. Sources are in the connection log."),
	},
	Actions: []schema.Action{
		{Name: "acknowledge-usm-errors", Scope: schema.ScopeObject, Help: "Take the USM counters as they are now, so only a rise from here raises snmp-usm-errors."},
	},
	Validate: func(c *schema.RowCheck) {
		if c.Get("disabled").Bool() {
			return
		}
		if len(c.Get("listen-address").Items()) == 0 {
			c.Error("E-SNMP-1", "listen-address", "required", "an enabled agent needs a listen-address, so it's never on every address by default")
		}
		if c.Get("engine-id-type").Str() != "generated" && !c.Row.Get("engine-id").IsZero() {
			c.Error("E-SNMP-12", "engine-id-type", "engine-id-set", "engine-id is set, so engine-id-type has nothing to build: clear one of them")
		}
		if !c.Row.Get("engine-id-interface").IsZero() && (c.Get("engine-id-type").Str() == "generated" || !c.Row.Get("engine-id").IsZero()) {
			c.Error("E-SNMP-13", "engine-id-interface", "no-type", "engine-id-interface is for an engine id snmpd builds: set engine-id-type to mac, and leave engine-id empty")
		}
		users := 0
		for _, u := range c.Config.Rows(SNMPUserPath) {
			if !u.Get("disabled").Bool() {
				users++
			}
		}
		if users == 0 {
			c.Error("E-SNMP-2", "disabled", "no-user", "an enabled agent needs an enabled /system/snmp/user")
		}
		for _, l := range strs(c.Get("listen-address")) {
			if _, _, ok := SplitListen(l); ok {
				continue
			}
			if len(InterfaceAddrs(c.Config, l)) == 0 && !hasDHCPClient(c.Config, l) {
				c.Error("E-SNMP-9", "listen-address", "no-address", l+" has no address in /ip/address to listen on")
			}
		}
	},
}

// SNMPUser is a v3 user or a v2c community.
var SNMPUser = schema.Object{
	Path: SNMPUserPath, Title: "SNMP users", Kind: schema.Collection, Key: "name",
	Help: "SNMPv3 users and v2c communities, all read-only.",
	Fields: []schema.Field{
		req("name", plainName, restart, general, "A v3 user's name. For v2c, the row's label: the community is a secret of its own."),
		f("version", schema.Enum("v3", "v2c"), "v3", restart, general, "v3 is authenticated and can be encrypted. v2c sends its community and the data in the clear."),
		{Name: "community", Type: snmpSecret, Impact: restart, Group: general, Help: "The v2c community, 8 characters or more.", When: &schema.When{Field: "version", Is: []any{"v2c"}}},
		f("security", schema.Enum("noauth", "auth", "priv"), "priv", restart, "v3", "The least protection a request must have: noauth, auth (signed) or priv (signed and encrypted)."),
		f("authentication-protocol", schema.Enum("MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"), "SHA-256", restart, "v3", "The protocol that signs requests. MD5 and SHA (SHA-1) are weak and draw a warning."),
		{Name: "authentication-password", Type: snmpSecret, Impact: restart, Group: "v3", Help: "The authentication password, write-only, 8 characters or more."},
		f("encryption-protocol", schema.Enum("DES", "AES", "AES-192", "AES-256"), "AES", restart, "v3", "The protocol that encrypts requests, for security priv. DES is weak and draws a warning."),
		{Name: "encryption-password", Type: snmpSecret, Impact: restart, Group: "v3", Help: "The encryption password, write-only, 8 characters or more. Required for priv, and not the same as the authentication password."},
		req("allowed-from", schema.Set(schema.HostAddress, 64), restart, general, "Sources. v2c's are enforced by snmpd, and every user's by the firewall's snmp row, as their union. Any is 0.0.0.0/0 or ::/0, written out."),
		f("view", schema.List(oid, 64), nil, restart, general, "Subtrees the user reads. Empty is everything less hrSWRun, hrSWRunPerf and hrSWInstalled, which stay out unless named here."),
		f("disabled", schema.Bool, false, restart, general, "Keep the user, and take it out of snmpd."),
	},
	Status: []schema.StatusField{
		st("authentication-password", anyStr, "is-set only."),
		st("encryption-password", anyStr, "is-set only."),
		st("effective-sources", anyList, "The union, when it's wider than this user's own list."),
		st("effective-view", anyList, "The view's lines as snmpd has them."),
	},
	Validate: validateSNMPUser,
}

func validateSNMPUser(c *schema.RowCheck) {
	v3 := c.Get("version").Str() == "v3"
	switch {
	case !v3 && c.Get("community").IsZero():
		c.Error("E-SNMP-4", "community", "required", "a v2c user needs a community")
	}
	if v3 {
		sec := c.Get("security").Str()
		if sec != "noauth" && c.Get("authentication-password").IsZero() {
			c.Error("E-SNMP-6", "authentication-password", "required", "security="+sec+" needs an authentication password")
		}
		if sec == "priv" && c.Get("encryption-password").IsZero() {
			c.Error("E-SNMP-6", "encryption-password", "required", "security=priv needs an encryption password")
		}
		if sec == "noauth" {
			c.Warn("W-SNMP-6", "security", "noauth", "security=noauth: anyone who knows the user's name reads the agent")
		}
		if p := c.Get("authentication-protocol").Str(); p == "MD5" || p == "SHA" {
			c.Warn("W-SNMP-3", "authentication-protocol", "weak", p+" is weak: use SHA-256 or better")
		}
		if c.Get("encryption-protocol").Str() == "DES" {
			c.Warn("W-SNMP-3", "encryption-protocol", "weak", "DES is weak: use AES")
		}
	} else {
		c.Warn("W-SNMP-2", "version", "v2c", "v2c sends the community and the data in the clear")
	}
	if len(c.Get("allowed-from").Items()) == 0 {
		c.Error("E-SNMP-7", "allowed-from", "required", "allowed-from must name at least one source: 0.0.0.0/0 or ::/0 for any")
	}
	for _, a := range strs(c.Get("allowed-from")) {
		if p, err := netip.ParsePrefix(a); err == nil && p.Bits() == 0 {
			c.Warn("W-SNMP-4", "allowed-from", "any", a+" is any address")
		}
	}
	for _, o := range strs(c.Get("view")) {
		for _, h := range HiddenOIDs {
			if under(o, h) {
				c.Warn("W-SNMP-7", "view", "process-arguments", o+" lets the user read every process's arguments or the installed software")
			}
		}
	}
}

// under reports whether oid a is b or inside it.
func under(a, b string) bool {
	a, b = "."+strings.TrimPrefix(a, "."), "."+strings.TrimPrefix(b, ".")
	return a == b || strings.HasPrefix(a, b+".")
}

// SNMPTarget is where notifications go.
var SNMPTarget = schema.Object{
	Path: SNMPTargetPath, Title: "SNMP trap targets", Kind: schema.Collection,
	Help: "Where notifications go. Each gets every kind /system/snmp traps names.",
	Fields: []schema.Field{
		req("address", schema.IP, restart, general, "The address of the trap receiver, IPv4 or IPv6."),
		f("port", schema.Int(1, 65535), 162, restart, general, "The receiver's port."),
		req("user", plainName.Suggesting(SNMPUserPath, "name"), restart, general, "The /system/snmp/user whose version and keys, or community, the notifications are sent with."),
		f("inform", schema.Bool, false, restart, general, "Send an inform, which the receiver acknowledges and the box resends until it does, rather than a trap sent once."),
		f("src-address", schema.IP, nil, restart, general, "The source address to send from: one of the box's own, of the target's family. Empty is the route's own."),
		f("disabled", schema.Bool, false, restart, general, "Keep the target, but send it nothing."),
	},
	Status: []schema.StatusField{
		st("version", anyStr, "The named user's version."),
	},
	Validate: func(c *schema.RowCheck) {
		name := c.Get("user").Str()
		found := false
		for _, u := range c.Config.Rows(SNMPUserPath) {
			if u.Get("name").Str() == name && !u.Get("disabled").Bool() {
				found = true
			}
		}
		if !found {
			c.Error("E-SNMP-8", "user", "unknown", "no enabled /system/snmp/user is called "+name)
		}
		if s := c.Get("src-address").Str(); s != "" {
			src, _ := netip.ParseAddr(s)
			dst, _ := netip.ParseAddr(c.Get("address").Str())
			if src.Unmap().Is4() != dst.Unmap().Is4() {
				c.Error("E-SNMP-11", "src-address", "family", "src-address is of the other family from address")
			} else if !boxAddress(c.Config, src) {
				c.Error("E-SNMP-11", "src-address", "not-ours", s+" isn't one of the box's addresses in /ip/address")
			}
		}
	},
}

func boxAddress(c *schema.Config, a netip.Addr) bool {
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Unmap() == a.Unmap() {
			return true
		}
	}
	return false
}

// InterfaceAddrs are an interface's addresses in /ip/address, without their prefix lengths.
func InterfaceAddrs(c *schema.Config, iface string) []netip.Addr {
	var out []netip.Addr
	for _, r := range ipfam.Addresses(c) {
		if r.Get("interface").Str() != iface || r.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Zone() == "" {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// hasDHCPClient says whether an enabled DHCP client, IPv4 or IPv6, runs on the interface: its address is
// read at run time, as sshd and the web listener read theirs, so the name is accepted with no static
// address (A-3607).
func hasDHCPClient(c *schema.Config, iface string) bool {
	for _, p := range []string{"/ip/dhcp-client", "/ipv6/dhcp-client"} {
		for _, r := range c.Rows(p) {
			if r.Get("interface").Str() == iface && !r.Get("disabled").Bool() {
				return true
			}
		}
	}
	return false
}

// SNMPAccess is what the firewall's snmp management row lets in: the ports snmpd listens on, and
// the enabled users' sources on each family, nil for none and a /0 for any.
type SNMPAccess struct {
	Ports  []int
	V4, V6 []netip.Prefix
}

// SNMPAccessOf reads it from config.
func SNMPAccessOf(c *schema.Config) SNMPAccess {
	var a SNMPAccess
	if r, ok := c.Row(SNMPPath, schema.SingletonID); ok {
		for _, l := range strs(r.Get("listen-address")) {
			p := 161
			if _, port, ok := SplitListen(l); ok && port != 0 {
				p = port
			}
			if !slices.Contains(a.Ports, p) {
				a.Ports = append(a.Ports, p)
			}
		}
	}
	if len(a.Ports) == 0 {
		a.Ports = []int{161}
	}
	slices.Sort(a.Ports)
	for _, u := range c.Rows(SNMPUserPath) {
		if u.Get("disabled").Bool() {
			continue
		}
		for _, s := range strs(u.Get("allowed-from")) {
			p, ok := hostPrefix(s)
			if !ok {
				continue
			}
			if p.Addr().Is4() {
				a.V4 = append(a.V4, p)
			} else {
				a.V6 = append(a.V6, p)
			}
		}
	}
	return a
}

func hostPrefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), true
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// PortList writes ports for nft.
func PortList(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	if len(s) == 1 {
		return s[0]
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// LintSNMP is SNMP's whole-config rules.
func LintSNMP(c *schema.LintCheck) {
	r, ok := c.Config.Row(SNMPPath, schema.SingletonID)
	if !ok || r.Flag("disabled", true) {
		return
	}
	named := false
	for _, z := range c.Config.Rows("/firewall/zone") {
		if !z.Get("disabled").Bool() && firewall.ZoneManages(z, "snmp") {
			named = true
		}
	}
	if !named {
		c.Error(schema.Problem{Code: "E-SNMP-3", Path: SNMPPath, Field: "disabled", Rule: "no-zone",
			Message: "no zone names snmp in its management, so nothing could reach the agent"})
	}
	var sets []string
	for _, u := range c.Config.Rows(SNMPUserPath) {
		if u.Get("disabled").Bool() {
			continue
		}
		s := sortedCopy(strs(u.Get("allowed-from")))
		sets = append(sets, strings.Join(s, ","))
	}
	slices.Sort(sets)
	if len(slices.Compact(sets)) > 1 {
		c.Warn(schema.Problem{Code: "W-SNMP-1", Path: SNMPUserPath, Field: "allowed-from", Rule: "union",
			Message: "users have different allowed-from: the firewall can't tell users apart, so each can try to log in from any user's sources"})
	}
	if c.Previous != nil {
		if p, ok := c.Previous.Row(SNMPPath, schema.SingletonID); ok && !p.Get("engine-id").IsZero() && p.Get("engine-id") != r.Get("engine-id") {
			c.Warn(schema.Problem{Code: "W-SNMP-5", Path: SNMPPath, Field: "engine-id", Rule: "changed",
				Message: "engine-id changed: v3 clients that cached the old one have to discover it again"})
		}
	}
	for _, t := range c.Config.Rows(SNMPTargetPath) {
		if !t.Get("disabled").Bool() && len(r.Get("traps").Items()) == 0 && !r.Get("traps").IsZero() {
			c.Warn(schema.Problem{Code: "W-SNMP-8", Path: SNMPPath, Field: "traps", Rule: "none",
				Message: "there's a trap target and traps is empty, so nothing is sent"})
			break
		}
	}
}
