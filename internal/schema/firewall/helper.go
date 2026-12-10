package firewall

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// HelperPath is /firewall/helper (A-112).
const HelperPath = "/firewall/helper"

// KernelHelper is one helper as the kernel registers it: nft's ct helper object takes this name and
// protocol, and V6 says whether it's registered for IPv6 too. Measured on 6.18.60 with nft 1.1.6, by
// making an object of each name, protocol and family (A-250).
type KernelHelper struct {
	Name, Proto string
	V6          bool
}

// HelperType is a /firewall/helper type: the kernel's helpers it makes objects for, the modules it
// needs, conntrack's and NAT's, and the ports its protocol uses by convention, for the docs and
// status, as nothing assigns a helper by port (A-112).
type HelperType struct {
	Type    string
	Kernel  []KernelHelper
	Modules []string
	Ports   string
	// Rewrites says the helper edits payloads under NAT, which W-FW-57 warns about.
	Rewrites bool
	// Also are more names the kernel gives a connection this type let in, for connection-type: an
	// H.323 call's H.245 channel is tracked by a helper of its own.
	Also []string
}

// HelperTypes is every helper Alpine's linux-lts has. nf_conntrack_broadcast is a library the two
// broadcast helpers use, not a helper of its own.
var HelperTypes = []HelperType{
	{Type: "ftp", Kernel: []KernelHelper{{"ftp", "tcp", true}}, Modules: []string{"nf_conntrack_ftp", "nf_nat_ftp"}, Ports: "tcp 21"},
	{Type: "tftp", Kernel: []KernelHelper{{"tftp", "udp", true}}, Modules: []string{"nf_conntrack_tftp", "nf_nat_tftp"}, Ports: "udp 69"},
	{Type: "sip", Kernel: []KernelHelper{{"sip", "udp", true}, {"sip", "tcp", true}}, Modules: []string{"nf_conntrack_sip", "nf_nat_sip"}, Ports: "udp and tcp 5060", Rewrites: true},
	{Type: "h323", Kernel: []KernelHelper{{"RAS", "udp", true}, {"Q.931", "tcp", true}}, Modules: []string{"nf_conntrack_h323", "nf_nat_h323"}, Ports: "udp 1719 (RAS), tcp 1720 (Q.931)", Rewrites: true, Also: []string{"H.245"}},
	{Type: "irc", Kernel: []KernelHelper{{"irc", "tcp", false}}, Modules: []string{"nf_conntrack_irc", "nf_nat_irc"}, Ports: "tcp 6667"},
	{Type: "pptp", Kernel: []KernelHelper{{"pptp", "tcp", false}}, Modules: []string{"nf_conntrack_pptp", "nf_nat_pptp"}, Ports: "tcp 1723, and GRE"},
	{Type: "sane", Kernel: []KernelHelper{{"sane", "tcp", true}}, Modules: []string{"nf_conntrack_sane"}, Ports: "tcp 6566"},
	{Type: "snmp", Kernel: []KernelHelper{{"snmp", "udp", false}}, Modules: []string{"nf_conntrack_snmp", "nf_nat_snmp_basic"}, Ports: "udp 161", Rewrites: true},
	{Type: "snmp-trap", Kernel: []KernelHelper{{"snmp_trap", "udp", false}}, Modules: []string{"nf_conntrack_snmp", "nf_nat_snmp_basic"}, Ports: "udp 162", Rewrites: true},
	{Type: "amanda", Kernel: []KernelHelper{{"amanda", "udp", true}}, Modules: []string{"nf_conntrack_amanda", "nf_nat_amanda"}, Ports: "udp 10080"},
	{Type: "netbios-ns", Kernel: []KernelHelper{{"netbios-ns", "udp", false}}, Modules: []string{"nf_conntrack_netbios_ns"}, Ports: "udp 137"},
}

// HelperTypeOf finds a type by its name.
func HelperTypeOf(name string) (HelperType, bool) {
	i := slices.IndexFunc(HelperTypes, func(h HelperType) bool { return h.Type == name })
	if i < 0 {
		return HelperType{}, false
	}
	return HelperTypes[i], true
}

func helperTypeNames() []string {
	out := make([]string, len(HelperTypes))
	for i, h := range HelperTypes {
		out[i] = h.Type
	}
	return out
}

// KernelNames is every name the kernel gives connections a type tracks, as connection-type matches
// them: nft's ct helper reads the helper of the connection's master.
func (h HelperType) KernelNames() []string {
	var out []string
	for _, k := range h.Kernel {
		if !slices.Contains(out, k.Name) {
			out = append(out, k.Name)
		}
	}
	return append(out, h.Also...)
}

// IPv6 says whether any of the type's helpers works on IPv6.
func (h HelperType) IPv6() bool {
	return slices.ContainsFunc(h.Kernel, func(k KernelHelper) bool { return k.V6 })
}

// HelperObject is one nft ct helper object a row makes: a row's type can have more than one, one
// for each kernel helper and protocol.
type HelperObject struct {
	Kernel KernelHelper
	L3     string // ip, ip6 or inet
}

// HelperObjects is what a helper row makes, for its protocol and family.
func HelperObjects(r schema.Row) []HelperObject {
	t, ok := HelperTypeOf(r.Get("type").Str())
	if !ok {
		return nil
	}
	proto := r.Get("protocol").Str()
	l3 := map[string]string{"ipv4": "ip", "ipv6": "ip6"}[Get(&Helper, r, "l3proto").Str()]
	if l3 == "" {
		l3 = "inet"
	}
	var out []HelperObject
	for _, k := range t.Kernel {
		if proto != "" && k.Proto != proto {
			continue
		}
		out = append(out, HelperObject{Kernel: k, L3: l3})
	}
	return out
}

// HelperRow finds a helper by name, enabled or not.
func HelperRow(c *schema.Config, name string) (schema.Row, bool) {
	for _, r := range c.Rows(HelperPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// HelperModules is every module the config's helpers need, in a stable order, for loading at boot
// and before a commit's table: nothing loads after the seal (08-os-platform), and nft loads a
// helper's conntrack module and never its NAT one, measured, so NAT would go unrewritten.
func HelperModules(c *schema.Config) []string {
	var out []string
	for _, r := range c.Rows(HelperPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		if t, ok := HelperTypeOf(r.Get("type").Str()); ok {
			for _, m := range t.Modules {
				if !slices.Contains(out, m) {
					out = append(out, m)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// AllHelperModules is every helper module, conntrack's and NAT's, sorted: what the boot loads before
// the seal, used or not, so a commit adding a type never waits for a reboot (A-251).
func AllHelperModules() []string {
	var out []string
	for _, t := range HelperTypes {
		for _, m := range t.Modules {
			if !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Helper is a connection tracking helper (A-112).
var Helper = schema.Object{
	Path: HelperPath, Title: "Connection tracking helpers", Kind: schema.Collection, Key: "name",
	Help: "Helpers for protocols that carry addresses or ports in their traffic, such as FTP's data connection, so they work through NAT and a stateful pair. None is on by default, and one applies only to what a rule attaches it to with helper=.",
	Fields: []schema.Field{
		req("name", plainName, live, general, "The helper's name, which rules give in helper=."),
		req("type", schema.Enum(helperTypeNames()...), live, general, "Which protocol's helper this is, such as ftp or sip. h323 makes two objects, RAS and Q.931, and snmp-trap is NAT's own helper for traps."),
		f("protocol", schema.Enum("tcp", "udp"), nil, live, general, "Which transport the helper handles. Unset, every protocol the type has: sip has both tcp and udp. Giving one makes an object for that protocol only."),
		f("l3proto", families, "both", live, general, "Which families' connections it takes: both, ipv4 or ipv6. irc, pptp, snmp, snmp-trap and netbios-ns are IPv4 only in the kernel, so they need ipv4."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. It is also written into the nft object's listing."),
		f("disabled", schema.Bool, false, live, general, "Keep the row, but make no nft object: a rule naming it then attaches nothing, and a warning says so."),
	},
	Status: []schema.StatusField{
		st("objects", list, "The nft helper objects this row makes, each with the kernel's helper name, protocol and family."),
		st("loaded", schema.Bool, "True when the kernel has every one of those objects now, as nft lists them."),
		st("modules", list, "Each kernel module the helper needs, and whether it is loaded."),
		st("ports", anyStr, "The ports the protocol normally uses. Nothing assigns a helper by port: only a rule with helper= does."),
		st("expectations", list, "The connections this type's helpers are expecting now, such as an FTP data connection about to open, each with the connection it belongs to."),
		st("expect-count", schema.Gauge("count"), "How many expected connections there are now."),
		st("connections", schema.Gauge("count"), "How many connections this type's helpers are tracking now."),
		st("referenced-by", list, "The firewall rules that attach this helper."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the nft objects, and the lines that attach them, without applying.", Args: compileArgs},
	},
}

// HelperParam is a module parameter of a helper, set from /firewall/conntrack. Live ones are written
// to /sys/module at any time, as the module reads them at each use. The others are read only once
// loaded, mode 0400, measured, so they're given to modprobe as the module loads, and a change to a
// loaded module waits for the next boot, with an alarm until then (A-251).
type HelperParam struct {
	Field, Module, Param string
	Live                 bool
}

// HelperParams are every parameter the helper modules have, but ports, which only assigned helpers
// by port, and the kernel no longer does that.
var HelperParams = []HelperParam{
	{"ftp-loose", "nf_conntrack_ftp", "loose", true},
	{"sip-direct-media", "nf_conntrack_sip", "sip_direct_media", true},
	{"sip-direct-signalling", "nf_conntrack_sip", "sip_direct_signalling", true},
	{"sip-external-media", "nf_conntrack_sip", "sip_external_media", true},
	{"sip-timeout", "nf_conntrack_sip", "sip_timeout", true},
	{"h323-default-rrq-ttl", "nf_conntrack_h323", "default_rrq_ttl", true},
	{"h323-gkrouted-only", "nf_conntrack_h323", "gkrouted_only", true},
	{"h323-callforward-filter", "nf_conntrack_h323", "callforward_filter", true},
	{"irc-max-dcc-channels", "nf_conntrack_irc", "max_dcc_channels", false},
	{"irc-dcc-timeout", "nf_conntrack_irc", "dcc_timeout", false},
	{"amanda-master-timeout", "nf_conntrack_amanda", "master_timeout", true},
	{"amanda-text-search", "nf_conntrack_amanda", "ts_algo", false},
	{"netbios-ns-timeout", "nf_conntrack_netbios_ns", "timeout", false},
	{"snmp-timeout", "nf_conntrack_snmp", "timeout", false},
}

// helperParamFields are /firewall/conntrack's fields for them, with the kernel's defaults, measured.
func helperParamFields() []schema.Field {
	const g = "Helpers"
	return []schema.Field{
		f("ftp-loose", schema.Bool, false, live, g, "FTP helper: accept the address in a PORT or PASV message even when it isn't the control connection's peer, which lets a third host open a data connection. Off is safer (nf_conntrack_ftp loose)."),
		f("sip-direct-media", schema.Bool, true, live, g, "SIP helper: allow media only to and from the hosts that did the signalling (nf_conntrack_sip sip_direct_media)."),
		f("sip-direct-signalling", schema.Bool, true, live, g, "SIP helper: allow incoming calls only from the registrar (nf_conntrack_sip sip_direct_signalling)."),
		f("sip-external-media", schema.Bool, false, live, g, "SIP helper: let media take a different route than the signalling did (nf_conntrack_sip sip_external_media)."),
		f("sip-timeout", schema.Int(1, 1<<31-1).In("s"), 3600, live, g, "SIP helper: how long, in seconds, an idle SIP signalling connection is kept (nf_conntrack_sip sip_timeout)."),
		f("h323-default-rrq-ttl", schema.Int(1, 1<<31-1).In("s"), 300, live, g, "H.323 helper: a registration's lifetime in seconds when its request gives none (nf_conntrack_h323 default_rrq_ttl)."),
		f("h323-gkrouted-only", schema.Bool, true, live, g, "H.323 helper: track only calls routed through the gatekeeper (nf_conntrack_h323 gkrouted_only)."),
		f("h323-callforward-filter", schema.Bool, true, live, g, "H.323 helper: don't expect a connection for a call forwarded to the same side (nf_conntrack_h323 callforward_filter)."),
		f("irc-max-dcc-channels", schema.Int(1, 65535), 8, live, g, "IRC helper: how many DCC offers one IRC connection may have open (nf_conntrack_irc max_dcc_channels). Read when the module loads, so a change waits for the next boot."),
		f("irc-dcc-timeout", schema.Int(1, 1<<31-1).In("s"), 300, live, g, "IRC helper: how long, in seconds, a DCC offer waits to be taken up (nf_conntrack_irc dcc_timeout). Read when the module loads, so a change waits for the next boot."),
		f("amanda-master-timeout", schema.Int(1, 1<<31-1).In("s"), 300, live, g, "Amanda helper: how long, in seconds, the control connection is kept (nf_conntrack_amanda master_timeout)."),
		f("amanda-text-search", schema.Enum("kmp", "bm"), "kmp", live, g, "Amanda helper: the text search method it uses, kmp or bm (nf_conntrack_amanda ts_algo). Read when the module loads, so a change waits for the next boot."),
		f("netbios-ns-timeout", schema.Int(1, 1<<31-1).In("s"), 3, live, g, "NetBIOS name service helper: how long, in seconds, the box's broadcast query waits for answers (nf_conntrack_netbios_ns timeout). Read when the module loads, so a change waits for the next boot."),
		f("snmp-timeout", schema.Int(1, 1<<31-1).In("s"), 30, live, g, "SNMP helper: how long, in seconds, the box's broadcast query waits for answers (nf_conntrack_snmp timeout). Read when the module loads, so a change waits for the next boot."),
	}
}

// HelperParamValue is a parameter as /sys/module shows it: Y or N for a flag, digits otherwise.
func HelperParamValue(c *schema.Config, p HelperParam) string {
	v := Get(&Conntrack, singleton(c, CTPath), p.Field)
	switch p.Field {
	case "amanda-text-search":
		return v.Str()
	case "ftp-loose", "h323-callforward-filter":
		// Declared bool in the module, shown Y or N.
		return map[bool]string{true: "Y", false: "N"}[v.Bool()]
	case "sip-direct-media", "sip-direct-signalling", "sip-external-media", "h323-gkrouted-only":
		// Declared int in the module, shown 1 or 0.
		return map[bool]string{true: "1", false: "0"}[v.Bool()]
	}
	return fmt.Sprint(v.Int())
}

// validateHelper is E-FW-51, a protocol the type doesn't have, and E-FW-52, a family its kernel
// helper isn't registered for: nft takes an inet object for an IPv4-only helper and it does nothing
// on IPv6, measured, so that would be silent.
func validateHelper(c *schema.RowCheck) {
	t, ok := HelperTypeOf(c.Get("type").Str())
	if !ok {
		return
	}
	if p := c.Get("protocol").Str(); p != "" && !slices.ContainsFunc(t.Kernel, func(k KernelHelper) bool { return k.Proto == p }) {
		var have []string
		for _, k := range t.Kernel {
			have = append(have, k.Proto)
		}
		c.Error("E-FW-51", "protocol", "type", fmt.Sprintf("%s is %s only", t.Type, strings.Join(have, " and ")))
	}
	if l3 := c.Get("l3proto").Str(); l3 != "ipv4" && !t.IPv6() {
		c.Error("E-FW-52", "l3proto", "ipv6", fmt.Sprintf("the kernel's %s helper is IPv4 only, so l3proto has to be ipv4", t.Type))
	}
}
