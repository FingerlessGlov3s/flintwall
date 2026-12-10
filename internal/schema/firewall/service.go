package firewall

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// BuiltinService is one service every box has, meaning the same everywhere (A-14).
type BuiltinService struct {
	Name    string
	Protos  []string
	Ports   []string
	ICMP    []string // on both families
	Members []string
}

func tcp(name string, ports ...string) BuiltinService {
	return BuiltinService{Name: name, Protos: []string{"tcp"}, Ports: ports}
}

func udp(name string, ports ...string) BuiltinService {
	return BuiltinService{Name: name, Protos: []string{"udp"}, Ports: ports}
}

func both(name string, ports ...string) BuiltinService {
	return BuiltinService{Name: name, Protos: []string{"tcp", "udp"}, Ports: ports}
}

func proto(name, p string) BuiltinService { return BuiltinService{Name: name, Protos: []string{p}} }

// Builtins is the table in settings/firewall.md.
var Builtins = []BuiltinService{
	tcp("http", "80"), tcp("https", "443"), udp("http3", "443"), tcp("http-alt", "8080"), tcp("https-alt", "8443"),
	both("dns", "53"), tcp("dot", "853"), udp("ntp", "123"), udp("mdns", "5353"), tcp("googlecast", "8008-8009", "8443"),
	tcp("ssh", "22"), tcp("telnet", "23"), both("rdp", "3389"), tcp("vnc", "5900"),
	tcp("smtp", "25"), tcp("submission", "587"), tcp("smtps", "465"), tcp("imap", "143"), tcp("imaps", "993"), tcp("pop3", "110"), tcp("pop3s", "995"),
	tcp("ftp", "21"), udp("tftp", "69"), tcp("smb", "445"), both("nfs", "2049"), tcp("rsync", "873"),
	udp("dhcp", "67-68"), udp("dhcpv6", "546-547"), udp("snmp", "161"), udp("snmp-trap", "162"), udp("syslog", "514"), tcp("ldap", "389"), tcp("ldaps", "636"), udp("radius", "1812-1813"), both("kerberos", "88"),
	udp("wireguard", "51820"), udp("ipsec-ike", "500", "4500"), udp("openvpn", "1194"), udp("l2tp", "1701"), tcp("pptp", "1723"), udp("vxlan", "4789"), proto("ipip", "4"), proto("sit", "41"),
	tcp("mysql", "3306"), tcp("postgres", "5432"), tcp("redis", "6379"), tcp("mqtt", "1883"), tcp("mqtts", "8883"), both("sip", "5060"),
	tcp("bgp", "179"), udp("bfd", "3784", "4784"), proto("ospf", "89"), proto("vrrp", "112"), proto("gre", "47"), proto("esp", "50"), proto("ah", "51"),
	{Name: "ping", ICMP: []string{"echo-request", "echo-reply"}},
	{Name: "web", Members: []string{"http", "https", "http3"}},
	{Name: "mail", Members: []string{"smtp", "submission", "smtps", "imap", "imaps", "pop3", "pop3s"}},
}

// BuiltinByName finds a built-in.
func BuiltinByName(name string) (BuiltinService, bool) {
	i := slices.IndexFunc(Builtins, func(b BuiltinService) bool { return b.Name == name })
	if i < 0 {
		return BuiltinService{}, false
	}
	return Builtins[i], true
}

// ServiceRow finds a service's row, so one a release later made a built-in stays the operator's.
func ServiceRow(c *schema.Config, name string) (schema.Row, bool) {
	for _, r := range c.Rows(ServicePath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// Flat is a service with its members followed: what it really matches.
type Flat struct {
	// Ports is proto . port-or-range, in the set. PortRange says how to read the right side.
	Ports []ProtoPort
	// Protos have no ports, such as gre.
	Protos []string
	// ICMP has names on both families.
	ICMP []string
	// Dynamic names who may change its ports with no commit.
	Dynamic string
	// DynRows are the rows with an owner, whose ports set-ports replaces. They're not in Ports or
	// Protos, so one with no ports yet doesn't match its whole protocol.
	DynRows []DynRow
}

// DynRow is a row of a service with an owner. set-ports replaces its Ports, and its Src stays.
type DynRow struct {
	Name   string
	Protos []string
	Ports  []string
	Src    []string
}

// ProtoPort is one element of a service's set. Src is the row's own source port or range, from
// src-port, or "" for any.
type ProtoPort struct {
	Proto string
	Port  string
	Src   string
}

// AnyPort is every port, for a row with source ports and no destination ports.
const AnyPort = "0-65535"

// Pairs is a row's protocols, ports and source ports as elements, with no destination port read as
// every one.
func Pairs(protos, ports, srcs []string) []ProtoPort {
	if len(ports) == 0 {
		ports = []string{AnyPort}
	}
	if len(srcs) == 0 {
		srcs = []string{""}
	}
	var out []ProtoPort
	for _, p := range protos {
		for _, port := range ports {
			for _, s := range srcs {
				out = append(out, ProtoPort{p, port, s})
			}
		}
	}
	return out
}

func (f *Flat) addRow(protos, ports, srcs, icmp []string) {
	if len(ports) == 0 && len(srcs) == 0 {
		f.Protos = append(f.Protos, protos...)
	} else {
		f.Ports = append(f.Ports, Pairs(protos, ports, srcs)...)
	}
	f.ICMP = append(f.ICMP, icmp...)
}

// HasSrc says some part of the service names its own source ports, so it has to be matched on both
// ports at once (A-172).
func (f Flat) HasSrc() bool {
	return slices.ContainsFunc(f.Ports, func(p ProtoPort) bool { return p.Src != "" }) ||
		slices.ContainsFunc(f.DynRows, func(d DynRow) bool { return len(d.Src) > 0 })
}

func strs(vs []schema.Value) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Str()
	}
	return out
}

// FlattenService follows a service's members, in a config. A cycle or an unknown name is an error
// that lint reports, so here it just stops.
func FlattenService(c *schema.Config, name string) (Flat, bool) {
	var f Flat
	seen := map[string]bool{}
	var walk func(string) bool
	walk = func(n string) bool {
		if seen[n] {
			return true
		}
		seen[n] = true
		if r, ok := ServiceRow(c, n); ok && !r.Get("disabled").Bool() {
			if o := r.Get("owner").Str(); o != "" {
				f.Dynamic = o
				f.DynRows = append(f.DynRows, DynRow{Name: n, Protos: strs(r.Get("protocol").Items()), Ports: strs(r.Get("dst-port").Items()), Src: strs(r.Get("src-port").Items())})
				f.addRow(nil, nil, nil, strs(r.Get("icmp-type").Items()))
			} else {
				f.addRow(strs(r.Get("protocol").Items()), strs(r.Get("dst-port").Items()), strs(r.Get("src-port").Items()), strs(r.Get("icmp-type").Items()))
			}
			for _, m := range r.Get("members").Items() {
				if !walk(m.Str()) {
					return false
				}
			}
			return true
		}
		b, ok := BuiltinByName(n)
		if !ok {
			return false
		}
		f.addRow(b.Protos, b.Ports, nil, b.ICMP)
		for _, m := range b.Members {
			if !walk(m) {
				return false
			}
		}
		return true
	}
	if !walk(name) {
		return Flat{}, false
	}
	sort.Slice(f.Ports, func(i, j int) bool {
		if f.Ports[i].Proto != f.Ports[j].Proto {
			return f.Ports[i].Proto < f.Ports[j].Proto
		}
		a, _, _ := PortRange(f.Ports[i].Port)
		b, _, _ := PortRange(f.Ports[j].Port)
		if a != b {
			return a < b
		}
		return f.Ports[i].Src < f.Ports[j].Src
	})
	f.Ports = slices.Compact(f.Ports)
	return f, true
}

// knownICMP lists names nft has, and which family each suits. 4 and 6 are the families.
var knownICMP = map[string][]int{
	"echo-reply": {4, 6}, "echo-request": {4, 6}, "destination-unreachable": {4, 6}, "time-exceeded": {4, 6}, "parameter-problem": {4, 6},
	"redirect": {4}, "router-advertisement": {4}, "router-solicitation": {4}, "source-quench": {4}, "timestamp-request": {4}, "timestamp-reply": {4},
	"info-request": {4}, "info-reply": {4}, "address-mask-request": {4}, "address-mask-reply": {4},
	"packet-too-big": {6}, "nd-router-solicit": {6}, "nd-router-advert": {6}, "nd-neighbor-solicit": {6}, "nd-neighbor-advert": {6}, "nd-redirect": {6},
	"mld-listener-query": {6}, "mld-listener-report": {6}, "mld-listener-done": {6}, "mld2-listener-report": {6}, "router-renumbering": {6},
	"ind-neighbor-solicit": {6}, "ind-neighbor-advert": {6},
}

// icmpNames is every ICMP type's name, sorted, for a form to offer (A-4501).
func icmpNames() []string {
	out := make([]string, 0, len(knownICMP))
	for n := range knownICMP {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// KnownICMP says whether nft has a type of this name.
func KnownICMP(name string) bool { _, ok := knownICMP[name]; return ok }

// ICMPFamilies says which families a name exists on. A number needs its family set.
func ICMPFamilies(name string) []int {
	if f, ok := knownICMP[name]; ok {
		return f
	}
	if _, err := strconv.Atoi(strings.SplitN(name, ":", 2)[0]); err == nil {
		return []int{4, 6}
	}
	return nil
}

// serviceCycle finds a cycle or an unknown member, starting at name.
func serviceProblem(c *schema.Config, name string, stack []string) (cycle []string, unknown string) {
	if slices.Contains(stack, name) {
		return append(slices.Clone(stack), name), ""
	}
	stack = append(stack, name)
	var members []string
	if r, ok := ServiceRow(c, name); ok {
		members = strs(r.Get("members").Items())
	} else if b, ok := BuiltinByName(name); ok {
		members = b.Members
	} else {
		return nil, name
	}
	for _, m := range members {
		if cy, u := serviceProblem(c, m, stack); cy != nil || u != "" {
			return cy, u
		}
	}
	return nil, ""
}
