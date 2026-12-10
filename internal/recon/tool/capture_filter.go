package tool

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/traffic"
)

// The capture's filter is built from the helper arguments and the filter itself, each part in
// brackets and all joined with "and". vlan comes first, because a vlan term moves the offsets of what
// follows it in pcap-filter (A-1536). The result is one argv element after "--", so a filter can never
// be read as an option. tcpdump -d checks it before the run.

// strList reads a list argument, from the JSON the API hands over or from the CLI's text.
func strList(args map[string]any, k string) []string {
	switch v := args[k].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case string:
		if v == "" {
			return nil
		}
		return strings.Split(v, ",")
	}
	return nil
}

var portRe = regexp.MustCompile(`^([0-9]{1,5})(?:-([0-9]{1,5}))?$`)

// portTerm is "port 53" or "portrange 8000-8100", with a direction word ("src ", "dst " or "").
func portTerm(dir, p string) (string, error) {
	m := portRe.FindStringSubmatch(strings.TrimSpace(p))
	if m == nil {
		return "", fmt.Errorf("%q is not a port or a range", p)
	}
	lo, _ := strconv.Atoi(m[1])
	if lo > 65535 {
		return "", fmt.Errorf("%q is over 65535", p)
	}
	if m[2] == "" {
		return fmt.Sprintf("%sport %d", dir, lo), nil
	}
	hi, _ := strconv.Atoi(m[2])
	if hi > 65535 || hi < lo {
		return "", fmt.Errorf("%q is not a range of ports", p)
	}
	if hi == lo {
		return fmt.Sprintf("%sport %d", dir, lo), nil
	}
	return fmt.Sprintf("%sportrange %d-%d", dir, lo, hi), nil
}

// addrTerm is "src net 192.0.2.0/24" or "host 2001:db8::1": a prefix of either family compiles to net,
// and a whole address to host.
func addrTerm(dir, a string) (string, error) {
	a = strings.TrimSpace(a)
	if p, err := netip.ParsePrefix(a); err == nil {
		if p.Bits() == p.Addr().BitLen() {
			return fmt.Sprintf("%shost %s", dir, p.Addr()), nil
		}
		return fmt.Sprintf("%snet %s", dir, p.Masked()), nil
	}
	ip, err := netip.ParseAddr(a)
	if err != nil || ip.Zone() != "" {
		return "", fmt.Errorf("%q is not an address or a prefix", a)
	}
	return fmt.Sprintf("%shost %s", dir, ip.Unmap()), nil
}

// anyOf brackets alternatives joined with or, or returns the one.
func anyOf(terms []string) string {
	if len(terms) == 1 {
		return terms[0]
	}
	return strings.Join(terms, " or ")
}

func listTerm(args map[string]any, k, dir string, f func(dir, v string) (string, error)) (string, error) {
	var terms []string
	for _, v := range strList(args, k) {
		t, err := f(dir, v)
		if err != nil {
			return "", recon.BadArg(k, "E-TOOL-3", "%s: %v", k, err)
		}
		terms = append(terms, t)
	}
	if len(terms) == 0 {
		return "", nil
	}
	return anyOf(terms), nil
}

// protoWord maps a service's protocol to pcap-filter's.
func protoWord(p string) string {
	switch p {
	case "ipv6-icmp", "icmpv6":
		return "icmp6"
	}
	return p
}

// serviceTerm is one named service as a filter: each protocol and port it holds, joined with or. toDst
// says the service's ports are the destination's, and otherwise the source's; the service's own
// other-side ports go on the other side (A-172). Dynamic services are read as they are now.
func serviceTerm(c *schema.Config, name string, toDst bool) (string, error) {
	if c == nil {
		return "", errors.New("services can't be read here")
	}
	flat, ok := fwschema.FlattenService(c, name)
	if !ok {
		return "", recon.BadArg("service", "E-TOOL-5", "there is no service called %s", name)
	}
	side, other := "dst ", "src "
	if !toDst {
		side, other = "src ", "dst "
	}
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	ported := func(proto, port, src string) {
		w := protoWord(proto)
		if w != "tcp" && w != "udp" && w != "sctp" {
			if t, err := protoTerm(w); err == nil { // pcap-filter has no ports for the others: the protocol alone
				add("(" + t + ")")
			}
			return
		}
		t := w
		if port != "" && port != fwschema.AnyPort {
			pt, err := portTerm(side, port)
			if err != nil {
				return
			}
			t += " and " + pt
		}
		if src != "" && src != fwschema.AnyPort {
			if pt, err := portTerm(other, src); err == nil {
				t += " and " + pt
			}
		}
		add("(" + t + ")")
	}
	for _, x := range flat.Ports {
		ported(x.Proto, x.Port, x.Src)
	}
	for _, d := range flat.DynRows {
		for _, x := range fwschema.Pairs(d.Protos, d.Ports, d.Src) {
			if len(d.Ports) == 0 {
				continue // a dynamic service with no ports yet matches nothing, as in the firewall
			}
			ported(x.Proto, x.Port, x.Src)
		}
	}
	for _, p := range flat.Protos {
		if t, err := protoTerm(p); err == nil {
			add("(" + t + ")")
		}
	}
	if len(flat.ICMP) > 0 {
		add("icmp")
		add("icmp6")
	}
	if len(out) == 0 {
		return "", recon.Refused("E-TOOL-9", "service %s has no protocol or port to capture", name)
	}
	return "(" + anyOf(out) + ")", nil
}

var macRe = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)

// protoTerm matches a protocol on both families, as pcap-filter has no bare "proto": "ip proto N" is
// IPv4 and "ip6 proto N" is IPv6, and the two are joined. The lab found that "proto tcp" is a syntax
// error. icmp is IPv4's alone and icmp6 IPv6's alone.
func protoTerm(p string) (string, error) {
	n, err := traffic.ProtoNumber(strings.ToLower(protoWord(strings.ToLower(p))))
	if err != nil {
		return "", fmt.Errorf("ip-protocol: %v", err)
	}
	switch n {
	case 1:
		return "ip proto 1", nil
	case 58:
		return "ip6 proto 58", nil
	}
	return fmt.Sprintf("ip proto %d or ip6 proto %d", n, n), nil
}

// compileFilter builds the pcap-filter expression from the helpers and filter.
func compileFilter(args map[string]any, cfg *schema.Config) (string, error) {
	var parts []string
	add := func(t string) {
		if t != "" {
			parts = append(parts, "("+t+")")
		}
	}
	if has(args, "vlan") {
		parts = append(parts, fmt.Sprintf("vlan %d", num(args, "vlan", 0)))
	}
	for _, h := range []struct{ k, dir string }{{"src-address", "src "}, {"dst-address", "dst "}, {"address", ""}} {
		t, err := listTerm(args, h.k, h.dir, addrTerm)
		if err != nil {
			return "", err
		}
		add(t)
	}
	for _, h := range []struct{ k, dir string }{{"src-port", "src "}, {"dst-port", "dst "}, {"port", ""}} {
		t, err := listTerm(args, h.k, h.dir, portTerm)
		if err != nil {
			return "", err
		}
		add(t)
	}
	for _, h := range []struct {
		k     string
		toDst bool
	}{{"src-service", false}, {"dst-service", true}} {
		var terms []string
		for _, n := range strList(args, h.k) {
			t, err := serviceTerm(cfg, n, h.toDst)
			if err != nil {
				var ae *recon.ArgError
				if errors.As(err, &ae) {
					return "", recon.BadArg(h.k, ae.Code, "%s: %s", h.k, ae.Msg)
				}
				var se *recon.StateError
				if errors.As(err, &se) {
					return "", recon.Refused(se.Code, "%s: %s", h.k, se.Msg)
				}
				return "", fmt.Errorf("%s: %v", h.k, err)
			}
			terms = append(terms, t)
		}
		if len(terms) > 0 {
			add(anyOf(terms))
		}
	}
	if m := str(args, "mac-address"); m != "" {
		if !macRe.MatchString(m) {
			return "", recon.BadArg("mac-address", "E-TOOL-3", "mac-address: %q is not a MAC address", m)
		}
		add("ether host " + strings.ToLower(m))
	}
	if p := str(args, "ip-protocol"); p != "" {
		t, err := protoTerm(p)
		if err != nil {
			return "", recon.BadArg("ip-protocol", "E-TOOL-3", "%v", err)
		}
		add(t)
	}
	if sz := str(args, "size"); sz != "" {
		m := portRe.FindStringSubmatch(sz)
		if m == nil {
			return "", recon.BadArg("size", "E-TOOL-3", "size: %q is not a length or a range", sz)
		}
		if m[2] == "" {
			add("len == " + m[1])
		} else {
			lo, _ := strconv.Atoi(m[1])
			hi, _ := strconv.Atoi(m[2])
			if hi < lo {
				return "", recon.BadArg("size", "E-TOOL-3", "size: %q is not a range", sz)
			}
			add(fmt.Sprintf("len >= %d and len <= %d", lo, hi))
		}
	}
	if f := strings.TrimSpace(str(args, "filter")); f != "" {
		add(f)
	}
	return strings.Join(parts, " and "), nil
}
