package kea

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// ClassTest is a class row's match, as a Kea expression. Strings are compared as hex, so nothing a
// person types can break out of the expression.
func ClassTest(r schema.EffRow, family int) string {
	var parts []string
	if v := r.Get("vendor-class").Str(); v != "" {
		if family == 4 {
			parts = append(parts, fmt.Sprintf("substring(option[60].hex,0,%d) == %s", len(v), hexBytes([]byte(v))))
		} else {
			// Option 16: a 4-byte enterprise number, then each class as a 2-byte length and data.
			parts = append(parts, fmt.Sprintf("substring(option[16].hex,6,%d) == %s", len(v), hexBytes([]byte(v))))
		}
	}
	if v := r.Get("user-class").Str(); v != "" {
		if family == 4 {
			// RFC 3004 prefixes each class with its length, and some clients send the text alone.
			parts = append(parts, or([]string{"option[77].hex == " + hexBytes([]byte(v)),
				"option[77].hex == " + hexBytes(append([]byte{byte(len(v))}, v...))}))
		} else {
			parts = append(parts, fmt.Sprintf("substring(option[15].hex,2,%d) == %s", len(v), hexBytes([]byte(v))))
		}
	}
	if ps := strs(r.Get("mac-prefix")); len(ps) > 0 {
		var alts []string
		for _, p := range ps {
			b, _ := dhcpsrv.ParseHex(p)
			if family == 4 {
				alts = append(alts, fmt.Sprintf("substring(pkt4.mac,0,%d) == %s", len(b), hexBytes(b)))
			} else {
				// DHCPv6 has no MAC of its own: it's in a DUID-LL or DUID-LLT on Ethernet, or the
				// relay's option 79.
				alts = append(alts,
					fmt.Sprintf("(substring(option[1].hex,0,4) == 0x00030001 and substring(option[1].hex,4,%d) == %s)", len(b), hexBytes(b)),
					fmt.Sprintf("(substring(option[1].hex,0,4) == 0x00010001 and substring(option[1].hex,8,%d) == %s)", len(b), hexBytes(b)),
					fmt.Sprintf("substring(relay6[0].option[79].hex,2,%d) == %s", len(b), hexBytes(b)))
			}
		}
		parts = append(parts, or(alts))
	}
	if as := r.Get("client-arch").Items(); len(as) > 0 {
		code := 93
		if family == 6 {
			code = 61
		}
		var alts []string
		for _, a := range as {
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(a.Int()))
			alts = append(alts, fmt.Sprintf("substring(option[%d].hex,0,2) == %s", code, hexBytes(b[:])))
		}
		parts = append(parts, or(alts))
	}
	if v := r.Get("interface").Str(); v != "" {
		parts = append(parts, "pkt.iface == '"+v+"'")
	}
	if family == 4 {
		if v := r.Get("circuit-id").Str(); v != "" {
			parts = append(parts, "relay4[1].hex == "+hexBytes(dhcpsrv.AgentIDBytes(v)))
		}
		if v := r.Get("remote-id").Str(); v != "" {
			parts = append(parts, "relay4[2].hex == "+hexBytes(dhcpsrv.AgentIDBytes(v)))
		}
		if as := strs(r.Get("relay-address")); len(as) > 0 {
			var alts []string
			for _, a := range as {
				alts = append(alts, "pkt4.giaddr == "+a)
			}
			parts = append(parts, or(alts))
		}
	} else {
		if v := r.Get("interface-id").Str(); v != "" {
			parts = append(parts, "relay6[0].option[18].hex == "+hexBytes(dhcpsrv.AgentIDBytes(v)))
		}
		if v := r.Get("remote-id").Str(); v != "" {
			parts = append(parts, "substring(relay6[0].option[37].hex,4,all) == "+hexBytes(dhcpsrv.AgentIDBytes(v)))
		}
		if as := strs(r.Get("relay-address")); len(as) > 0 {
			var alts []string
			for _, a := range as {
				alts = append(alts, "relay6[0].linkaddr == "+a)
			}
			parts = append(parts, or(alts))
		}
	}
	if v := r.Get("expression").Str(); v != "" {
		parts = append(parts, "("+v+")")
	}
	if len(parts) == 0 {
		return "false"
	}
	if r.Get("match").Str() == "any" {
		return or(parts)
	}
	return and(parts)
}

// classRows turns the class rows into Kea classes, in name order, and says whether any uses the
// limits hook. Each gets its options, boot settings and lifetimes.
func classRows(in Input, family int, opts *optionSet, o *Output) (classes []any, drops []string, lim bool) {
	path := dhcpsrv.ClassPath
	if family == 6 {
		path = dhcpsrv.Class6Path
	}
	for _, r := range sortedRows(enabled(in.Eff.Rows(path)), "name") {
		name := r.Get("name").Str()
		test := ClassTest(r, family)
		c := obj{"name": ClassName(name), "test": test}
		if family == 4 {
			lifetimes(c, r, "lease-time", "min-lease-time", "max-lease-time", "")
			if v := r.Get("next-server"); !v.IsWord("none") && !v.IsZero() {
				c["next-server"] = v.Str()
			}
			if v := r.Get("boot-file-name").Str(); v != "" {
				c["boot-file-name"] = v
			}
			if v := r.Get("boot-server-name").Str(); v != "" {
				c["server-hostname"] = v
			}
			if v := r.Get("offer-lifetime"); !v.IsWord("server") && !v.IsZero() {
				c["offer-lifetime"] = secs(v)
			}
		} else {
			lifetimes(c, r, "lease-time", "min-lease-time", "max-lease-time", "")
			if v := r.Get("preferred-lifetime"); !v.IsWord("server") && !v.IsZero() {
				c["preferred-lifetime"] = secs(v)
			}
		}
		if od := opts.data(strs(r.Get("dhcp-options"))); len(od) > 0 {
			c["option-data"] = od
		}
		l := obj{}
		if v := r.Get("packet-rate-limit"); !v.IsWord("unlimited") && !v.IsZero() {
			l["rate-limit"] = strconv.FormatInt(v.Int(), 10) + " packets per second"
		}
		if v := r.Get("lease-limit"); !v.IsWord("unlimited") && !v.IsZero() {
			if family == 4 {
				l["address-limit"] = v.Int()
			} else {
				l["address-limit"] = v.Int()
				l["prefix-limit"] = v.Int()
			}
		}
		if len(l) > 0 {
			c["user-context"] = obj{"limits": l}
			lim = true
		}
		o.Classes[fmt.Sprintf("%d/%s", family, name)] = test
		classes = append(classes, c)
		if r.Get("drop").Bool() {
			drops = append(drops, "member('"+ClassName(name)+"')")
		}
	}
	return classes, drops, lim
}

// ifaceTest is the test that a packet came to one server: on its interface, and directly or by
// one of its relays.
func ifaceTest(iface string, relays []string, family int) string {
	t := "pkt.iface == '" + iface + "'"
	if family == 4 {
		if len(relays) == 0 {
			return and([]string{t, "pkt4.giaddr == 0.0.0.0"})
		}
		var alts []string
		for _, r := range relays {
			alts = append(alts, "pkt4.giaddr == "+r)
		}
		return and([]string{t, or(alts)})
	}
	if len(relays) == 0 {
		return t
	}
	var alts []string
	for _, r := range relays {
		alts = append(alts, "relay6[0].linkaddr == "+r)
	}
	return and([]string{t, or(alts)})
}

// identifierTest is a static lease's identifier as a test, for blocking it.
func identifierTest(r schema.EffRow, family int) string {
	if family == 4 {
		switch {
		case !r.Get("mac-address").IsZero():
			b, _ := dhcpsrv.ParseHex(r.Get("mac-address").Str())
			return "pkt4.mac == " + hexBytes(b)
		case !r.Get("client-id").IsZero():
			b, _ := dhcpsrv.ParseHex(r.Get("client-id").Str())
			return "option[61].hex == " + hexBytes(b)
		case !r.Get("agent-circuit-id").IsZero():
			return "relay4[1].hex == " + hexBytes(dhcpsrv.AgentIDBytes(r.Get("agent-circuit-id").Str()))
		}
		return ""
	}
	switch {
	case !r.Get("duid").IsZero():
		b, _ := dhcpsrv.ParseHex(r.Get("duid").Str())
		return "option[1].hex == " + hexBytes(b)
	case !r.Get("mac-address").IsZero():
		b, _ := dhcpsrv.ParseHex(r.Get("mac-address").Str())
		// The places Kea reads a MAC from with mac-sources any: a DUID-LL or DUID-LLT, the relay's
		// option 79, and the client's EUI-64 link-local address, as the packet's source or as the peer
		// address a relay gives. A client with a DUID of another type and a privacy address
		// has no MAC to find, and is no more the static lease's client for Kea.
		tests := []string{
			fmt.Sprintf("(substring(option[1].hex,0,4) == 0x00030001 and substring(option[1].hex,4,6) == %s)", hexBytes(b)),
			fmt.Sprintf("(substring(option[1].hex,0,4) == 0x00010001 and substring(option[1].hex,8,6) == %s)", hexBytes(b)),
			fmt.Sprintf("substring(relay6[0].option[79].hex,2,6) == %s", hexBytes(b))}
		if len(b) == 6 {
			iid := hexBytes([]byte{b[0] ^ 2, b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5]})
			tests = append(tests,
				fmt.Sprintf("(substring(pkt.src,0,8) == 0xfe80000000000000 and substring(pkt.src,8,8) == %s)", iid),
				fmt.Sprintf("(substring(relay6[0].peeraddr,0,8) == 0xfe80000000000000 and substring(relay6[0].peeraddr,8,8) == %s)", iid))
		}
		return or(tests)
	}
	return ""
}

func addrIn(p netip.Prefix, s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && p.Contains(a)
}

func joinPools(ps []string) string { return strings.Join(ps, ",") }
