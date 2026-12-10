package ppp

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// Names returns every PPP interface name the config has, with its path.
func Names(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, p := range []string{PPPoEPath, L2TPPath} {
		for _, r := range c.Rows(p) {
			out[r.Get("name").Str()] = p
		}
	}
	return out
}

// shared checks what both clients have.
func shared(c *schema.RowCheck) {
	name := c.Row.Get("name").Str()
	if p, ok := iface.Names(c.Config)[name]; ok {
		c.Error("E-PPP-5", "name", "name-taken", fmt.Sprintf("%s already names an interface of %s", name, p))
	}
	for _, p := range []string{PPPoEPath, L2TPPath} {
		for _, r := range c.Config.Rows(p) {
			if r.Get("name").Str() == name && (p != c.Object.Path || r.ID != c.Row.ID) {
				c.Error("E-PPP-5", "name", "name-taken", fmt.Sprintf("%s already names a client of %s", name, p))
			}
		}
	}
	if (c.Row.Get("lcp-echo-interval").IsZero()) != (c.Row.Get("lcp-echo-failure").IsZero()) {
		c.Error("E-PPP-6", "lcp-echo-interval", "both-or-neither", "lcp-echo-interval and lcp-echo-failure go together: set both, or neither and keepalive-timeout decides")
	}
	if c.Get("keepalive-timeout").IsWord("none") && c.Row.Get("lcp-echo-interval").IsZero() {
		c.Warn("W-PPP-1", "keepalive-timeout", "no-echoes", "with no LCP echoes, a session whose far end silently dies isn't noticed")
	}
	allow := c.Get("allow").Items()
	if len(allow) == 0 {
		c.Error("E-PPP-7", "allow", "empty", "allow has to name at least one method")
	} else {
		weak := true
		for _, a := range allow {
			if a.Str() != "pap" && a.Str() != "mschap1" {
				weak = false
			}
		}
		if weak {
			c.Warn("W-PPP-2", "allow", "weak", "pap and mschap1 alone are weak, and the segment may be shared")
		}
	}
	if c.Object.Path == PPPoEPath && slices.ContainsFunc(allow, func(v schema.Value) bool { return v.Str() == "pap" }) {
		c.Warn("W-PPP-8", "allow", "pap", "with pap allowed, a concentrator, or anything on the segment that answers first, can ask for the password and receive it in clear")
	}
	v4, v6 := c.Get("use-ipv4").Str(), c.Get("use-ipv6").Str()
	if v4 == "no" && v6 == "no" {
		c.Error("E-PPP-1", "use-ipv4", "nothing-to-carry", "with use-ipv4 and use-ipv6 both no, the session would carry nothing")
	}
	if v4 == "no" {
		for _, fl := range []string{"add-default-route", "default-route-pref-src", "default-route-check"} {
			if v := c.Row.Get(fl); setOn(v) {
				c.Error("E-PPP-1", fl, "no-ipv4", fl+" acts on IPv4, and use-ipv4 is no")
			}
		}
		if c.Get("ipv6-interface-id").IsWord("from-ipv4") {
			c.Error("E-PPP-1", "ipv6-interface-id", "no-ipv4", "from-ipv4 makes the identifier from the IPCP address, and use-ipv4 is no")
		}
	}
	if v6 == "no" {
		for _, fl := range []string{"add-default-route6", "default-route6-pref-src", "default-route6-check"} {
			if v := c.Row.Get(fl); setOn(v) {
				c.Error("E-PPP-1", fl, "no-ipv6", fl+" acts on IPv6, and use-ipv6 is no")
			}
		}
		if !c.Get("ipv6-interface-id").IsWord("auto") {
			c.Error("E-PPP-1", "ipv6-interface-id", "no-ipv6", "an IPv6 interface identifier needs use-ipv6")
		}
	}
	if c.Get("mrru").IsWord("none") {
		if c.Get("mp-short-seq").Bool() {
			c.Error("E-PPP-2", "mp-short-seq", "needs-mrru", "multilink sequence numbers need mrru")
		}
		if !c.Get("mp-endpoint").IsWord("auto") {
			c.Error("E-PPP-2", "mp-endpoint", "needs-mrru", "an endpoint discriminator is for multilink, which needs mrru")
		}
	}
	for _, fl := range []string{"default-route-table", "default-route6-table"} {
		t := c.Get(fl).Str()
		if t == "" || t == "main" || t == "local" || t == "default" {
			continue
		}
		if _, ok := c.Config.Row("/routing/table", t); !ok {
			c.Error("E-PPP-8", fl, "no-such-table", "no /routing/table row "+t)
		}
	}
	if c.Row.Get("active-filter").Str() != "" && c.Get("idle-timeout").IsWord("unlimited") {
		c.Warn("W-PPP-7", "active-filter", "no-idle", "active-filter only says what counts as traffic for idle-timeout, which is off")
	}
	mtu, mru := c.Get("max-mtu"), c.Get("max-mru")
	if !mtu.IsWord("auto") && !mru.IsWord("auto") && mtu.Int() != mru.Int() {
		c.Warn("W-PPP-3", "max-mru", "differ", "the interface MTU is the smaller of max-mtu and max-mru")
	}
	if v6 != "no" && !mtu.IsWord("auto") && mtu.Int() < 1280 {
		c.Warn("W-PPP-4", "max-mtu", "below-1280", "IPv6 needs 1280: below it the kernel takes IPv6 off the interface")
	}
}

func validatePPPoE(c *schema.RowCheck) {
	shared(c)
	parent := c.Row.Get("interface").Str()
	pp, prow, ok := iface.Lookup(c.Config, parent)
	if !ok {
		c.Error("E-PPP-9", "interface", "no-such-interface", "no interface "+parent+" in config")
	} else {
		if pm, ok := iface.EffectiveMTU(c.Config, parent); ok {
			for _, fl := range []string{"max-mtu", "max-mru"} {
				if v := c.Get(fl); !v.IsWord("auto") && v.Int() > pm-8 {
					c.Error("E-PPP-10", fl, "above-parent", fmt.Sprintf("%s %d needs a parent MTU of at least %d, and %s has %d: a PPP MTU of 1500 needs 1508", fl, v.Int(), v.Int()+8, parent, pm))
				}
			}
		}
		if !carriesEthernet(pp) {
			c.Warn("W-PPP-9", "interface", "not-ethernet", parent+" is a "+strings.TrimPrefix(pp, "/interface/")+" interface, which does not carry Ethernet frames: PPPoE cannot run over it")
		}
		for _, r := range c.Config.Rows("/interface/bridge/port") {
			if r.Get("interface").Str() == parent {
				c.Warn("W-PPP-5", "interface", "bridge-port", parent+" is a bridge port: PPPoE on the port itself usually won't see frames")
			}
		}
		if v := c.Get("vlan-priority"); !v.IsWord("none") {
			want := fmt.Sprintf("%d:%d", v.Int(), v.Int())
			switch {
			case pp != iface.VLAN.Path:
				c.Error("E-PPP-3", "vlan-priority", "needs-vlan", "a priority is carried in a VLAN tag, and "+parent+" isn't a VLAN")
			case !slices.ContainsFunc(prow.Get("egress-qos-map").Items(), func(x schema.Value) bool { return x.Str() == want }):
				c.Error("E-PPP-3", "vlan-priority", "needs-egress-map", fmt.Sprintf("%s's egress-qos-map has to map priority %d to PCP %d: add %s to it", parent, v.Int(), v.Int(), want))
			}
		}
	}
	for _, r := range c.Config.Rows(PPPoEPath) {
		if r.ID == c.Row.ID || r.Get("interface").Str() != parent {
			continue
		}
		if r.Get("service-name").Str() == c.Row.Get("service-name").Str() && r.Get("ac-name").Str() == c.Row.Get("ac-name").Str() {
			c.Warn("W-PPP-6", "service-name", "same-offer", "another client on "+parent+" asks for the same service and concentrator, so both would take the same offer")
		}
	}
}

// carriesEthernet says whether an interface kind carries Ethernet frames, which PPPoE's discovery is
// sent as: a loopback, a tunnel of IP packets and WireGuard do not.
func carriesEthernet(path string) bool {
	switch path {
	case iface.Loopback.Path, iface.GRE.Path, iface.IPIP.Path, iface.SIT.Path, iface.WireGuard.Path:
		return false
	}
	return true
}

// setOn says a row holds a value that turns the field on: one that is there, and not the boolean
// false. A boolean false is a JSON false, which Str() reads as no string at all, so comparing Str()
// with "false" took an explicit false for a value and refused add-default-route6=false beside
// use-ipv6=no, the very combination that says nothing is routed.
func setOn(v schema.Value) bool {
	return !v.IsZero() && v.String() != "false" && v.Str() != "false"
}
