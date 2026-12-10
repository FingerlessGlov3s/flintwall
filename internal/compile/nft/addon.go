package nft

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// AddonNet is one installed addon's reach: its uid, what its manifest asks to reach, and the zones
// the operator granted (A-336, A-662).
type AddonNet struct {
	Name     string
	UID      int
	Outbound []string // the manifest's outbound ports: tcp/443, udp/any, tcp/8000-8010
	Zones    []string // /system/addon outbound-zones
	Local    []string // the manifest's local entries, such as tcp/443 on the box
	Ping     bool
	Listen   []string // the manifest's listen ports: udp/5351
	// ListenZones are /system/addon listen-zones.
	ListenZones []string
	// Interfaces are /system/addon outbound-interfaces: empty is any interface of its outbound
	// zones (A-781).
	Interfaces []string
}

// AddonChain names an addon's output chain.
func AddonChain(name string) string { return "addon_" + name }

// AddonCounter names the counter on an addon's final drop.
func AddonCounter(name string) string { return "addon_" + name + ".deny" }

// AddonIfaceCounter names the counter on the drop of what an addon sends by an interface its
// outbound-interfaces doesn't list (A-781).
func AddonIfaceCounter(name string) string { return "addon_" + name + ".iface" }

// compileAddons puts every addon's uid through a chain of its own, ahead of everything else in
// output: what its reply traffic needs, the box's resolver, the box's services it was granted, the
// zones it was granted on the ports its manifest names, and a drop for the rest. So an addon
// reaches nothing it wasn't approved for, the operator's self -> zone rows included, and every line
// shows in the compile view (A-336). Its listen ports are opened in the pairs, by addonListens.
func (c *compiler) compileAddons(output *Chain) {
	addons := slices.Clone(c.in.Addons)
	slices.SortFunc(addons, func(a, b AddonNet) int { return strings.Compare(a.Name, b.Name) })
	for _, a := range addons {
		tag := "implicit:addon:" + a.Name
		ch := c.chain(AddonChain(a.Name), "")
		output.add(fmt.Sprintf("meta skuid %d jump %s", a.UID, AddonChain(a.Name)), tag)
		// What it serves may answer, and announce, from its own ports to the zones it serves:
		// NAT-PMP's and PCP's announcements and SSDP's are new packets, not replies.
		announce := func() {
			for _, z := range c.knownZones(a.ListenZones) {
				for _, l := range a.Listen {
					if m := srcPortMatch(l); m != "" {
						ch.add(fmt.Sprintf("oifname @z_%s %s %s accept", z, m, c.addonZones(z)), tag+":announce:"+z)
					}
				}
			}
		}
		if len(a.Interfaces) > 0 {
			// outbound-interfaces (A-781): everything it sends off the box leaves by a listed
			// interface, whatever picked the interface (a route, a bound socket, a send's IP_PKTINFO
			// or IPV6_PKTINFO, an IPv6 scope id), and so does a connection already established whose
			// route has moved since. What its listen-zones grant comes first, as the listen grant's
			// own: replies to what it serves, and its announcements. A packet with no connection
			// tracked is no reply, so it meets the drop. Traffic to the box itself is the lines below.
			ch.add("ct state established,related ct direction reply accept", tag+":reply")
			announce()
			ch.add("fib daddr type != local oifname != "+ifnameSet(c.ifGroups(a.Interfaces))+" "+c.counter(AddonIfaceCounter(a.Name))+" drop", tag+":interfaces")
		}
		ch.add("ct state established,related accept", tag)
		ch.add("fib daddr type local meta l4proto { tcp, udp } th dport 53 accept", tag+":resolver")
		for _, l := range a.Local {
			if m := portMatch(l); m != "" {
				ch.add("fib daddr type local "+m+" accept", tag+":local")
			}
		}
		ch.add("fib daddr type local "+c.counter(AddonCounter(a.Name))+" drop", tag+":local-deny")
		zones := c.knownZones(a.Zones)
		for _, z := range zones {
			for _, o := range a.Outbound {
				if m := portMatch(o); m != "" {
					ch.add(fmt.Sprintf("oifname @z_%s %s %s accept", z, m, c.addonZones(z)), tag+":outbound:"+z)
				}
			}
			if a.Ping {
				ch.add(fmt.Sprintf("oifname @z_%s icmp type echo-request %s accept", z, c.addonZones(z)), tag+":ping:"+z)
				ch.add(fmt.Sprintf("oifname @z_%s icmpv6 type echo-request %s accept", z, c.addonZones(z)), tag+":ping:"+z)
			}
		}
		if len(a.Interfaces) == 0 {
			announce()
		}
		ch.add(c.counter(AddonCounter(a.Name))+" drop", tag+":deny")
	}
}

// ifGroups is each name with its virtual-MAC macvlans, as every other row that names an interface writes it
// (A-3173): the box's traffic to the hosts can leave by the macvlan, and the addon's drop must not meet it
// Names with no macvlan are as they were.
func (c *compiler) ifGroups(names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, c.ifGroup(n)...)
	}
	return out
}

// ifnameSet is interface names as an anonymous set, each quoted as a zone's set holds them.
func ifnameSet(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

// addonZones records a connection an addon starts as self -> zone in its ct mark, as the pair's own
// record-zones does: its replies come back through pair_<zone>.self, whose established rules
// accept only connections marked with their pair. Without it, every reply to an addon was dropped
// there (the lab's probe: granted-v4 and granted-v6 timed out).
func (c *compiler) addonZones(zone string) string {
	return fmt.Sprintf("ct mark set ct mark & %s | %s", hex32(^fw.CTZonesMask), hex32(c.pairMark(fw.Pair{From: "self", To: zone})))
}

// knownZones keeps the zones that exist, in order: a grant naming a zone that's gone grants nothing.
func (c *compiler) knownZones(names []string) []string {
	var out []string
	for _, z := range names {
		if slices.Contains(c.zones, z) {
			out = append(out, z)
		}
	}
	return out
}

// portMatch is proto/port, proto/lo-hi or proto/any as a destination match.
func portMatch(s string) string {
	proto, port, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return ""
	}
	if port == "any" {
		return "meta l4proto " + proto
	}
	return proto + " dport " + port
}

func srcPortMatch(s string) string {
	proto, port, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") || port == "any" {
		return ""
	}
	return proto + " sport " + port
}

// addonListens opens the ports addons listen on, in the zone's own pair to self, where the catalogue
// says the grant is a visible <zone> -> self row (A-2615). It comes after the operator's rows
// and before the pair's default, so the operator's own denies of a host still win, and after the
// invalid drop, the per-source limits and the zone record, which apply to it. It matches new
// connections only: the pair's established row carries the rest. A pair that doesn't track has no
// connection state to match, so its line takes everything. A grant naming a zone that has gone grants
// nothing; one naming a WAN is refused at commit.
func (c *compiler) addonListens(pi pairInfo, ch *Chain, stateless bool) {
	p := pi.p
	if p.To != "self" {
		return
	}
	addons := slices.Clone(c.in.Addons)
	slices.SortFunc(addons, func(a, b AddonNet) int { return strings.Compare(a.Name, b.Name) })
	for _, a := range addons {
		if !slices.Contains(c.knownZones(a.ListenZones), p.From) {
			continue
		}
		for _, l := range a.Listen {
			m := portMatch(l)
			if m == "" {
				continue
			}
			state := "ct state new "
			if stateless {
				state = ""
			}
			c.implicit(p, ch, state+m+" "+c.ctr(p, "addon-"+a.Name)+" accept", "addon-listen:"+a.Name)
		}
	}
}

// HelperUsers are the image's fixed system users whose programs have no network work of their own
// to do, with the uid the image gives each (image/build/build-rootfs.sh). Each gets an output chain
// that drops everything it sends, ahead of the operator's rows, so a helper that is taken over
// reaches no address, the box's own services and loopback included (A-3043). Replies is for a
// server: what answers a connection already open goes on to the rows that cover it, and nothing new does. The users with network
// work keep the rows that cover it: the logging daemon (990), the container fetch (991), the webhook
// sender (993), the updater (994, its own rules) and the bandwidth test (987).
var HelperUsers = []struct {
	Name    string
	UID     int
	Replies bool
}{
	{"connlog", 992, false}, // the connection log: netlink and logd's unix socket
	{"capture", 989, false}, // tcpdump and the traffic helper: a packet socket
	{"web", 988, true},      // the web and API side: answers connections the core handed it
	{"login", 950, false},   // the login helper (flint-auth): local unix sockets only (A-3055)
	{"pairing", 107, false}, // the iPhone pairing account (usbmux): its socket and USB only
}

// HelperByUID names the helper user whose output chain drops what a uid sends, if the uid is one. A
// program that has to reach or answer the network must not run as one (A-2378).
func HelperByUID(uid int) (string, bool) {
	for _, h := range HelperUsers {
		if h.UID == uid {
			return h.Name, true
		}
	}
	return "", false
}

// HelperChain names a helper user's output chain, and HelperCounter the counter on its drop.
func HelperChain(name string) string   { return "helper_" + name }
func HelperCounter(name string) string { return "helper_" + name + ".deny" }

// compileHelperUsers jumps each helper user's traffic to its chain, first in output.
func (c *compiler) compileHelperUsers(output *Chain) {
	for _, h := range HelperUsers {
		tag := "implicit:helper:" + h.Name
		ch := c.chain(HelperChain(h.Name), "")
		output.add(fmt.Sprintf("meta skuid %d jump %s", h.UID, HelperChain(h.Name)), tag)
		if h.Replies {
			ch.add("ct state established,related return", tag+":reply")
		}
		ch.add(c.counter(HelperCounter(h.Name))+" drop", tag+":deny")
	}
}
