package services

import (
	"fmt"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/ppp"
)

// LLDP (A-720, A-839, A-1539).
const (
	LLDPPath         = "/system/lldp"
	LLDPSettingsPath = "/system/lldp/settings"
	LLDPNeighborPath = "/system/lldp/neighbor"
	LLDPPortPath     = "/system/lldp/port"
)

// LLDP modes.
const (
	ModeDisabled = "no"
	ModeRX       = "rx-only"
	ModeTX       = "tx-only"
	ModeTXRX     = "tx-and-rx"
)

var lldpMode = schema.Enum(ModeDisabled, ModeRX, ModeTX, ModeTXRX)

var lldpText = schema.String(255)

// LLDP is the per-interface override of the default.
var LLDP = schema.Object{
	Path: LLDPPath, Title: "LLDP", Kind: schema.Collection, Key: "interface",
	Help: "LLDP on an Ethernet port or a bond, to override the default. Without a row, a port follows the roles of the zones on it and above it, then default-mode. A bond's row applies to its members, as LLDP is per physical link.",
	Fields: []schema.Field{
		req("interface", schema.IfName, live, general, "An Ethernet port or a bond. A VLAN, bridge, tunnel or PPP interface has no LLDP of its own: the frames are untagged and go link by link."),
		f("mode", lldpMode, nil, live, general, "disabled, rx-only, tx-only or tx-and-rx. From the default when unset."),
		f("tx-interval", schema.Int(5, 3600).In("s"), nil, live, general, "Seconds between frames. From /system/lldp/settings when unset."),
		f("tx-hold", schema.Int(2, 10), nil, live, general, "The frame's TTL is tx-interval times this, plus one second. From /system/lldp/settings when unset."),
		f("advertise-mgmt-address", schema.Set(schema.String(64), 16), nil, live, general, "Addresses of this box to announce in the Management Address TLV, or an interface (<interface>, or <interface>@<pool>) for its address. Off when unset, since this discloses an address. Each must be the box's own, and not link-local."),
		f("system-description", lldpText, nil, live, general, "The System Description TLV. The image's name and version when unset."),
		f("port-description", lldpText, nil, live, general, "The Port Description TLV. The interface's comment, else its name, when unset."),
		f("port-id-subtype", schema.Enum("interface-name", "mac"), "interface-name", live, general, "What the Port ID TLV holds: the interface's name (subtype 5) or its MAC (subtype 3). Some switch tools match on one."),
		f("comment", lldpText, nil, live, general, "A note."),
	},
}

// LLDPSettings is the defaults.
var LLDPSettings = schema.Object{
	Path: LLDPSettingsPath, Title: "LLDP defaults", Kind: schema.Singleton,
	Help: "The defaults for ports with no row.",
	Fields: []schema.Field{
		f("default-mode", lldpMode, ModeTXRX, live, general, "For ports with no row and no zone on or above them. A port whose zones are all wan or vpn is off, and one with an internal or management zone follows this."),
		{Name: "system-name", Type: lldpText, Impact: live, NodeSpecific: true, Group: general, Help: "The System Name TLV. /system/identity's name when unset, so it follows a rename. Each box of a pair keeps its own."},
		f("tx-interval", schema.Int(5, 3600).In("s"), 30, live, general, "Seconds between frames, for ports with no row or no value in theirs."),
		f("tx-hold", schema.Int(2, 10), 4, live, general, "TTL is tx-interval times this plus one second."),
	},
}

// LLDPNeighbor is one neighbour heard on one port.
var LLDPNeighbor = schema.Object{
	Path: LLDPNeighborPath, Title: "LLDP neighbours", Kind: schema.Collection, View: true,
	Help: "Every neighbour heard now, one row each, with the fields of its last frame. What a neighbour sends is text from the network, and is shown with control characters escaped. Filter with ?interface=.",
	Status: []schema.StatusField{
		st("interface", anyStr, "The port it was heard on."), st("chassis-id", schema.FromNetwork(anyStr), "Its chassis ID, with the subtype."), st("port-id", schema.FromNetwork(anyStr), "Its port ID, with the subtype."),
		st("system-name", schema.FromNetwork(anyStr), "Its System Name."), st("system-description", schema.FromNetwork(anyStr), "Its System Description."), st("port-description", schema.FromNetwork(anyStr), "Its Port Description."),
		st("capabilities", schema.FromNetwork(anyList), "What it can be."), st("enabled-capabilities", schema.FromNetwork(anyList), "What it is."),
		st("mgmt-address", schema.FromNetwork(anyList), "Its Management Addresses."), st("ttl", schema.Timespan("s"), "Seconds its frame lives."),
		st("last-seen", schema.Time, "When its last frame came."), st("expires", schema.Time, "When it is forgotten if no more come."),
		st("port-vlan-id", schema.ID, "Its untagged VLAN (802.1 organisationally specific TLV), 0 when not sent."),
		st("mac-phy", schema.FromNetwork(anyStr), "Its autonegotiation, speed and duplex (802.3 TLV)."), st("max-frame-size", schema.Gauge("bytes-whole"), "Its largest frame (802.3 TLV)."),
		st("unknown-tlvs", schema.Counter("count"), "TLVs in its frame that were not decoded, counted so nothing is dropped quietly."),
	},
}

// LLDPPort is one port's LLDP state and counters.
var LLDPPort = schema.Object{
	Path: LLDPPortPath, Title: "LLDP ports", Kind: schema.Collection, View: true,
	Help: "Each port LLDP covers: the mode in force and why, what is being sent, and 802.1AB's counters.",
	Status: []schema.StatusField{
		st("interface", anyStr, "The port."), st("mode", anyStr, "The mode in force."),
		st("why", anyStr, "row, zone roles: all wan, zone roles: internal, default-mode, or not an ethernet port."),
		st("state", schema.StateWords("running=ok,off=off,failed=error").Detailed(), "running, off, or failed with why the socket is not open."),
		st("sending-as", anyStr, "The chassis ID, port ID and TTL sent."),
		st("frames-sent", schema.Counter("count"), "Frames sent."),
		st("frames-not-sent", schema.Counter("count"), "Frames that were due and could not be sent, such as on a port that is down or unplugged. The log says why when it starts or changes, not for each frame."),
		st("last-send-error", anyStr, "Why the last frame was not sent. Empty once one is."), st("frames-received", schema.Counter("count"), "Frames received and kept."),
		st("frames-discarded", schema.Counter("count"), "Frames dropped for being malformed."), st("tlvs-discarded", schema.Counter("count"), "TLVs dropped for being malformed."),
		st("neighbors-aged-out", schema.Counter("count"), "Neighbours forgotten because their TTL ran out."),
		st("too-many-neighbors", schema.Counter("count"), "Neighbours put out to make room for a newer one past the limit of four a port or 256 in all."),
		st("rate-limited", schema.Counter("count"), "Frames dropped for coming faster than ten a second."),
	},
}

// LLDPObjects are the LLDP objects.
func LLDPObjects() []*schema.Object {
	return []*schema.Object{&LLDP, &LLDPSettings, &LLDPNeighbor, &LLDPPort}
}

// --- the roles rule -------------------------------------------------------------------------------

// above returns the interfaces built on top of a port, followed up: its VLANs, the bridge it is a port
// of, the bond it is a member of, a PPPoE interface on it, and what is on those.
func above(c *schema.Config, port string) []string {
	var out []string
	seen := map[string]bool{port: true}
	queue := []string{port}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		var next []string
		for _, r := range c.Rows("/interface/vlan") {
			if r.Get("parent").Str() == n {
				next = append(next, r.Get("name").Str())
			}
		}
		for _, r := range c.Rows("/interface/bridge/port") {
			if r.Get("interface").Str() == n {
				next = append(next, r.Get("bridge").Str())
			}
		}
		for _, r := range c.Rows("/interface/bond") {
			for _, m := range r.Get("slaves").Items() {
				if m.Str() == n {
					next = append(next, r.Get("name").Str())
				}
			}
		}
		for _, r := range c.Rows(ppp.PPPoEPath) {
			if r.Get("interface").Str() == n {
				next = append(next, r.Get("name").Str())
			}
		}
		for _, x := range next {
			if x != "" && !seen[x] {
				seen[x] = true
				out = append(out, x)
				queue = append(queue, x)
			}
		}
	}
	return out
}

// RoleVerdict says what the zones on and above a port decide: "off" when every one is wan or vpn,
// "on" when any is internal or management, and "" when there is none (the default-mode decides).
func RoleVerdict(c *schema.Config, port string) string {
	roles := 0
	internal := false
	for _, n := range append([]string{port}, above(c, port)...) {
		zone, ok := firewall.ZoneOf(c, n)
		if !ok {
			continue
		}
		roles++
		if r := firewall.ZoneRole(c, zone); r != firewall.RoleWAN && r != firewall.RoleVPN {
			internal = true
		}
	}
	switch {
	case roles == 0:
		return ""
	case internal:
		return "on"
	}
	return "off"
}

// PortMode is the mode in force on a port and why: its own row, else the roles of its zones, else
// default-mode (A-720).
func PortMode(c *schema.Config, port string) (mode, why string) {
	def := ModeTXRX
	if r, ok := c.Row(LLDPSettingsPath, schema.SingletonID); ok && r.Get("default-mode").Str() != "" {
		def = r.Get("default-mode").Str()
	}
	if r, ok := Row(c, port); ok && r.Get("mode").Str() != "" {
		return r.Get("mode").Str(), "row"
	}
	switch RoleVerdict(c, port) {
	case "off":
		return ModeDisabled, "zone roles: all wan or vpn"
	case "on":
		return def, "zone roles: internal"
	}
	return def, "default-mode"
}

// Row is the row that covers a port: its own, else its bond's, since a bond's row applies to its members.
func Row(c *schema.Config, port string) (schema.Row, bool) {
	rows := c.Rows(LLDPPath)
	for _, r := range rows {
		if r.Get("interface").Str() == port {
			return r, true
		}
	}
	for _, b := range c.Rows("/interface/bond") {
		for _, m := range b.Get("slaves").Items() {
			if m.Str() == port {
				for _, r := range rows {
					if r.Get("interface").Str() == b.Get("name").Str() {
						return r, true
					}
				}
			}
		}
	}
	return schema.Row{}, false
}

// mgmtAddress says whether a value in advertise-mgmt-address is something this box has.
func mgmtAddressProblem(c *schema.Config, v string) string {
	if strings.HasPrefix(v, "<") || !strings.ContainsAny(v, ".:") {
		// An interface, or <interface>@<pool>: resolved when sent. The interface must exist in config.
		name, _, _ := strings.Cut(strings.Trim(v, "<>"), "@")
		for _, r := range ipfam.Addresses(c) {
			if r.Get("interface").Str() == name {
				return ""
			}
		}
		return fmt.Sprintf("%s has no address in /ip/address", name)
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return v + " is not an address or an interface"
	}
	a = a.Unmap()
	if a.IsLinkLocalUnicast() {
		return v + " is link-local, which means nothing to a neighbour on another link"
	}
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Unmap() == a {
			return ""
		}
		if b, err := netip.ParseAddr(r.Get("address").Str()); err == nil && b.Unmap() == a {
			return ""
		}
	}
	return v + " is not an address of this box"
}

// LintLLDP is LLDP's whole-config rules (E-LLDP-1 to 4, W-LLDP-1 and 2).
func LintLLDP(c *schema.LintCheck) {
	rows := c.Config.Rows(LLDPPath)
	if len(rows) == 0 {
		return
	}
	nonEthernet := map[string]string{}
	for _, p := range []string{"/interface/vlan", "/interface/bridge", "/interface/veth", "/interface/gre", "/interface/ipip", "/interface/sit", "/interface/vxlan",
		"/interface/wireguard", "/interface/loopback", ppp.PPPoEPath} {
		for _, r := range c.Config.Rows(p) {
			nonEthernet[r.Get("name").Str()] = p
		}
	}
	members := map[string]string{} // member port -> bond
	for _, r := range c.Config.Rows("/interface/bond") {
		for _, m := range r.Get("slaves").Items() {
			members[m.Str()] = r.Get("name").Str()
		}
	}
	byIface := map[string]string{}
	for _, r := range rows {
		ifc := r.Get("interface").Str()
		if first, dup := byIface[ifc]; dup {
			c.Error(schema.Problem{Code: "E-LLDP-1", Path: LLDPPath, ID: r.ID, Field: "interface", Rule: "duplicate",
				Message: fmt.Sprintf("two rows for %s (%s and %s): one row sets a port's LLDP", ifc, first, r.ID)})
		}
		byIface[ifc] = r.ID
	}
	for _, r := range rows {
		ifc := r.Get("interface").Str()
		if kind, bad := nonEthernet[ifc]; bad {
			c.Error(schema.Problem{Code: "E-LLDP-2", Path: LLDPPath, ID: r.ID, Field: "interface", Rule: "not-a-port",
				Message: fmt.Sprintf("%s is a %s, which has no LLDP of its own: use the Ethernet port or the bond under it", ifc, strings.TrimPrefix(kind, "/interface/"))})
		}
		if bond, ok := members[ifc]; ok {
			if _, both := byIface[bond]; both {
				c.Error(schema.Problem{Code: "E-LLDP-3", Path: LLDPPath, ID: r.ID, Field: "interface", Rule: "bond-and-member",
					Message: fmt.Sprintf("rows for the bond %s and its member %s: a bond's row applies to its members, so keep one", bond, ifc)})
			}
		}
		for _, v := range strs(r.Get("advertise-mgmt-address")) {
			if msg := mgmtAddressProblem(c.Config, v); msg != "" {
				c.Error(schema.Problem{Code: "E-LLDP-4", Path: LLDPPath, ID: r.ID, Field: "advertise-mgmt-address", Rule: "mgmt-address", Message: msg})
			}
		}
		mode := r.Get("mode").Str()
		if (mode == ModeTX || mode == ModeTXRX) && RoleVerdict(c.Config, ifc) == "off" {
			c.Warn(schema.Problem{Code: "W-LLDP-1", Path: LLDPPath, ID: r.ID, Field: "mode", Rule: "wan",
				Message: ifc + " is in zones that are all wan or vpn, and this row sends this box's name there"})
		}
		if mode != "" && mode != ModeDisabled && lldpForwarded(c.Config, ifc) {
			c.Warn(schema.Problem{Code: "W-LLDP-2", Path: LLDPPath, ID: r.ID, Field: "mode", Rule: "forwarded",
				Message: ifc + " or its bridge forwards LLDP frames (group-fwd-mask bit 14), so the switch also hears the far side's frames as if they were this box's neighbours"})
		}
	}
}

// lldpForwarded says whether a bridge or one of its ports, with this interface as the port, passes
// 01:80:c2:00:00:0e on.
func lldpForwarded(c *schema.Config, port string) bool {
	const bit = 1 << 14
	for _, r := range c.Rows("/interface/bridge/port") {
		if r.Get("interface").Str() != port {
			continue
		}
		if r.Get("group-fwd-mask").Int()&bit != 0 {
			return true
		}
		for _, b := range c.Rows("/interface/bridge") {
			if b.Get("name").Str() == r.Get("bridge").Str() && b.Get("group-fwd-mask").Int()&bit != 0 {
				return true
			}
		}
	}
	return false
}
