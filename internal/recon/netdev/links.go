package netdev

import (
	"encoding/binary"
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// LinkSpec is one interface as the config wants it.
type LinkSpec struct {
	ID, Path, Name, Kind string
	DefaultName          string // ethernet: the port this row configures
	Up                   bool
	// HeldDown says why a link that the row enables is left down: its VLAN's parent is disabled and the
	// kernel does not raise a VLAN over a link that is down (A-3946). Up is false then.
	HeldDown string `json:",omitempty"`
	MTU                  int // 0 leaves it to the kernel
	// MTUOwn is what the config says when MTU came from the dynamic layer, such as a DHCP server's
	// option 26, and ParentMTU is a VLAN's parent's MTU as the same plan sets it. A dynamic MTU the
	// kernel would refuse is not written: the link keeps MTUOwn.
	MTUOwn, ParentMTU int
	// MTUDyn says MTU came from the dynamic layer, and ParentDyn that a VLAN's parent's did. The kernel
	// lowers a VLAN with its parent, so a VLAN is wanted at no more than its parent's dynamic MTU,
	// and a write of a dynamic MTU the kernel refuses is left out and said, not an apply error.
	MTUDyn, ParentDyn bool
	// Preset is what the row's own settings write (full paths) on this link as it is made, before it is
	// brought up, so the kernel acts on them and not on conf/default's.
	Preset Values
	MAC                  string
	Alias                string
	Parent               string // VLAN: IFLA_LINK
	Attrs                []Attr
	FDB                  []string // VXLAN flood list
	Eth                  *EthSpec
	// NoARP is IFF_NOARP, for a kind with an arp setting, which HasARP says.
	NoARP, HasARP bool
	// TxQLen, GSOMax and GROMax are IFLA_TXQLEN, IFLA_GSO_MAX_SIZE and IFLA_GRO_MAX_SIZE, which only
	// a port has settings for. -1 leaves the kernel's.
	TxQLen, GSOMax, GROMax int
	// Waiting says why this can't be made yet, such as a hostname with no answer.
	Waiting string
	// Peer is a veth's other end, made with it, and PeerOf, on that end, names the one it's made
	// with. The other end is a link of its own for everything but making and removing it (A-202).
	Peer   *LinkSpec `json:",omitempty"`
	PeerOf string    `json:",omitempty"`
	// Tether is a USB tether row's match and knobs: its link is found by USB identity (A-3081).
	Tether *TetherSpec `json:",omitempty"`
}

// peerID is the record's key for a veth's other end.
func peerID(rowID string) string { return rowID + "/peer" }

// EthSpec is what a port's row asks of ethtool. A word of "" or driver writes nothing.
type EthSpec struct {
	Autoneg   bool
	Advertise []string
	Speed     string
	Duplex    string
	RxPause   string
	TxPause   string
	Features  map[string]string // the row's field, on or off
	// Knobs are the driver settings ethknobs.go describes, each in canonical form.
	Knobs map[string]string
	// WriteBack lists the settings whose value is the port's original, put back because the row leaves
	// them to the driver after it had set them (A-3984).
	WriteBack []string `json:",omitempty"`
}

// MemberSpec is one interface joining a bridge or bond.
type MemberSpec struct {
	ID, Path string
	Iface    string
	Master   string
	Kind     string // bridge or bond
	Attrs    []Attr
	// Up is what state the interface should be left in, which its own row may say is down.
	Up bool
}

// VLANEntry is one VLAN on one port of a filtering bridge.
type VLANEntry struct {
	Port     string
	VID      int
	PVID     bool
	Untagged bool
}

// LinksDesired is what the config wants of the link layer.
type LinksDesired struct {
	Links   []LinkSpec
	Members []MemberSpec
	// Tables holds the VLAN table of each filtering bridge, by bridge name. A bridge with
	// filtering off isn't listed, as the table would have no effect.
	Tables map[string][]VLANEntry
	// Globals holds each VLAN's own multicast settings, by bridge name, for a bridge snooping
	// per VLAN. A VLAN no row names keeps the kernel's.
	Globals map[string][]VLANGlobal
}

// VLANGlobal is one VLAN's multicast settings on one bridge.
type VLANGlobal struct {
	VID                 int
	Snooping, Querier   bool
	IGMPVersion, MLDVer int
}

// LinkInfo is one interface as the kernel has it.
type LinkInfo struct {
	Index     int
	Name      string
	Kind      string // the kernel's kind, or ethernet for one with none and a MAC
	SlaveKind string
	Up        bool
	Running   bool
	NoARP     bool
	Carrier   bool
	Oper      uint8
	MTU       int
	MinMTU    int
	MaxMTU    int
	MAC       string
	PermMAC   string
	Alias     string
	Master    string
	Parent    string
	Data      map[uint16][]byte
	Slave     map[uint16][]byte
	Stats     Counters
	LinkDowns uint32
	LinkUps   uint32
	Parentbus string
	TxQLen    int
	GSOMax    int
	GROMax    int
	// USB is a tether's USB identity, for a link a tether driver has (A-3081).
	USB *USBInfo
}

// Counters are a link's rtnl_link_stats64.
type Counters struct {
	RxBytes, TxBytes, RxPackets, TxPackets, RxErrors, TxErrors, RxDropped, TxDropped uint64
	RxCRC, RxLength, RxOver, RxFIFO, RxMissed, Multicast                             uint64
}

// EthInfo is what ethtool reports of a port.
type EthInfo struct {
	Autoneg, AutonegSupported bool
	Supported                 []string
	Advertising               []string
	Partner                   []string
	SpeedMbps                 int
	Duplex                    string
	Link                      string
	RxPause, TxPause          string
	PauseAuto                 bool
	PauseSupported            bool
	Driver, Version, Firmware string
	BusID                     string
	Active                    []string
	Features                  map[string]string // the row's field, on or off, as active now
	FeatureFixed              map[string]bool
	// Knobs holds what the driver reports for each knob, and KnobErr why it couldn't be read,
	// in the kernel's words: a driver with no ring settings says so here.
	Knobs   map[string]string
	KnobErr map[string]string
	// PrivNames are the driver's private flag names in its order (their state is in Knobs under
	// privKnob), and PrivErr why they couldn't be read (NIC-PRIVFLAGS-1).
	PrivNames []string
	PrivErr   string
	// WakeSupported is the Wake-on-LAN letters the driver can take, d for none.
	WakeSupported string
	// RSSSize is the indirection table's size, which rss-table's equal N is spread over.
	RSSSize int
	// RSSWritten says the indirection table is one Flintwall wrote in this boot, which the kernel
	// keeps as the user's, rather than the driver's own. The kernel doesn't report it: it is filled
	// in from the record by whoever reads the port with the record at hand (A-2722).
	RSSWritten bool
	// Rings and channels as the driver has them, with its maximums, for status.
	RxRing, TxRing, RxRingMax, TxRingMax int
	Combined, CombinedMax                int
	EEEActive                            bool
	// EEESupported is the link modes the port can advertise EEE on.
	EEESupported []string
	FECActive    string // the modes in use, comma-joined
	MDIX         string
}

// OwnedLink records that Flintwall made or configures an interface. It's what lets it
// remove a row's interface without ever touching one it didn't make (R-02).
type OwnedLink struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Path string `json:"path"`
	// Index and Boot say which interface it was: an index means something only in the boot it was
	// read in, so a removal compares it only then. Base is a port as it was before the first
	// change, which releasing it puts back.
	Index int       `json:"index,omitempty"`
	Boot  string    `json:"boot,omitempty"`
	Base  *PortBase `json:"base,omitempty"`
	// Written are the Ethernet settings (a knob's key, or the row's field) a row has written to the port
	// and not yet put back: one that a row later leaves to the driver is written back from Base (A-3984).
	Written []string `json:"written,omitempty"`
}

// LinksActual is what the kernel holds, and what's on record as ours.
type LinksActual struct {
	Links  map[string]LinkInfo
	Eth    map[string]EthInfo
	Owned  map[string]OwnedLink // by row id
	Tables map[string][]VLANEntry
	// Globals is each bridge's per-VLAN multicast settings, by VLAN.
	Globals map[string]map[int]VLANGlobal
	FDB     map[string][]string
	Ports   map[string]string // default-name by permanent MAC, for ports seen so far
	// Unbound is the kernel name of each port, by permanent MAC, that was left unbound because another
	// port that is here holds that default name.
	Unbound map[string]string
	// Members says which interfaces were joined to which master here.
	Members map[string]string
	// USBDevices are the USB devices that have a configuration with a tether function, for the
	// configuration switch (A-3082). Tethers is each tether row's device by row id, and TetherAlso the
	// other matching devices' ports, worked out by claim.
	USBDevices []USBDevice
	Tethers    map[string]string
	TetherAlso map[string][]string
}

// byRow finds a row's interface in the kernel: where the record says, which is how a
// rename is told from a new interface.
func (a *LinksActual) byRow(d *LinkSpec) (LinkInfo, bool) {
	if d.Path == iface.Ethernet.Path {
		return a.port(d.DefaultName, d.Name)
	}
	if d.Tether != nil {
		return a.tether(d)
	}
	if o, ok := a.Owned[d.ID]; ok {
		if l, ok := a.Links[o.Name]; ok {
			return l, true
		}
	}
	l, ok := a.Links[d.Name]
	return l, ok
}

// sparePortName is the name a port is bound under when its kernel name is another port's, and the
// name it is moved to while a row's port takes its name: fwp and the kernel's interface index.
// Rows may not use it as their own name (E-IF-RESERVED); a row finds the port with it as default-name.
func sparePortName(index int) string { return "fwp" + strconv.Itoa(index) }

// sparePortRE matches such a name.
var sparePortRE = regexp.MustCompile(`^fwp[0-9]+$`)

// withWriteBacks gives each port's row the originals of the settings it has written and now leaves to the
// driver (A-3984). The links are a copy; the desired state is not changed.
func withWriteBacks(links []LinkSpec, a *LinksActual) []LinkSpec {
	var out []LinkSpec
	for i := range links {
		l := &links[i]
		if l.Eth == nil || l.Kind != "ethernet" {
			continue
		}
		if o, ok := a.Owned[l.ID]; ok && len(o.Written) > 0 {
			if out == nil {
				out = slices.Clone(links)
			}
			out[i].Eth = withWriteBack(l.Eth, o)
			out[i] = withQueueWriteBack(out[i], o)
		}
	}
	if out == nil {
		return links
	}
	return out
}

// presentHolder returns the permanent address of a port other than mac that is bound to name in ports
// and is here now, or "".
func presentHolder(ports map[string]string, links map[string]LinkInfo, name, mac string) string {
	var found []string
	for m, n := range ports {
		if n != name || m == mac {
			continue
		}
		for _, l := range links {
			if l.PermMAC == m && l.Kind == "ethernet" && l.USB == nil {
				found = append(found, m)
			}
		}
	}
	sort.Strings(found)
	if len(found) == 0 {
		return ""
	}
	return found[0]
}

// port finds a physical port: by the permanent address bound to its default name, as a
// bond rewrites the live one and a rename changes the name, or failing that by name.
func (a *LinksActual) port(defaultName, name string) (LinkInfo, bool) {
	// Sorted, so a record that already has two addresses on one default name gives the same port
	// every time: the one already called that, else the lowest address.
	var macs []string
	for mac, dn := range a.Ports {
		if dn == defaultName {
			macs = append(macs, mac)
		}
	}
	sort.Strings(macs)
	var first *LinkInfo
	for _, mac := range macs {
		for _, l := range a.Links {
			if l.PermMAC == mac && l.Kind == "ethernet" && l.USB == nil {
				l := l
				if l.Name == defaultName {
					return l, true
				}
				if first == nil {
					first = &l
				}
			}
		}
	}
	if first != nil {
		return *first, true
	}
	for _, n := range []string{defaultName, name} {
		if l, ok := a.Links[n]; ok && l.Kind == "ethernet" && l.USB == nil {
			return l, true
		}
	}
	return LinkInfo{}, false
}

// Resolver answers for hostnames. Desired reads what it knows, and Prepare asks it to look
// up what it doesn't, so compile itself stays pure.
type Resolver interface {
	AddrFamily(host string, fam int) (string, bool)
}

// Links reconciles the link layer: ethernet, bond, bridge, VLAN, loopback, and the tunnels
// that are only a link: GRE, IPIP, SIT, VXLAN.
type Links struct {
	k   *Kernel
	res Resolver

	refMu   sync.Mutex
	refused map[string]refusedMTU // a dynamic MTU the kernel refused, by object
}

// refusedMTU is a dynamic MTU the kernel would not take: the interface keeps the MTU it has, the plan
// stops trying that value, and an alarm names it.
type refusedMTU struct {
	Name, To, Why string
}

// refuseMTU records that the kernel refused a dynamic MTU, so it is not an apply error.
func (s *Links) refuseMTU(spec LinkSpec, to int, err error) {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	if s.refused == nil {
		s.refused = map[string]refusedMTU{}
	}
	s.refused[opObject(spec)] = refusedMTU{Name: spec.Name, To: strconv.Itoa(to), Why: err.Error()}
}

// refusedFor is the refusal that covers a link's dynamic MTU: its own, or for a VLAN that follows its
// parent's dynamic MTU, the parent's (the VLAN is then left as it is too).
func (s *Links) refusedFor(l LinkSpec) (refusedMTU, bool) {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	if len(s.refused) == 0 {
		return refusedMTU{}, false
	}
	if r, ok := s.refused[opObject(l)]; ok && l.MTUDyn && strconv.Itoa(l.MTU) == r.To {
		return r, true
	}
	if l.Kind == "vlan" && l.ParentDyn {
		for _, r := range s.refused {
			if r.Name == l.Parent && r.To == strconv.Itoa(l.ParentMTU) {
				return r, true
			}
		}
	}
	return refusedMTU{}, false
}

// withoutRefusedMTU leaves out an MTU change to a value the kernel refused for this link.
func (s *Links) withoutRefusedMTU(l LinkSpec, changes []change) []change {
	r, ok := s.refusedFor(l)
	if !ok {
		return changes
	}
	out := changes[:0:0]
	for _, c := range changes {
		if c.What == "mtu" && c.Dyn && (c.To == r.To || l.Kind == "vlan") {
			continue
		}
		out = append(out, c)
	}
	return out
}

// refusedAlerts forgets a refusal whose value is no longer wanted, and names the others.
func (s *Links) refusedAlerts(d LinksDesired) []recon.Alert {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	var out []recon.Alert
	for obj, r := range s.refused {
		still := false
		for _, l := range d.Links {
			if opObject(l) == obj && l.MTUDyn && strconv.Itoa(l.MTU) == r.To {
				still = true
			}
		}
		if !still {
			delete(s.refused, obj)
			continue
		}
		out = append(out, recon.Alert{Kind: "interface-mtu-refused:" + r.Name, Severity: "warning",
			Detail: "the kernel refused an MTU of " + r.To + " that the network gave " + r.Name + " (" + r.Why + "), so it keeps the MTU it has"})
	}
	return out
}

// looseBinding says a VLAN has the flag that lets it be up over a down parent.
func looseBinding(l LinkSpec) bool {
	for _, at := range l.Attrs {
		if at.ID == iflaVlanFlags && len(at.Val) >= 4 {
			return binary.NativeEndian.Uint32(at.Val)&vlanFlagLooseBinding != 0
		}
	}
	return false
}

// holdVLANsDown leaves a VLAN down while the link it is stacked on is down by the config's own word
// (its row is disabled): the kernel refuses to raise it, and takes it down with its parent, so a wanted
// state of up could never hold (A-3946). A VLAN with loose-binding is not tied to its parent.
func holdVLANsDown(links []LinkSpec) {
	for changed := true; changed; {
		changed = false
		for i := range links {
			l := &links[i]
			if l.Kind != "vlan" || !l.Up || looseBinding(*l) || l.Parent == "" {
				continue
			}
			for _, p := range links {
				if p.Name == l.Parent && p.ID != l.ID && !p.Up {
					l.Up, l.HeldDown = false, "its parent "+p.Name+" is disabled"
					changed = true
					break
				}
			}
		}
	}
}

// Name implements recon.Subsystem.
func (s *Links) Name() string { return "links" }

// DependsOn implements recon.Subsystem.
func (s *Links) DependsOn() []string { return []string{"ipsettings-global"} }

func comment(r schema.EffRow) string { return r.Get("comment").Str() }

// Desired implements recon.Subsystem. It keeps nothing unless e.Running.
func (s *Links) Desired(e *schema.Effective) (recon.State, error) {
	var d LinksDesired
	d.Tables = map[string][]VLANEntry{}
	d.Globals = map[string][]VLANGlobal{}
	snoop := map[string]bool{}         // bridges snooping per VLAN
	indexes := map[string]entryIndex{} // where each bridge's entries sit
	index := func(b string) entryIndex {
		if indexes[b] == nil {
			indexes[b] = newEntryIndex()
		}
		return indexes[b]
	}
	add := func(r schema.EffRow, spec LinkSpec) {
		spec.ID, spec.Up, spec.Alias = r.ID, r.Enabled(), comment(r)
		if _, prov := r.Lookup("mtu"); strings.HasPrefix(string(prov), "dynamic:") && spec.MTU > 0 {
			spec.MTUDyn = true
			own := r.WithoutDynamic("mtu")
			if !own.IsWord("auto") && own.Int() > 0 {
				spec.MTUOwn = int(own.Int())
			}
		}
		d.Links = append(d.Links, spec)
	}
	for _, r := range e.Rows(iface.Ethernet.Path) {
		name := r.Get("name").Str()
		if name == "" {
			name = r.Get("default-name").Str()
		}
		mtu := r.Get("mtu").Int()
		if l2 := r.Get("l2mtu"); !l2.IsWord("auto") && l2.Int() > mtu {
			mtu = l2.Int()
		}
		eth := &EthSpec{
			Autoneg: r.Get("auto-negotiation").Bool(), Advertise: strList(r.Get("advertise")),
			Speed: r.Get("speed").Str(), Duplex: r.Get("duplex").Str(),
			RxPause: kernelWord(r.Get("rx-flow-control").Str()), TxPause: kernelWord(r.Get("tx-flow-control").Str()),
			Features: map[string]string{},
		}
		for _, f := range offloadFields {
			if v := r.Get(f).Str(); v != "driver" {
				eth.Features[f] = kernelWord(v)
			}
		}
		eth.Knobs = ethKnobs(r)
		add(r, LinkSpec{Path: iface.Ethernet.Path, Name: name, Kind: "ethernet", DefaultName: r.Get("default-name").Str(),
			MTU: int(mtu), MAC: r.Get("mac-address").Str(), Eth: eth, HasARP: true, NoARP: r.Get("arp").Str() == "no",
			TxQLen: intOrUnset(r.Get("tx-queue-len")), GSOMax: intOrUnset(r.Get("gso-max-size")), GROMax: intOrUnset(r.Get("gro-max-size"))})
	}
	// A tether is a port found by its USB identity (A-3081). auto MTU leaves the driver's.
	for _, r := range e.Rows(iface.USBTether.Path) {
		add(r, LinkSpec{Path: iface.USBTether.Path, Name: r.Get("name").Str(), Kind: "ethernet", MTU: mtuOrAuto(r), MAC: r.Get("mac-address").Str(),
			HasARP: true, NoARP: r.Get("arp").Str() == "no", TxQLen: intOrUnset(r.Get("tx-queue-len")), GSOMax: -1, GROMax: -1, Tether: tetherSpec(r)})
	}
	for _, r := range e.Rows(iface.VLAN.Path) {
		attrs, parent := vlanAttrs(r)
		add(r, LinkSpec{Path: iface.VLAN.Path, Name: r.Get("name").Str(), Kind: "vlan", MTU: int(r.Get("mtu").Int()), Parent: parent, Attrs: attrs,
			HasARP: true, NoARP: r.Get("arp").Str() == "no", MAC: r.Get("mac-address").Str()})
	}
	for _, r := range e.Rows(iface.Bridge.Path) {
		spec := LinkSpec{Path: iface.Bridge.Path, Name: r.Get("name").Str(), Kind: "bridge", Attrs: bridgeAttrs(r), HasARP: true, NoARP: r.Get("arp").Str() == "no"}
		if m := r.Get("mtu"); !m.IsWord("auto") {
			spec.MTU = int(m.Int())
		}
		if r.Get("auto-mac").Bool() {
			spec.MAC = stableMAC(r.ID)
		} else {
			spec.MAC = r.Get("admin-mac").Str()
		}
		add(r, spec)
		snoop[spec.Name] = r.Get("vlan-filtering").Bool() && r.Get("mcast-vlan-snooping").Bool()
		if r.Get("vlan-filtering").Bool() {
			// admit-only-vlan-tagged is the bridge's own port with no pvid (the catalogue's mapping).
			d.Tables[spec.Name] = []VLANEntry{}
			if r.Get("frame-types").Str() == "admit-all" {
				d.Tables[spec.Name] = index(spec.Name).add(nil, VLANEntry{Port: spec.Name, VID: int(r.Get("pvid").Int()), PVID: true, Untagged: true})
			}
		}
	}
	for _, r := range e.Rows(iface.Bond.Path) {
		name := r.Get("name").Str()
		add(r, LinkSpec{Path: iface.Bond.Path, Name: name, Kind: "bond", MTU: int(r.Get("mtu").Int()), MAC: r.Get("mac-address").Str(), Attrs: bondAttrs(r), HasARP: true, NoARP: r.Get("arp").Str() == "no"})
		prio := memberValues(r.Get("member-prio"))
		lacp := memberValues(r.Get("member-actor-port-prio"))
		queue := memberValues(r.Get("member-queue-id"))
		for _, m := range strList(r.Get("slaves")) {
			ms := MemberSpec{ID: r.ID, Path: iface.Bond.Path, Iface: m, Master: name, Kind: "bond"}
			if !r.Get("member-queue-id").IsZero() {
				// Every member gets one once the field's set, 0 unless it's listed, so a member taken
				// off the list goes back to 0.
				ms.Attrs = append(ms.Attrs, Attr{Field: "member-queue-id", ID: iflaBondSlaveQueueID, Val: u16(queue[m])})
			}
			if p, ok := prio[m]; ok {
				ms.Attrs = append(ms.Attrs, Attr{Field: "member-prio", ID: iflaBondSlavePrio, Val: u32(p)})
			}
			if p, ok := lacp[m]; ok {
				ms.Attrs = append(ms.Attrs, Attr{Field: "member-actor-port-prio", ID: iflaBondSlaveActorPortPrio, Val: u16(p)})
			}
			d.Members = append(d.Members, ms)
		}
	}
	for _, r := range e.Rows(iface.Loopback.Path) {
		mac := r.Get("mac-address").Str()
		if mac == "" {
			mac = stableMAC(r.ID)
		}
		add(r, LinkSpec{Path: iface.Loopback.Path, Name: r.Get("name").Str(), Kind: "dummy", MTU: int(r.Get("mtu").Int()), MAC: mac})
	}
	for _, r := range e.Rows(iface.Veth.Path) {
		mac, pmac := r.Get("mac-address").Str(), r.Get("peer-mac-address").Str()
		if mac == "" {
			mac = stableMAC(r.ID)
		}
		if pmac == "" {
			pmac = stableMAC(peerID(r.ID))
		}
		end := func(name, mac string) LinkSpec {
			// A veth has no link settings to negotiate, and reports autoneg off, so only the offloads
			// and channels go to ethtool.
			eth := &EthSpec{RxPause: "driver", TxPause: "driver", Features: map[string]string{}, Knobs: map[string]string{}}
			for _, f := range vethOffloads {
				if v := r.Get(f).Str(); v != "driver" && v != "" {
					eth.Features[f] = kernelWord(v)
				}
			}
			for _, k := range []string{"rx-channels", "tx-channels"} {
				if v := r.Get(k); !v.IsZero() {
					eth.Knobs[k] = strconv.FormatInt(v.Int(), 10)
				}
			}
			return LinkSpec{Path: iface.Veth.Path, Name: name, Kind: "veth", MTU: int(r.Get("mtu").Int()), MAC: mac, Eth: eth,
				HasARP: true, NoARP: r.Get("arp").Str() == "no",
				TxQLen: intOrUnset(r.Get("tx-queue-len")), GSOMax: intOrUnset(r.Get("gso-max-size")), GROMax: intOrUnset(r.Get("gro-max-size"))}
		}
		spec, peer := end(r.Get("name").Str(), mac), end(r.Get("peer-name").Str(), pmac)
		add(r, spec)
		peer.ID, peer.Up, peer.Alias, peer.PeerOf = peerID(r.ID), r.Enabled(), comment(r), spec.Name
		d.Links[len(d.Links)-1].Peer = &peer
		d.Links = append(d.Links, peer)
	}
	for _, r := range e.Rows(iface.GRE.Path) {
		spec := LinkSpec{Path: iface.GRE.Path, Name: r.Get("name").Str()}
		spec.MTU = mtuOrAuto(r)
		remote := s.remoteOf(r, &spec)
		if remote != "" && len(ipBytes(remote)) == 16 && r.Get("local-address").IsZero() && ipBytes(r.Get("remote-address").Str()) == nil {
			// A name with only an IPv6 answer: the kernel's ip6gre with no local address sends nothing,
			// so it waits, as a literal IPv6 remote is refused at commit (A-1740).
			spec.Waiting = "an IPv6 tunnel needs a local-address: " + r.Get("remote-address").Str() + " has only an IPv6 address"
			remote = ""
		}
		spec.Kind, spec.Attrs = greAttrs(r, remote)
		add(r, spec)
	}
	for _, r := range e.Rows(iface.IPIP.Path) {
		spec := LinkSpec{Path: iface.IPIP.Path, Name: r.Get("name").Str(), Kind: "ipip", MTU: mtuOrAuto(r)}
		remote := s.remoteOf(r, &spec)
		spec.Attrs = ipTunnelAttrs(r, remote, ipprotoIPIP, r.Get("dont-fragment").Bool())
		add(r, spec)
	}
	for _, r := range e.Rows(iface.SIT.Path) {
		spec := LinkSpec{Path: iface.SIT.Path, Name: r.Get("name").Str(), Kind: "sit", MTU: mtuOrAuto(r)}
		remote := s.remoteOf(r, &spec)
		proto := int64(ipprotoIPv6)
		if r.Get("mode").Str() == "any" {
			proto = 0
		}
		spec.Attrs = append(ipTunnelAttrs(r, remote, proto, r.Get("dont-fragment").Str() != "no"), sixrdAttrs(r)...)
		add(r, spec)
	}
	for _, r := range e.Rows(iface.VXLAN.Path) {
		attrs, fdb := vxlanAttrs(r)
		// auto is the kernel's: 1500, or what fits in the underlay. A number is written whatever it
		// is, 1500 included, and one that can't fit fails at verify, and says so (A-200).
		spec := LinkSpec{Path: iface.VXLAN.Path, Name: r.Get("name").Str(), Kind: "vxlan", MTU: mtuOrAuto(r), Attrs: attrs, FDB: fdb}
		if m := r.Get("mac-address"); m.IsWord("random") {
			spec.MAC = stableMAC(r.ID)
		} else {
			spec.MAC = m.Str()
		}
		add(r, spec)
	}
	for _, r := range e.Rows(iface.BridgePort.Path) {
		ms := MemberSpec{ID: r.ID, Path: iface.BridgePort.Path, Iface: r.Get("interface").Str(), Master: r.Get("bridge").Str(), Kind: "bridge", Attrs: portAttrs(r)}
		if !r.Enabled() {
			ms.Master = ""
		}
		d.Members = append(d.Members, ms)
		if _, on := d.Tables[r.Get("bridge").Str()]; on && r.Enabled() && r.Get("frame-types").Str() == "admit-all" {
			d.Tables[ms.Master] = index(ms.Master).add(d.Tables[ms.Master], VLANEntry{Port: ms.Iface, VID: int(r.Get("pvid").Int()), PVID: true, Untagged: true})
		}
	}
	for _, r := range e.Rows(iface.BridgeVLAN.Path) {
		b := r.Get("bridge").Str()
		if _, on := d.Tables[b]; !on || !r.Enabled() {
			continue
		}
		for _, rng := range strList(r.Get("vlan-ids")) {
			lo, hi, err := iface.ParseVLANRange(rng)
			if err != nil {
				return nil, err
			}
			for vid := lo; vid <= hi; vid++ {
				for _, p := range strList(r.Get("tagged")) {
					d.Tables[b] = index(b).merge(d.Tables[b], VLANEntry{Port: p, VID: vid})
				}
				for _, p := range strList(r.Get("untagged")) {
					d.Tables[b] = index(b).merge(d.Tables[b], VLANEntry{Port: p, VID: vid, Untagged: true})
				}
				if snoop[b] {
					d.Globals[b] = append(d.Globals[b], VLANGlobal{VID: vid, Snooping: r.Get("mcast-snooping").Bool(), Querier: r.Get("mcast-querier").Bool(),
						IGMPVersion: int(enumNum(r.Get("mcast-igmp-version"))), MLDVer: int(enumNum(r.Get("mcast-mld-version")))})
				}
			}
		}
	}
	for b := range d.Tables {
		sortEntries(d.Tables[b])
	}
	for b := range d.Globals {
		sort.Slice(d.Globals[b], func(i, j int) bool { return d.Globals[b][i].VID < d.Globals[b][j].VID })
	}
	for i := range d.Links {
		if d.Links[i].Kind != "vlan" || d.Links[i].Parent == "" {
			continue
		}
		if m, dyn := followedMTU(d.Links, d.Links[i].Parent, 0); m > 0 {
			d.Links[i].ParentMTU = m
			d.Links[i].ParentDyn = dyn
		}
	}
	for i := range d.Members {
		d.Members[i].Up = true
		for _, l := range d.Links {
			if l.Name == d.Members[i].Iface {
				d.Members[i].Up = l.Up
			}
		}
	}
	holdVLANsDown(d.Links)
	setPresets(e, d.Links)
	if e.Running {
		// The pairing watcher follows the running config's rows alone: a dry run that adds or removes a
		// tether row must not start the pairing service or ask a phone (A-4004).
		s.k.noteTetherRows(d.Links)
		s.k.noteRowPorts(d.Links)
	}
	return d, nil
}

// entryIndex remembers where each (port, VID) sits in a bridge's table, so adding to the table
// doesn't scan it. A trunk of 20 ports and VLANs 1 to 4094 is 82,000 entries.
type entryIndex map[entryKey]int

type entryKey struct {
	port string
	vid  int
}

func newEntryIndex() entryIndex { return entryIndex{} }

// add appends an entry without looking for another of its port and VID, which is how a port's
// pvid row has always gone in. The first entry of a pair is the one a later merge finds.
func (x entryIndex) add(list []VLANEntry, e VLANEntry) []VLANEntry {
	k := entryKey{e.Port, e.VID}
	if _, there := x[k]; !there {
		x[k] = len(list)
	}
	return append(list, e)
}

// merge adds an entry. A port's pvid row has already said it's untagged here, and
// that holds: this table only adds VLANs to a port, and never takes its pvid away.
func (x entryIndex) merge(list []VLANEntry, e VLANEntry) []VLANEntry {
	if i, there := x[entryKey{e.Port, e.VID}]; there {
		list[i].Untagged = list[i].Untagged || e.Untagged
		return list
	}
	return x.add(list, e)
}

func sortEntries(list []VLANEntry) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Port != list[j].Port {
			return list[i].Port < list[j].Port
		}
		return list[i].VID < list[j].VID
	})
}

func memberValues(v schema.Value) map[string]int64 {
	out := map[string]int64{}
	for _, kv := range strList(v) {
		k, n, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		i, err := strconv.ParseInt(n, 10, 64)
		if err == nil {
			out[k] = i
		}
	}
	return out
}

// intOrUnset reads a number that may be unset, as -1.
func intOrUnset(v schema.Value) int {
	if v.IsZero() {
		return -1
	}
	return int(v.Int())
}

func mtuOrAuto(r schema.EffRow) int {
	if m := r.Get("mtu"); !m.IsWord("auto") {
		return int(m.Int())
	}
	return 0
}

// remoteOf gives a tunnel's outer destination as an address. A hostname with no answer
// leaves the tunnel waiting, which Verify reports.
func (s *Links) remoteOf(r schema.EffRow, spec *LinkSpec) string {
	fam := tunnelFamily(spec.Kind, r)
	v := r.Get("remote-address")
	if v.IsZero() || v.IsWord("any") {
		return ""
	}
	h := v.Str()
	if ipBytes(h) != nil {
		return h
	}
	if s.res != nil {
		if a, ok := s.res.AddrFamily(h, fam); ok {
			return a
		}
	}
	spec.Waiting = "no " + famWord(fam) + " address yet for " + h
	return ""
}

// tunnelHost is a hostname a tunnel needs, and the family its outer header uses.
type tunnelHost struct {
	Host string
	Fam  int
}

// tunnelFamily is the family of a tunnel's outer header, which decides which of a hostname's
// answers it can use. IPIP and SIT are IPv4 only. GRE follows its local-address, and with
// none, prefers IPv4 and takes IPv6 only for a name that has no A record.
func tunnelFamily(kind string, r schema.EffRow) int {
	if kind == "ipip" || kind == "sit" {
		return fam4
	}
	switch b := ipBytes(r.Get("local-address").Str()); len(b) {
	case 4:
		return fam4
	case 16:
		return fam6
	}
	return famPreferV4
}

// Hosts returns the hostnames a set of rows needs, for Prepare.
func tunnelHosts(e *schema.Effective) []tunnelHost {
	var out []tunnelHost
	for _, p := range []struct {
		path, kind string
	}{{iface.GRE.Path, "gre"}, {iface.IPIP.Path, "ipip"}, {iface.SIT.Path, "sit"}} {
		for _, r := range e.Rows(p.path) {
			if h := r.Get("remote-address"); !h.IsZero() && !h.IsWord("any") && ipBytes(h.Str()) == nil {
				th := tunnelHost{h.Str(), tunnelFamily(p.kind, r)}
				if !slices.Contains(out, th) {
					out = append(out, th)
				}
			}
		}
	}
	// WireGuard peers named by host: the apply only reads the cache, so the lookup is made here,
	// once. A literal address needs none.
	for _, r := range e.Rows(iface.WireGuardPeer.Path) {
		if h := strings.ToLower(r.Get("endpoint-address").Str()); h != "" && r.Enabled() && !r.Get("responder").Bool() && ipBytes(h) == nil {
			if th := (tunnelHost{h, famAny}); !slices.Contains(out, th) {
				out = append(out, th)
			}
		}
	}
	return out
}

// linkAction is what an op tells Apply to do.
type linkAction struct {
	Do       string // ensure, create, recreate, update, remove, release, join, leave, member-attrs, table, fdb, conflict
	Spec     LinkSpec
	Member   MemberSpec
	Old      LinkInfo
	Add, Del []VLANEntry
	AddFDB   []string
	DelFDB   []string
	Changes  []change
	Bridge   string
	Globals  []VLANGlobal
	// To is the row a handover gives the record of Spec's row to.
	To string
}

// change is one difference on one link.
type change struct {
	What     string // name, mtu, mac, alias, up, attr, eth
	Field    string
	From, To string
	Attr     *Attr
	Class    attrClass
	// Knob is a driver setting's key, and Refused the driver's reason it can't take it.
	Knob    string
	Refused string
	// Dyn says the value came from the dynamic layer, so a refusal by the kernel is said and not failed.
	Dyn bool
	// Park says a rename's target is held by another port that has its own row's name to go to: that
	// port is moved to a spare name first.
	Park bool
}

func objectFor(path string) *schema.Object {
	for _, o := range iface.Objects() {
		if o.Path == path {
			return o
		}
	}
	return nil
}

func impactOf(path, field string) schema.Impact {
	if o := objectFor(path); o != nil {
		if f := o.Field(field); f != nil {
			return f.Impact
		}
	}
	// The uniform fields aren't in a declaration's own list: a comment changes nothing.
	if field == "comment" {
		return schema.Live
	}
	return schema.Flap
}

func opObject(spec LinkSpec) string {
	return strings.TrimPrefix(spec.Path, "/interface/") + " " + spec.Name
}

func scope(name string) string { return "iface:" + name }

// destroysOn lists what vanishes when an interface goes: everything bound to it.
func destroysOn(name string) []recon.Ref {
	return []recon.Ref{
		{Subsystem: "ipsettings", Object: scope(name)},
		{Subsystem: "addresses", Object: scope(name)},
		{Subsystem: "neighbors", Object: scope(name)},
		{Subsystem: "nexthops", Object: scope(name)},
		{Subsystem: "routes", Object: scope(name)},
		// Its qdiscs, clsact and filters go with it (A-495).
		{Subsystem: "qos", Object: scope(name)},
	}
}

// appearsOn lists what can now be planned on an interface about to exist.
func appearsOn(name string) []recon.Ref {
	return []recon.Ref{
		{Subsystem: "ipsettings", Object: newScope + name},
		{Subsystem: "addresses", Object: newScope + name},
		{Subsystem: "neighbors", Object: newScope + name},
		{Subsystem: "nexthops", Object: newScope + name},
		{Subsystem: "routes", Object: newScope + name},
		{Subsystem: "forwarding", Object: newScope + name},
		{Subsystem: "qos", Object: newScope + name},
	}
}

const newScope = "new:"

// renameScope names an interface that keeps its index and what's on it, under a new name:
// "rename:old>new". Plan reads the kernel before the rename, so without it everything a row puts
// on the new name would wait for an interface that isn't there yet, and Verify, after the rename,
// would find it missing (A-4437).
const renameScope = "rename:"

// renamedOn lists what a rename lets be planned under the new name. Addresses and queueing move
// what they read to the new name, so an address or a qdisc already on the interface is found
// there, not made again, and a hold (an MTU under 1280, IPv6 off) still holds. The rest plan on
// it as on a new interface: their writes replace in place (routes, nexthops, neighbours) or put
// the same value back (settings), so nothing already right is disturbed.
func renamedOn(from, to string) []recon.Ref {
	var out []recon.Ref
	for _, r := range appearsOn(to) {
		if r.Subsystem == "addresses" || r.Subsystem == "qos" {
			r.Object = renameScope + from + ">" + to
		}
		out = append(out, r)
	}
	return out
}

// renameOf parses a renameScope object.
func renameOf(g string) (from, to string, ok bool) {
	rest, ok := strings.CutPrefix(g, renameScope)
	if !ok {
		return "", "", false
	}
	from, to, ok = strings.Cut(rest, ">")
	return from, to, ok && from != "" && to != ""
}

// mtuScope names an interface whose IPv6 MTU file the kernel resets when the link's MTU changes or the link
// comes up, so a value a row pins there is unknown after the links step.
const mtuScope = "mtu:"

func resetsIPv6MTU(name string) []recon.Ref {
	return []recon.Ref{{Subsystem: "ipsettings", Object: mtuScope + name}}
}

// routesOnDown and routesOnUp are what a link going down or up does to the routes through it: the
// kernel removes them with the link, and won't take any until it's up. It does the same with the
// nexthop objects on it, measured on 6.18.60.
func routesOnDown(l LinkSpec) []recon.Ref {
	if l.Up {
		return nil
	}
	return []recon.Ref{{Subsystem: "nexthops", Object: scope(l.Name)}, {Subsystem: "routes", Object: scope(l.Name)}}
}

func routesOnUp(l LinkSpec) []recon.Ref {
	if !l.Up {
		return nil
	}
	return []recon.Ref{{Subsystem: "nexthops", Object: newScope + l.Name}, {Subsystem: "routes", Object: newScope + l.Name}}
}

// downScope names an interface that a change takes down and brings up again, for the addresses on it:
// the kernel keeps them unless keep_addr_on_down is off, when its IPv6 addresses go.
const downScope = "down:"

// flapsLink says a change to a link that is up and stays up takes it down for a moment: a setting the
// kernel takes only while it is down, or only while it is down and empty, as a bond's mode.
func flapsLink(info LinkInfo, l LinkSpec, cs []change) bool {
	if !info.Up || !l.Up {
		return false
	}
	return slices.ContainsFunc(cs, func(c change) bool { return c.Class == attrDown || c.Class == attrEmpty })
}

// flapped lists what a link's brief down takes with it: itself, and each VLAN stacked on it that is up and
// tied to it, as the kernel takes those down with it and raises them with it.
func flapped(info LinkInfo, name string, links map[string]LinkInfo) []string {
	out := []string{name}
	for n, c := range links {
		if c.Kind == "vlan" && c.Parent == info.Name && c.Up && !kernelLooseBinding(c) {
			out = append(out, n)
		}
	}
	slices.Sort(out[1:])
	return out
}

// kernelLooseBinding says the kernel's VLAN has the flag that leaves it up over a down parent.
func kernelLooseBinding(c LinkInfo) bool {
	v := c.Data[iflaVlanFlags]
	return len(v) >= 4 && binary.NativeEndian.Uint32(v)&vlanFlagLooseBinding != 0
}

// flapDestroys and flapMakes are what a brief down and up does on each interface it reaches, measured on
// 6.18.60 with a bond's mode change: the routes, nexthops and static neighbours on it are deleted and the
// interface is up again for them after; addresses stay, IPv6 ones only with keep_addr_on_down; the IPv6 MTU
// file is reset. The plan puts each back in the same commit, after the link step (A-5754). names[0] is the
// link by the name the row gives it, which a rename in the same change gives it; was is its kernel name now,
// which the routes, nexthops and neighbours are read under.
func flapDestroys(was string, names []string) []recon.Ref {
	var out []recon.Ref
	for i, n := range names {
		k := n
		if i == 0 {
			k = was
		}
		out = append(out,
			recon.Ref{Subsystem: "addresses", Object: downScope + n},
			recon.Ref{Subsystem: "neighbors", Object: scope(k)},
			recon.Ref{Subsystem: "nexthops", Object: scope(k)},
			recon.Ref{Subsystem: "routes", Object: scope(k)})
	}
	return out
}

// flapMakes says, beside flapDestroys's "iface:" refs, that the link only goes down and up: routes and
// nexthops plan on it as up, with its addresses' prefixes, and not as gone.
func flapMakes(was string, names []string) []recon.Ref {
	var out []recon.Ref
	for i, n := range names {
		k := n
		if i == 0 {
			k = was
		}
		out = append(out,
			recon.Ref{Subsystem: "nexthops", Object: flapScope + k},
			recon.Ref{Subsystem: "routes", Object: flapScope + k})
		out = append(out, resetsIPv6MTU(n)...)
	}
	return out
}

// flapScope names an interface, by its kernel name, that a change takes down and brings up again.
const flapScope = "flap:"

// flapScopes are the interfaces in gone that only go down and up.
func flapScopes(gone []string) map[string]bool {
	out := map[string]bool{}
	for _, g := range gone {
		if n, ok := strings.CutPrefix(g, flapScope); ok {
			out[n] = true
		}
	}
	return out
}

// attrEqual compares what's wanted with what the kernel reports, byte for byte. A value
// the kernel leaves out of its report is taken as zero, as it does for an empty list.
func attrEqual(w Attr, got map[uint16][]byte, indexName func(int) string) bool {
	v, ok := got[w.ID]
	switch {
	case w.Ref != "":
		return ok && indexName(int(nativeU32(v))) == w.Ref
	case w.Item != 0:
		got, want := parseNested(v), slices.Clone(w.Nested)
		slices.SortFunc(got, bytes.Compare)
		slices.SortFunc(want, bytes.Compare)
		return slices.EqualFunc(got, want, bytes.Equal)
	case w.Nested != nil || (w.Val == nil && w.Ref == ""):
		return slices.EqualFunc(parseNested(v), w.Nested, bytes.Equal)
	}
	if !ok {
		return allZero(w.Val)
	}
	if w.Reads != nil {
		return bytes.Equal(v, w.Reads)
	}
	if w.Mask != 0 {
		return nativeU32(v)&w.Mask == nativeU32(w.Val)&w.Mask
	}
	return bytes.Equal(v, w.Val)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// parseNested splits a nested attribute into its values.
func parseNested(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= 4 {
		n := int(nativeU16(b))
		if n < 4 || n > len(b) {
			break
		}
		out = append(out, append([]byte(nil), b[4:n]...))
		adv := (n + 3) &^ 3
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return out
}

func describeAttr(a Attr) string {
	switch {
	case a.Ref != "":
		return a.Ref
	case a.Nested != nil:
		return fmt.Sprintf("%d entries", len(a.Nested))
	}
	return fmt.Sprintf("%x", a.Val)
}

func toInt(s string) int { n, _ := strconv.Atoi(s); return n }

// wantMTU is the MTU a link is to have. A value the dynamic layer supplied, such as a DHCP server's
// option 26, is never allowed to fail an apply: where the kernel would refuse it, above the driver's
// maximum or above a VLAN's parent, the config's own value is kept instead, so a lease cannot fail a
// commit or a revert.
func wantMTU(d *LinkSpec, a LinkInfo, actual *LinksActual) int {
	if d.MTU <= 0 {
		return d.MTU
	}
	want := d.MTU
	if d.MTUOwn > 0 {
		if a.MaxMTU > 0 && want > a.MaxMTU {
			want = d.MTUOwn
		}
		if d.Kind == "bond" {
			if m := bondMemberMax(d.Name, actual); m > 0 && want > m {
				want = d.MTUOwn
			}
		}
	}
	if d.Kind == "vlan" {
		pm := d.ParentMTU
		if pm == 0 {
			pm = actual.Links[d.Parent].MTU
		}
		if pm > 0 && want > pm {
			switch {
			case d.ParentDyn:
				// The kernel lowered the VLAN with its parent, and refuses to put it back above it: the VLAN
				// follows the parent's clamp.
				want = pm
			case d.MTUOwn > 0:
				want = d.MTUOwn
			}
		}
	}
	return want
}

// followedMTU is the MTU a link is wanted at once the clamp has reached it, and whether that comes from
// the dynamic layer. A VLAN whose parent is clamped follows it, and so does a VLAN on that VLAN, at
// every level of a stack. Zero when the link is not in the list.
func followedMTU(links []LinkSpec, name string, depth int) (int, bool) {
	if depth > 8 {
		return 0, false
	}
	for _, p := range links {
		if p.Name != name || p.MTU <= 0 {
			continue
		}
		m, dyn := p.MTU, p.MTUDyn
		if p.Kind == "vlan" && p.Parent != "" {
			if pm, pdyn := followedMTU(links, p.Parent, depth+1); pdyn && pm > 0 && pm < m {
				m, dyn = pm, true
			}
		}
		return m, dyn
	}
	return 0, false
}

// bondMemberMax is the least maximum MTU of a bond's members, which a bond reports as the Ethernet
// maximum and passes the write to each of. 0 when it has none that report one.
func bondMemberMax(bond string, actual *LinksActual) int {
	m := 0
	for _, l := range actual.Links {
		if l.Master == bond && l.MaxMTU > 0 && (m == 0 || l.MaxMTU < m) {
			m = l.MaxMTU
		}
	}
	return m
}

// createMTU is the MTU a new link is made with: a dynamic one above a VLAN's parent, which the kernel
// refuses at creation, is left for the config's own.
func createMTU(l LinkSpec) int {
	if l.Kind == "vlan" && l.ParentMTU > 0 && l.MTU > l.ParentMTU {
		if l.ParentDyn {
			return l.ParentMTU
		}
		if l.MTUOwn > 0 {
			return l.MTUOwn
		}
	}
	return l.MTU
}

// diffLink works out what differs on an existing link. needsRecreate means a change the
// kernel can't make in place.
func diffLink(d *LinkSpec, a LinkInfo, actual *LinksActual, names func(int) string, member bool) (changes []change, needsRecreate []string) {
	if d.Kind != "ethernet" && a.Kind != d.Kind {
		return nil, []string{"kind"}
	}
	if d.Parent != "" && a.Parent != d.Parent {
		return nil, []string{"parent"}
	}
	for _, w := range d.Attrs {
		w := w
		if attrEqual(w, a.Data, names) {
			continue
		}
		if _, there := actual.Links[w.Ref]; w.Ref != "" && !there {
			continue // it can't be written until that interface exists, which Verify says
		}
		if w.Class == attrRecreate {
			needsRecreate = append(needsRecreate, w.Field)
			continue
		}
		changes = append(changes, change{What: "attr", Field: w.Field, To: describeAttr(w), Attr: &w, Class: w.Class})
	}
	if a.Name != d.Name {
		changes = append(changes, change{What: "name", Field: "name", From: a.Name, To: d.Name})
	}
	if want := wantMTU(d, a, actual); want > 0 && !member && a.MTU != want {
		changes = append(changes, change{What: "mtu", Field: "mtu", From: strconv.Itoa(a.MTU), To: strconv.Itoa(want), Dyn: (d.MTUDyn && want == d.MTU) || (d.ParentDyn && d.Kind == "vlan" && want != d.MTU)})
	}
	mac := d.MAC
	if mac == "" && d.Kind == "ethernet" && !member && a.PermMAC != "" {
		mac = a.PermMAC // the row has no address, so the port goes back to its own
	}
	if mac == "" && d.Kind == "vlan" {
		mac = actual.Links[d.Parent].MAC // and a VLAN with none has its parent's
	}
	if mac != "" && !member && a.MAC != mac {
		changes = append(changes, change{What: "mac", Field: "mac-address", From: a.MAC, To: mac})
	}
	if d.HasARP && a.NoARP != d.NoARP {
		changes = append(changes, change{What: "noarp", Field: "arp", From: strconv.FormatBool(a.NoARP), To: strconv.FormatBool(d.NoARP)})
	}
	for _, q := range []struct {
		field     string
		want, got int
	}{{"tx-queue-len", d.TxQLen, a.TxQLen}, {"gso-max-size", d.GSOMax, a.GSOMax}, {"gro-max-size", d.GROMax, a.GROMax}} {
		if (d.Eth != nil || d.Tether != nil) && q.want >= 0 && q.want != q.got {
			changes = append(changes, change{What: "linkattr", Field: q.field, From: strconv.Itoa(q.got), To: strconv.Itoa(q.want)})
		}
	}
	if a.Alias != d.Alias {
		changes = append(changes, change{What: "alias", Field: "comment", From: a.Alias, To: d.Alias})
	}
	if d.Eth != nil {
		if e, ok := actual.Eth[a.Name]; ok {
			changes = append(changes, diffEth(d.Eth, e)...)
		}
	}
	changes = append(changes, diffNCM(d.Tether, a.USB)...)
	return changes, needsRecreate
}

// speedMbps reads the catalogue's words.
func speedMbps(s string) int {
	switch s {
	case "10M":
		return 10
	case "100M":
		return 100
	case "1G":
		return 1000
	case "2.5G":
		return 2500
	case "5G":
		return 5000
	case "10G":
		return 10000
	case "25G":
		return 25000
	case "40G":
		return 40000
	case "50G":
		return 50000
	case "20G":
		return 20000
	case "56G":
		return 56000
	case "100G":
		return 100000
	case "200G":
		return 200000
	case "400G":
		return 400000
	case "800G":
		return 800000
	}
	return 0
}

// diffEth compares only what the row asks for. Both of the drivers read for the spec reset
// on every link settings call, changed or not, so a no-op must never reach them.
func diffEth(d *EthSpec, e EthInfo) []change {
	var out []change
	if d.Autoneg != e.Autoneg && (d.Autoneg == false || e.AutonegSupported) {
		out = append(out, change{What: "eth", Field: "auto-negotiation", From: strconv.FormatBool(e.Autoneg), To: strconv.FormatBool(d.Autoneg)})
	}
	if d.Autoneg && len(d.Advertise) > 0 && !sameSet(d.Advertise, e.Advertising) {
		out = append(out, change{What: "eth", Field: "advertise", From: strings.Join(e.Advertising, ","), To: strings.Join(d.Advertise, ",")})
	}
	if !d.Autoneg {
		// With no link, a driver reports neither, so there's nothing to compare. The carrier
		// coming up is an event, and a pass then puts right anything that's different.
		if m := speedMbps(d.Speed); m != 0 && e.SpeedMbps != 0 && m != e.SpeedMbps {
			out = append(out, change{What: "eth", Field: "speed", From: strconv.Itoa(e.SpeedMbps), To: d.Speed})
		}
		if d.Duplex != "" && e.Duplex != "" && e.SpeedMbps != 0 && d.Duplex != e.Duplex {
			out = append(out, change{What: "eth", Field: "duplex", From: e.Duplex, To: d.Duplex})
		}
	}
	if d.RxPause != "driver" && d.RxPause != pauseWord(e.RxPause, e.PauseAuto) {
		out = append(out, change{What: "eth", Field: "rx-flow-control", From: e.RxPause, To: d.RxPause})
	}
	if d.TxPause != "driver" && d.TxPause != pauseWord(e.TxPause, e.PauseAuto) {
		out = append(out, change{What: "eth", Field: "tx-flow-control", From: e.TxPause, To: d.TxPause})
	}
	for _, f := range allOffloads {
		if v, ok := d.Features[f]; ok && e.Features[f] != v {
			c := change{What: "eth", Field: f, From: e.Features[f], To: v}
			if e.FeatureFixed[f] {
				// This used to be skipped without a word. The driver won't change it, so the
				// commit is refused, saying why.
				c.Refused = "the driver has it fixed " + orWord(e.Features[f], "absent")
			}
			out = append(out, c)
		}
	}
	return append(out, diffKnobs(d.Knobs, e)...)
}

// featuresKept says why a feature write didn't take, field by field, in a stable order: a
// field asked for that the kernel reads back otherwise. A driver can accept a write and keep
// a feature it doesn't report as fixed, as e1000e and igb keep tx-vlan as rx-vlan is (their
// fix_features), and the core keeps tso off without sg. A field with no feature on this
// device isn't compared, and one the driver has fixed is refused before the write, by diffEth.
func featuresKept(want, got map[string]string) error {
	var kept []string
	for _, f := range allOffloads {
		v, asked := want[f]
		if g, there := got[f]; asked && there && g != v {
			kept = append(kept, fmt.Sprintf("the driver refuses %s %s: it keeps it %s, tied to another setting", f, v, g))
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return errors.New(strings.Join(kept, "; "))
}

// offloadFields are a port's offload settings, each a group of kernel features.
var offloadFields = []string{"gro", "gso", "tso", "lro", "rx-checksum", "tx-checksum", "rx-vlan", "tx-vlan", "sg", "rx-hash", "ntuple"}

// vethOffloads are a veth's, which has the two UDP receive offloads a port's driver doesn't.
var vethOffloads = []string{"gro", "gro-list", "udp-gro-forwarding", "gso", "tso", "sg", "rx-checksum", "tx-checksum", "rx-vlan", "tx-vlan"}

// allOffloads is every offload field there is, in a stable order.
var allOffloads = append(slices.Clone(offloadFields), "gro-list", "udp-gro-forwarding")

func pauseWord(state string, auto bool) string {
	if auto {
		return "auto"
	}
	return state
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

//
// The map is built once, on the first question, and a caller keeps the function for a whole plan:
// built for every link and every member, a plan's cost grew with the square of the interface
// count.
func indexNames(a *LinksActual) func(int) string {
	var byIndex map[int]string
	return func(i int) string {
		if byIndex == nil {
			byIndex = make(map[int]string, len(a.Links))
			for n, l := range a.Links {
				byIndex[l.Index] = n
			}
		}
		return byIndex[i]
	}
}

// stackedOn says which interfaces a link needs to exist first, and goes with if deleted.
func stackedOn(d *LinkSpec) []string {
	var out []string
	if d.Parent != "" {
		out = append(out, d.Parent)
	}
	if d.PeerOf != "" {
		out = append(out, d.PeerOf) // made with it, and gone with it
	}
	if d.Kind == "vxlan" {
		for _, a := range d.Attrs {
			if a.Ref != "" {
				out = append(out, a.Ref)
			}
		}
	}
	return out
}

// sorted returns links parents first, so each exists before what sits on it. Children are
// only ever a level or two deep.
func parentsFirst(links []LinkSpec) []LinkSpec {
	byName := map[string]int{}
	for i, l := range links {
		byName[l.Name] = i
	}
	var depth func(i int, seen map[int]bool) int
	depth = func(i int, seen map[int]bool) int {
		if seen[i] {
			return 0
		}
		seen[i] = true
		best := 0
		for _, p := range stackedOn(&links[i]) {
			if j, ok := byName[p]; ok {
				if v := depth(j, seen) + 1; v > best {
					best = v
				}
			}
		}
		return best
	}
	out := slices.Clone(links)
	d := map[string]int{}
	for i, l := range links {
		d[l.Name] = depth(i, map[int]bool{})
	}
	sort.SliceStable(out, func(i, j int) bool { return d[out[i].Name] < d[out[j].Name] })
	return out
}

// Plan implements recon.Subsystem. It's pure, and lists only differences, except that a
// nil actual lists every object, for the full apply a failed revert uses. Apply works out
// what an ensure needs from the kernel as it then is, so even that disturbs nothing that's
// already right.
func (s *Links) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(LinksDesired)
	links := parentsFirst(d.Links)
	if actual == nil {
		var out []recon.Op
		for _, l := range links {
			out = append(out, recon.Op{Kind: "ensure", Object: opObject(l), Scope: scope(l.Name), Impact: schema.Live, Data: linkAction{Do: "ensure", Spec: l}})
		}
		for _, m := range d.Members {
			out = append(out, recon.Op{Kind: "ensure", Object: m.Iface + " in " + m.Master, Impact: schema.Live, Data: linkAction{Do: "ensure", Member: m}})
		}
		for b := range d.Tables {
			out = append(out, recon.Op{Kind: "ensure", Object: "vlan table of " + b, Impact: schema.Live, Data: linkAction{Do: "ensure-table", Bridge: b, Add: d.Tables[b]}})
		}
		for b := range d.Globals {
			out = append(out, recon.Op{Kind: "ensure", Object: "vlan multicast of " + b, Impact: schema.Live, Data: linkAction{Do: "ensure-globals", Bridge: b, Globals: d.Globals[b]}})
		}
		return out
	}
	a := actual.(*LinksActual)
	return planLinksWithout(&d, links, a, s.withoutRefusedMTU)
}

func planLinks(d *LinksDesired, links []LinkSpec, a *LinksActual) []recon.Op {
	return planLinksWithout(d, links, a, nil)
}

// planLinksWithout is planLinks with a hook that may leave changes out of a link's update.
func planLinksWithout(d *LinksDesired, links []LinkSpec, a *LinksActual, drop func(LinkSpec, []change) []change) []recon.Op {
	a.claim(links)
	handovers, a := portHandovers(links, a)
	links = withWriteBacks(links, a)
	idxName := indexNames(a)
	wanted := map[string]bool{}
	memberOf := map[string]string{}
	for _, m := range d.Members {
		if m.Kind == "bond" && m.Master != "" {
			memberOf[m.Iface] = m.Master
		}
	}
	// What's changed, to find what has to be recreated: a child goes with its parent.
	recreate := map[string][]string{}
	conflicts := map[string][]string{}
	type found struct {
		info    LinkInfo
		present bool
	}
	info := map[string]found{}
	for i := range links {
		l := &links[i]
		wanted[l.ID] = true
		li, ok := a.byRow(l)
		info[l.ID] = found{li, ok}
		if ok {
			_, why := diffLink(l, li, a, idxName, memberOf[l.Name] != "")
			// What needs recreating is only recreated if it's on record as ours. A name in use by
			// something else is refused at the check, and that something is left alone.
			if _, ours := a.Owned[l.ID]; len(why) > 0 && ours {
				recreate[l.Name] = why
			} else if len(why) > 0 {
				conflicts[l.ID] = why
			}
		}
	}
	// A port whose row gives it a name other than the one it has now: whoever holds the name it wants can
	// be moved aside.
	wantsAway := map[int]bool{}
	hasRow := map[int]bool{} // ports some row stands for
	for i := range links {
		if l := &links[i]; l.Kind == "ethernet" && info[l.ID].present {
			hasRow[info[l.ID].info.Index] = true
			if info[l.ID].info.Name != l.Name {
				wantsAway[info[l.ID].info.Index] = true
			}
		}
	}
	// A veth's other end can't be made alone, so with it gone, as when a shell moves it to another
	// namespace, the pair is made again. Links are parents first, so the end it's made with is known.
	for i := range links {
		l := &links[i]
		if l.PeerOf == "" || info[l.ID].present {
			continue
		}
		main := strings.TrimSuffix(l.ID, "/peer")
		if _, ours := a.Owned[main]; ours && info[main].present && len(recreate[l.PeerOf]) == 0 {
			recreate[l.PeerOf] = []string{"its other end, " + l.Name + ", is gone"}
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range links {
			l := &links[i]
			if _, already := recreate[l.Name]; already || !info[l.ID].present {
				continue
			}
			for _, p := range stackedOn(l) {
				if _, gone := recreate[p]; gone {
					recreate[l.Name] = []string{"recreated with " + p}
					changed = true
				}
			}
		}
	}

	skip := map[string]bool{}
	var lower, forward, members, after, tables, ups, records, removals []recon.Op
	// A phone that still has a tether row's name and that no row matches now, as when the row's match
	// was edited, is taken out of service first, as one no row matches is at boot (A-3079, A-3115). That
	// also frees the name for a phone the row does match.
	var unmatched []recon.Op
	freed := map[string]bool{}
	for i := range links {
		l := links[i]
		if li, ok := a.unmatchedTether(&l); ok && !freed[li.Name] {
			freed[li.Name] = true
			unmatched = append(unmatched, recon.Op{Kind: "release", Object: "usb-tether " + l.Name, Scope: scope(l.Name),
				Detail: "the phone no longer matches the row: it is taken down, its addresses and routes removed, and named back as a phone no row has", Impact: schema.Flap,
				Destroys: destroysOn(l.Name), Data: linkAction{Do: "unmatch-tether", Spec: LinkSpec{ID: l.ID, Name: l.Name, Path: l.Path, Kind: l.Kind}, Old: li}})
		}
	}
	for i := range links {
		l := links[i]
		if l.Waiting != "" && !info[l.ID].present {
			continue // Verify reports it: there's nothing to make it from yet
		}
		f := info[l.ID]
		if !f.present {
			if l.Tether != nil {
				// A phone whose network function is in another configuration, as an iPhone's is.
				forward = append(forward, usbConfigOps(l, a)...)
			}
			if l.Kind == "ethernet" {
				continue // a port can't be made. Its config waits until it returns
			}
			if l.PeerOf != "" {
				continue // made with the other end
			}
			if !parentsWillExist(d, a, &l) {
				skip[l.ID] = true
				continue // Verify says so, and the watcher makes it when the parent appears
			}
			// A name in use by something that isn't ours is refused at the check.
			forward = append(forward, recon.Op{Kind: "create", Object: opObject(l), Scope: scope(l.Name), Impact: schema.Live, Makes: appearsOn(l.Name), Data: linkAction{Do: "create", Spec: l}})
			continue
		}
		parkHolder := false
		if other, taken := a.Links[l.Name]; f.info.Name != l.Name && taken && other.Index != f.info.Index && !freed[l.Name] {
			// A port whose own row names it something else is moved aside, so two ports whose
			// kernel names swapped between boots each reach their row's name. So is a
			// port no row stands for: it carries no configuration, so its name is free to change
			// (A-3400). A name held by anything else, or by a port another row keeps there,
			// is still refused.
			if l.Kind == "ethernet" && other.Kind == "ethernet" && other.USB == nil && (wantsAway[other.Index] || a.Unbound[other.PermMAC] != "" || !hasRow[other.Index]) {
				parkHolder = true
			} else {
				forward = append(forward, recon.Op{Kind: "conflict", Object: opObject(l), Detail: "it can't be renamed to " + l.Name + ", as another interface has that name", Impact: schema.Flap, Data: linkAction{Do: "conflict", Spec: l}})
				continue
			}
		}
		if why := conflicts[l.ID]; len(why) > 0 {
			forward = append(forward, recon.Op{Kind: "conflict", Object: opObject(l), Detail: "a " + f.info.Kind + " interface of this name exists, isn't Flintwall's, and differs in " + strings.Join(why, ", "), Impact: schema.Flap, Data: linkAction{Do: "conflict", Spec: l}})
			continue
		}
		if why := recreate[l.Name]; len(why) > 0 {
			forward = append(forward, recon.Op{Kind: "recreate", Object: opObject(l), Scope: scope(l.Name), Detail: strings.Join(why, ", "),
				Impact: schema.Recreate, Destroys: destroysOn(l.Name), Makes: appearsOn(l.Name), Data: linkAction{Do: "recreate", Spec: l, Old: f.info}})
			continue
		}
		if o, ours := a.Owned[l.ID]; ours && f.info.Name == l.Name && o.Name != l.Name {
			// A rename happened, and something stopped the record being written after it.
			records = append(records, recon.Op{Kind: "update", Object: opObject(l), Detail: "the record of its name", Impact: schema.Live, Data: linkAction{Do: "record", Spec: l}})
		}
		changes, _ := diffLink(&l, f.info, a, idxName, memberOf[l.Name] != "")
		if drop != nil {
			changes = drop(l, changes)
		}
		var mtuDown, rest []change
		for _, c := range changes {
			if c.What == "mtu" {
				if from, _ := strconv.Atoi(c.From); from > toInt(c.To) {
					mtuDown = append(mtuDown, c)
					continue
				}
			}
			rest = append(rest, c)
		}
		if len(mtuDown) > 0 {
			lower = append(lower, recon.Op{Kind: "update", Object: opObject(l), Scope: scope(l.Name), Detail: "mtu " + mtuDown[0].From + " to " + mtuDown[0].To, Impact: impactOf(l.Path, "mtu"), Makes: resetsIPv6MTU(l.Name), Data: linkAction{Do: "update", Spec: l, Old: f.info, Changes: mtuDown}})
		}
		if parkHolder {
			for i := range rest {
				if rest[i].What == "name" {
					rest[i].Park = true
				}
			}
		}
		if len(rest) > 0 {
			var makes []recon.Ref
			if f.info.MTU < 1280 && l.MTU >= 1280 {
				makes = appearsOn(l.Name) // IPv6 comes back to it, so what's on it can be planned
			}
			for _, c := range rest {
				if c.What == "mtu" {
					makes = append(makes, resetsIPv6MTU(l.Name)...)
					break
				}
			}
			for _, c := range rest {
				if c.What == "name" {
					// What's on the interface is planned under its new name, in the same commit (A-4437).
					makes = append(makes, renamedOn(c.From, l.Name)...)
				}
			}
			var destroys []recon.Ref
			detail := describeChanges(rest)
			if flapsLink(f.info, l, rest) {
				// The link goes down and up for it, which deletes what is on it and its VLANs: put back here.
				on := flapped(f.info, l.Name, a.Links)
				destroys = flapDestroys(f.info.Name, on)
				makes = append(makes, flapMakes(f.info.Name, on)...)
				detail += "; it goes down and up, and the routes, nexthops and static neighbours on " + strings.Join(on, ", ") + " are put back"
			}
			forward = append(forward, recon.Op{Kind: "update", Object: opObject(l), Scope: scope(l.Name), Detail: detail, Impact: changesImpact(l.Path, rest), Destroys: destroys, Makes: makes, Data: linkAction{Do: "update", Spec: l, Old: f.info, Changes: rest}})
		}
		if f.info.Up != l.Up {
			ups = append(ups, recon.Op{Kind: "update", Object: opObject(l), Scope: scope(l.Name), Detail: fmt.Sprintf("up %v to %v", f.info.Up, l.Up), Impact: impactOf(l.Path, "disabled"), Destroys: routesOnDown(l), Makes: append(routesOnUp(l), resetsIPv6MTU(l.Name)...), Data: linkAction{Do: "update", Spec: l, Old: f.info, Changes: []change{{What: "up", Field: "disabled"}}}})
		}
		addF, delF := setDiff(l.FDB, a.FDB[f.info.Name])
		if len(addF)+len(delF) > 0 {
			after = append(after, recon.Op{Kind: "update", Object: opObject(l), Detail: "vtep list", Impact: impactOf(l.Path, "vtep"), Data: linkAction{Do: "fdb", Spec: l, AddFDB: addF, DelFDB: delF}})
		}
	}
	// A new link's flood list, primary and state come after everything exists.
	for i := range links {
		l := links[i]
		f := info[l.ID]
		if f.present && len(recreate[l.Name]) == 0 {
			continue
		}
		if l.Kind == "ethernet" || l.Waiting != "" || skip[l.ID] {
			continue
		}
		if len(l.FDB) > 0 {
			after = append(after, recon.Op{Kind: "update", Object: opObject(l), Detail: "vtep list", Impact: schema.Live, Data: linkAction{Do: "fdb", Spec: l, AddFDB: l.FDB}})
		}
		ups = append(ups, recon.Op{Kind: "update", Object: opObject(l), Scope: scope(l.Name), Detail: "bring up", Impact: schema.Live, Data: linkAction{Do: "update", Spec: l, Changes: []change{{What: "up", Field: "disabled"}}}})
	}

	// Memberships. Leaving comes first, so an interface can move in one commit.
	want := map[string]MemberSpec{}
	for _, m := range d.Members {
		if _, dup := want[m.Iface]; !dup || m.Master != "" {
			want[m.Iface] = m
		}
	}
	ownedMasters := map[string]bool{}
	for _, l := range d.Links {
		if l.Kind == "bond" || l.Kind == "bridge" {
			ownedMasters[l.Name] = true
		}
	}
	for _, o := range a.Owned {
		if o.Kind == "bond" || o.Kind == "bridge" {
			ownedMasters[o.Name] = true
		}
	}
	rowUp := map[string]bool{}
	for i := range links {
		rowUp[links[i].Name] = links[i].Up
	}
	names := make([]string, 0, len(a.Links))
	for n := range a.Links {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		li := a.Links[n]
		if li.Master == "" || !ownedMasters[li.Master] {
			continue
		}
		m, rowed := want[n]
		// A row says where this goes. With no row, only a join on record is undone: a port someone
		// else put here isn't this code's to take out. A bond that goes lets go of every member
		// anyway, so each leaves first, to be left as it should be (A-4438).
		bondGoes := a.Links[li.Master].Kind == "bond" && !desiresLink(d, li.Master)
		if rowed && m.Master != li.Master || !rowed && (a.Members[n] == li.Master || bondGoes) {
			lm := MemberSpec{Iface: n, Master: li.Master, Kind: a.Links[li.Master].Kind, Up: li.Up}
			var makes []recon.Ref
			if lm.Kind == "bond" {
				// The kernel closes a member a bond lets go of. It's raised again if its own row
				// has it up, or, with no row, if it was up, and coming up resets its IPv6 MTU file.
				if up, ok := rowUp[n]; ok {
					lm.Up = up
				}
				if lm.Up {
					makes = resetsIPv6MTU(n)
				}
			}
			members = append(members, recon.Op{Kind: "leave", Object: n + " from " + li.Master, Impact: schema.Flap, Makes: makes, Data: linkAction{Do: "leave", Member: lm}})
		}
	}
	recorded := make([]string, 0, len(a.Members))
	for n := range a.Members {
		recorded = append(recorded, n)
	}
	sort.Strings(recorded)
	for _, n := range recorded {
		if _, rowed := want[n]; !rowed && a.Links[n].Master != a.Members[n] {
			records = append(records, recon.Op{Kind: "forget", Object: n + " in " + a.Members[n], Impact: schema.Live, Data: linkAction{Do: "forget-member", Member: MemberSpec{Iface: n}}})
		}
	}
	ms := slices.Clone(d.Members)
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].Kind == "bond" && ms[j].Kind != "bond" })
	for _, m := range ms {
		if m.Master == "" {
			continue
		}
		li, ok := a.Links[m.Iface]
		switch {
		case ok && li.Master == m.Master && len(recreate[m.Master]) == 0 && len(recreate[m.Iface]) == 0:
			var bad []string
			for _, w := range m.Attrs {
				if !attrEqual(w, li.Slave, idxName) {
					bad = append(bad, w.Field)
				}
			}
			if len(bad) > 0 {
				members = append(members, recon.Op{Kind: "update", Object: m.Iface + " in " + m.Master, Detail: strings.Join(bad, ", "), Impact: schema.Live, Data: linkAction{Do: "member-attrs", Member: m}})
			}
		case !ok && !willExist(d, a, m.Iface, map[string]bool{}), !willExist(d, a, m.Master, map[string]bool{}):
			// It isn't there yet. Verify says so, and the watcher joins it when it appears.
		default:
			imp := schema.Flap
			members = append(members, recon.Op{Kind: "join", Object: m.Iface + " in " + m.Master, Impact: imp, Data: linkAction{Do: "join", Member: m}})
		}
	}
	// Each table that differs.
	bridges := make([]string, 0, len(d.Tables))
	for b := range d.Tables {
		bridges = append(bridges, b)
	}
	sort.Strings(bridges)
	for _, b := range bridges {
		add, del, _ := tableDiff(d, a, b, recreate)
		if len(add)+len(del) > 0 {
			tables = append(tables, recon.Op{Kind: "update", Object: "vlan table of " + b, Detail: fmt.Sprintf("%d to add, %d to remove", len(add), len(del)), Impact: schema.Live, Data: linkAction{Do: "table", Bridge: b, Add: add, Del: del}})
		}
	}
	// Each VLAN's own multicast settings, once the table has the VLAN.
	gbridges := make([]string, 0, len(d.Globals))
	for b := range d.Globals {
		gbridges = append(gbridges, b)
	}
	sort.Strings(gbridges)
	for _, b := range gbridges {
		if _, there := a.Links[b]; !there && !desiresLink(d, b) {
			continue
		}
		if bad := globalsDiff(d.Globals[b], a.Globals[b]); len(bad) > 0 {
			tables = append(tables, recon.Op{Kind: "update", Object: "vlan multicast of " + b, Detail: fmt.Sprintf("%d VLANs", len(bad)), Impact: schema.Live, Data: linkAction{Do: "globals", Bridge: b, Globals: bad}})
		}
	}
	// Removal: only what's on record as ours and has no row now.
	ids := make([]string, 0, len(a.Owned))
	for id := range a.Owned {
		if !wanted[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return a.Owned[ids[i]].Name < a.Owned[ids[j]].Name })
	// A child before its parent, or the parent's deletion takes it first.
	sort.SliceStable(ids, func(i, j int) bool {
		ki, kj := a.Owned[ids[i]].Kind, a.Owned[ids[j]].Kind
		return removeRank(ki) < removeRank(kj)
	})
	for _, id := range ids {
		o := a.Owned[id]
		if o.Kind == "ethernet" && o.Path == iface.USBTether.Path {
			if a.claimed(o.Name) || freed[o.Name] {
				// The phone under the name is another row's now, or already let go of: only the record goes.
				removals = append(removals, recon.Op{Kind: "forget", Object: "usb-tether " + o.Name, Remove: true, Impact: schema.Live, Data: linkAction{Do: "forget", Spec: LinkSpec{ID: id, Name: o.Name}}})
				continue
			}
			// An unconfigured tether is down, with no address (A-3079).
			removals = append(removals, recon.Op{Kind: "release", Object: "usb-tether " + o.Name, Detail: "the phone is left down and unconfigured", Remove: true, Impact: schema.Flap,
				Data: linkAction{Do: "release-tether", Spec: LinkSpec{ID: id, Name: o.Name, Path: o.Path, Kind: o.Kind}}})
			continue
		}
		if o.Kind == "ethernet" {
			removals = append(removals, recon.Op{Kind: "release", Object: strings.TrimPrefix(o.Path, "/interface/") + " " + o.Name, Detail: "the port goes back to its own name, MTU and address", Remove: true, Impact: schema.Flap,
				Data: linkAction{Do: "release", Spec: LinkSpec{ID: id, Name: o.Name, Path: o.Path, Kind: o.Kind}}})
			continue
		}
		if _, there := a.Links[o.Name]; !there {
			// Already gone, so only the record is left.
			removals = append(removals, recon.Op{Kind: "forget", Object: strings.TrimPrefix(o.Path, "/interface/") + " " + o.Name, Remove: true, Impact: schema.Live, Data: linkAction{Do: "forget", Spec: LinkSpec{ID: id, Name: o.Name}}})
			continue
		}
		removals = append(removals, recon.Op{Kind: "remove", Object: strings.TrimPrefix(o.Path, "/interface/") + " " + o.Name, Scope: scope(o.Name), Remove: true, Impact: schema.Recreate, Destroys: destroysOn(o.Name),
			Data: linkAction{Do: "remove", Spec: LinkSpec{ID: id, Name: o.Name, Path: o.Path, Kind: o.Kind}}})
	}
	// Children are lowered first. Everything else goes parents first.
	slices.Reverse(lower)
	// A record handed over goes first, so what the new row writes to the port is written as its own.
	out := append(handovers, unmatched...)
	out = append(out, lower...)
	out = append(out, forward...)
	out = append(out, members...)
	out = append(out, after...)
	out = append(out, tables...)
	out = append(out, ups...)
	out = append(out, records...)
	return append(out, removals...)
}

// portHandovers finds each port whose record belongs to a row that is gone while another row, with no
// record of its own, stands for the same port: one commit that removes a port's row and adds another for
// the same port, as a restore of another box's export does (its rows carry that box's ids). The new row
// takes the record over, with the port as it was before the first row changed it, and the port is not
// released: a release runs after the new row is applied and puts the port back as it was, down when it was
// down at first, which left a restored box's port down and the commit reverted at verify (A-5735, MCP-22).
// It returns the ops that move the records, and the actual state as the plan should see it, with each
// record under its new row's id. a itself is not changed.
//
// The same holds for every interface the box makes (A-5713, MCP-25): a VLAN, bridge, bond, loopback, veth or
// tunnel row replaced by a row of the same kind and name took the record's removal, which deleted the
// interface the new row had just found by its name (`vlan v7 exists: want present, got missing`). The record
// goes to the new row and nothing is removed. A veth's other end goes with its pair. A row of another kind, or
// for another interface, takes nothing, and the old row's interface is removed or released as before.
func portHandovers(links []LinkSpec, a *LinksActual) ([]recon.Op, *LinksActual) {
	ids := make([]string, len(links))
	for i := range links {
		ids[i] = links[i].ID
	}
	hs := handoverPairs(a.Owned, ids, func(gone string, o OwnedLink, i int) bool {
		l := &links[i]
		if l.Tether != nil || l.PeerOf != "" || o.Path == iface.USBTether.Path || strings.HasSuffix(gone, "/peer") {
			return false // a tether has its own claim; a veth's other end follows its pair, below
		}
		if o.Kind == "ethernet" {
			if l.Path != iface.Ethernet.Path {
				return false
			}
		} else if l.Path != o.Path {
			return false
		}
		li, ok := a.byRow(l)
		return ok && li.Name == o.Name
	})
	if len(hs) == 0 {
		return nil, a
	}
	at := map[string]int{}
	for i := range links {
		at[links[i].ID] = i
	}
	for _, h := range hs {
		// A veth's other end is part of the pair: its record follows the pair's, whatever it is called now.
		if _, has := a.Owned[peerID(h.From)]; has {
			if j, ok := at[peerID(h.To)]; ok {
				if _, own := a.Owned[peerID(h.To)]; !own {
					hs = append(hs, handover{From: peerID(h.From), To: peerID(h.To), At: j})
				}
			}
		}
	}
	var ops []recon.Op
	for _, h := range hs {
		o, l := a.Owned[h.From], links[h.At]
		what := "the interface from the row it replaces, which leaves it in place"
		if o.Kind == "ethernet" {
			what = "the port from the row it replaces, which leaves the port as it is"
		}
		ops = append(ops, recon.Op{Kind: "update", Object: opObject(l), Scope: scope(l.Name), Detail: "takes over " + what, Impact: schema.Live,
			Data: linkAction{Do: "handover", Spec: LinkSpec{ID: h.From, Name: o.Name, Path: o.Path, Kind: o.Kind}, To: h.To}})
	}
	b := *a
	b.Owned = handedOver(a.Owned, hs)
	return ops, &b
}

// globalsDiff lists the VLANs whose multicast settings aren't what's wanted.
func globalsDiff(want []VLANGlobal, got map[int]VLANGlobal) []VLANGlobal {
	var out []VLANGlobal
	for _, g := range want {
		if have, ok := got[g.VID]; !ok || have != g {
			out = append(out, g)
		}
	}
	return out
}

func removeRank(kind string) int {
	switch kind {
	case "vlan", "vxlan", "gre", "ip6gre", "ipip", "sit":
		return 0
	case "bridge":
		return 1
	case "bond":
		return 2
	}
	return 3
}

func desiresLink(d *LinksDesired, name string) bool {
	return slices.ContainsFunc(d.Links, func(l LinkSpec) bool { return l.Name == name })
}

func describeChanges(cs []change) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		if c.From != "" || c.What == "name" || c.What == "mtu" {
			parts = append(parts, c.Field+" "+c.From+" to "+c.To)
		} else {
			parts = append(parts, c.Field)
		}
	}
	return strings.Join(parts, ", ")
}

func changesImpact(path string, cs []change) schema.Impact {
	worst := schema.Live
	for _, c := range cs {
		i := impactOf(path, c.Field)
		if c.Class == attrDown || c.Class == attrEmpty {
			i = max(i, schema.Flap)
		}
		if i > worst {
			worst = i
		}
	}
	return worst
}

func setDiff(want, got []string) (add, del []string) {
	for _, w := range want {
		if !slices.Contains(got, w) {
			add = append(add, w)
		}
	}
	for _, g := range got {
		if !slices.Contains(want, g) {
			del = append(del, g)
		}
	}
	return add, del
}

func entryDiff(want, got []VLANEntry) (add, del []VLANEntry) {
	inGot := make(map[VLANEntry]struct{}, len(got))
	for _, g := range got {
		inGot[g] = struct{}{}
	}
	inWant := make(map[VLANEntry]struct{}, len(want))
	for _, w := range want {
		inWant[w] = struct{}{}
		if _, there := inGot[w]; !there {
			add = append(add, w)
		}
	}
	for _, g := range got {
		if _, there := inWant[g]; !there {
			del = append(del, g)
		}
	}
	return add, del
}

// Check implements recon.Subsystem. It refuses what can't work, before anything changes.
func (s *Links) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		a, ok := op.Data.(linkAction)
		if !ok {
			continue
		}
		if a.Do == "conflict" {
			return fmt.Errorf("%s: %s", op.Object, op.Detail)
		}
		if a.Do == "update" {
			for _, c := range a.Changes {
				if c.Refused != "" {
					return fmt.Errorf("%s: the driver refuses %s: %s", op.Object, c.Field, c.Refused)
				}
				if c.What == "mtu" && a.Old.MaxMTU > 0 {
					if m, _ := strconv.Atoi(c.To); m > a.Old.MaxMTU {
						return fmt.Errorf("%s: an MTU of %d is above what the driver allows, %d", op.Object, m, a.Old.MaxMTU)
					}
				}
			}
		}
	}
	return nil
}

// Verify implements recon.Subsystem. Reads every link back, and compares every attribute.
func (s *Links) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(LinksDesired)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "links", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	a := got.(*LinksActual)
	return s.withoutRefusedDrift(d, verifyLinks(&d, a))
}

// withoutRefusedDrift leaves out the MTU drift of a dynamic MTU the kernel refused: it is said in an
// alarm, and the interface keeps the MTU it has.
func (s *Links) withoutRefusedDrift(d LinksDesired, drift []recon.Drift) []recon.Drift {
	byObj := map[string]LinkSpec{}
	for _, l := range d.Links {
		byObj[opObject(l)] = l
	}
	out := drift[:0:0]
	for _, dr := range drift {
		if l, ok := byObj[dr.Object]; ok && dr.Field == "mtu" {
			if r, ok := s.refusedFor(l); ok && (dr.Want == r.To || l.Kind == "vlan") {
				continue
			}
		}
		out = append(out, dr)
	}
	return out
}

func verifyLinks(d *LinksDesired, a *LinksActual) []recon.Drift {
	a.claim(d.Links)
	dd := *d
	dd.Links = withWriteBacks(d.Links, a)
	d = &dd
	var out []recon.Drift
	names := indexNames(a)
	memberOf := map[string]bool{}
	for _, m := range d.Members {
		if m.Kind == "bond" && m.Master != "" {
			memberOf[m.Iface] = true
		}
	}
	// A port bound under a spare name (fwp and a number: its kernel name was another port's when it was
	// first seen, or it was moved aside) and that no row stands for is said on every pass, with the way to
	// give it a row.
	spareRows := map[int]bool{}
	for i := range d.Links {
		if li, ok := a.byRow(&d.Links[i]); ok && d.Links[i].Kind == "ethernet" {
			spareRows[li.Index] = true
		}
	}
	var spare []string
	for mac, dn := range a.Ports {
		if sparePortRE.MatchString(dn) {
			spare = append(spare, mac)
		}
	}
	sort.Strings(spare)
	for _, mac := range spare {
		for _, l := range a.Links {
			if l.PermMAC == mac && l.Kind == "ethernet" && l.USB == nil && !spareRows[l.Index] {
				out = append(out, recon.Drift{Object: "port " + mac, Field: "default-name", Want: "a row, if it is to be configured",
					Got: "the port is called " + l.Name + " and has no row; it is bound as " + a.Ports[mac] + ", so an /interface/ethernet row with that default-name configures it"})
			}
		}
	}
	// A port no row stands for that holds the name a row's port wants is moved aside to its spare name
	// when the row is applied (A-3400).
	hasRow := map[int]bool{}
	for i := range d.Links {
		if li, ok := a.byRow(&d.Links[i]); ok && d.Links[i].Kind == "ethernet" {
			hasRow[li.Index] = true
		}
	}
	for i := range d.Links {
		l := &d.Links[i]
		li, ok := a.byRow(l)
		if !ok || l.Kind != "ethernet" || li.Name == l.Name {
			continue
		}
		if other, taken := a.Links[l.Name]; taken && other.Index != li.Index && other.Kind == "ethernet" && other.USB == nil && !hasRow[other.Index] {
			out = append(out, recon.Drift{Object: "port " + other.PermMAC, Field: "name", Want: "a name no row asks for", Got: "the port has no row and is called " + other.Name + ", which " + opObject(*l) + " takes: it is moved aside to " + sparePortName(other.Index)})
		}
	}
	for i := range d.Links {
		l := &d.Links[i]
		if um, ok := a.unmatchedTether(l); ok {
			// The row says no-device while the kernel has a phone under its name (A-3115).
			out = append(out, recon.Drift{Object: opObject(*l), Field: "unmatched-device", Want: "no phone the row does not match under its name", Got: "a phone it does not match is named " + um.Name, MustHold: true})
		}
		li, ok := a.byRow(l)
		if !ok {
			switch {
			case l.Waiting != "":
				out = append(out, recon.Drift{Object: opObject(*l), Field: "exists", Want: "present", Got: l.Waiting})
			case l.Tether != nil:
				out = append(out, recon.Drift{Object: opObject(*l), Field: "exists", Want: "a USB network device matching the row", Got: "interface-missing: " + noMatchReason(l.Tether, a.Links)})
			case l.Kind == "ethernet":
				out = append(out, recon.Drift{Object: opObject(*l), Field: "exists", Want: "present", Got: "interface-missing"})
			case !parentsWillExist(d, a, l):
				out = append(out, recon.Drift{Object: opObject(*l), Field: "exists", Want: "present", Got: "parent missing"})
			default:
				out = append(out, recon.Drift{Object: opObject(*l), Field: "exists", Want: "present", Got: "missing", MustHold: true})
			}
			continue
		}
		for _, w := range l.Attrs {
			if _, there := a.Links[w.Ref]; w.Ref != "" && !there {
				out = append(out, recon.Drift{Object: opObject(*l), Field: w.Field, Want: w.Ref, Got: "interface-missing"})
			}
		}
		changes, recreate := diffLink(l, li, a, names, memberOf[l.Name])
		for _, why := range recreate {
			out = append(out, recon.Drift{Object: opObject(*l), Field: why, Want: "as configured", Got: "differs", MustHold: true})
		}
		for _, c := range changes {
			got := c.From
			if c.Refused != "" {
				got = "the driver refuses it: " + c.Refused
			}
			out = append(out, recon.Drift{Object: opObject(*l), Field: c.Field, Want: c.To, Got: got, MustHold: c.What != "alias"})
		}
		if l.HeldDown != "" && !li.Up {
			out = append(out, recon.Drift{Object: opObject(*l), Field: "up", Want: "true", Got: "left down: " + l.HeldDown})
		}
		if o, owned := a.Owned[l.ID]; owned && l.Eth != nil {
			for _, k := range append(writtenUncaptured(l.Eth, o), queueUncaptured(*l, o)...) {
				out = append(out, recon.Drift{Object: opObject(*l), Field: knobField(k), Want: "the value before the row set it", Got: "kept as it is: that value was not captured, so it can't be put back"})
			}
		}
		if li.Up != l.Up {
			out = append(out, recon.Drift{Object: opObject(*l), Field: "up", Want: strconv.FormatBool(l.Up), Got: strconv.FormatBool(li.Up), MustHold: true})
		}
		add, del := setDiff(l.FDB, a.FDB[li.Name])
		if len(add)+len(del) > 0 {
			out = append(out, recon.Drift{Object: opObject(*l), Field: "vtep", Want: strings.Join(l.FDB, ","), Got: strings.Join(a.FDB[li.Name], ","), MustHold: true})
		}
	}
	for _, m := range d.Members {
		if m.Master == "" {
			continue
		}
		li, ok := a.Links[m.Iface]
		if !ok {
			out = append(out, recon.Drift{Object: m.Iface + " in " + m.Master, Field: "exists", Want: "present", Got: "interface-missing"})
			continue
		}
		if li.Master != m.Master {
			out = append(out, recon.Drift{Object: m.Iface + " in " + m.Master, Field: "master", Want: m.Master, Got: li.Master, MustHold: true})
			continue
		}
		for _, w := range m.Attrs {
			if !attrEqual(w, li.Slave, names) {
				out = append(out, recon.Drift{Object: m.Iface + " in " + m.Master, Field: w.Field, Want: describeAttr(w), Got: "differs", MustHold: true})
			}
		}
	}
	for b, want := range d.Globals {
		if _, there := a.Links[b]; !there {
			continue
		}
		for _, g := range globalsDiff(want, a.Globals[b]) {
			got, ok := a.Globals[b][g.VID]
			gw := "missing"
			if ok {
				gw = fmt.Sprintf("%+v", got)
			}
			out = append(out, recon.Drift{Object: "vlan multicast of " + b, Field: strconv.Itoa(g.VID), Want: fmt.Sprintf("%+v", g), Got: gw, MustHold: true})
		}
	}
	for b, want := range d.Tables {
		add, del, missing := tableDiff(d, a, b, nil)
		for _, e := range missing {
			out = append(out, recon.Drift{Object: "vlan table of " + b, Field: e.Port, Want: "present", Got: "interface-missing"})
		}
		if len(add)+len(del) > 0 {
			out = append(out, recon.Drift{Object: "vlan table of " + b, Field: "entries", Want: fmt.Sprintf("%d entries", len(want)), Got: fmt.Sprintf("%d missing, %d extra", len(add), len(del)), MustHold: true})
		}
	}
	return out
}

// willExist says whether an interface is there, or will be by the end of this plan. A port can't
// be made, and neither can what's stacked on something that won't exist.
func willExist(d *LinksDesired, a *LinksActual, name string, seen map[string]bool) bool {
	if _, ok := a.Links[name]; ok {
		return true
	}
	if seen[name] {
		return false
	}
	seen[name] = true
	for i := range d.Links {
		l := &d.Links[i]
		if l.Name != name {
			continue
		}
		if l.Kind == "ethernet" {
			_, ok := a.byRow(l)
			return ok
		}
		if l.Waiting != "" {
			return false
		}
		for _, p := range stackedOn(l) {
			if !willExist(d, a, p, seen) {
				return false
			}
		}
		return true
	}
	return false
}

func parentsWillExist(d *LinksDesired, a *LinksActual, l *LinkSpec) bool {
	for _, p := range stackedOn(l) {
		if !willExist(d, a, p, map[string]bool{}) {
			return false
		}
	}
	return true
}

// tableDiff compares a bridge's VLAN table with the kernel's. An entry for a port that can't
// exist yet is reported, not planned, or it would be planned on every pass for ever. Only ports
// this bridge's config names, or that were joined here, lose entries: anyone else's port is
// theirs.
//
// A port that this plan makes again, and a bridge that it does, lose their entries with the old
// device: the table read before the apply still holds them, so they are taken as gone.
// Verify passes nil, as it reads the kernel after the apply.
func tableDiff(d *LinksDesired, a *LinksActual, b string, recreate map[string][]string) (add, del, missing []VLANEntry) {
	mine := map[string]bool{b: true}
	for _, m := range d.Members {
		if m.Master == b {
			mine[m.Iface] = true
		}
	}
	got := a.Tables[b]
	if _, there := a.Links[b]; !there || len(recreate[b]) > 0 {
		got = nil
	} else if len(recreate) > 0 {
		kept := make([]VLANEntry, 0, len(got))
		for _, e := range got {
			if len(recreate[e.Port]) == 0 {
				kept = append(kept, e)
			}
		}
		got = kept
	}
	exists := map[string]bool{} // a port's answer is the same for each of its entries
	wantAdd, wantDel := entryDiff(d.Tables[b], got)
	for _, e := range wantAdd {
		ok, asked := exists[e.Port]
		if !asked {
			ok = willExist(d, a, e.Port, map[string]bool{})
			exists[e.Port] = ok
		}
		if ok {
			add = append(add, e)
		} else {
			missing = append(missing, e)
		}
	}
	for _, e := range wantDel {
		if mine[e.Port] || a.Members[e.Port] == b {
			del = append(del, e)
		}
	}
	return add, del, missing
}

// Foreign implements recon.ForeignReporter: interfaces that nobody here made. They're
// shown and left alone. Physical ports and lo are what the box came with, so they're
// not news.
func (s *Links) Foreign(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return nil
	}
	a := got.(*LinksActual)
	mine := map[string]bool{"lo": true}
	if d, ok := desired.(LinksDesired); ok {
		for _, l := range d.Links {
			mine[l.Name] = true
		}
	}
	for _, o := range a.Owned {
		mine[o.Name] = true
	}
	var out []recon.Drift
	for n, l := range a.Links {
		if mine[n] || l.Kind == "ethernet" || l.Kind == "wireguard" || iface.KernelDevice(n) || s.k.elsewhere(n) {
			continue
		}
		out = append(out, recon.Drift{Object: "interface " + n, Field: "kind", Want: "not in the config", Got: l.Kind})
	}
	return out
}
