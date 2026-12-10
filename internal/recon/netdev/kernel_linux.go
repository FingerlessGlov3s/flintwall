//go:build linux

package netdev

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

const (
	iflaInfoKind      = 1
	iflaInfoData      = 2
	iflaInfoSlaveKind = 4
	iflaInfoSlaveData = 5
	vethInfoPeer      = 1
)

func ifName(b []byte) string { return strings.TrimRight(string(b), "\x00") }

func macString(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return net.HardwareAddr(b).String()
}

// readLinks dumps every link: all attributes, as the kernel reports them.
func readLinks() (map[string]LinkInfo, error) {
	msgs, err := retryDump(func() ([][]byte, error) {
		req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_DUMP)
		req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
		return execDump(req, unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]LinkInfo, len(msgs))
	masters := map[string]int{}
	parents := map[string]int{}
	byIndex := map[int]string{}
	for _, m := range msgs {
		l, master, parent, err := parseLink(m)
		if err != nil {
			return nil, err
		}
		out[l.Name] = l
		byIndex[l.Index] = l.Name
		masters[l.Name] = master
		parents[l.Name] = parent
	}
	for n, l := range out {
		l.Master = byIndex[masters[n]]
		l.Parent = byIndex[parents[n]]
		out[n] = l
	}
	return out, nil
}

func parseLink(m []byte) (LinkInfo, int, int, error) {
	msg := nl.DeserializeIfInfomsg(m)
	attrs, err := nl.ParseRouteAttr(m[msg.Len():])
	if err != nil {
		return LinkInfo{}, 0, 0, err
	}
	l := LinkInfo{Index: int(msg.Index), Up: msg.Flags&unix.IFF_UP != 0, Running: msg.Flags&unix.IFF_RUNNING != 0, NoARP: msg.Flags&unix.IFF_NOARP != 0,
		Data: map[uint16][]byte{}, Slave: map[uint16][]byte{}}
	var master, parent int
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.IFLA_IFNAME:
			l.Name = ifName(a.Value)
		case unix.IFLA_MTU:
			l.MTU = int(nativeU32(a.Value))
		case unix.IFLA_MIN_MTU:
			l.MinMTU = int(nativeU32(a.Value))
		case unix.IFLA_MAX_MTU:
			l.MaxMTU = int(nativeU32(a.Value))
		case unix.IFLA_ADDRESS:
			l.MAC = macString(a.Value)
		case unix.IFLA_PERM_ADDRESS:
			l.PermMAC = macString(a.Value)
		case unix.IFLA_IFALIAS:
			l.Alias = ifName(a.Value)
		case unix.IFLA_MASTER:
			master = int(nativeU32(a.Value))
		case unix.IFLA_LINK:
			parent = int(nativeU32(a.Value))
		case unix.IFLA_CARRIER:
			l.Carrier = len(a.Value) > 0 && a.Value[0] != 0
		case unix.IFLA_OPERSTATE:
			if len(a.Value) > 0 {
				l.Oper = a.Value[0]
			}
		case unix.IFLA_CARRIER_DOWN_COUNT:
			l.LinkDowns = nativeU32(a.Value)
		case unix.IFLA_CARRIER_UP_COUNT:
			l.LinkUps = nativeU32(a.Value)
		case unix.IFLA_PARENT_DEV_NAME:
			l.Parentbus = ifName(a.Value)
		case unix.IFLA_TXQLEN:
			l.TxQLen = int(nativeU32(a.Value))
		case iflaGSOMaxSize:
			l.GSOMax = int(nativeU32(a.Value))
		case iflaGROMaxSize:
			l.GROMax = int(nativeU32(a.Value))
		case unix.IFLA_STATS64:
			l.Stats = parseStats(a.Value)
		case unix.IFLA_LINKINFO:
			infos, err := nl.ParseRouteAttr(a.Value)
			if err != nil {
				return l, 0, 0, err
			}
			for _, in := range infos {
				switch in.Attr.Type {
				case iflaInfoKind:
					l.Kind = ifName(in.Value)
				case iflaInfoSlaveKind:
					l.SlaveKind = ifName(in.Value)
				case iflaInfoData:
					l.Data = attrMap(in.Value)
				case iflaInfoSlaveData:
					l.Slave = attrMap(in.Value)
				}
			}
		}
	}
	if l.Kind == "" {
		switch msg.Type {
		case unix.ARPHRD_ETHER:
			l.Kind = "ethernet"
		case unix.ARPHRD_LOOPBACK:
			l.Kind = "loopback"
		default:
			l.Kind = "other"
		}
	}
	return l, master, parent, nil
}

func attrMap(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return out
	}
	for _, a := range attrs {
		out[a.Attr.Type&0x3fff] = a.Value
	}
	return out
}

func parseStats(b []byte) Counters {
	get := func(i int) uint64 {
		if (i+1)*8 > len(b) {
			return 0
		}
		return binary.NativeEndian.Uint64(b[i*8:])
	}
	return Counters{RxPackets: get(0), TxPackets: get(1), RxBytes: get(2), TxBytes: get(3), RxErrors: get(4), TxErrors: get(5),
		RxDropped: get(6), TxDropped: get(7), Multicast: get(8), RxLength: get(10), RxOver: get(11), RxCRC: get(12), RxFIFO: get(14), RxMissed: get(15)}
}

// sendLink sends one RTM_NEWLINK, and returns the kernel's answer.
func sendLink(index int, flags int, data ...*nl.RtAttr) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK|flags)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	for _, d := range data {
		req.AddData(d)
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func setFlags(index int, up bool) error {
	return changeFlag(index, unix.IFF_UP, up)
}

func changeFlag(index int, flag uint32, on bool) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	msg.Change = flag
	if on {
		msg.Flags = flag
	}
	req.AddData(msg)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// encodeAttrs builds IFLA_INFO_DATA. A Ref to a missing interface is left out, and Verify
// reports it.
func encodeAttrs(parent *nl.RtAttr, attrs []Attr, links map[string]LinkInfo) {
	for _, a := range attrs {
		switch {
		case a.Ref != "":
			if l, ok := links[a.Ref]; ok {
				parent.AddRtAttr(int(a.ID), u32(int64(l.Index)))
			}
		case a.Val == nil:
			n := parent.AddRtAttr(int(a.ID), nil)
			for i, item := range a.Nested {
				if a.Item != 0 {
					n.AddRtAttr(int(a.Item), item)
				} else {
					n.AddRtAttr(i, item)
				}
			}
		default:
			parent.AddRtAttr(int(a.ID), a.Val)
		}
	}
}

func linkInfoAttr(kind string, attrs []Attr, links map[string]LinkInfo) *nl.RtAttr {
	info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	info.AddRtAttr(iflaInfoKind, nl.ZeroTerminated(kind))
	if len(attrs) > 0 {
		data := info.AddRtAttr(iflaInfoData, nil)
		encodeAttrs(data, attrs, links)
	}
	return info
}

// createLink makes a link, down. Everything the kernel only takes at creation is here.
func createLink(l LinkSpec, links map[string]LinkInfo) error {
	attrs := []*nl.RtAttr{nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(l.Name))}
	if m := createMTU(l); m > 0 {
		attrs = append(attrs, nl.NewRtAttr(unix.IFLA_MTU, u32(int64(m))))
	}
	if l.MAC != "" {
		attrs = append(attrs, nl.NewRtAttr(unix.IFLA_ADDRESS, macBytes(l.MAC)))
	}
	if l.Parent != "" {
		p, ok := links[l.Parent]
		if !ok {
			return errWaiting
		}
		attrs = append(attrs, nl.NewRtAttr(unix.IFLA_LINK, u32(int64(p.Index))))
	}
	// An empty list is how a change clears one. There's nothing to clear on a new link.
	initial := make([]Attr, 0, len(l.Attrs))
	for _, a := range l.Attrs {
		if !a.Unset && (a.Val != nil || a.Ref != "" || len(a.Nested) > 0) {
			initial = append(initial, a)
		}
	}
	info := linkInfoAttr(l.Kind, initial, links)
	if p := l.Peer; p != nil {
		// VETH_INFO_PEER is an ifinfomsg and the other end's own attributes, which the kernel takes
		// only here.
		data := info.AddRtAttr(iflaInfoData, nil)
		peer := data.AddRtAttr(vethInfoPeer, nil)
		nl.NewIfInfomsgChild(peer, unix.AF_UNSPEC)
		peer.AddRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(p.Name))
		if p.MTU > 0 {
			peer.AddRtAttr(unix.IFLA_MTU, u32(int64(p.MTU)))
		}
		if p.MAC != "" {
			peer.AddRtAttr(unix.IFLA_ADDRESS, macBytes(p.MAC))
		}
	}
	attrs = append(attrs, info)
	if err := sendLink(0, unix.NLM_F_CREATE|unix.NLM_F_EXCL, attrs...); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) && sealedKernel() {
			// What the kernel says for a link kind whose driver isn't loaded and can't be (UPD-MOD-1).
			return fmt.Errorf("creating %s: the %s driver isn't loaded and the kernel is sealed, so it can't be made: set preload-modules=all in /system/settings, or module-lock=no, and restart the box once (%w)", l.Name, l.Kind, err)
		}
		return fmt.Errorf("creating %s: %w", l.Name, err)
	}
	if l.Alias == "" && !l.NoARP {
		return nil
	}
	// The kernel only takes an alias, or a flag, on a link that exists.
	made, err := readLinks()
	if err != nil {
		return err
	}
	if l.NoARP {
		if err := changeFlag(made[l.Name].Index, unix.IFF_NOARP, true); err != nil {
			return fmt.Errorf("setting arp on %s: %w", l.Name, err)
		}
	}
	if l.Alias == "" {
		return nil
	}
	if err := sendLink(made[l.Name].Index, 0, nl.NewRtAttr(unix.IFLA_IFALIAS, []byte(l.Alias))); err != nil {
		return fmt.Errorf("setting the alias of %s: %w", l.Name, err)
	}
	return nil
}

// errWaiting means something this needs isn't there yet. It isn't a failure: Verify
// reports it, and the watcher finishes the job when it appears.
var errWaiting = errors.New("waiting")

func deleteLink(index int) error {
	req := nl.NewNetlinkRequest(unix.RTM_DELLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

// Actual implements recon.Subsystem.
func (s *Links) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, fmt.Errorf("reading links: %w", err)
	}
	// A tether is found by its USB identity, and is never a port (A-3081).
	for n, l := range links {
		if l.Kind == "ethernet" {
			if u := readUSB(n); u != nil {
				l.USB = u
				links[n] = l
			}
		}
	}
	a := &LinksActual{Links: links, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Tables: map[string][]VLANEntry{}, FDB: map[string][]string{}, Ports: map[string]string{}, Unbound: map[string]string{}, Members: map[string]string{},
		USBDevices: readUSBDevices()}
	if a.Globals, err = readVLANGlobals(links); err != nil {
		return nil, fmt.Errorf("reading bridge VLAN options: %w", err)
	}
	// Bind each port's name when it's first seen, for good.
	newPort := false
	s.k.read(func(st *record) {
		for id, o := range st.Links {
			a.Owned[id] = o
		}
		for _, l := range links {
			if l.Kind == "ethernet" && l.PermMAC != "" && l.USB == nil {
				if _, seen := st.Ports[l.PermMAC]; !seen {
					// A name that another port, present now, is bound to is not bound again: two
					// addresses on one default name would give a row either port by chance. The
					// port stays unbound, and Verify says so.
					if presentHolder(st.Ports, links, l.Name, l.PermMAC) != "" {
						// It is given a name of its own at once, so a row can reach it and the next read
						// has nothing unbound.
						a.Unbound[l.PermMAC] = l.Name
						st.Ports[l.PermMAC] = sparePortName(l.Index)
						newPort = true
						continue
					}
					st.Ports[l.PermMAC] = l.Name
					newPort = true
				}
			}
		}
		for m, n := range st.Ports {
			a.Ports[m] = n
		}
		for n, m := range st.Members {
			a.Members[n] = m
		}
	})
	if newPort {
		if err := s.k.update(func(*record) {}); err != nil {
			return nil, err
		}
	}
	for n, l := range links {
		if l.Kind == "ethernet" || l.Kind == "veth" {
			if e, err := s.k.readEth(l); err == nil {
				a.Eth[n] = e
			}
		}
	}
	// A setting that is back at its original is no longer one the row has written.
	pruned := map[string]OwnedLink{}
	for id, o := range a.Owned {
		if len(o.Written) == 0 {
			continue
		}
		if e, ok := a.Eth[o.Name]; ok {
			if keep := stillChanged(o, e, a.Links[o.Name]); len(keep) != len(o.Written) {
				o.Written = keep
				pruned[id] = o
			}
		}
	}
	if len(pruned) > 0 {
		for id, o := range pruned {
			a.Owned[id] = o
		}
		if err := s.k.update(func(st *record) {
			for id, o := range pruned {
				if cur, ok := st.Links[id]; ok {
					cur.Written = o.Written
					st.Links[id] = cur
				}
			}
		}); err != nil {
			return nil, err
		}
	}
	vlans, err := netlink.BridgeVlanList()
	if err != nil {
		return nil, fmt.Errorf("reading bridge VLANs: %w", err)
	}
	{
		byIndex := map[int32]string{}
		for n, l := range links {
			byIndex[int32(l.Index)] = n
		}
		for idx, list := range vlans {
			port := byIndex[idx]
			l := links[port]
			bridge := l.Master
			if l.Kind == "bridge" {
				bridge = port
			}
			if bridge == "" {
				continue
			}
			for _, v := range list {
				a.Tables[bridge] = append(a.Tables[bridge], VLANEntry{Port: port, VID: int(v.Vid), PVID: v.Flags&nl.BRIDGE_VLAN_INFO_PVID != 0, Untagged: v.Flags&nl.BRIDGE_VLAN_INFO_UNTAGGED != 0})
			}
		}
		for b := range a.Tables {
			sortEntries(a.Tables[b])
		}
	}
	for n, l := range links {
		if l.Kind != "vxlan" {
			continue
		}
		neighs, err := retryDump(func() ([]netlink.Neigh, error) { return neighListFor(l.Index, unix.AF_BRIDGE) })
		if errors.Is(err, unix.ENODEV) {
			continue // it went while this was reading
		}
		if err != nil {
			return nil, fmt.Errorf("reading the flood list of %s: %w", n, err)
		}
		for _, e := range neighs {
			if isZeroMAC(e.HardwareAddr) && e.IP != nil && !e.IP.IsMulticast() {
				a.FDB[n] = append(a.FDB[n], e.IP.String())
			}
		}
		slices.Sort(a.FDB[n])
	}
	return a, nil
}

func isZeroMAC(m net.HardwareAddr) bool {
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}

// Apply implements recon.Subsystem. A full apply works out what each object needs from
// the kernel as it is now, so even that disturbs nothing that's already right.
func (s *Links) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		a, ok := op.Data.(linkAction)
		if !ok {
			return fmt.Errorf("%s: not a link op", op.Object)
		}
		if a.Do == "conflict" {
			return fmt.Errorf("%s: %s", op.Object, op.Detail)
		}
		if err := s.applyOne(ctx, a); err != nil && !errors.Is(err, errWaiting) {
			return fmt.Errorf("%s: %w", op.Object, err)
		}
	}
	return nil
}

func (s *Links) applyOne(ctx context.Context, a linkAction) error {
	switch a.Do {
	case "ensure":
		return s.ensure(ctx, a)
	case "ensure-table":
		got, err := s.Actual(ctx)
		if err != nil {
			return err
		}
		add, del := entryDiff(a.Add, got.(*LinksActual).Tables[a.Bridge])
		return applyTable(a.Bridge, add, del)
	case "create":
		return s.create(a.Spec)
	case "recreate":
		if err := deleteLink(a.Old.Index); err != nil {
			return err
		}
		return s.create(a.Spec)
	case "update":
		return s.applyChanges(a)
	case "remove":
		links, err := readLinks()
		if err != nil {
			return err
		}
		return s.removeOwned(a.Spec, links, deleteLink, bootID())
	case "forget":
		return s.k.update(func(st *record) { delete(st.Links, a.Spec.ID) })
	case "release":
		return s.release(a)
	case "handover":
		// The port stays as it is; only its record moves to the row that stands for it now. A record the new
		// row has by now is its own, and is kept.
		return s.k.update(func(st *record) {
			o, ok := st.Links[a.Spec.ID]
			if !ok {
				return
			}
			if _, has := st.Links[a.To]; !has {
				st.Links[a.To] = o
			}
			delete(st.Links, a.Spec.ID)
		})
	case "release-tether":
		// The phone stays, down and unconfigured, as one no row matches (A-3079); the record goes.
		if err := unserveTether(a.Spec.Name, -1); err != nil {
			return err
		}
		return s.k.update(func(st *record) { delete(st.Links, a.Spec.ID) })
	case "unmatch-tether":
		// The row stays and no longer matches the phone under its name (A-3115). Only that phone, by
		// the index planned, is touched: one plugged in since under the name is left for the next pass.
		return unserveTether(a.Spec.Name, a.Old.Index)
	case "usb-config":
		c := a.Changes[0]
		n, _ := strconv.Atoi(c.To)
		if err := setUSBConfiguration(c.Knob, n); err != nil {
			return err
		}
		// The device re-enumerates and its network device appears a moment later. It is named and raised
		// now, as a commit is verified straight after, and not left for the next pass.
		if li, changes, ok := tetherAfterSwitch(ctx, func(c context.Context) (*LinksActual, error) {
			act, err := s.Actual(c)
			if err != nil {
				return nil, err
			}
			return act.(*LinksActual), nil
		}, a.Spec, c.Knob, 15*time.Second, 300*time.Millisecond); ok && len(changes) > 0 {
			if err := s.applyChanges(linkAction{Do: "update", Spec: a.Spec, Old: li, Changes: changes}); err != nil {
				return err
			}
			if a.Spec.Up {
				// The driver may not take the first set-up while it enables its network function.
				get := func() (LinkInfo, bool) {
					ls, err := readLinks()
					if err != nil {
						return LinkInfo{}, false
					}
					x, ok := ls[a.Spec.Name]
					return x, ok
				}
				raiseTether(ctx, get, func(x LinkInfo) error { return setFlags(x.Index, true) }, 5*time.Second, 250*time.Millisecond)
			}
		}
		return nil
	case "record":
		links, err := readLinks()
		if err != nil {
			return err
		}
		return s.stamp(a.Spec, links[a.Spec.Name], bootID(), false)
	case "forget-member":
		return s.k.update(func(st *record) { delete(st.Members, a.Member.Iface) })
	case "join":
		return s.join(a.Member)
	case "leave":
		return s.leave(a.Member)
	case "member-attrs":
		links, err := readLinks()
		if err != nil {
			return err
		}
		return setMemberAttrs(links, a.Member)
	case "fdb":
		return applyFDB(a.Spec.Name, a.AddFDB, a.DelFDB)
	case "table":
		return applyTable(a.Bridge, a.Add, a.Del)
	case "globals":
		return applyVLANGlobals(a.Bridge, a.Globals)
	case "ensure-globals":
		got, err := s.Actual(ctx)
		if err != nil {
			return err
		}
		return applyVLANGlobals(a.Bridge, globalsDiff(a.Globals, got.(*LinksActual).Globals[a.Bridge]))
	}
	return fmt.Errorf("unknown action %s", a.Do)
}

// ensure is one object of a full apply.
func (s *Links) ensure(ctx context.Context, a linkAction) error {
	got, err := s.Actual(ctx)
	if err != nil {
		return err
	}
	act := got.(*LinksActual)
	d := LinksDesired{Tables: map[string][]VLANEntry{}}
	if a.Member.Iface != "" {
		d.Members = []MemberSpec{a.Member}
		for _, l := range []string{a.Member.Master, a.Member.Iface} {
			if li, ok := act.Links[l]; ok {
				d.Links = append(d.Links, LinkSpec{Name: l, Kind: li.Kind, Up: li.Up, Alias: li.Alias, ID: "ensure-" + l})
			}
		}
		for _, op := range planLinks(&LinksDesired{Members: d.Members}, nil, act) {
			if op.Remove || op.Kind == "leave" {
				continue
			}
			if err := s.applyOne(ctx, op.Data.(linkAction)); err != nil && !errors.Is(err, errWaiting) {
				return err
			}
		}
		return nil
	}
	d.Links = []LinkSpec{a.Spec}
	for _, op := range planLinks(&d, d.Links, act) {
		if op.Remove || op.Kind == "leave" {
			continue
		}
		if err := s.applyOne(ctx, op.Data.(linkAction)); err != nil && !errors.Is(err, errWaiting) {
			return err
		}
	}
	return nil
}

func (s *Links) create(l LinkSpec) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	if err := s.createRecorded(l, links, createLink, readLinks, bootID()); err != nil {
		return err
	}
	// The link is down now: its own settings go on before it is brought up, so the kernel does not make
	// addresses, join groups or forward on conf/default's values first.
	for _, end := range []*LinkSpec{&l, l.Peer} {
		if end != nil && len(end.Preset) > 0 {
			if err := writeAll(end.Preset); err != nil {
				return err
			}
		}
	}
	if l.PeerOf != "" || l.Peer == nil {
		return nil
	}
	// A veth's ends then get what the kernel only takes on a link that exists: the other end's
	// alias and flags, and both ends' driver settings. Being up waits for the plan's own step.
	got, err := s.Actual(context.Background())
	if err != nil {
		return err
	}
	act := got.(*LinksActual)
	for _, end := range []LinkSpec{l, *l.Peer} {
		cur, ok := act.Links[end.Name]
		if !ok {
			return fmt.Errorf("%s isn't there after making it", end.Name)
		}
		changes, _ := diffLink(&end, cur, act, indexNames(act), false)
		var keep []change
		for _, c := range changes {
			if c.Refused != "" {
				return fmt.Errorf("%s %s: %s", end.Name, c.Field, c.Refused)
			}
			keep = append(keep, c)
		}
		if len(keep) == 0 {
			continue
		}
		if err := s.applyChanges(linkAction{Do: "update", Spec: end, Old: cur, Changes: keep}); err != nil {
			return err
		}
	}
	return nil
}

// createRecorded makes a link and keeps the record of it true. It is on record first: a crash
// just after leaves a record of something that isn't there, which the next plan puts right,
// where the other way round would orphan an interface. If the kernel then says the name is
// taken (made by someone between the plan and now), the record is dropped, or a later removal
// of the row would delete that interface. Once made, the record gets the index.
func (s *Links) createRecorded(l LinkSpec, links map[string]LinkInfo, mk func(LinkSpec, map[string]LinkInfo) error, rd func() (map[string]LinkInfo, error), boot string) error {
	ends := []LinkSpec{l}
	if l.Peer != nil {
		ends = append(ends, *l.Peer)
	}
	if err := s.k.update(func(st *record) {
		for _, e := range ends {
			st.Links[e.ID] = OwnedLink{Name: e.Name, Kind: e.Kind, Path: e.Path}
		}
	}); err != nil {
		return err
	}
	if l.PeerOf != "" {
		return nil // a veth's other end is made with the first, and on record now
	}
	if err := mk(l, links); err != nil {
		if errors.Is(err, unix.EEXIST) {
			if uerr := s.k.update(func(st *record) {
				for _, e := range ends {
					delete(st.Links, e.ID)
				}
			}); uerr != nil {
				return errors.Join(err, uerr)
			}
		}
		return err
	}
	made, err := rd()
	if err != nil {
		return err
	}
	return s.k.update(func(st *record) {
		for _, e := range ends {
			if m, ok := made[e.Name]; ok {
				o := st.Links[e.ID]
				o.Index, o.Boot = m.Index, boot
				st.Links[e.ID] = o
			}
		}
	})
}

// stamp puts a link on record with the index it has now. A port's first record also keeps the
// port as it is, before anything is changed, which releasing it puts back.
func (s *Links) stamp(l LinkSpec, cur LinkInfo, boot string, base bool) error {
	var o OwnedLink
	var had bool
	s.k.read(func(st *record) { o, had = st.Links[l.ID] })
	o.Name, o.Kind, o.Path, o.Index, o.Boot = l.Name, l.Kind, l.Path, cur.Index, boot
	if cur.Index == 0 {
		o.Index, o.Boot = 0, ""
	}
	if base && !had && l.Kind == "ethernet" {
		var e *EthInfo
		if ei, err := s.k.readEth(cur); err == nil {
			e = &ei
		}
		o.Base = baselineOf(cur, e)
	}
	return s.k.update(func(st *record) { st.Links[l.ID] = o })
}

// removeOwned deletes the interface that has a recorded name, but only if it is the one on
// record. If something else has that name now, nothing is deleted, the record is dropped, and
// the error says so.
func (s *Links) removeOwned(spec LinkSpec, links map[string]LinkInfo, del func(int) error, boot string) error {
	var o OwnedLink
	s.k.read(func(st *record) { o = st.Links[spec.ID] })
	if l, ok := links[spec.Name]; ok {
		if why := ownedBy(o, l, boot); why != "" {
			if err := s.k.update(func(st *record) { delete(st.Links, spec.ID) }); err != nil {
				return err
			}
			return fmt.Errorf("not removing %s: %s. Its record is dropped", spec.Name, why)
		}
		if err := del(l.Index); err != nil {
			return err
		}
	}
	return s.k.update(func(st *record) { delete(st.Links, spec.ID) })
}

func (s *Links) applyChanges(a linkAction) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	l := a.Spec
	// The link the plan looked at, by its name then. The new name might be someone else's.
	cur, ok := links[a.Old.Name]
	if ok && a.Old.Index != 0 && cur.Index != a.Old.Index {
		// The name now belongs to another port, as when an earlier op of this apply swapped two
		// ports' names: the link the plan looked at is found by its index.
		ok = false
		for _, x := range links {
			if x.Index == a.Old.Index {
				cur, ok = x, true
			}
		}
	}
	if !ok {
		if cur, ok = links[l.Name]; !ok {
			return errWaiting
		}
	}
	// A rename goes first, and the record follows only once it's done. Everything else is on
	// record before it happens, so a port that's been touched can always be let go.
	for _, c := range a.Changes {
		if c.What == "name" {
			if held, taken := links[l.Name]; c.Park && taken && held.Index != cur.Index {
				spare := sparePortName(held.Index)
				if err := rename(held, spare); err != nil {
					return err
				}
			}
			if err := rename(cur, l.Name); err != nil {
				return err
			}
			cur.Name = l.Name
		}
	}
	if err := s.stamp(l, cur, bootID(), true); err != nil {
		return err
	}
	var attrs []Attr
	class := attrLive
	var eth, queues []change
	for _, c := range a.Changes {
		switch c.What {
		case "up":
			// A port that exists already has the values it was made with, not its row's: its row's
			// settings go on before it is raised, so it makes no address and takes no advertisement on
			// the kernel's defaults first.
			if l.Up && l.Kind == "ethernet" && len(l.Preset) > 0 {
				if err := writeAll(l.Preset); err != nil {
					return err
				}
			}
			if err := setFlags(cur.Index, l.Up); err != nil {
				return fmt.Errorf("setting state: %w", err)
			}
		case "mtu":
			to := toInt(c.To)
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_MTU, u32(int64(to)))); err != nil {
				if c.Dyn {
					// A value from the network never fails an apply: the link keeps its MTU and an alarm says so.
					s.refuseMTU(l, to, err)
					continue
				}
				return fmt.Errorf("setting mtu %d: %w", to, err)
			}
		case "mac":
			err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_ADDRESS, macBytes(c.To)))
			if errors.Is(err, unix.EBUSY) {
				// A driver with no live address change, as usbnet's: briefly down, as the catalogue's flap says.
				if err = setFlags(cur.Index, false); err == nil {
					err = sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_ADDRESS, macBytes(c.To)))
					if err2 := setFlags(cur.Index, cur.Up); err == nil {
						err = err2
					}
				}
			}
			if err != nil {
				return fmt.Errorf("setting mac: %w", err)
			}
		case "ncm":
			if c.Refused == "" {
				if err := writeNCM(cur.Name, c.Knob, c.To); err != nil {
					return fmt.Errorf("setting %s: %w", c.Field, err)
				}
			}
		case "noarp":
			if err := changeFlag(cur.Index, unix.IFF_NOARP, l.NoARP); err != nil {
				return fmt.Errorf("setting arp: %w", err)
			}
		case "linkattr":
			queues = append(queues, c)
			id := map[string]int{"tx-queue-len": unix.IFLA_TXQLEN, "gso-max-size": iflaGSOMaxSize, "gro-max-size": iflaGROMaxSize}[c.Field]
			n, _ := strconv.Atoi(c.To)
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(id, u32(int64(n)))); err != nil {
				return fmt.Errorf("setting %s: %w", c.Field, err)
			}
		case "alias":
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_IFALIAS, []byte(l.Alias))); err != nil {
				return fmt.Errorf("setting alias: %w", err)
			}
		case "attr":
			attrs = append(attrs, *c.Attr)
			if c.Class > class {
				class = c.Class
			}
		case "eth":
			// What the driver refuses was refused at the commit's check. One that arrived
			// another way, as a port with a different driver under an old row, is left for
			// Verify and the port's status to show, so it can't hold up everything else.
			if c.Refused == "" {
				eth = append(eth, c)
			}
		}
	}
	if len(queues) > 0 && l.Kind == "ethernet" {
		if err := s.k.update(func(st *record) {
			if o, ok := st.Links[l.ID]; ok {
				recordWritten(&o, queues, l.Eth)
				st.Links[l.ID] = o
			}
		}); err != nil {
			return err
		}
	}
	if len(eth) > 0 {
		if err := applyEth(cur.Name, l.Name, l.Eth, eth, s.k.rssMarker(cur.Index)); err != nil {
			return err
		}
		// What the row has set is on record, so a setting it later leaves to the driver is put back.
		if err := s.k.update(func(st *record) {
			if o, ok := st.Links[l.ID]; ok {
				recordWritten(&o, eth, l.Eth)
				st.Links[l.ID] = o
			}
		}); err != nil {
			return err
		}
	}
	if len(attrs) == 0 {
		return nil
	}
	return s.changeAttrs(l, cur, attrs, class, links)
}

// rename changes a link's name. Current kernels take that while it's up. A driver that
// refuses gets a brief down, which is what the catalogue's flap is for.
func rename(cur LinkInfo, name string) error {
	err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)))
	if errors.Is(err, unix.EBUSY) {
		if err := setFlags(cur.Index, false); err != nil {
			return err
		}
		err = sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)))
		if err2 := setFlags(cur.Index, cur.Up); err == nil {
			err = err2
		}
	}
	if err != nil {
		return fmt.Errorf("renaming %s to %s: %w", cur.Name, name, err)
	}
	return nil
}

// changeAttrs writes changed attributes in place. A tunnel's changelink starts from
// nothing, so it gets all of them, and a bond or bridge gets only what changed.
func (s *Links) changeAttrs(l LinkSpec, cur LinkInfo, attrs []Attr, class attrClass, links map[string]LinkInfo) error {
	send := attrs
	switch l.Kind {
	case "gre", "ip6gre", "ipip", "sit", "vxlan":
		send = l.Attrs
	case "vlan":
		send = withQosRemovals(attrs, cur)
	}
	write := func() error {
		if err := sendLink(cur.Index, 0, linkInfoAttr(l.Kind, send, links)); err != nil {
			return fmt.Errorf("changing %s: %w", attrNames(attrs), err)
		}
		return nil
	}
	// A tunnel works its MTU out again when its underlay changes, so a configured one goes
	// back on after.
	remtu := func() error {
		if l.MTU > 0 && l.Kind != "bond" && l.Kind != "bridge" {
			if err := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_MTU, u32(int64(l.MTU)))); err != nil {
				return fmt.Errorf("setting mtu %d: %w", l.MTU, err)
			}
		}
		return nil
	}
	switch class {
	case attrLive:
		if err := write(); err != nil {
			return err
		}
		return remtu()
	case attrDown:
		after := keepStacked(cur, links)
		if err := setFlags(cur.Index, false); err != nil {
			return err
		}
		err := write()
		if err2 := setFlags(cur.Index, l.Up); err == nil {
			err = err2
		}
		return errors.Join(err, after(l.Up))
	}
	after := keepStacked(cur, links)
	// The bond has to be empty: take it down, release everyone, change it, and take them back
	// (changeEmptied keeps that whole even when a step fails).
	var members []LinkInfo
	for _, m := range links {
		if m.Master == cur.Name {
			members = append(members, m)
		}
	}
	slices.SortFunc(members, func(a, b LinkInfo) int { return a.Index - b.Index })
	err := changeEmptied(members, bondSteps{
		down: func() error { return setFlags(cur.Index, false) },
		release: func(m LinkInfo) error {
			return sendLink(m.Index, 0, nl.NewRtAttr(unix.IFLA_MASTER, u32(0)))
		},
		write:  write,
		rejoin: func(ms []LinkInfo) error { return s.rejoin(cur, ms) },
	})
	// An emptied bond takes a new random address, so a configured one goes back on.
	if l.MAC != "" && err == nil {
		if err2 := sendLink(cur.Index, 0, nl.NewRtAttr(unix.IFLA_ADDRESS, macBytes(l.MAC))); err2 != nil {
			err = fmt.Errorf("setting mac: %w", err2)
		}
	}
	if err2 := setFlags(cur.Index, l.Up); err == nil {
		err = err2
	}
	return errors.Join(err, after(l.Up))
}

// keepStacked notes the VLANs stacked on a link that is about to go down for a change, and gives what to
// run once it is up again. The kernel takes those VLANs down with their parent and, when it comes up,
// raises every one without loose-binding, the ones that were down as well: each is put back as it was.
// A link that had carrier is given a moment to have it again, as a nexthop on it is refused without
// (measured on 6.18.60), and what is put back on it comes next.
func keepStacked(cur LinkInfo, links map[string]LinkInfo) func(up bool) error {
	was := map[int]bool{}
	for _, c := range links {
		if c.Parent == cur.Name && c.Kind == "vlan" {
			was[c.Index] = c.Up
		}
	}
	return func(up bool) error {
		if !cur.Up || !up {
			return nil
		}
		var errs []error
		for deadline := time.Now().Add(stackedWait); ; time.Sleep(20 * time.Millisecond) {
			now, err := readLinks()
			if err != nil {
				return err
			}
			byIndex := map[int]LinkInfo{}
			for _, n := range now {
				byIndex[n.Index] = n
			}
			if self, ok := byIndex[cur.Index]; ok && cur.Carrier && !self.Carrier && time.Now().Before(deadline) {
				continue
			}
			for idx, w := range was {
				if n, ok := byIndex[idx]; ok && n.Up != w {
					if err := setFlags(idx, w); err != nil {
						errs = append(errs, fmt.Errorf("putting %s back %s: %w", n.Name, map[bool]string{true: "up", false: "down"}[w], err))
					}
				}
			}
			return errors.Join(errs...)
		}
	}
}

// stackedWait is how long a link that had carrier is given to have it again after a change took it down.
const stackedWait = 3 * time.Second

func (s *Links) rejoin(bond LinkInfo, members []LinkInfo) error {
	// Every member is tried: one that will not come back must not leave the others out.
	var errs []error
	for _, m := range members {
		if err := setFlags(m.Index, false); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := sendLink(m.Index, 0, nl.NewRtAttr(unix.IFLA_MASTER, u32(int64(bond.Index)))); err != nil {
			errs = append(errs, fmt.Errorf("adding %s back: %w", m.Name, err))
			continue
		}
		if err := setFlags(m.Index, m.Up); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// withQosRemovals adds a mapping to 0 for each the kernel has that a VLAN's map no longer
// wants, as the kernel keeps any mapping it isn't told about.
func withQosRemovals(attrs []Attr, cur LinkInfo) []Attr {
	out := make([]Attr, len(attrs))
	for i, a := range attrs {
		out[i] = a
		if a.Item == 0 {
			continue
		}
		wanted := map[uint32]bool{}
		for _, m := range a.Nested {
			wanted[nativeU32(m)] = true
		}
		nested := slices.Clone(a.Nested)
		for _, m := range parseNested(cur.Data[a.ID]) {
			if from := nativeU32(m); !wanted[from] {
				nested = append(nested, append(u32(int64(from)), u32(0)...))
			}
		}
		out[i].Nested = nested
	}
	return out
}

func attrNames(attrs []Attr) string {
	names := make([]string, 0, len(attrs))
	for _, a := range attrs {
		if !slices.Contains(names, a.Field) {
			names = append(names, a.Field)
		}
	}
	return strings.Join(names, ", ")
}

// join puts an interface into its bond or bridge.
func (s *Links) join(m MemberSpec) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	in, ok := links[m.Iface]
	if !ok {
		return errWaiting
	}
	master, ok := links[m.Master]
	if !ok {
		return errWaiting
	}
	if in.Master != m.Master {
		// On record first, so a crash leaves a join to undo, not a port nobody remembers adding.
		if err := s.k.update(func(st *record) { st.Members[m.Iface] = m.Master }); err != nil {
			return err
		}
		if m.Kind == "bond" && in.Up {
			// The kernel refuses a member that's up, so it flaps, as the catalogue says.
			if err := setFlags(in.Index, false); err != nil {
				return err
			}
		}
		if in.Master != "" {
			if err := sendLink(in.Index, 0, nl.NewRtAttr(unix.IFLA_MASTER, u32(0))); err != nil {
				return fmt.Errorf("releasing %s from %s: %w", m.Iface, in.Master, err)
			}
		}
		if err := sendLink(in.Index, 0, nl.NewRtAttr(unix.IFLA_MASTER, u32(int64(master.Index)))); err != nil {
			return fmt.Errorf("adding %s to %s: %w", m.Iface, m.Master, err)
		}
	}
	// The kernel opens a bond's member by itself, so this says what it should end up as either
	// way. A row that's disabled stays down.
	if err := setFlags(in.Index, m.Up); err != nil {
		return err
	}
	if len(m.Attrs) == 0 {
		return nil
	}
	links, err = readLinks()
	if err != nil {
		return err
	}
	return setMemberAttrs(links, m)
}

func setMemberAttrs(links map[string]LinkInfo, m MemberSpec) error {
	in, ok := links[m.Iface]
	if !ok {
		return errWaiting
	}
	info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	info.AddRtAttr(iflaInfoSlaveKind, nl.ZeroTerminated(m.Kind))
	encodeAttrs(info.AddRtAttr(iflaInfoSlaveData, nil), m.Attrs, links)
	if err := sendLink(in.Index, 0, info); err != nil {
		return fmt.Errorf("setting %s of %s: %w", attrNames(m.Attrs), m.Iface, err)
	}
	return nil
}

func (s *Links) leave(m MemberSpec) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	in, ok := links[m.Iface]
	if ok && in.Master == m.Master {
		if err := sendLink(in.Index, 0, nl.NewRtAttr(unix.IFLA_MASTER, u32(0))); err != nil {
			return fmt.Errorf("releasing %s: %w", m.Iface, err)
		}
		// A bond closes the member it lets go of: it's raised again if it should be up (A-4438).
		if m.Kind == "bond" && m.Up {
			if err := setFlags(in.Index, true); err != nil {
				return fmt.Errorf("raising %s after it left %s: %w", m.Iface, m.Master, err)
			}
		}
	}
	return s.k.update(func(st *record) { delete(st.Members, m.Iface) })
}

// release lets go of a port whose row is gone. It goes back to its own name, MTU and
// address, and to the settings it had before the row first touched it: admin state, ARP
// flag, queue lengths, link modes, flow control, offloads and driver knobs.
func (s *Links) release(a linkAction) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	var o OwnedLink
	s.k.read(func(st *record) { o = st.Links[a.Spec.ID] })
	if l, ok := links[a.Spec.Name]; ok {
		if why := ownedBy(o, l, bootID()); why != "" {
			if err := s.k.update(func(st *record) { delete(st.Links, a.Spec.ID) }); err != nil {
				return err
			}
			return fmt.Errorf("not releasing %s: %s. Its record is dropped", a.Spec.Name, why)
		}
		def := l.Name
		s.k.read(func(st *record) {
			if n, ok := st.Ports[l.PermMAC]; ok {
				def = n
			}
		})
		mtu := 1500
		if o.Base != nil && o.Base.MTU > 0 {
			mtu = o.Base.MTU
		}
		if l.MTU != mtu {
			if err := sendLink(l.Index, 0, nl.NewRtAttr(unix.IFLA_MTU, u32(int64(mtu)))); err != nil {
				return err
			}
		}
		if l.PermMAC != "" && l.MAC != l.PermMAC {
			if err := sendLink(l.Index, 0, nl.NewRtAttr(unix.IFLA_ADDRESS, macBytes(l.PermMAC))); err != nil {
				return err
			}
		}
		if l.Alias != "" {
			if err := sendLink(l.Index, 0, nl.NewRtAttr(unix.IFLA_IFALIAS, nil)); err != nil {
				return err
			}
		}
		// The rest is tried all through, and what fails is reported once the record is gone: a
		// setting a driver won't take back must not hold the port's release for ever.
		if rerr := restorePort(l, o.Base, s.k); rerr != nil {
			if err := s.k.update(func(st *record) { delete(st.Links, a.Spec.ID) }); err != nil {
				return errors.Join(rerr, err)
			}
			return rerr
		}
		if def != l.Name {
			if err := rename(l, def); err != nil {
				return err
			}
		}
	}
	return s.k.update(func(st *record) { delete(st.Links, a.Spec.ID) })
}

// unservedTetherName is the name a phone no row has is given back: the kernel picks the first free
// usbN, its own name for a phone, which no row can have (A-3115).
const unservedTetherName = "usb%d"

// unserveTether takes the phone named name out of service, so it is as one no row matches is at boot
// (A-3079, A-3115): down, with no address of either family and no route through it, under a kernel
// name that no row, zone or client names, so the firewall's unzoned drop applies and no client follows
// it. Only a link a tether driver has is touched; index, unless -1, must be the one planned.
func unserveTether(name string, index int) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	l, ok := links[name]
	if !ok || readUSB(l.Name) == nil || index >= 0 && l.Index != index {
		return nil
	}
	if l.Up {
		if err := setFlags(l.Index, false); err != nil {
			return fmt.Errorf("taking %s down: %w", name, err)
		}
		l.Up = false
	}
	link, err := netlink.LinkByIndex(l.Index)
	if err != nil {
		return fmt.Errorf("reading %s: %w", name, err)
	}
	var errs []error
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		errs = append(errs, fmt.Errorf("reading the addresses of %s: %w", name, err))
	}
	for i := range addrs {
		if err := netlink.AddrDel(link, &addrs[i]); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			errs = append(errs, fmt.Errorf("removing %s from %s: %w", addrs[i].IPNet, name, err))
		}
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{LinkIndex: l.Index, Table: unix.RT_TABLE_UNSPEC},
		netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		errs = append(errs, fmt.Errorf("reading the routes through %s: %w", name, err))
	}
	for i := range routes {
		if err := netlink.RouteDel(&routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("removing the route to %v through %s: %w", routes[i].Dst, name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return rename(l, unservedTetherName)
}

// restorePort puts a port's own settings back from its baseline, writing only what differs.
func restorePort(l LinkInfo, b *PortBase, k *Kernel) error {
	if b == nil {
		return nil
	}
	var e *EthInfo
	if ei, err := k.readEth(l); err == nil {
		e = &ei
	}
	var errs []error
	var eth []change
	for _, c := range releaseChanges(b, l, e) {
		switch c.What {
		case "noarp":
			if err := changeFlag(l.Index, unix.IFF_NOARP, b.NoARP); err != nil {
				errs = append(errs, fmt.Errorf("restoring arp on %s: %w", l.Name, err))
			}
		case "linkattr":
			id := map[string]int{"tx-queue-len": unix.IFLA_TXQLEN, "gso-max-size": iflaGSOMaxSize, "gro-max-size": iflaGROMaxSize}[c.Field]
			n, _ := strconv.Atoi(c.To)
			if err := sendLink(l.Index, 0, nl.NewRtAttr(id, u32(int64(n)))); err != nil {
				errs = append(errs, fmt.Errorf("restoring %s on %s: %w", c.Field, l.Name, err))
			}
		case "eth":
			if c.Refused == "" {
				eth = append(eth, c)
			}
		}
	}
	if len(eth) > 0 {
		if err := applyEth(l.Name, l.Name, b.Eth, eth, k.rssMarker(l.Index)); err != nil {
			errs = append(errs, fmt.Errorf("restoring %s: %w", l.Name, err))
		}
	}
	if b.Up != l.Up {
		if err := setFlags(l.Index, b.Up); err != nil {
			errs = append(errs, fmt.Errorf("restoring the state of %s: %w", l.Name, err))
		}
	}
	return errors.Join(errs...)
}

func fdbNeigh(index int, ip string) *netlink.Neigh {
	return &netlink.Neigh{LinkIndex: index, Family: unix.AF_BRIDGE, Flags: netlink.NTF_SELF, State: netlink.NUD_NOARP | netlink.NUD_PERMANENT,
		HardwareAddr: make(net.HardwareAddr, 6), IP: net.ParseIP(ip)}
}

func applyFDB(name string, add, del []string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return errWaiting
	}
	idx := l.Attrs().Index
	for _, ip := range del {
		if err := netlink.NeighDel(fdbNeigh(idx, ip)); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("removing vtep %s: %w", ip, err)
		}
	}
	for _, ip := range add {
		if err := netlink.NeighAppend(fdbNeigh(idx, ip)); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("adding vtep %s: %w", ip, err)
		}
	}
	return nil
}

func applyTable(bridge string, add, del []VLANEntry) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	for _, e := range del {
		l, ok := links[e.Port]
		if !ok {
			continue
		}
		self := e.Port == bridge
		if !self && l.Master != bridge {
			continue // it's left, and the kernel took its VLANs with it
		}
		if err := netlink.BridgeVlanDel(linkOf(l), uint16(e.VID), e.PVID, e.Untagged, self, !self); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("removing VLAN %d from %s: %w", e.VID, e.Port, err)
		}
	}
	for _, e := range add {
		l, ok := links[e.Port]
		if !ok {
			continue
		}
		self := e.Port == bridge
		if err := netlink.BridgeVlanAdd(linkOf(l), uint16(e.VID), e.PVID, e.Untagged, self, !self); err != nil {
			return fmt.Errorf("adding VLAN %d to %s: %w", e.VID, e.Port, err)
		}
	}
	return nil
}

func linkOf(l LinkInfo) netlink.Link {
	return &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: l.Index, Name: l.Name}, LinkType: l.Kind}
}

// Addresses.

func addrKey(addr, iface string) string { return addr + " on " + iface }

func readAddrs(links map[string]LinkInfo) (map[string]AddrInfo, error) {
	out := map[string]AddrInfo{}
	byIndex := map[int]string{}
	for n, l := range links {
		byIndex[l.Index] = n
	}
	list, err := retryDump(addrListAll)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		name, ok := byIndex[a.LinkIndex]
		if !ok || a.IPNet == nil {
			continue
		}
		info := AddrInfo{Addr: a.IPNet.String(), Iface: name, Label: a.Label, Scope: a.Scope, Flags: a.Flags,
			Valid: lifetimeOf(a.ValidLft), Preferred: lifetimeOf(a.PreferedLft)}
		if info.Label == name {
			info.Label = ""
		}
		if a.Peer != nil {
			info.Peer = a.Peer.IP.String()
			info.PeerLen, _ = a.Peer.Mask.Size()
		}
		if a.Broadcast != nil {
			info.Broadcast = a.Broadcast.String()
		}
		out[addrKey(info.Addr, name)] = info
	}
	extras, err := readAddrExtras(links)
	if err != nil {
		return nil, err
	}
	for k, x := range extras {
		if info, ok := out[k]; ok {
			info.Metric, info.Proto = x.metric, x.proto
			out[k] = info
		}
	}
	return out, nil
}

func lifetimeOf(v int) int64 {
	if v < 0 || uint32(v) == 0xffffffff {
		return -1
	}
	return int64(v)
}

func ifaceStates(links map[string]LinkInfo) map[string]IfState {
	out := make(map[string]IfState, len(links))
	readInt := func(path string) int {
		v, _ := os.ReadFile(path)
		n, _ := strconv.Atoi(strings.TrimSpace(string(v)))
		return n
	}
	keepAll := readInt("/proc/sys/net/ipv6/conf/all/keep_addr_on_down")
	for n, l := range links {
		st := IfState{MTU: l.MTU, Up: l.Up, Index: l.Index, Master: l.Master, Link: l}
		if v, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + n + "/disable_ipv6"); err == nil {
			st.V6Disabled = strings.TrimSpace(string(v)) == "1"
		}
		// The kernel's rule: all's value when it's set, the interface's own when it isn't.
		keep := keepAll
		if keep == 0 {
			keep = readInt("/proc/sys/net/ipv6/conf/" + n + "/keep_addr_on_down")
		}
		st.KeepV6 = keep > 0
		out[n] = st
	}
	return out
}

// Actual implements recon.Subsystem.
func (s *Addresses) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	addrs, err := readAddrs(links)
	if err != nil {
		return nil, fmt.Errorf("reading addresses: %w", err)
	}
	a := &AddrsActual{Addrs: addrs, Ifaces: ifaceStates(links), Owned: map[string]OwnedAddr{}, Now: s.k.now(), Boot: bootID(), BootClock: bootClock()}
	s.k.read(func(st *record) {
		for k, v := range st.Addrs {
			a.Owned[k] = v
		}
	})
	return a, nil
}

func toNetlinkAddr(d *AddrSpec, index int) (*netlink.Addr, error) {
	ip, ipn, err := net.ParseCIDR(d.Addr)
	if err != nil {
		return nil, err
	}
	ipn.IP = ip
	a := &netlink.Addr{IPNet: ipn, LinkIndex: index, Label: d.Label, Scope: d.Scope,
		ValidLft: int(d.Valid), PreferedLft: int(d.Preferred)}
	if ip4 := ip.To4(); ip4 != nil {
		ipn.IP = ip4
	}
	if d.Valid < 0 {
		a.ValidLft = -1
	}
	if d.Preferred < 0 {
		a.PreferedLft = -1
	}
	if a.ValidLft == -1 && a.PreferedLft == -1 {
		// netlink.Addr only sends a lifetime when one's set. Zero both to mean forever.
		a.ValidLft, a.PreferedLft = 0, 0
	}
	if d.NoPrefixRoute {
		a.Flags |= ifaNoPrefixRoute
	}
	if d.NoDAD {
		a.Flags |= ifaNoDAD
	}
	if d.Peer != "" {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		a.Peer = &net.IPNet{IP: net.ParseIP(d.Peer), Mask: net.CIDRMask(bits, bits)}
		if p4 := a.Peer.IP.To4(); p4 != nil {
			a.Peer.IP = p4
		}
	}
	if ip.To4() != nil {
		switch {
		case d.Broadcast == "auto":
			if b := autoBroadcast(d); b != "" {
				a.Broadcast = net.ParseIP(b).To4()
			}
		case d.Broadcast != "":
			a.Broadcast = net.ParseIP(d.Broadcast).To4()
		}
	}
	return a, nil
}

func infoToNetlinkAddr(i AddrInfo, index int) (*netlink.Addr, error) {
	ip, ipn, err := net.ParseCIDR(i.Addr)
	if err != nil {
		return nil, err
	}
	ipn.IP = ip
	if ip4 := ip.To4(); ip4 != nil {
		ipn.IP = ip4
	}
	a := &netlink.Addr{IPNet: ipn, LinkIndex: index}
	if i.Peer != "" {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		// The kernel finds the address by its length, which with a peer is the peer's, and the
		// library sends the peer's mask as that length.
		plen := bits
		if i.PeerLen != 0 {
			plen = i.PeerLen
		}
		a.Peer = &net.IPNet{IP: net.ParseIP(i.Peer), Mask: net.CIDRMask(plen, bits)}
	}
	return a, nil
}

// Apply implements recon.Subsystem.
func (s *Addresses) Apply(ctx context.Context, ops []recon.Op) (result error) {
	links, err := readLinks()
	if err != nil {
		return err
	}
	// Addresses taken off the record are written once, at the end, not once each.
	defer func() {
		if err := s.k.flush(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	// Everything this call will add is on record before the first of it is sent, in one write: a
	// crash leaves a record of something that isn't there, which the next plan puts right, and
	// never an address nobody remembers.
	if err := s.k.ownAddrs(addrsToOwn(ops, links, s.k.now(), bootID(), bootClock())); err != nil {
		return err
	}
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		a, ok := op.Data.(addrAction)
		if !ok {
			return fmt.Errorf("%s: not an address op", op.Object)
		}
		if err := s.applyOne(a, links); err != nil {
			return fmt.Errorf("%s: %w", op.Object, err)
		}
	}
	return nil
}

func (s *Addresses) applyOne(a addrAction, links map[string]LinkInfo) error {
	switch a.Do {
	case "forget":
		s.k.later(func(st *record) { delete(st.Addrs, a.Key) })
		return nil
	case "remove":
		if err := delAddr(a.Info, links); err != nil {
			return err
		}
		s.k.later(func(st *record) { delete(st.Addrs, a.Key) })
		return nil
	}
	d, l, send := addrToSend(a, links)
	if !send {
		return nil
	}
	switch a.Do {
	case "ensure", "add":
		err := sendAddr(unix.NLM_F_EXCL, &d, l.Index)
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return err
	case "replace":
		if err := delAddr(a.Info, links); err != nil {
			return err
		}
		return sendAddr(unix.NLM_F_EXCL, &d, l.Index)
	case "modify":
		return sendAddr(unix.NLM_F_REPLACE, &d, l.Index)
	}
	return fmt.Errorf("unknown action %s", a.Do)
}

func delAddr(i AddrInfo, links map[string]LinkInfo) error {
	l, ok := links[i.Iface]
	if !ok {
		return nil
	}
	na, err := infoToNetlinkAddr(i, l.Index)
	if err != nil {
		return err
	}
	if err := netlink.AddrDel(linkOf(l), na); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) && !errors.Is(err, unix.ENODEV) {
		return err
	}
	return nil
}

// Neighbours.

func readNeighs(links map[string]LinkInfo) (map[string]NeighInfo, error) {
	out := map[string]NeighInfo{}
	ticks := func(v uint32) int64 { return int64(v) / 100 }
	byIndex := make(map[int]string, len(links))
	for n, l := range links {
		byIndex[l.Index] = n
	}
	// One dump of each kind and family for the whole table, sorted into interfaces here. The
	// kernel was asked per interface before, and the library filtered each answer itself, so a
	// box with 300 VLANs read its table 1,200 times. An interface made since the links
	// were read has no name here, and is left for the next read.
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		list, err := retryDump(func() ([]netlink.Neigh, error) { return neighListAll(fam, false) })
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			n, ok := byIndex[e.LinkIndex]
			if e.IP == nil || !ok {
				continue
			}
			out[addrKey(e.IP.String(), n)] = NeighInfo{Addr: e.IP.String(), Iface: n, MAC: e.HardwareAddr.String(), State: e.State,
				Router: e.Flags&netlink.NTF_ROUTER != 0, Used: ticks(e.Used), Confirmed: ticks(e.Confirmed), Updated: ticks(e.Updated),
				Managed: e.FlagsExt&ntfExtManaged != 0, ExtLearned: e.Flags&netlink.NTF_EXT_LEARNED != 0}
		}
	}
	// A proxy entry the kernel can't list is left out, as it always was: it's not what the
	// plan is made of. It wins over a plain entry of the same key.
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		proxies, err := neighListAll(fam, true)
		if err != nil {
			continue
		}
		for _, e := range proxies {
			if n, ok := byIndex[e.LinkIndex]; ok && e.IP != nil {
				k := addrKey(e.IP.String(), n)
				if cur, ok := out[k]; ok {
					cur.Proxy = true // a plain entry of the same key is still there, and so is the proxy one
					out[k] = cur
					continue
				}
				out[k] = NeighInfo{Addr: e.IP.String(), Iface: n, Proxy: true, State: e.State}
			}
		}
	}
	return out, nil
}

// Actual implements recon.Subsystem.
func (s *Neighbours) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	entries, err := readNeighs(links)
	if err != nil {
		return nil, fmt.Errorf("reading neighbours: %w", err)
	}
	a := &NeighActual{Entries: entries, Ifaces: map[string]bool{}, Owned: map[string]bool{}}
	for n := range links {
		a.Ifaces[n] = true
	}
	s.k.read(func(st *record) {
		for k := range st.Neigh {
			a.Owned[k] = true
		}
	})
	return a, nil
}

func nudOf(state string) int {
	switch state {
	case "noarp":
		return nudNoARP
	case "reachable":
		return nudReachable
	case "stale":
		return nudStale
	}
	return nudPermanent
}

// Apply implements recon.Subsystem.
func (s *Neighbours) Apply(ctx context.Context, ops []recon.Op) (err error) {
	links, err := readLinks()
	if err != nil {
		return err
	}
	// What the pass adds goes on record in one write before the first kernel call, and what it
	// removes comes off after the kernel's, in one write at the end.
	var adds []string
	for _, op := range ops {
		if a, ok := op.Data.(neighAction); ok && a.Do == "set" {
			if _, there := links[a.Spec.Iface]; there {
				adds = append(adds, a.Spec.Key())
			}
		}
	}
	if err := s.k.updateIf(func(st *record) bool { return markAll(st.Neigh, adds) }); err != nil {
		return err
	}
	defer func() {
		if ferr := s.k.flush(); err == nil {
			err = ferr
		}
	}()
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		a, ok := op.Data.(neighAction)
		if !ok {
			return fmt.Errorf("%s: not a neighbour op", op.Object)
		}
		switch a.Do {
		case "remove":
			if ip, iface, ok := strings.Cut(a.Key, " on "); ok {
				if l, there := links[iface]; there {
					e := &netlink.Neigh{LinkIndex: l.Index, IP: net.ParseIP(ip), Family: familyOf(ip)}
					// It could be either kind of entry, and a plain delete can't see a proxy one.
					for _, flags := range []int{0, netlink.NTF_PROXY} {
						e.Flags = flags
						if err := netlink.NeighDel(e); err != nil && !errors.Is(err, unix.ENOENT) {
							return fmt.Errorf("%s: %w", op.Object, err)
						}
					}
				}
			}
			s.k.later(func(st *record) { delete(st.Neigh, a.Key) })
		case "set":
			l, there := links[a.Spec.Iface]
			if !there {
				continue
			}
			// The row is either published (a proxy entry) or an ordinary entry, never both: the
			// other kind of the same address is removed, so a row set back to unpublished stops
			// answering for the address.
			stale := &netlink.Neigh{LinkIndex: l.Index, IP: net.ParseIP(a.Spec.Addr), Family: familyOf(a.Spec.Addr)}
			if !a.Spec.Published {
				stale.Flags = netlink.NTF_PROXY
			}
			if err := netlink.NeighDel(stale); err != nil && !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("%s: %w", op.Object, err)
			}
			e := &netlink.Neigh{LinkIndex: l.Index, IP: net.ParseIP(a.Spec.Addr), Family: familyOf(a.Spec.Addr), State: nudOf(a.Spec.State)}
			if a.Spec.Published {
				e.Flags = netlink.NTF_PROXY
				e.State = nudPermanent
			} else if a.Spec.MAC != "" {
				mac, err := net.ParseMAC(a.Spec.MAC)
				if err != nil {
					return err
				}
				e.HardwareAddr = mac
			}
			if !a.Spec.Published {
				if a.Spec.Router {
					e.Flags |= netlink.NTF_ROUTER
				}
				if a.Spec.ExtLearned {
					e.Flags |= netlink.NTF_EXT_LEARNED
				}
				if a.Spec.Managed {
					// The kernel keeps a managed entry resolved itself, so it takes no address and no
					// fixed state.
					e.FlagsExt |= ntfExtManaged
					e.HardwareAddr, e.State = nil, 0
				}
			}
			if err := netlink.NeighSet(e); err != nil {
				return fmt.Errorf("%s: %w", op.Object, err)
			}
		}
	}
	return nil
}

func familyOf(ip string) int {
	if strings.Contains(ip, ":") {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// Sysctls.

const procNet = "/proc/sys/net/"

func readSysctl(rel string) (string, bool) {
	// Three system calls, not the five of os.ReadFile (which also asks for the size and reads on to
	// the end of the file): a pass reads some tens of thousands of these on a box with many
	// interfaces. A value is a few bytes; a list a page at most.
	fd, err := unix.Open(procNet+rel, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false
	}
	var buf [4096]byte
	n, err := unix.Read(fd, buf[:])
	unix.Close(fd)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(buf[:n])), true
}

func writeSysctl(rel, v string) error {
	if v == "" {
		v = "\n" // nothing at all is no write, and a list needs telling it's empty
	}
	err := os.WriteFile(procNet+rel, []byte(v), 0o644)
	if err != nil && (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT)) {
		return nil // the kernel doesn't have this, or the interface just went
	}
	if err != nil {
		return fmt.Errorf("%s=%s: %w", rel, v, err)
	}
	return nil
}

func readValues(want Values) Values {
	out := Values{}
	for k := range want {
		if v, ok := readSysctl(k); ok {
			out[k] = v
		}
	}
	return out
}

// Actual implements recon.Subsystem. It reads the files this subsystem writes.
func (s *SysctlGlobal) Actual(context.Context) (recon.State, error) {
	return readValues(globalKeys()), nil
}

// globalKeys is every file SysctlGlobal writes: built from an empty row's shape.
func globalKeys() Values { return allGlobalKeys }

// Apply implements recon.Subsystem.
func (s *SysctlGlobal) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		a, ok := op.Data.(sysctlAction)
		if !ok {
			return fmt.Errorf("%s: not a settings op", op.Object)
		}
		if err := writeAll(a.Writes); err != nil {
			return err
		}
	}
	return nil
}

func writeAll(w Values) error {
	keys := make([]string, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := writeSysctl(k, w[k]); err != nil {
			return err
		}
	}
	return nil
}

func ifaceKeys() []string {
	keys := make([]string, 0, len(allIfKeys))
	for k := range allIfKeys {
		keys = append(keys, k)
	}
	return keys
}

// Actual implements recon.Subsystem.
func (s *SysctlIf) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	addrs, err := readAddrs(links)
	if err != nil {
		return nil, err
	}
	a := &SysctlActual{Ifaces: map[string]IfaceValues{}}
	var applied map[string]SecretApplied
	var recorded map[string]bool
	s.k.read(func(st *record) {
		applied = maps.Clone(st.StableSecrets)
		recorded = make(map[string]bool, len(st.Addrs))
		for k := range st.Addrs {
			recorded[k] = true
		}
	})
	for n := range links {
		st := IfaceValues{Exists: true, Values: Values{}, MTU: links[n].MTU, Secret: applied[n]}
		for _, k := range ifaceKeys() {
			if v, ok := readSysctl(strings.Replace(k, "%s", n, 1)); ok {
				st.Values[k] = v
			}
		}
		st.SecretHash = s.k.stableSecretHash(n)
		a.Ifaces[n] = st
	}
	for n := range othersV4(addrs, func(k string) bool { return recorded[k] }) {
		if st, ok := a.Ifaces[n]; ok {
			st.HasV4 = true
			a.Ifaces[n] = st
		}
	}
	return a, nil
}

// Apply implements recon.Subsystem.
func (s *SysctlIf) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		a, ok := op.Data.(sysctlAction)
		if !ok {
			return fmt.Errorf("%s: not a settings op", op.Object)
		}
		if a.Do == "ensure" {
			got, err := s.Actual(ctx)
			if err != nil {
				return err
			}
			for _, inner := range s.Plan(a.Ensure, got) {
				if err := s.writeOne(inner.Data.(sysctlAction)); err != nil {
					return err
				}
			}
			continue
		}
		if err := s.writeOne(a); err != nil {
			return err
		}
	}
	return nil
}

// writeOne writes one interface's settings: its stable secret first, as that turns the address
// mode to stable-privacy, then the rest, then the kernel's link-local address again if the mode or
// the secret changed, as the kernel only makes it when the link comes up (A-201).
func (s *SysctlIf) writeOne(a sysctlAction) error {
	n := a.Iface
	// The link-locals the kernel has before anything's written, as writing a mode can make one.
	var l netlink.Link
	var before map[string]netlink.Addr
	if a.Regen {
		var err error
		if l, before, err = kernelLinkLocals(n); err != nil {
			return err
		}
	}
	if a.Secret != "" {
		if err := s.k.writeStableSecret(n, a.Secret); err != nil {
			return err
		}
	}
	if a.Forget {
		if err := s.k.update(func(st *record) { delete(st.StableSecrets, n) }); err != nil {
			return err
		}
	}
	if err := writeAll(a.Writes); err != nil {
		return err
	}
	if _, ok := a.Writes["ipv6/conf/"+n+"/accept_ra"]; ok {
		s.k.acceptRAWritten(n)
	}
	if l != nil {
		return regenLinkLocal(l, n, before)
	}
	return nil
}

// kernelLinkLocals is the link-local addresses the kernel made itself on an interface that's up,
// by IFA_PROTO, so one a row or a shell put there is never among them. Nil for one that's down,
// as the kernel makes them when it comes up.
func kernelLinkLocals(name string) (netlink.Link, map[string]netlink.Addr, error) {
	l, err := netlink.LinkByName(name)
	if err != nil || l.Attrs().Flags&net.FlagUp == 0 {
		return nil, nil, nil
	}
	out, err := linkLocalsOf(l, name)
	return l, out, err
}

func linkLocalsOf(l netlink.Link, name string) (map[string]netlink.Addr, error) {
	raw, err := readAddrExtras(map[string]LinkInfo{name: {Index: l.Attrs().Index}})
	if err != nil {
		return nil, fmt.Errorf("%s: reading its link-local addresses: %w", name, err)
	}
	list, err := netlink.AddrList(l, netlink.FAMILY_V6)
	if err != nil {
		return nil, fmt.Errorf("%s: reading its link-local addresses: %w", name, err)
	}
	out := map[string]netlink.Addr{}
	for _, a := range list {
		if a.IPNet != nil && a.IP.IsLinkLocalUnicast() && raw[addrKey(a.IPNet.String(), name)].proto == ifaProtoKernelLL {
			out[a.IP.String()] = a
		}
	}
	return out, nil
}

// stableSecretHash reads an interface's stable secret, which only root can, and keeps nothing of
// it but a keyed hash. The kernel answers EIO until one is written, which is none.
func (k *Kernel) stableSecretHash(name string) string {
	b, err := os.ReadFile(procNet + strings.Replace(fileStableSecret, "%s", name, 1))
	if err != nil {
		return ""
	}
	v, err := ipcfg.ParseStableSecret(b)
	clear(b)
	if err != nil {
		return ""
	}
	h := k.keyedHash("stable-secret", v[:])
	clear(v[:])
	return h
}

// writeStableSecret resolves a reference and writes it, keeping what was there before on record:
// the mode, which taking it out puts back, and a keyed hash of what the kernel then holds.
func (k *Kernel) writeStableSecret(name, ref string) error {
	if k.secrets == nil {
		return fmt.Errorf("%s: no secret store to read the stable secret from", name)
	}
	plain, err := k.secrets.Get(ref)
	if err != nil {
		return fmt.Errorf("%s: the stable secret can't be read from the secret store", name)
	}
	v, err := ipcfg.ParseStableSecret(plain)
	clear(plain)
	if err != nil {
		return fmt.Errorf("%s: the stable secret in the store isn't one the kernel takes", name)
	}
	mode, _ := readSysctl(strings.Replace(fileAddrGenMode, "%s", name, 1))
	text := netip.AddrFrom16(v).String()
	err = os.WriteFile(procNet+strings.Replace(fileStableSecret, "%s", name, 1), []byte(text), 0o600)
	clear(v[:])
	if err != nil {
		// The error names the file, never what was written.
		return fmt.Errorf("%s: writing stable_secret: %w", name, errors.Unwrap(err))
	}
	hash := k.stableSecretHash(name)
	return k.update(func(st *record) {
		prev, had := st.StableSecrets[name]
		if had && prev.ModeBefore != "" {
			mode = prev.ModeBefore // the mode from before the first secret, not one a secret made
		}
		st.StableSecrets[name] = SecretApplied{Ref: ref, Hash: hash, ModeBefore: mode}
	})
}

// regenLinkLocal has the kernel make an interface's link-local address again for its address mode,
// and takes away the ones it had before the settings were written. Writing the mode only makes an
// address when it changes, so it goes to none and back. none makes nothing, so then the old ones
// just go. Only addresses the kernel made itself are touched (A-201).
func regenLinkLocal(l netlink.Link, name string, before map[string]netlink.Addr) error {
	file := strings.Replace(fileAddrGenMode, "%s", name, 1)
	mode, ok := readSysctl(file)
	if !ok {
		return nil // no IPv6 here now
	}
	if mode != "1" {
		if err := writeSysctl(file, "1"); err != nil {
			return err
		}
		if err := writeSysctl(file, mode); err != nil {
			return err
		}
	}
	after, err := linkLocalsOf(l, name)
	if err != nil {
		return err
	}
	added := 0
	for k := range after {
		if _, old := before[k]; !old {
			added++
		}
	}
	if mode != "1" && added == 0 {
		return nil // the address for this mode was there already
	}
	for k, a := range before {
		if _, still := after[k]; !still && mode != "1" {
			continue
		}
		if err := netlink.AddrDel(l, &a); err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("%s: removing the old link-local %s: %w", name, k, err)
		}
	}
	return nil
}

// Actual implements recon.Subsystem.
func (s *Forwarding) Actual(context.Context) (recon.State, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	a := &ForwardActual{Global: readValues(Values{"ipv4/ip_forward": "", "ipv6/conf/all/forwarding": ""}), Ifaces: map[string]Values{}}
	for n := range links {
		v := Values{}
		for _, k := range []string{"ipv4/conf/%s/forwarding", "ipv6/conf/%s/forwarding"} {
			if got, ok := readSysctl(strings.Replace(k, "%s", n, 1)); ok {
				v[k] = got
			}
		}
		a.Ifaces[n] = v
	}
	return a, nil
}

// Apply implements recon.Subsystem. A change to ip_forward resets other sysctls, so what
// it could have disturbed is written again straight after, in the same pass.
func (s *Forwarding) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		a, ok := op.Data.(forwardAction)
		if !ok {
			return fmt.Errorf("%s: not a forwarding op", op.Object)
		}
		err := runForwarding(a, writeAll,
			func() ([]Values, error) {
				set := SysctlIf{k: s.k}
				got, err := set.Actual(ctx)
				if err != nil {
					return nil, err
				}
				var out []Values
				for _, inner := range set.Plan(a.D.Other, got) {
					out = append(out, inner.Data.(sysctlAction).Writes)
				}
				return out, nil
			},
			func() (Values, error) {
				got, err := s.Actual(ctx)
				if err != nil {
					return nil, err
				}
				var v Values
				for _, inner := range s.Plan(a.D, got) {
					v = inner.Data.(forwardAction).Iface
				}
				return v, nil
			})
		if err != nil {
			return err
		}
	}
	return nil
}

// Link-level helpers shared with the status code.

func ifaceDir(name string) string { return filepath.Join("/sys/class/net", name) }

func readSysInt(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// readEth reads a port as readEth does, with whose indirection table it has from the record.
func (k *Kernel) readEth(l LinkInfo) (EthInfo, error) {
	e, err := readEth(l.Name)
	if err != nil {
		return e, err
	}
	boot := bootID()
	k.read(func(st *record) { e.RSSWritten = st.rssWritten(l.Index, boot) })
	return e, nil
}

// rssMarker records each write of a port's indirection table, by the port's index in this boot.
func (k *Kernel) rssMarker(index int) func(bool) error {
	return func(written bool) error {
		boot := bootID()
		return k.update(func(st *record) { st.markRSS(index, boot, written) })
	}
}

// bootID says which boot this is, so a lifetime on record isn't held against an address after
// a reboot, when the kernel has simply lost it.
func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// bootClock is the kernel's boot clock in seconds, which a step of the wall clock does not move, or zero where
// it can't be read.
func bootClock() float64 {
	_, clk, ok := clockguard.BootNow()
	if !ok {
		return 0
	}
	return clk
}

// sealedKernel reports whether module loading is off until the next boot.
func sealedKernel() bool {
	b, err := os.ReadFile("/proc/sys/kernel/modules_disabled")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}
