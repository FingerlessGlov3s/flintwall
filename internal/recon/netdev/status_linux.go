//go:build linux

package netdev

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/state"
)

// StatusPaths implements recon.StatusSource.
func (s *Links) StatusPaths() []string {
	out := []string{ipcfg.Address.Path, ipcfg.Address6.Path, ipcfg.Neighbor.Path, ipcfg.Neighbor6.Path, ipcfg.SettingsInterface.Path, ipcfg.SettingsInterface6.Path}
	for _, o := range iface.Objects() {
		if !o.View {
			out = append(out, o.Path)
		}
	}
	return out
}

func subtract(a, b uint64) uint64 {
	if a < b {
		return 0 // the counters restarted below the baseline, as after a reconnect
	}
	return a - b
}

// linkStatus is what every interface reports.
func (k *Kernel) linkStatus(l LinkInfo) map[string]any {
	var base Counters
	var up, down time.Time
	k.read(func(st *record) {
		base = st.Baselines[l.Name]
		up, down = st.LinkUp[l.Name], st.LinkDown[l.Name]
	})
	k.rates.mu.Lock()
	out := rateStatus(k.rates.links[l.Name])
	k.rates.mu.Unlock()
	c := l.Stats
	out["rx-byte"], out["tx-byte"] = subtract(c.RxBytes, base.RxBytes), subtract(c.TxBytes, base.TxBytes)
	out["rx-packet"], out["tx-packet"] = subtract(c.RxPackets, base.RxPackets), subtract(c.TxPackets, base.TxPackets)
	out["rx-error"], out["tx-error"] = subtract(c.RxErrors, base.RxErrors), subtract(c.TxErrors, base.TxErrors)
	out["rx-drop"], out["tx-drop"] = subtract(c.RxDropped, base.RxDropped), subtract(c.TxDropped, base.TxDropped)
	out["link-downs"] = l.LinkDowns
	if !up.IsZero() {
		out["last-link-up-time"] = schema.FormatTime(up)
	}
	if !down.IsZero() {
		out["last-link-down-time"] = schema.FormatTime(down)
	}
	out["running"] = l.Running && l.Oper != 2
	out["utilisation"] = ""
	return out
}

func (k *Kernel) utilisation(out map[string]any, l LinkInfo, speedMbps int) {
	if speedMbps <= 0 {
		return
	}
	rx, _ := out["rx-rate"].(uint64)
	tx, _ := out["tx-rate"].(uint64)
	cap := float64(speedMbps) * 1e6
	out["utilisation"] = fmt.Sprintf("rx %.1f%%, tx %.1f%%", float64(rx)/cap*100, float64(tx)/cap*100)
}

// Status implements recon.StatusSource. Every value comes from a read of the kernel, right
// now.
func (s *Links) Status(ctx context.Context, r schema.EffRow) (map[string]any, error) {
	return s.statusIn(ctx, r, &linkListing{})
}

// linkListing is what the rows of one status listing share: the kernel's links, and the address
// and neighbour tables and the ports of the Ethernet rows, each read the first time a row asks
// and no more for that listing. A row asked alone gets a listing of its own.
type linkListing struct {
	links    map[string]LinkInfo
	linksErr error
	read     bool

	addrs    map[string]AddrInfo
	addrsErr error
	addrsOK  bool

	neighs    map[string]NeighInfo
	neighsErr error
	neighsOK  bool

	actual    recon.State
	actualErr error
	actualOK  bool

	// bvl is the bridge VLAN table of every port, read once for the listing.
	bvl    map[int32][]*nl.BridgeVlanInfo
	bvlErr error
	bvlOK  bool

	// wg is each tunnel's dump, read the first time a peer row of that tunnel asks.
	wg map[string]wgRead
}

type wgRead struct {
	dev WGDevice
	err error
}

func (l *linkListing) getBridgeVlans() (map[int32][]*nl.BridgeVlanInfo, error) {
	if !l.bvlOK {
		statusReads.bridgeVlans.Add(1)
		l.bvl, l.bvlErr = netlink.BridgeVlanList()
		l.bvlOK = true
	}
	return l.bvl, l.bvlErr
}

// getWG dumps one tunnel once for the listing: each peer row used to dump the tunnel for itself.
func (l *linkListing) getWG(k *Kernel, name string, link LinkInfo) (WGDevice, error) {
	if r, ok := l.wg[name]; ok {
		return r.dev, r.err
	}
	statusReads.wgDumps.Add(1)
	devs, err := k.readWG(map[string]LinkInfo{name: link})
	if l.wg == nil {
		l.wg = map[string]wgRead{}
	}
	l.wg[name] = wgRead{devs[name], err}
	return devs[name], err
}

// statusKernel is what a status listing reads from the kernel, for a test to put its own in. The
// routes read is nil in production, where the kept read is used.
var statusKernel = struct {
	links  func() (map[string]LinkInfo, error)
	rules  func() ([]RuleInfo, error)
	routes func(links map[string]LinkInfo, whole bool) ([]KernelRoute, error)
	// nexthops and addrs are what a nexthop's status reads beside the links.
	nexthops func(links map[string]LinkInfo, stats bool) (map[uint32]KernelNexthop, error)
	addrs    func(links map[string]LinkInfo) (map[string]AddrInfo, error)
}{links: readLinks, rules: listRules, nexthops: dumpNexthops, addrs: readAddrs}

// statusReads counts the kernel reads a status makes, for a test to say a listing makes one.
var statusReads struct{ links, addrs, neighs, rules, routes, wgDumps, bridgeVlans, nexthops atomic.Int64 }

func (l *linkListing) getLinks() (map[string]LinkInfo, error) {
	if !l.read {
		statusReads.links.Add(1)
		l.links, l.linksErr = statusKernel.links()
		l.read = true
	}
	return l.links, l.linksErr
}

func (l *linkListing) getAddrs(links map[string]LinkInfo) (map[string]AddrInfo, error) {
	if !l.addrsOK {
		statusReads.addrs.Add(1)
		l.addrs, l.addrsErr = readAddrs(links)
		l.addrsOK = true
	}
	return l.addrs, l.addrsErr
}

func (l *linkListing) getNeighs(links map[string]LinkInfo) (map[string]NeighInfo, error) {
	if !l.neighsOK {
		statusReads.neighs.Add(1)
		l.neighs, l.neighsErr = readNeighs(links)
		l.neighsOK = true
	}
	return l.neighs, l.neighsErr
}

// StatusRows implements recon.ListStatusSource: the links, and the address and neighbour tables,
// are read once for every row of the listing, not once for each.
func (s *Links) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	l := &linkListing{}
	out := make([]recon.RowStatus, len(rows))
	for i, r := range rows {
		out[i].Status, out[i].Err = s.statusIn(ctx, r, l)
	}
	leaveOutRateHistory(out)
	return out
}

func (s *Links) statusIn(ctx context.Context, r schema.EffRow, sh *linkListing) (map[string]any, error) {
	out, err := s.statusRaw(ctx, r, sh)
	return holdToSchema(r.Path(), out), err
}

func (s *Links) statusRaw(ctx context.Context, r schema.EffRow, sh *linkListing) (map[string]any, error) {
	links, err := sh.getLinks()
	if err != nil {
		return nil, err
	}
	path := r.Path()
	k := s.k
	switch path {
	case ipcfg.Address.Path, ipcfg.Address6.Path:
		return k.addressStatus(r, links, sh)
	case ipcfg.Neighbor.Path, ipcfg.Neighbor6.Path:
		return k.neighStatus(r, links, sh)
	case ipcfg.SettingsInterface.Path:
		return k.settingsStatus(r, links, 4)
	case ipcfg.SettingsInterface6.Path:
		return k.settingsStatus(r, links, 6)
	case iface.BridgePort.Path:
		return portStatus(r, links), nil
	case iface.BridgeVLAN.Path:
		return bridgeVLANStatus(r, links, sh)
	case iface.WireGuardPeer.Path:
		return k.peerStatus(r, links, sh)
	case iface.USBTether.Path:
		return s.tetherStatus(ctx, r, sh)
	}
	name := r.Get("name").Str()
	var l LinkInfo
	var ok bool
	if path == iface.Ethernet.Path {
		if !sh.actualOK {
			sh.actual, sh.actualErr = s.Actual(ctx)
			sh.actualOK = true
		}
		got, err := sh.actual, sh.actualErr
		if err != nil {
			return nil, err
		}
		if name == "" {
			name = r.Get("default-name").Str()
		}
		l, ok = got.(*LinksActual).port(r.Get("default-name").Str(), name)
	} else {
		l, ok = links[name]
	}
	if !ok {
		return map[string]any{"running": false, "present": false}, nil
	}
	out := k.linkStatus(l)
	out["actual-mtu"], out["l2mtu"], out["mac-address"] = l.MTU, l.MTU, l.MAC
	out["rx-bytes"], out["tx-bytes"] = l.Stats.RxBytes, l.Stats.TxBytes
	out["rx-errors"], out["tx-errors"] = l.Stats.RxErrors, l.Stats.TxErrors
	out["counters"] = fmt.Sprintf("rx %d bytes, %d packets, tx %d bytes, %d packets", l.Stats.RxBytes, l.Stats.RxPackets, l.Stats.TxBytes, l.Stats.TxPackets)
	switch path {
	case iface.Ethernet.Path:
		k.ethernetStatus(out, l, r)
	case iface.Bridge.Path:
		bridgeStatus(out, l, links)
	case iface.Bond.Path:
		if err := bondStatus(out, l, links); err != nil {
			return nil, err
		}
	case iface.GRE.Path, iface.IPIP.Path, iface.SIT.Path:
		out["current-remote-address"] = remoteOf(l)
	case iface.VXLAN.Path:
		fdb, err := vxlanFDB(l, links)
		if err != nil {
			return nil, fmt.Errorf("reading the flood list of %s: %w", name, err)
		}
		out["fdb"] = fdb
	case iface.VLAN.Path:
		// Why a VLAN whose row is enabled is down: its parent's row is disabled (A-3946).
		out["held-down"] = vlanHeldDown(r)
	case iface.Veth.Path:
		// The other end by the kernel's own link, not by the row.
		out["peer"] = l.Parent
		if p, ok := links[l.Parent]; ok {
			out["peer-mac-address"], out["peer-running"] = p.MAC, p.Running && p.Oper != 2
		} else {
			out["peer-mac-address"], out["peer-running"] = "", false
		}
	case iface.WireGuard.Path:
		if err := k.wgStatus(out, l, links, r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// tetherStatus is a tether row's: whether a phone matches and which, its USB identity, and its link.
func (s *Links) tetherStatus(ctx context.Context, r schema.EffRow, sh *linkListing) (map[string]any, error) {
	if !sh.actualOK {
		sh.actual, sh.actualErr = s.Actual(ctx)
		sh.actualOK = true
	}
	if sh.actualErr != nil {
		return nil, sh.actualErr
	}
	a := sh.actual.(*LinksActual)
	if a.Tethers == nil {
		a.claim(tetherRowSpecs(r.Effective()))
	}
	also := a.TetherAlso[r.ID]
	if also == nil {
		also = []string{}
	}
	n, ok := a.Tethers[r.ID]
	l, there := a.Links[n]
	if !ok || !there || l.USB == nil {
		state := "no-device"
		if !r.Enabled() {
			state = "disabled"
		}
		return map[string]any{"running": false, "present": false, "state": state, "also-matching": also, "missing-reason": "no USB network device plugged in matches this row"}, nil
	}
	out := s.k.linkStatus(l)
	u := l.USB
	out["present"], out["actual-mtu"], out["mac-address"], out["orig-mac-address"] = true, l.MTU, l.MAC, l.PermMAC
	out["driver"], out["usb-vendor-id"], out["usb-product-id"], out["usb-serial"] = u.Driver, u.Vendor, u.Product, u.Serial
	out["usb-manufacturer"], out["usb-product"], out["usb-port"], out["usb-speed"], out["usb-configuration"] = u.Manufacturer, u.ProductName, u.Port, u.Speed, u.Configuration
	out["also-matching"] = also
	s.k.iphoneStatus(out, l, r.Enabled())
	ncm := []string{}
	for _, f := range sortedKeys(u.NCM) {
		ncm = append(ncm, f+"="+u.NCM[f])
	}
	out["ncm"] = ncm
	switch {
	case !r.Enabled():
		out["state"] = "disabled"
	case l.Running && l.Oper != 2:
		out["state"] = "running"
	default:
		out["state"] = "no-carrier"
	}
	return out, nil
}

func (k *Kernel) ethernetStatus(out map[string]any, l LinkInfo, r schema.EffRow) {
	e, err := k.readEth(l)
	if err != nil {
		return
	}
	k.read(func(st *record) {
		if n, ok := st.Ports[l.PermMAC]; ok {
			out["default-name"] = n
		} else {
			out["default-name"] = r.Get("default-name").Str()
		}
	})
	out["orig-mac-address"] = l.PermMAC
	switch {
	case l.Carrier:
		out["status"] = "link-ok"
	case l.Oper == 2:
		out["status"] = "no-link"
	default:
		out["status"] = "no-link"
	}
	if e.SpeedMbps > 0 {
		out["rate"] = strconv.Itoa(e.SpeedMbps) + "Mb/s"
		k.utilisation(out, l, e.SpeedMbps)
	} else {
		out["rate"] = "unknown"
	}
	out["full-duplex"] = e.Duplex == "full"
	out["auto-negotiation"] = e.Autoneg
	out["supported"], out["advertising"], out["link-partner-advertising"] = e.Supported, e.Advertising, e.Partner
	out["rx-flow-control"], out["tx-flow-control"] = e.RxPause, e.TxPause
	out["driver"], out["driver-version"], out["firmware-version"], out["bus-id"] = e.Driver, e.Version, e.Firmware, e.BusID
	out["active-offloads"] = e.Active
	rx, tx := queueStats(l.Name)
	out["rx-queue-stats"], out["tx-queue-stats"] = rx, tx
	out["rx-fcs-error"], out["rx-length-error"] = l.Stats.RxCRC, l.Stats.RxLength
	out["rx-overflow"], out["rx-missed"] = l.Stats.RxOver+l.Stats.RxFIFO, l.Stats.RxMissed
	out["eee-active"], out["mdix"] = e.EEEActive, e.MDIX
	out["fec-active"] = e.FECActive
	// A field the driver can't report is left out, and driver-unreported says so, with the kernel's own words.
	unreported := []string{}
	if why, bad := e.KnobErr["rx-ring"]; !bad {
		out["ring-current"] = fmt.Sprintf("rx %d, tx %d", e.RxRing, e.TxRing)
		out["ring-max"] = fmt.Sprintf("rx %d, tx %d", e.RxRingMax, e.TxRingMax)
	} else {
		unreported = append(unreported, "ring-current, ring-max: "+why)
	}
	if why, bad := e.KnobErr["channels"]; !bad {
		out["channels-current"], out["channels-max"] = e.Combined, e.CombinedMax
	} else {
		unreported = append(unreported, "channels-current, channels-max: "+why)
	}
	if why, bad := e.KnobErr["rss-table"]; !bad {
		out["rss-table-source"] = "driver"
		if e.RSSWritten {
			out["rss-table-source"] = "written"
		}
	} else {
		unreported = append(unreported, "rss-table-source: "+why)
	}
	out["driver-unreported"] = unreported
	// What this row asks of the driver that the driver can't do, in the kernel's words.
	refuses := []string{}
	for k := range ethKnobs(r) {
		if why, bad := e.KnobErr[k]; bad {
			refuses = append(refuses, knobField(k)+": "+why)
		}
	}
	for _, f := range offloadFields {
		if v := r.Get(f).Str(); v != "" && v != "driver" && e.FeatureFixed[f] && e.Features[f] != v {
			refuses = append(refuses, f+": the driver has it fixed "+orWord(e.Features[f], "absent"))
		}
	}
	refuses = append(refuses, privRefusals(ethKnobs(r), e)...)
	sort.Strings(refuses)
	out["driver-refuses"] = refuses
	out["priv-flags"] = privStatus(e)
}

func bridgeID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	return fmt.Sprintf("%02x%02x.%s", b[0], b[1], net.HardwareAddr(b[2:8]))
}

func bridgeStatus(out map[string]any, l LinkInfo, links map[string]LinkInfo) {
	id, root := bridgeID(l.Data[iflaBrBridgeID]), bridgeID(l.Data[iflaBrRootID])
	out["bridge-id"], out["root-bridge-id"] = id, root
	out["root-bridge"] = id != "" && id == root
	out["root-port"] = nativeU16(l.Data[iflaBrRootPort])
	out["root-path-cost"] = nativeU32(l.Data[iflaBrRootPathCost])
	tc := l.Data[iflaBrTopologyChange]
	out["topology-change"] = len(tc) > 0 && tc[0] != 0
	n := 0
	for _, m := range links {
		if m.Master == l.Name {
			n++
		}
	}
	out["port-count"] = n
}

// bondProcReader reads a bond's /proc file; a test replaces it.
var bondProcReader = readBondProc

// bondStatus fills a bond's status. An 802.3ad bond's churn states and its partner's system priority
// are only in its /proc file, so a failed read of it is the row's problem, not an empty answer.
func bondStatus(out map[string]any, l LinkInfo, links map[string]LinkInfo) error {
	mode := ""
	if v := l.Data[iflaBondMode]; len(v) == 1 && int(v[0]) < len(bondModes) {
		mode = bondModes[v[0]]
	}
	out["mode"] = mode
	byIndex := map[int]string{}
	for n, m := range links {
		byIndex[m.Index] = n
	}
	out["active-slave"] = byIndex[int(nativeU32(l.Data[iflaBondActiveSlave]))]
	active, inactive := []string{}, []string{}
	mii, fails, perm, agg, actor, partner, churn := []string{}, []string{}, []string{}, []string{}, []string{}, []string{}, []string{}
	names := make([]string, 0)
	for n, m := range links {
		if m.Master == l.Name {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		sl := links[n].Slave
		if v := sl[iflaBondSlaveState]; len(v) == 1 && v[0] == 0 {
			active = append(active, n)
		} else {
			inactive = append(inactive, n)
		}
		miiState := "down"
		if v := sl[iflaBondSlaveMiiStatus]; len(v) == 1 && v[0] == 0 {
			miiState = "up"
		}
		mii = append(mii, n+"="+miiState)
		fails = append(fails, fmt.Sprintf("%s=%d", n, nativeU32(sl[iflaBondSlaveLinkFailures])))
		perm = append(perm, n+"="+macString(sl[iflaBondSlavePermHwaddr]))
		if v, ok := sl[iflaBondSlaveAdAggregatorID]; ok {
			agg = append(agg, fmt.Sprintf("%s=%d", n, nativeU16(v)))
		}
		if v := sl[iflaBondSlaveAdActorState]; len(v) == 1 {
			actor = append(actor, fmt.Sprintf("%s=%#x", n, v[0]))
		}
		if v := sl[iflaBondSlaveAdPartnerState]; len(v) == 2 {
			partner = append(partner, fmt.Sprintf("%s=%#x", n, nativeU16(v)))
		} else if len(v) == 1 {
			partner = append(partner, fmt.Sprintf("%s=%#x", n, v[0]))
		}
	}
	proc, perr := bondProcReader(l.Name)
	for _, n := range names {
		if c, ok := proc.Churn[n]; ok {
			churn = append(churn, fmt.Sprintf("%s=actor %s, partner %s", n, c[0], c[1]))
		}
	}
	out["active-ports"], out["inactive-ports"] = active, inactive
	out["member-link"], out["member-link-failures"], out["member-perm-mac"] = mii, fails, perm
	out["member-aggregator"], out["member-actor-state"], out["member-partner-state"], out["member-churn-state"] = agg, actor, partner, churn
	if info, ok := l.Data[iflaBondAdInfo]; ok {
		a := attrMap(info)
		out["lacp-aggregator"] = fmt.Sprintf("%d, %d ports", nativeU16(a[iflaBondAdInfoAggregator]), nativeU16(a[iflaBondAdInfoNumPorts]))
		out["lacp-actor-key"] = nativeU16(a[iflaBondAdInfoActorKey])
		out["lacp-partner-key"] = nativeU16(a[iflaBondAdInfoPartnerKey])
		out["lacp-partner-system-id"] = macString(a[iflaBondAdInfoPartnerMac])
	}
	if perr == nil && proc.HasPartner {
		out["partner-sys-priority"] = proc.PartnerPriority
	}
	if perr != nil && mode == "802.3ad" {
		return fmt.Errorf("reading the state of bond %s: %w", l.Name, perr)
	}
	return nil
}

// readBondProc reads what a bond's /proc file has that netlink doesn't carry.
func readBondProc(name string) (bondProc, error) {
	b, err := os.ReadFile("/proc/net/bonding/" + name)
	if err != nil {
		return bondProc{Churn: map[string][2]string{}}, err
	}
	return parseBondProc(string(b)), nil
}

func remoteOf(l LinkInfo) string {
	id := uint16(iflaIptunRemote)
	if l.Kind == "gre" || l.Kind == "ip6gre" {
		id = iflaGreRemote
	}
	if a, ok := netip.AddrFromSlice(l.Data[id]); ok {
		return a.String()
	}
	return ""
}

func vxlanFDB(l LinkInfo, links map[string]LinkInfo) ([]string, error) {
	out := []string{}
	list, err := netlink.NeighList(l.Index, unix.AF_BRIDGE)
	if err != nil {
		return nil, err
	}
	for _, n := range list {
		kind := "learned"
		if n.State&(netlink.NUD_PERMANENT|netlink.NUD_NOARP) != 0 {
			kind = "static"
		}
		dst := ""
		if n.IP != nil {
			dst = n.IP.String()
		}
		out = append(out, n.HardwareAddr.String()+" dst "+dst+" "+kind)
	}
	sort.Strings(out)
	return out, nil
}

func portStatus(r schema.EffRow, links map[string]LinkInfo) map[string]any {
	in := r.Get("interface").Str()
	l, ok := links[in]
	if !ok || l.Master != r.Get("bridge").Str() {
		return map[string]any{"status": "inactive"}
	}
	st := "disabled"
	if v := l.Slave[iflaBrportState]; len(v) == 1 {
		switch v[0] {
		case 1:
			st = "listening"
		case 2:
			st = "learning"
		case 3:
			st = "forwarding"
		case 4:
			st = "blocking"
		}
	}
	return map[string]any{"status": "in-bridge", "state": st, "port-id": nativeU16(l.Slave[iflaBrportPortID]), "actual-path-cost": nativeU32(l.Slave[iflaBrportCost])}
}

func bridgeVLANStatus(r schema.EffRow, links map[string]LinkInfo, sh *linkListing) (map[string]any, error) {
	b := r.Get("bridge").Str()
	tagged, untagged, pvid := []string{}, []string{}, []string{}
	ids := map[int]bool{}
	for _, rng := range strList(r.Get("vlan-ids")) {
		lo, hi, err := iface.ParseVLANRange(rng)
		if err != nil {
			continue
		}
		for v := lo; v <= hi; v++ {
			ids[v] = true
		}
	}
	all, err := sh.getBridgeVlans()
	if err != nil {
		// A failed read is the row's problem, not an empty answer.
		return nil, fmt.Errorf("reading the bridge VLAN table: %w", err)
	}
	byIndex := map[int32]string{}
	for n, l := range links {
		byIndex[int32(l.Index)] = n
	}
	for idx, list := range all {
		port := byIndex[idx]
		if port != b && links[port].Master != b {
			continue
		}
		for _, v := range list {
			if !ids[int(v.Vid)] {
				continue
			}
			word := fmt.Sprintf("%s:%d", port, v.Vid)
			if v.Flags&2 != 0 {
				pvid = append(pvid, word)
			}
			if v.Flags&4 != 0 {
				untagged = append(untagged, word)
			} else {
				tagged = append(tagged, word)
			}
		}
	}
	sort.Strings(tagged)
	sort.Strings(untagged)
	sort.Strings(pvid)
	return map[string]any{"current-tagged": tagged, "current-untagged": untagged, "pvid-ports": pvid}, nil
}

func (k *Kernel) wgStatus(out map[string]any, l LinkInfo, links map[string]LinkInfo, r schema.EffRow) error {
	devs, err := k.readWG(map[string]LinkInfo{l.Name: l})
	if err != nil {
		return err
	}
	d := devs[l.Name]
	out["public-key"], out["listen-port"], out["fwmark"] = d.PublicKey, d.Port, d.FwMark
	out["mtu"], out["peer-count"] = l.MTU, len(d.Peers)
	out["running"] = l.Up && d.PublicKey != ""
	out["managed-by"] = strings.Join(r.ManagedOwners(), ",")
	return nil
}

func (k *Kernel) peerStatus(r schema.EffRow, links map[string]LinkInfo, sh *linkListing) (map[string]any, error) {
	var name string
	id := r.Get("interface").Str()
	k.read(func(st *record) { name = st.WG[id].Name })
	l, ok := links[name]
	if !ok {
		return map[string]any{"last-handshake": "", "dynamic": false}, nil
	}
	dev, err := sh.getWG(k, name, l)
	if err != nil {
		return nil, err
	}
	pub := r.Get("public-key").Str()
	info, there := dev.Peers[pub]
	key := name + "/" + pub
	k.rates.mu.Lock()
	rs := rateStatus(k.rates.peers[key])
	k.rates.mu.Unlock()
	out := map[string]any{"rx-rate": rs["rx-rate"], "tx-rate": rs["tx-rate"], "rate-history": rs["rate-history"], "dynamic": false,
		"rx": int64(0), "tx": int64(0), "endpoint-roamed": false, "allowed-address": []string{}, "persistent-keepalive": 0, "has-preshared-key": false}
	host := r.Get("endpoint-address").Str()
	if host != "" && ipBytes(host) == nil {
		e := k.dns.entry(host)
		out["endpoint-resolved"] = e.Addr
		if e.Err != "" {
			out["endpoint-resolved"] = e.Addr + " (last error: " + e.Err + ")"
		}
		if !e.Asked.IsZero() {
			out["endpoint-last-resolve"] = schema.FormatTime(e.Asked)
		}
		if !e.Changed.IsZero() {
			out["endpoint-last-change"] = schema.FormatTime(e.Changed)
		}
	}
	if !there {
		out["present"] = false
		return out, nil
	}
	out["present"] = true
	if !info.Handshake.IsZero() {
		out["last-handshake"] = schema.FormatTime(info.Handshake)
	}
	out["last-handshake-age"] = k.peerSeen.age(key, k.now(), info.Handshake)
	out["rx"], out["tx"] = info.Rx, info.Tx
	if info.Endpoint != "" {
		if ap, err := netip.ParseAddrPort(info.Endpoint); err == nil {
			out["current-endpoint-address"], out["current-endpoint-port"] = ap.Addr().String(), ap.Port()
		}
	}
	roamed := false
	if host != "" && info.Endpoint != "" {
		want := host
		if ipBytes(host) == nil {
			want, _ = k.dns.Addr(host)
		}
		roamed = net.JoinHostPort(want, strconv.FormatInt(r.Get("endpoint-port").Int(), 10)) != info.Endpoint
	}
	out["endpoint-roamed"] = roamed
	out["allowed-address"] = info.Allowed
	out["persistent-keepalive"] = info.Keepalive
	out["has-preshared-key"] = info.HasPSK
	return out, nil
}

func (k *Kernel) addressStatus(r schema.EffRow, links map[string]LinkInfo, l *linkListing) (map[string]any, error) {
	in := r.Get("interface").Str()
	if WaitsForPool(r) {
		return map[string]any{"family": "ipv6", "owner": "static", "dynamic": false, "actual-interface": in, "vrf": "main",
			"present": false, "missing-reason": "waiting-for-pool"}, nil
	}
	// The address as the kernel would hold it: with its peer prefix, or its host part from the MAC.
	spec, err := addrSpecOf(r)
	if err != nil {
		return nil, err
	}
	addr := spec.Addr
	if spec.EUI64 {
		if a, ok := eui64(addr, links[in].MAC); ok {
			addr = a
		}
	}
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return nil, err
	}
	family := "ipv4"
	if p.Addr().Is6() {
		family = "ipv6"
	}
	out := map[string]any{"family": family, "owner": "static", "dynamic": false, "actual-interface": in, "vrf": "main", "present": false}
	if !r.Enabled() {
		out["missing-reason"] = "disabled"
		return out, nil
	}
	addrs, err := l.getAddrs(links)
	if err != nil {
		return nil, err
	}
	got, there := addrs[addrKey(addr, in)]
	if there {
		out["present"] = true
		addressFlags(out, got)
		return out, nil
	}
	st := ifaceStates(links)
	var owned map[string]OwnedAddr
	k.read(func(s *record) {
		owned = map[string]OwnedAddr{}
		for key, v := range s.Addrs {
			owned[key] = v
		}
	})
	spec.Addr = addr
	a := &AddrsActual{Ifaces: st, Owned: owned, Now: k.now(), Boot: bootID()}
	if why := heldReason(&spec, a); why != "" {
		out["missing-reason"] = why
	} else if expired(&spec, a) {
		out["missing-reason"] = "expired"
	} else {
		out["missing-reason"] = "removed-externally"
	}
	return out, nil
}

func addressFlags(out map[string]any, a AddrInfo) {
	p, _ := netip.ParsePrefix(a.Addr)
	v6 := p.Addr().Is6()
	out["secondary"] = !v6 && a.Flags&ifaSecondary != 0
	out["temporary"] = v6 && a.Flags&ifaSecondary != 0
	out["tentative"] = a.Flags&ifaTentative != 0
	out["dad-failed"] = a.Flags&ifaDadFailed != 0
	out["deprecated"] = a.Flags&ifaDeprecated != 0
	out["permanent"] = a.Flags&ifaPermanent != 0
	out["global"] = v6 && a.Scope == scopeGlobal
	out["link-local"] = p.Addr().IsLinkLocalUnicast()
	out["effective-network"] = p.Masked().String()
	if a.Peer != "" {
		out["effective-network"] = a.Peer
	}
	life := func(v int64) any {
		if v < 0 {
			return "forever"
		}
		return strconv.FormatInt(v, 10)
	}
	out["valid-remaining"], out["preferred-remaining"] = life(a.Valid), life(a.Preferred)
	if a.Flags&ifaDadFailed != 0 {
		out["missing-reason"] = "dad-failed"
	}
}

func (k *Kernel) neighStatus(r schema.EffRow, links map[string]LinkInfo, l *linkListing) (map[string]any, error) {
	entries, err := l.getNeighs(links)
	if err != nil {
		return nil, err
	}
	addr := r.Get("address").Str()
	out := map[string]any{"owner": "static", "dynamic": false, "vrf": "main", "family": "ipv4"}
	if strings.Contains(addr, ":") {
		out["family"] = "ipv6"
	}
	e, ok := entries[addrKey(addr, r.Get("interface").Str())]
	if !ok {
		out["state"] = "none"
		return out, nil
	}
	neighFields(out, e)
	return out, nil
}

func neighFields(out map[string]any, e NeighInfo) {
	out["state"] = nudWord(e.State)
	out["is-router"] = e.Router
	out["used-seconds"], out["confirmed-seconds"], out["updated-seconds"] = e.Used, e.Confirmed, e.Updated
}

func (k *Kernel) settingsStatus(r schema.EffRow, links map[string]LinkInfo, fam int) (map[string]any, error) {
	in := r.Get("interface").Str()
	out := map[string]any{}
	prefix := "ipv" + strconv.Itoa(fam) + "/"
	k.returnStatus(out, r.Get("interface").Str(), fam)
	out["ra-default-router"] = k.raStatus(r, k.now())
	maxOf := func(rel string) string {
		a, _ := readSysctl("ipv4/conf/all/" + rel)
		b, _ := readSysctl("ipv4/conf/" + in + "/" + rel)
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return strconv.Itoa(max(x, y))
	}
	out["effective-rp-filter"] = maxOf("rp_filter")
	out["effective-arp-ignore"] = maxOf("arp_ignore")
	out["effective-arp-announce"] = maxOf("arp_announce")
	if v, ok := readSysctl(prefix + "conf/" + in + "/forwarding"); ok {
		out["effective-forwarding"] = v
	}
	drift := []string{}
	if d := k.lastSysctl.Load(); d != nil {
		if _, there := links[in]; there {
			got := IfaceValues{Values: Values{}}
			for key := range allIfKeys {
				if v, ok := readSysctl(strings.Replace(key, "%s", in, 1)); ok {
					got.Values[key] = v
				}
			}
			for key, want := range diffValues(d.wantOn(in, IfaceValues{HasV4: d.HasV4[in], MTU: links[in].MTU}), got.Values) {
				if !strings.HasPrefix(key, prefix) {
					continue // the other family's row says it
				}
				drift = append(drift, strings.Replace(key, "%s", in, 1)+": want "+want+", got "+got.Values[key])
			}
		}
	}
	sort.Strings(drift)
	out["drift"] = drift
	if _, there := links[in]; there {
		st := IfaceValues{SecretHash: k.stableSecretHash(in)}
		k.read(func(rec *record) { st.Secret = rec.StableSecrets[in] })
		out["stable-secret-state"] = secretState(r.Get("stable-secret").Str(), st)
	} else {
		out["stable-secret-state"] = "missing"
	}
	return out, nil
}

// ViewPaths implements recon.ViewSource.
func (s *Links) ViewPaths() []string {
	return []string{iface.Interface.Path, ipcfg.Address.Path, ipcfg.Address6.Path, ipcfg.Neighbor.Path, ipcfg.Neighbor6.Path}
}

// View implements recon.ViewSource. /interface is every interface. An address or neighbour
// view is the kernel's whole table, including what no row asked for.
func (s *Links) View(ctx context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	switch path {
	case iface.Interface.Path:
		return s.k.interfaceView(links), nil
	case ipcfg.Address.Path, ipcfg.Address6.Path:
		addrs, err := readAddrs(links)
		if err != nil {
			return nil, err
		}
		var owned map[string]OwnedAddr
		s.k.read(func(st *record) {
			owned = map[string]OwnedAddr{}
			for k, v := range st.Addrs {
				owned[k] = v
			}
		})
		keys := sortedKeys(addrs)
		out := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			a := addrs[k]
			row := map[string]any{"address": a.Addr, "interface": a.Iface, "owner": addrOwner(k, a, owned), "present": true, "actual-interface": a.Iface, "vrf": "main"}
			row["dynamic"] = row["owner"] != "static"
			row["family"] = "ipv4"
			if strings.Contains(a.Addr, ":") {
				row["family"] = "ipv6"
			}
			if (row["family"] == "ipv6") != (path == ipcfg.Address6.Path) {
				continue // the other family's view has it (A-5212)
			}
			addressFlags(row, a)
			out = append(out, row)
		}
		return out, nil
	case ipcfg.Neighbor.Path, ipcfg.Neighbor6.Path:
		entries, err := readNeighs(links)
		if err != nil {
			return nil, err
		}
		var owned map[string]bool
		s.k.read(func(st *record) {
			owned = map[string]bool{}
			for k := range st.Neigh {
				owned[k] = true
			}
		})
		keys := sortedKeys(entries)
		out := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			e := entries[k]
			row := map[string]any{"address": e.Addr, "interface": e.Iface, "mac-address": e.MAC, "owner": "kernel", "dynamic": !owned[k], "vrf": "main", "family": "ipv4"}
			if owned[k] {
				row["owner"] = "static"
			}
			if strings.Contains(e.Addr, ":") {
				row["family"] = "ipv6"
			}
			if (row["family"] == "ipv6") != (path == ipcfg.Neighbor6.Path) {
				continue
			}
			neighFields(row, e)
			out = append(out, row)
		}
		return out, nil
	}
	return nil, errors.New("no such view")
}

func addrOwner(key string, a AddrInfo, owned map[string]OwnedAddr) string {
	if _, ok := owned[key]; ok {
		return "static"
	}
	p, _ := netip.ParsePrefix(a.Addr)
	switch {
	case a.Iface == "lo":
		return "kernel"
	case p.Addr().IsLinkLocalUnicast():
		return "kernel"
	case a.Flags&ifaPermanent == 0 && p.Addr().Is6():
		return "slaac"
	}
	return "external"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (k *Kernel) interfaceView(links map[string]LinkInfo) []map[string]any {
	owned := map[string]bool{}
	ports := map[string]string{}
	k.read(func(st *record) {
		for _, o := range st.Links {
			owned[o.Name] = true
		}
		for _, w := range st.WG {
			owned[w.Name] = true
		}
		for m, n := range st.Ports {
			ports[m] = n
		}
	})
	var others map[string]string
	if k.owners != nil {
		others = k.owners()
	}
	names := sortedKeys(links)
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		l := links[n]
		row := k.linkStatus(l)
		kind := l.Kind
		if kind == "dummy" {
			kind = "loopback"
		}
		tether := kind == "ethernet" && readUSB(n) != nil
		if tether {
			kind = "usb-tether" // a phone, configured or not (A-3079)
		}
		row["name"], row["type"], row["mtu"], row["l2mtu"], row["max-l2mtu"], row["mac-address"] = n, kind, l.MTU, l.MTU, l.MaxMTU, l.MAC
		if _, err := schema.MAC.Normalize(l.MAC); err != nil {
			delete(row, "mac-address") // a loopback or a tunnel has none: the all-zero address is not one
		}
		row["slave"] = l.Master != ""
		row["disabled"] = !l.Up
		row["dynamic"] = !owned[n] && (tether || l.Kind != "ethernet" && l.Kind != "loopback")
		// A port the running config has a row for is the config's, put on record or not (A-5482).
		row["owner"] = linkOwner(n, kind, owned[n] || l.Kind == "ethernet" && k.hasPortRow(n), others)
		if dn, ok := ports[l.PermMAC]; ok {
			row["default-name"] = dn
		}
		flags := ""
		if !l.Up {
			flags += "X"
		}
		if l.Running {
			flags += "R"
		}
		if l.Master != "" {
			flags += "S"
		}
		if row["dynamic"] == true {
			flags += "D"
		}
		row["flags"] = flags
		if l.Kind == "ethernet" {
			// The speed alone, not every driver setting (A-4640): it is all the view uses.
			k.utilisation(row, l, linkSpeed(n))
		}
		out = append(out, row)
	}
	return out
}

// ActionPaths implements recon.ActionSource.
func (s *Links) ActionPaths() []string {
	out := []string{ipcfg.Address.Path, ipcfg.Address6.Path, ipcfg.Neighbor.Path, ipcfg.Neighbor6.Path, ipcfg.SettingsInterface.Path, ipcfg.SettingsInterface6.Path}
	for _, o := range iface.Objects() {
		out = append(out, o.Path)
	}
	return out
}

// Action implements recon.ActionSource.
func (s *Links) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	k := s.k
	ifaceName := selector
	if row != nil {
		if n := row.Get("name").Str(); n != "" {
			ifaceName = n
		} else if n := row.Get("default-name").Str(); n != "" {
			ifaceName = n
		}
	}
	switch name {
	case "monitor", "monitor-slaves":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this action needs a row")
		}
		return s.Status(ctx, *row)
	case "pair":
		if row == nil || row.Path() != iface.USBTether.Path {
			return nil, recon.Refused("E-NET-3", "pairing is for a USB tether row")
		}
		return s.pairIPhone(ctx, *row)
	case "monitor-traffic":
		l, ok := links[selector]
		if !ok {
			return nil, recon.BadArg("selector", "E-NET-2", "no such interface")
		}
		return k.linkStatus(l), nil
	case "reset-counters":
		l, ok := links[ifaceName]
		if !ok {
			return nil, recon.BadArg("selector", "E-NET-2", "no such interface")
		}
		return map[string]any{"reset": ifaceName}, k.update(func(st *record) { st.Baselines[ifaceName] = l.Stats })
	case "reset-mac-address":
		l, ok := links[ifaceName]
		if !ok || l.PermMAC == "" {
			return nil, recon.Refused("E-NET-5", "this port has no permanent address to go back to")
		}
		if err := netlink.LinkSetHardwareAddr(linkOf(l), mustMAC(l.PermMAC)); err != nil {
			return nil, err
		}
		return map[string]any{"mac-address": l.PermMAC}, nil
	case "blink":
		// The call blocks for as long as it runs, so a driver that can't do it says so at once,
		// and one that can is left to it.
		done := make(chan error, 1)
		go func() { done <- blink(ifaceName, 5) }()
		select {
		case err := <-done:
			if err != nil {
				return nil, recon.Refused("E-NET-5", "this driver can't blink a port: %v", err)
			}
		case <-time.After(300 * time.Millisecond):
		}
		return map[string]any{"blinking-seconds": 5}, nil
	case "set-active-slave":
		member, _ := args["member"].(string)
		bond, ok := links[ifaceName]
		m, ok2 := links[member]
		if !ok || !ok2 || m.Master != bond.Name {
			return nil, recon.BadArg("member", "E-NET-8", "that isn't a member of this bond")
		}
		info := []Attr{{Field: "active-slave", ID: iflaBondActiveSlave, Ref: member}}
		if err := sendLink(bond.Index, 0, linkInfoAttr("bond", info, links)); err != nil {
			return nil, err
		}
		return map[string]any{"active-slave": member}, nil
	case "flush-fdb":
		l, ok := links[ifaceName]
		if !ok {
			return nil, recon.BadArg("selector", "E-NET-2", "no such interface")
		}
		return flushFDB(l)
	case "resolve-endpoint":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this action needs a row")
		}
		var tunnel string
		id := row.Get("interface").Str()
		k.read(func(st *record) { tunnel = st.WG[id].Name })
		return k.wg.resolveEndpointNow(ctx, tunnel, row.Get("public-key").Str())
	case "show-client-config":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this action needs a row")
		}
		var pub string
		id := row.Get("interface").Str()
		k.read(func(st *record) { pub = st.WG[id].PublicKey })
		if pub == "" {
			return nil, recon.Refused("E-NET-4", "this peer's tunnel has no key yet")
		}
		return map[string]any{"config": clientConfig(*row, pub)}, nil
	case "flush":
		// Each family's table flushes its own family's entries (A-5213).
		fam := map[bool]string{false: "ipv4", true: "ipv6"}[path == ipcfg.Neighbor6.Path]
		return flushNeighbours(links, args, fam)
	case "remove-dynamic":
		return removeDynamic(links, args)
	case "reapply":
		if (path == ipcfg.Address.Path || path == ipcfg.Address6.Path) && row != nil {
			return s.k.reapplyAddress(*row, links)
		}
		if path == ipcfg.SettingsInterface.Path || path == ipcfg.SettingsInterface6.Path {
			return k.reapplySettings(ctx)
		}
	case "show-effective":
		if row == nil {
			return nil, recon.BadArg("selector", "E-NET-1", "this action needs a row")
		}
		return k.showEffective(row.Get("interface").Str(), map[bool]string{false: "ipv4/", true: "ipv6/"}[path == ipcfg.SettingsInterface6.Path]), nil
	}
	return nil, fmt.Errorf("%s isn't carried out here", name)
}

func mustMAC(s string) net.HardwareAddr {
	m, _ := net.ParseMAC(s)
	return m
}

func flushFDB(l LinkInfo) (map[string]any, error) {
	list, err := netlink.NeighList(l.Index, unix.AF_BRIDGE)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, e := range list {
		if e.State&(netlink.NUD_PERMANENT|netlink.NUD_NOARP) != 0 {
			continue // a static entry is config, not something learned
		}
		e := e
		if err := netlink.NeighDel(&e); err == nil {
			n++
		}
	}
	return map[string]any{"removed": n}, nil
}

func flushNeighbours(links map[string]LinkInfo, args map[string]any, fam string) (map[string]any, error) {
	entries, err := readNeighs(links)
	if err != nil {
		return nil, err
	}
	only, _ := args["interface"].(string)
	n := 0
	for _, e := range entries {
		if e.State&(nudPermanent|nudNoARP) != 0 || e.Proxy || (only != "" && e.Iface != only) {
			continue
		}
		if (fam == "ipv4" && strings.Contains(e.Addr, ":")) || (fam == "ipv6" && !strings.Contains(e.Addr, ":")) {
			continue
		}
		del := &netlink.Neigh{LinkIndex: links[e.Iface].Index, IP: net.ParseIP(e.Addr), Family: familyOf(e.Addr)}
		if err := netlink.NeighDel(del); err == nil {
			n++
		}
	}
	return map[string]any{"removed": n}, nil
}

func removeDynamic(links map[string]LinkInfo, args map[string]any) (map[string]any, error) {
	addr, _ := args["address"].(string)
	in, _ := args["interface"].(string)
	l, ok := links[in]
	if !ok {
		return nil, recon.BadArg("interface", "E-NET-2", "no such interface")
	}
	entries, err := readNeighs(links)
	if err != nil {
		return nil, err
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, recon.BadArg("address", "E-NET-7", "not an address")
	}
	e, ok := entries[addrKey(a.String(), in)]
	if !ok {
		return nil, recon.BadArg("address", "E-NET-2", "no such entry")
	}
	if e.State&nudPermanent != 0 {
		return nil, recon.Refused("E-NET-6", "this is a static entry, which belongs to the config")
	}
	if err := netlink.NeighDel(&netlink.Neigh{LinkIndex: l.Index, IP: net.ParseIP(addr), Family: familyOf(addr)}); err != nil {
		return nil, err
	}
	return map[string]any{"removed": 1}, nil
}

// reapplyAddress reinstalls one row, and reports the kernel's answer.
func (k *Kernel) reapplyAddress(r schema.EffRow, links map[string]LinkInfo) (map[string]any, error) {
	in := r.Get("interface").Str()
	l, ok := links[in]
	if !ok {
		return map[string]any{"result": "interface-missing"}, nil
	}
	d, err := addrSpecOf(r)
	if err != nil {
		return nil, err
	}
	if d.EUI64 {
		if a, ok := eui64(d.Addr, l.MAC); ok {
			d.Addr = a
		}
	}
	if err := sendAddr(unix.NLM_F_REPLACE, &d, l.Index); err != nil {
		var en syscall.Errno
		if errors.As(err, &en) {
			return map[string]any{"result": "apply-error: " + en.Error()}, nil
		}
		return nil, err
	}
	return map[string]any{"result": "ok"}, nil
}

func (k *Kernel) reapplySettings(ctx context.Context) (map[string]any, error) {
	d := k.lastSysctl.Load()
	if d == nil {
		return nil, recon.Refused("E-NET-4", "not applied yet")
	}
	if err := writeAll(d.Global); err != nil {
		return nil, err
	}
	si := &SysctlIf{k: k}
	got, err := si.Actual(ctx)
	if err != nil {
		return nil, err
	}
	a := got.(*SysctlActual)
	n := 0
	for name, st := range a.Ifaces {
		w := d.wantOn(name, st)
		for key, v := range w {
			if err := writeSysctl(strings.Replace(key, "%s", name, 1), v); err != nil {
				return nil, err
			}
			n++
		}
	}
	return map[string]any{"written": n, "drift": si.Verify(ctx, d)}, nil
}

// showEffective prints what the kernel uses on one interface, and where it comes from.
func (k *Kernel) showEffective(name, prefix string) map[string]any {
	out := map[string]any{}
	for key := range allIfKeys {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rel := strings.Replace(key, "%s", name, 1)
		v, ok := readSysctl(rel)
		if !ok {
			continue
		}
		item := map[string]any{"value": v}
		if allv, ok := readSysctl(strings.Replace(key, "%s", "all", 1)); ok {
			item["all"] = allv
		}
		out[rel] = item
	}
	return out
}

// Subscribe implements state.Source.
func (k *Kernel) Subscribe(ctx context.Context, ch chan<- state.Change) error {
	links, addrs, stop, err := k.subscribeOnce(ch)
	if err != nil {
		return err
	}
	send := func(c state.Change) {
		select {
		case ch <- c:
		default: // the channel only has to say something changed, and it's full of that
		}
	}
	if err := k.watchRoutes(ctx, send); err != nil {
		return err
	}
	// A flush after a withdrawal ends after the commit that asked for it: a pass then raises or clears
	// its alarm (A-1215).
	k.flushQ.onDone(func(key string) {
		send(state.Change{What: "flush-on-withdraw of " + key + " finished"})
	})
	k.checks.start(ctx, func(what, event, detail string) {
		send(state.Change{What: what, Note: what, Event: event, Detail: detail})
	})
	// Router advertisements, for a checked copy of the default they give (A-1750).
	go k.listenRA(ctx, send)
	carrier := map[string]bool{}
	// Names on record for interfaces that are gone: they went while nothing was watching.
	sweep := func() {
		if ls, err := readLinks(); err == nil {
			k.forgetLinks(func(n string) bool { _, there := ls[n]; return !there })
		}
	}
	sweep()
	go func() {
		defer func() { close(stop); _ = k.flush() }()
		for {
			var closed bool
			select {
			case <-ctx.Done():
				return
			case u, ok := <-links:
				if !ok {
					closed = true
					break
				}
				k.routeEv.seq.Add(1)
				name := u.Attrs().Name
				c := state.Change{What: "link " + name}
				on := u.Flags&unix.IFF_RUNNING != 0
				flipped := false
				if was, seen := carrier[name]; seen && was != on {
					c.Carrier = name + " carrier " + onOff(on)
					flipped = true
				}
				if u.Header.Type == unix.RTM_DELLINK {
					// Gone, and so is what is kept under its name.
					delete(carrier, name)
					k.forgetLinks(func(n string) bool { return n == name })
				} else {
					if flipped {
						k.carrierSeen(name, on, k.now().UTC())
					}
					carrier[name] = on
				}
				send(c)
			case u, ok := <-addrs:
				if !ok {
					closed = true
					break
				}
				k.routeEv.seq.Add(1)
				send(state.Change{What: "address " + u.LinkAddress.String()})
			}
			if !closed {
				continue
			}
			// The kernel ended the subscription, as it does when events overflow the socket.
			// Events missed in the gap are covered by a pass as soon as it's back.
			close(stop)
			for {
				l2, a2, s2, err := k.subscribeOnce(ch)
				if err == nil {
					links, addrs, stop = l2, a2, s2
					break
				}
				send(state.Change{What: "the event subscription couldn't restart: " + err.Error(), Carrier: "events lost, retrying"})
				select {
				case <-ctx.Done():
					stop = make(chan struct{})
					return
				case <-time.After(time.Second):
				}
			}
			sweep()
			send(state.Change{What: "the event subscription restarted", Carrier: "events may have been lost, so a full pass follows"})
		}
	}()
	return nil
}

// subscribeOnce starts one pair of subscriptions, with a channel that ends them.
func (k *Kernel) subscribeOnce(ch chan<- state.Change) (chan netlink.LinkUpdate, chan netlink.AddrUpdate, chan struct{}, error) {
	links := make(chan netlink.LinkUpdate, 256)
	addrs := make(chan netlink.AddrUpdate, 256)
	done := make(chan struct{})
	report := func(error) {
		select {
		case ch <- state.Change{What: "event subscription error"}:
		default:
		}
	}
	if err := netlink.LinkSubscribeWithOptions(links, done, netlink.LinkSubscribeOptions{ErrorCallback: report}); err != nil {
		return nil, nil, nil, err
	}
	if err := netlink.AddrSubscribeWithOptions(addrs, done, netlink.AddrSubscribeOptions{ErrorCallback: report}); err != nil {
		close(done)
		return nil, nil, nil, err
	}
	return links, addrs, done, nil
}

// Tick implements state.Source: one rate sample, and any endpoint refresh that's due.
func (k *Kernel) Tick(ctx context.Context) ([]string, bool) {
	links, err := readLinks()
	linksAt := k.now() // stamped when read, not after the slower reads that follow
	if err != nil {
		return nil, false
	}
	devs, _ := k.readWG(links)
	peersAt := k.now()
	peers := map[string]Counters{}
	for n, d := range devs {
		for pub, p := range d.Peers {
			peers[n+"/"+pub] = Counters{RxBytes: uint64(p.Rx), TxBytes: uint64(p.Tx)}
		}
	}
	k.rates.observeAt(linksAt, links, peersAt, peers)
	var refresh func(context.Context) []string
	if k.wg != nil {
		refresh = k.wg.RefreshEndpoints
	}
	k.startRefresh(ctx, refresh)
	notes, moved := k.takeRefresh()
	return notes, len(notes) > 0 || moved
}

// vlanHeldDown says why an enabled VLAN is left down, or "": the row it is stacked on is disabled and
// the VLAN does not have loose-binding.
func vlanHeldDown(r schema.EffRow) string {
	e := r.Effective()
	if e == nil || !r.Enabled() || r.Get("loose-binding").Bool() {
		return ""
	}
	byName := func(name string) (schema.EffRow, bool) {
		for _, p := range []string{iface.Ethernet.Path, iface.Bond.Path, iface.Bridge.Path, iface.VLAN.Path} {
			for _, x := range e.Rows(p) {
				if n := x.Get("name").Str(); n == name || (p == iface.Ethernet.Path && n == "" && x.Get("default-name").Str() == name) {
					return x, true
				}
			}
		}
		return schema.EffRow{}, false
	}
	name := r.Get("parent").Str()
	for depth := 0; depth < 16; depth++ {
		p, ok := byName(name)
		if !ok {
			return ""
		}
		if !p.Enabled() {
			return "its parent " + name + " is disabled"
		}
		if p.Path() != iface.VLAN.Path || p.Get("loose-binding").Bool() {
			return ""
		}
		name = p.Get("parent").Str()
	}
	return ""
}
