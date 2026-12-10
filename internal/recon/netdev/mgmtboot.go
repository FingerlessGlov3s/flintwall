package netdev

import (
	"bufio"
	"net/netip"
	"os"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

// protoBootMgmt is the management port's default routes as the boot writes them from the installer's
// record (net-apply, A-5133), so the core can tell them from anyone's own `proto boot` route.
const protoBootMgmt = 243

// kindBoot is a RouteSpec's Kind for the boot's management defaults.
const kindBoot = "boot"

// Metrics net-apply's defaults have: ip's own, 0 on IPv4 and 1024 on IPv6, as none is given.
const (
	bootMetric4 = 0
	bootMetric6 = 1024
)

// BootRecord is what the boot set on the management port from the installer's record: the port's kernel
// name, its static addresses and its gateways. DHCP, SLAAC and none set nothing here (A-5135).
type BootRecord struct {
	Port     string
	Addrs    []netip.Prefix
	Gateways []netip.Addr
}

// ParseBootRecord reads net.conf's text (MGMT_IPV4, MGMT_GATEWAY4, MGMT_IPV6, MGMT_GATEWAY6) for the port
// the boot found. A value that isn't a static address or an address is left out, as net-apply leaves it.
func ParseBootRecord(conf, port string) BootRecord {
	out := BootRecord{Port: strings.TrimSpace(port)}
	if out.Port == "" {
		return BootRecord{}
	}
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "MGMT_IPV4", "MGMT_IPV6":
			if p, err := netip.ParsePrefix(v); err == nil && (p.Addr().Is4() == (k == "MGMT_IPV4")) {
				out.Addrs = append(out.Addrs, p)
			}
		case "MGMT_GATEWAY4", "MGMT_GATEWAY6":
			if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" && (a.Is4() == (k == "MGMT_GATEWAY4")) {
				out.Gateways = append(out.Gateways, a)
			}
		}
	}
	// A gateway counts only with a static address of its family, as net-apply sets it only then.
	gws := out.Gateways[:0]
	for _, g := range out.Gateways {
		for _, p := range out.Addrs {
			if p.Addr().Is4() == g.Is4() {
				gws = append(gws, g)
				break
			}
		}
	}
	out.Gateways = gws
	return out
}

// ReadBootRecord is a BootRecord reader for the daemon: the record file and the file the boot wrote the
// port's kernel name to. Either missing is no record, as on a box that wasn't installed by the image.
func ReadBootRecord(confPath, portPath string) func() (BootRecord, bool) {
	return func() (BootRecord, bool) {
		conf, err := os.ReadFile(confPath)
		if err != nil {
			return BootRecord{}, false
		}
		port, err := os.ReadFile(portPath)
		if err != nil {
			return BootRecord{}, false
		}
		r := ParseBootRecord(string(conf), string(port))
		return r, r.Port != ""
	}
}

// bootRecord is the record and whether the config keeps the management port itself (A-121).
func (k *Kernel) bootRecord(e *schema.Effective) (rec BootRecord, have, config bool) {
	config = ipcfg.MgmtFromIsConfig(e.Config)
	if k == nil || k.BootRecord == nil {
		return BootRecord{}, false, config
	}
	rec, have = k.BootRecord()
	return rec, have, config
}

// bootAddrSpecs is the record's addresses as the boot set them: IPv4 with broadcast +, IPv6 with nodad.
func bootAddrSpecs(rec BootRecord) []AddrSpec {
	var out []AddrSpec
	for _, p := range rec.Addrs {
		s := AddrSpec{ID: "boot", Addr: p.String(), Iface: rec.Port, Preferred: -1, Valid: -1, Scope: scopeGlobal, Boot: true}
		if p.Addr().Is4() {
			s.Broadcast = "auto"
		} else {
			s.NoDAD = true
		}
		out = append(out, s)
	}
	return out
}

// bootRouteSpecs is the record's defaults as the boot wrote them.
func bootRouteSpecs(rec BootRecord) []RouteSpec {
	var out []RouteSpec
	for _, g := range rec.Gateways {
		dst, metric := netip.MustParsePrefix("0.0.0.0/0"), uint32(bootMetric4)
		if g.Is6() {
			dst, metric = netip.MustParsePrefix("::/0"), bootMetric6
		}
		out = append(out, RouteSpec{Key: routeKey(tableMain, dst, metric), Table: tableMain, TableName: "main", Dst: dst, Metric: metric, Type: "unicast",
			Hops: []HopSpec{{Addr: g, Dev: rec.Port, Weight: 1}}, Scope: 30, TargetScope: 10, Proto: protoBootMgmt, Kind: kindBoot, Dynamic: true,
			Because: "the boot's management default, from the installer's record (management-from=boot)"})
	}
	return out
}
