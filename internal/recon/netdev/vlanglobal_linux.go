//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A VLAN's own options on a bridge go through RTM_NEWVLAN, with the bridge VLAN database's
// global options, from if_bridge.h on linux-lts 6.18. Neither library here has them.
const (
	bridgeVlandbDumpFlags     = 1
	bridgeVlandbGlobalOptions = 2
	bridgeVlandbDumpfGlobal   = 1 << 1
	goptsID                   = 1
	goptsRange                = 2
	goptsMcastSnooping        = 3
	goptsMcastIgmpVersion     = 4
	goptsMcastMldVersion      = 5
	goptsMcastQuerier         = 15
)

// brVlanMsg is struct br_vlan_msg: a family and an interface.
type brVlanMsg struct{ ifindex uint32 }

func (m brVlanMsg) Len() int { return 8 }
func (m brVlanMsg) Serialize() []byte {
	b := make([]byte, 8)
	b[0] = unix.AF_BRIDGE
	binary.NativeEndian.PutUint32(b[4:], m.ifindex)
	return b
}

// readVLANGlobals reads each bridge's per-VLAN options, by bridge name and VLAN.
func readVLANGlobals(links map[string]LinkInfo) (map[string]map[int]VLANGlobal, error) {
	out := map[string]map[int]VLANGlobal{}
	byIndex := map[uint32]string{}
	for n, l := range links {
		byIndex[uint32(l.Index)] = n
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETVLAN, unix.NLM_F_DUMP)
	req.AddData(brVlanMsg{})
	req.AddData(nl.NewRtAttr(bridgeVlandbDumpFlags, u32(bridgeVlandbDumpfGlobal)))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWVLAN)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT) {
		// The bridge module isn't loaded, so nothing has registered the dump: there's no bridge,
		// and so no VLAN options. The image loads it only once a bridge is made (A-468).
		for _, l := range links {
			if l.Kind == "bridge" {
				return nil, fmt.Errorf("a bridge, %s, is there and the kernel won't list its VLAN options: %w", l.Name, err)
			}
		}
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if len(m) < 8 {
			continue
		}
		bridge := byIndex[binary.NativeEndian.Uint32(m[4:8])]
		attrs, err := nl.ParseRouteAttr(m[8:])
		if err != nil {
			return nil, err
		}
		for _, a := range attrs {
			if a.Attr.Type&0x3fff != bridgeVlandbGlobalOptions {
				continue
			}
			o := attrMap(a.Value)
			lo := int(nativeU16(o[goptsID]))
			hi := lo
			if r, ok := o[goptsRange]; ok {
				hi = int(nativeU16(r))
			}
			g := VLANGlobal{Snooping: byteOf(o[goptsMcastSnooping]) != 0, Querier: byteOf(o[goptsMcastQuerier]) != 0,
				IGMPVersion: int(byteOf(o[goptsMcastIgmpVersion])), MLDVer: int(byteOf(o[goptsMcastMldVersion]))}
			if out[bridge] == nil {
				out[bridge] = map[int]VLANGlobal{}
			}
			for vid := lo; vid <= hi; vid++ {
				g.VID = vid
				out[bridge][vid] = g
			}
		}
	}
	return out, nil
}

func byteOf(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}

// applyVLANGlobals writes each VLAN's options, one message for each VLAN.
func applyVLANGlobals(bridge string, list []VLANGlobal) error {
	links, err := readLinks()
	if err != nil {
		return err
	}
	l, ok := links[bridge]
	if !ok {
		return errWaiting
	}
	for _, g := range list {
		req := nl.NewNetlinkRequest(unix.RTM_NEWVLAN, unix.NLM_F_ACK)
		req.AddData(brVlanMsg{ifindex: uint32(l.Index)})
		o := nl.NewRtAttr(bridgeVlandbGlobalOptions|unix.NLA_F_NESTED, nil)
		o.AddRtAttr(goptsID, u16(int64(g.VID)))
		o.AddRtAttr(goptsMcastSnooping, boolByte(g.Snooping))
		o.AddRtAttr(goptsMcastQuerier, boolByte(g.Querier))
		o.AddRtAttr(goptsMcastIgmpVersion, u8(int64(g.IGMPVersion)))
		o.AddRtAttr(goptsMcastMldVersion, u8(int64(g.MLDVer)))
		req.AddData(o)
		if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
			return fmt.Errorf("setting the multicast options of VLAN %d on %s: %w", g.VID, bridge, err)
		}
	}
	return nil
}
