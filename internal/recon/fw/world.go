package fw

import (
	"slices"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/qos"
)

// IfAddr is one address on an interface, as the kernel has it (A-3733).
type IfAddr = liveaddr.KernelAddr

// World is what compile needs to know about the box's interfaces. Prepare reads it, and compile
// only reads what Prepare left, so compile stays pure.
type World struct {
	MTU    map[string]int
	Parent map[string]string
	Kind   map[string]string
	Addrs  map[string][]IfAddr
	// VMACParent is each virtual-MAC macvlan's parent interface, from the config: the macvlan is in no
	// zone row, and stands for its parent's (A-3173). Set by the reader of a view, not read from the kernel.
	VMACParent map[string]string
}

// addrRanges is an interface's own addresses of one family, for dst-interface.
func (w World) addrRanges(name string, fam int) []nft.Range {
	var out []nft.Range
	for _, a := range w.Addrs[name] {
		if (fam == 4) == a.Addr.Is4() {
			out = append(out, nft.Range{First: a.Addr, Last: a.Addr})
		}
	}
	return nft.Canonical(out)
}

// offloadDevices is what goes in the flowtable: auto is the real devices beneath zoned interfaces,
// that exist now. A VLAN's packets arrive on its parent, so that's the device.
//
// A virtual MAC's macvlan stands for its parent (A-3176): the hosts' packets arrive on it, so each
// macvlan that exists goes in with its parent. vmacs is schemaha.VMACs.
func offloadDevices(c *schema.Config, w World, vmacs map[string][]string) []string {
	settings := fwschema.Singleton(c, fwschema.SetPath)
	if fwschema.Get(&fwschema.Settings, settings, "flow-offload").Str() == "no" {
		return nil
	}
	used := false
	for _, r := range c.Rows(fwschema.PolicyPath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if !r.Get("disabled").Bool() && fwschema.Get(&fwschema.Policy, r, "offload").Bool() {
			used = true
		}
	}
	if !used {
		return nil
	}
	var names []string
	devs := fwschema.Get(&fwschema.Settings, settings, "flow-offload-devices")
	if devs.IsWord("auto") || devs.IsZero() {
		skip := map[string]bool{}
		for _, low := range qos.ShapedUppers(c) {
			for _, l := range low {
				skip[l] = true
			}
		}
		for _, z := range c.Rows(fwschema.ZonePath) {
			// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
			if z.Get("disabled").Bool() {
				continue
			}
			for _, it := range z.Get("interfaces").Items() {
				n := it.Str()
				if _, here := w.MTU[n]; !here {
					continue
				}
				for _, m := range vmacs[n] {
					if _, here := w.MTU[m]; here {
						names = append(names, m)
					}
				}
				for w.Parent[n] != "" && w.Kind[n] == "vlan" {
					n = w.Parent[n]
				}
				if !skip[n] {
					names = append(names, n)
				}
			}
		}
	} else {
		for _, it := range devs.Items() {
			if _, here := w.MTU[it.Str()]; here {
				names = append(names, it.Str())
			}
			for _, m := range vmacs[it.Str()] {
				if _, here := w.MTU[m]; here {
					names = append(names, m)
				}
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
