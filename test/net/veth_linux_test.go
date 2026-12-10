//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// ethFeature reads one ethtool -k line, with any [fixed] dropped.
func ethFeature(line string) reader {
	return func(b *Box, name string) string {
		v, err := ethLine(b, name, []string{"-k"}, "", line)
		if err != nil {
			b.t.Fatal(err)
		}
		return strings.Fields(v + " x")[0]
	}
}

// ethChannels reads the channels in use, which ethtool -l lists after the maximums.
func ethChannels(key string) reader {
	return func(b *Box, name string) string {
		v, err := ethLine(b, name, []string{"-l"}, "Current hardware settings", key)
		if err != nil {
			b.t.Fatal(err)
		}
		return v
	}
}

// vethCases are each veth setting, read on the end the row names and on its peer, as both have it.
func vethCases() []sbCase {
	var out []sbCase
	for _, end := range []string{"", "svq"} {
		out = append(out,
			sbCase{field: "mtu", value: 1400, read: link("mtu"), want: "1400", back: 1500, wantBack: "1500", on: end},
			sbCase{field: "gro", value: "yes", read: ethFeature("generic-receive-offload"), want: "on", back: "no", wantBack: "off", on: end},
			sbCase{field: "gro-list", value: "yes", read: ethFeature("rx-gro-list"), want: "on", back: "no", wantBack: "off", on: end},
			sbCase{field: "udp-gro-forwarding", value: "yes", read: ethFeature("rx-udp-gro-forwarding"), want: "on", back: "no", wantBack: "off", on: end},
			sbCase{field: "gso", value: "no", read: ethFeature("generic-segmentation-offload"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "tso", value: "no", read: ethFeature("tcp-segmentation-offload"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "sg", value: "no", read: ethFeature("scatter-gather"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "rx-checksum", value: "no", read: ethFeature("rx-checksumming"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "tx-checksum", value: "no", read: ethFeature("tx-checksumming"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "rx-vlan", value: "no", read: ethFeature("rx-vlan-offload"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "tx-vlan", value: "no", read: ethFeature("tx-vlan-offload"), want: "off", back: "yes", wantBack: "on", on: end},
			sbCase{field: "rx-channels", value: 2, read: ethChannels("RX"), want: "2", back: 1, wantBack: "1", on: end},
			sbCase{field: "tx-channels", value: 2, read: ethChannels("TX"), want: "2", back: 1, wantBack: "1", on: end},
			sbCase{field: "tx-queue-len", value: 500, read: link("txqlen"), want: "500", back: 1000, wantBack: "1000", on: end},
			sbCase{field: "gso-max-size", value: 32768, read: link("gso_max_size"), want: "32768", back: 65536, wantBack: "65536", on: end},
			sbCase{field: "gro-max-size", value: 32768, read: link("gro_max_size"), want: "32768", back: 65536, wantBack: "65536", on: end},
			sbCase{field: "arp", value: "no", read: flagged("NOARP"), want: "yes", back: "yes", wantBack: "no", on: end},
			sbCase{field: "arp", value: "proxy-arp", read: sysctl("net.ipv4.conf.%s.proxy_arp"), want: "1", back: "yes", wantBack: "0", on: end},
			sbCase{field: "arp-timeout", value: "10s", read: sysctl("net.ipv4.neigh.%s.base_reachable_time_ms"), want: "10000", back: "auto", wantBack: "30000", on: end},
			sbCase{field: "arp-timeout", value: "10s", read: sysctl("net.ipv6.neigh.%s.base_reachable_time_ms"), want: "10000", back: "auto", wantBack: "30000", on: end},
			sbCase{field: "comment", value: "a cable", read: link("ifalias"), want: "a cable", back: nil, wantBack: "", on: end},
		)
	}
	return append(out,
		sbCase{field: "mac-address", value: "02:00:00:00:7e:01", read: link("address"), want: "02:00:00:00:7e:01", back: nil},
		sbCase{field: "peer-mac-address", value: "02:00:00:00:7e:02", read: link("address"), want: "02:00:00:00:7e:02", back: nil, on: "svq"},
	)
}

// T-SET-1 for /interface/veth (A-202): every setting set, read back with ip, ethtool or a sysctl on
// each end, and set back, with what the kernel had before as the control. The pair is made as one,
// renamed in place, made again when a shell takes its other end away, and goes as one.
func TestVethSettings(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	sel := x.Add("/interface/veth", obj{"name": "svp", "peer-name": "svq"})
	x.Commit()
	for _, n := range []string{"svp", "svq"} {
		l := b.NS.LinkJSON(n)
		info, _ := l["linkinfo"].(map[string]any)
		if info["info_kind"] != "veth" {
			t.Fatalf("%s isn't a veth: %v", n, l)
		}
		if !strings.Contains(show(l["flags"]), "UP") || !strings.Contains(show(l["flags"]), "LOWER_UP") {
			t.Errorf("%s isn't up with a carrier: %v", n, l["flags"])
		}
	}
	if got := show(b.NS.LinkJSON("svp")["link"]); got != "svq" {
		t.Fatalf("svp's other end is %q, not svq", got)
	}
	// With no address set, each end has one made from the row, the same after a restart, and the
	// two differ.
	macP, macQ := show(b.NS.LinkJSON("svp")["address"]), show(b.NS.LinkJSON("svq")["address"])
	if macP == macQ {
		t.Errorf("the two ends have %s and %s", macP, macQ)
	}
	st := b.Status("/interface/veth", sel)
	if st["peer"] != "svq" || st["peer-mac-address"] != macQ || st["peer-running"] != true || st["mac-address"] != macP {
		t.Errorf("status: %v", st)
	}
	b.Stop()
	b.Start()
	if p, q := show(b.NS.LinkJSON("svp")["address"]), show(b.NS.LinkJSON("svq")["address"]); p != macP || q != macQ {
		t.Errorf("after a restart the ends have %s and %s, not %s and %s", p, q, macP, macQ)
	}

	cases := 0
	for _, c := range vethCases() {
		t.Run(fmt.Sprintf("%s=%v on %s", c.field, c.value, map[bool]string{true: "svp", false: c.on}[c.on == ""]), func(t *testing.T) {
			b.t, b.NS.t = t, t
			idx := b.NS.Index("svq")
			runSetBack(t, b, "/interface/veth", sel, "svp", c)
			if s, ok := c.back.(string); ok && (s == "on" || s == "off" || s == "yes" || s == "no") {
				// Back to driver, which is what was there: an offload left on would refuse the next
				// case turning off one it needs (E-OFFLOAD-NEEDS).
				r := b.Begin()
				r.Set("/interface/veth", sel, obj{c.field: nil})
				r.Commit()
			}
			if now := b.NS.Index("svq"); now != idx {
				t.Errorf("%s: the pair was made again", c.field)
			}
			cases++
		})
		b.t, b.NS.t = t, t
	}

	// Disabled takes both ends down, and back up.
	y := b.Begin()
	y.Set("/interface/veth", sel, obj{"disabled": true})
	y.Commit()
	for _, n := range []string{"svp", "svq"} {
		if strings.Contains(show(b.NS.LinkJSON(n)["flags"]), "UP") {
			t.Errorf("disabled: %s is still up", n)
		}
	}
	y = b.Begin()
	y.Set("/interface/veth", sel, obj{"disabled": false})
	y.Commit()
	for _, n := range []string{"svp", "svq"} {
		if !strings.Contains(show(b.NS.LinkJSON(n)["flags"]), "LOWER_UP") {
			t.Errorf("enabled again: %s has no carrier", n)
		}
	}

	// A rename of either end is in place.
	idxP, idxQ := b.NS.Index("svp"), b.NS.Index("svq")
	y = b.Begin()
	y.Set("/interface/veth", sel, obj{"peer-name": "svr"})
	y.Commit()
	if !b.NS.Has("svr") || b.NS.Has("svq") || b.NS.Index("svr") != idxQ || b.NS.Index("svp") != idxP {
		t.Errorf("renaming the other end: svr there %v, svq there %v", b.NS.Has("svr"), b.NS.Has("svq"))
	}
	y = b.Begin()
	y.Set("/interface/veth", sel, obj{"name": "svs"})
	y.Commit()
	if !b.NS.Has("svs") || b.NS.Index("svs") != idxP || show(b.NS.LinkJSON("svs")["link"]) != "svr" {
		t.Errorf("renaming the end the row names didn't keep the pair")
	}

	// A shell takes the other end away to another namespace, which takes the pair apart: it's made
	// again, with the row's settings, on the next pass.
	y = b.Begin()
	y.Set("/interface/veth", sel, obj{"mtu": 1450})
	y.Commit()
	away := newNS(t, "away")
	b.NS.IP("link", "set", "svr", "netns", away.Name)
	if b.NS.Has("svr") {
		t.Fatal("the other end is still here, so the case can't fail")
	}
	eventually(t, 40e9, "the pair made again", func() bool { return b.NS.Has("svr") && b.NS.Has("svs") })
	if m := b.NS.MTU("svr"); m != 1450 {
		t.Errorf("the pair made again has MTU %d on svr, not the row's 1450", m)
	}

	// Removed, both ends go.
	z := b.Begin()
	z.Del("/interface/veth", sel)
	z.Commit()
	if b.NS.Has("svs") || b.NS.Has("svr") {
		t.Errorf("the row is gone, and the pair is still there")
	}
	t.Logf("T-SET-1: %d veth settings set, read back on each end and set back", cases)
}
