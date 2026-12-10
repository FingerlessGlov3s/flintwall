//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-SET-1: every setting A-118 made first-release is set, read back from the kernel and set back,
// with what the kernel had before as the control. A port's driver settings run on each NIC in the
// lab: eth1 virtio, eth2 e1000, eth3 e1000e and eth4 8139cp.
//
// What a driver takes comes from ethtool, run by hand on the same port first: an independent tool,
// not the product's code. Where ethtool's own write succeeds, Flintwall's must too, and read back
// the same. Where the driver refuses ethtool, Flintwall's commit has to fail, saying which setting
// and with the kernel's error, change nothing, and leave a commit without it working, which is the
// positive control.

// set1Elsewhere lists the fields T-SET-1 reads back in tests of their own, rather than in
// TestEverySetting, each with where. TestEverySetting's coverage check counts them.
func set1Elsewhere() map[string]string {
	out := map[string]string{}
	for _, c := range ethCases() {
		out["/interface/ethernet "+c.field] = "read back in TestEthernetDriverSettings, on each lab NIC, with ethtool as the oracle"
	}
	for _, f := range []string{"eee-advertise", "eee-tx-lpi", "eee-tx-timer", "rss-key"} {
		out["/interface/ethernet "+f] = "no lab driver has it: refused with the kernel's error in TestEthernetDriverSettingsRefused"
	}
	out["/interface/ethernet priv-flags"] = "the lab has no card with a flag it accepts: read, refused by name and refused by the driver, with ethtool as the oracle, in TestEthernetPrivFlags"
	out["/ip/route check-mode"] = "read from the route coming and going in TestCheckModeAny"
	out["/ipv6/route check-mode"] = "read from the route coming and going in TestCheckModeAny"
	for _, f := range []string{"client-address", "client-dns", "client-endpoint", "client-keepalive", "client-listen-port", "client-allowed-address"} {
		out["/interface/wireguard/peer "+f] = "only in show-client-config's text, which a plain WireGuard end takes and reaches the box by, in TestWireGuardClientConfig"
	}
	out["/routing/rule goto"] = "read from which route the kernel picks, on both families, in TestRuleInvertAndGoto"
	for _, f := range []string{"fwmark", "dscp", "ttl", "packet-count", "packet-size", "packet-interval", "hold-down", "startup-delay",
		"loss-threshold", "latency-threshold", "jitter-threshold", "tcp-send", "tcp-expect", "dns-expect"} {
		out["/routing/check "+f] = "read off the wire, or from the check's state against a far end made slow, lossy, jittery or dead, in TestCheckSettings"
	}
	for _, g := range ruleSetBackGroups() {
		for _, c := range g.cases {
			out[g.path+" "+c.field] = "set, read back and set back in TestRuleSettingsSetBack"
		}
	}
	out["/ipv6/address optimistic"] = "read while duplicate detection runs, in TestOptimisticAddress"
	for _, c := range vethCases() {
		out["/interface/veth "+c.field] = "set, read back on each end and set back in TestVethSettings"
	}
	for _, f := range []string{"name", "peer-name", "disabled"} {
		out["/interface/veth "+f] = "renamed in place, and taken down and up, on both ends, in TestVethSettings"
	}
	for _, f := range []string{"name", "nexthop-id", "gateway", "interface", "onlink", "blackhole", "fdb", "family", "protocol", "group", "weight",
		"group-type", "buckets", "idle-timer", "unbalanced-timer", "hw-stats", "disabled", "comment"} {
		out["/routing/nexthop "+f] = "set and read back with ip -j nexthop on both families, with traffic split by weight, in TestNexthops"
	}
	out["/ip/route nexthop-group"] = "read back as the route's nhid, with traffic through it, on both families, in TestNexthops"
	out["/ipv6/route nexthop-group"] = "read back as the route's nhid, with traffic through it, on both families, in TestNexthops"
	out["/ipv6/settings/interface stable-secret"] = "read back as root from the kernel's own file, and from the link-local address it makes, against a control, in TestStableSecret"
	out["/ipv6/address subnet-id"] = "read back in TestDHCPv6Delegation and TestDHCPv6ClientOptions, explicit and auto, as the piece in the kernel"
	for _, g := range append(append(append(linkSetBackGroups(), ipSetBackGroups()...), routeSetBackGroups()...), addrSetBackGroups()...) {
		for _, c := range g.cases {
			out[g.path+" "+c.field] = "set, read back and set back in TestLinkSettingsSetBack"
		}
	}
	return out
}

// labNICs are the lab VM's test ports, by the names they're given at boot.
var labNICs = labNICList(os.Getenv("FW_ETH_NICS"))

// labNICList is the VM lab's four emulated ports, or, where FW_ETH_NICS names ports as
// "eth1:igb,eth2:igb", those: a physical box runs the same cases on its real NICs (A-2540).
func labNICList(env string) []struct{ root, driver string } {
	if env == "" {
		return []struct{ root, driver string }{{"eth1", "virtio_net"}, {"eth2", "e1000"}, {"eth3", "e1000e"}, {"eth4", "8139cp"}}
	}
	var out []struct{ root, driver string }
	for _, f := range strings.Split(env, ",") {
		n, d, _ := strings.Cut(strings.TrimSpace(f), ":")
		out = append(out, struct{ root, driver string }{n, d})
	}
	return out
}

// ethLine reads one line of an ethtool listing, after a heading if one is given.
func ethLine(b *Box, name string, args []string, after, key string) (string, error) {
	out, err := b.NS.Try("ethtool", append(args, name)...)
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	seen := after == ""
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if after != "" && strings.HasPrefix(l, after) {
			seen = true
			continue
		}
		if v, ok := strings.CutPrefix(l, key+":"); ok && seen {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("no %s in ethtool %s", key, strings.Join(args, " "))
}

// ethCase is one driver setting: how ethtool reads and writes it, and what to ask Flintwall for.
type ethCase struct {
	field string
	// read gives the kernel's value, through ethtool or sysfs, as text, or an error.
	read func(b *Box, name string) (string, error)
	// pick chooses a value different from what's there now, as the row's value and as what
	// read should then say.
	pick func(orig string) (value any, want string)
	// back gives the row's value meaning what was there before.
	back func(orig string) any
	// probe writes a value with ethtool itself, by hand.
	probe func(b *Box, name, v string) error
	live  bool
}

func ethProbe(args ...string) func(b *Box, name, v string) error {
	return func(b *Box, name, v string) error {
		full := make([]string, 0, len(args)+1)
		for _, a := range args {
			full = append(full, strings.ReplaceAll(strings.ReplaceAll(a, "DEV", name), "VAL", v))
		}
		out, err := b.NS.Try("ethtool", full...)
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
		}
		// ethtool -K says so, rather than failing, when it couldn't change a feature.
		if strings.Contains(out, "Could not change") {
			return fmt.Errorf("%s", strings.TrimSpace(out))
		}
		return nil
	}
}

func asInt(s string) int { n, _ := strconv.Atoi(strings.Fields(s + " x")[0]); return n }

func numCase(field string, args []string, after, key string, probe ...string) ethCase {
	return ethCase{field: field,
		read: func(b *Box, name string) (string, error) { return ethLine(b, name, args, after, key) },
		pick: func(orig string) (any, string) {
			n := asInt(orig)
			v := n / 2
			if v == 0 {
				v = n + 1
			}
			return v, strconv.Itoa(v)
		},
		back:  func(orig string) any { return asInt(orig) },
		probe: ethProbe(probe...),
	}
}

func featureCase(field, line, word string, live bool) ethCase {
	return ethCase{field: field, live: live,
		read: func(b *Box, name string) (string, error) {
			v, err := ethLine(b, name, []string{"-k"}, "", line)
			// ethtool says on and off for what the setting calls yes and no.
			w := strings.Fields(v + " x")[0]
			if w == "on" {
				w = "yes"
			} else if w == "off" {
				w = "no"
			}
			return w, err
		},
		pick: func(orig string) (any, string) {
			if orig == "yes" {
				return "no", "no"
			}
			return "yes", "yes"
		},
		back: func(orig string) any { return orig },
		probe: func(b *Box, name, v string) error {
			if w, ok := map[string]string{"yes": "on", "no": "off"}[v]; ok {
				v = w
			}
			return ethProbe("-K", "DEV", word, "VAL")(b, name, v)
		},
	}
}

// sysfsMask reads a CPU mask from a file in the port's own sysfs, as the kernel prints it.
func sysfsFile(rel string) func(b *Box, name string) (string, error) {
	return func(b *Box, name string) (string, error) {
		out, err := b.NS.Try("cat", "/sys/class/net/"+name+"/"+rel)
		return strings.TrimSpace(out), err
	}
}

func hexTrim(s string) string {
	s = strings.TrimLeft(strings.ReplaceAll(s, ",", ""), "0")
	if s == "" {
		return "0"
	}
	return s
}

func maskCase(field, rel string, live bool) ethCase {
	return ethCase{field: field, live: live,
		read: func(b *Box, name string) (string, error) {
			v, err := sysfsFile(rel)(b, name)
			return hexTrim(v), err
		},
		pick: func(orig string) (any, string) {
			if orig == "1" {
				return "2", "2"
			}
			return "1", "1"
		},
		back: func(orig string) any { return orig },
		probe: func(b *Box, name, v string) error {
			out, err := b.NS.Try("sh", "-c", "echo "+v+" > /sys/class/net/"+name+"/"+rel)
			if err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
			}
			return nil
		},
	}
}

// irqOf finds a port's first interrupt, as its PCI device lists it.
func irqOf(b *Box, name string) (string, error) {
	for _, dir := range []string{"device", "device/.."} {
		out, err := b.NS.Try("sh", "-c", "ls /sys/class/net/"+name+"/"+dir+"/msi_irqs 2>/dev/null | sort -n | head -1")
		if err == nil && strings.TrimSpace(out) != "" {
			return strings.TrimSpace(out), nil
		}
		out, err = b.NS.Try("cat", "/sys/class/net/"+name+"/"+dir+"/irq")
		if err == nil && strings.TrimSpace(out) != "" && strings.TrimSpace(out) != "0" {
			return strings.TrimSpace(out), nil
		}
	}
	return "", fmt.Errorf("no interrupt found for %s", name)
}

func ethCases() []ethCase {
	ring := []string{"-g"}
	return []ethCase{
		numCase("rx-ring", ring, "Current hardware settings:", "RX", "-G", "DEV", "rx", "VAL"),
		numCase("tx-ring", ring, "Current hardware settings:", "TX", "-G", "DEV", "tx", "VAL"),
		numCase("channels", []string{"-l"}, "Current hardware settings:", "Combined", "-L", "DEV", "combined", "VAL"),
		func() ethCase {
			c := numCase("rx-usecs", []string{"-c"}, "", "rx-usecs", "-C", "DEV", "rx-usecs", "VAL")
			c.live = true
			c.pick = func(orig string) (any, string) {
				if asInt(orig) == 50 {
					return 60, "60"
				}
				return 50, "50"
			}
			return c
		}(),
		func() ethCase {
			c := numCase("tx-usecs", []string{"-c"}, "", "tx-usecs", "-C", "DEV", "tx-usecs", "VAL")
			c.live = true
			c.pick = func(orig string) (any, string) {
				if asInt(orig) == 50 {
					return 60, "60"
				}
				return 50, "50"
			}
			return c
		}(),
		{field: "eee", read: func(b *Box, name string) (string, error) {
			v, err := ethLine(b, name, []string{"--show-eee"}, "", "EEE status")
			if strings.HasPrefix(v, "enabled") {
				return "yes", err
			}
			return "no", err
		}, pick: func(orig string) (any, string) {
			// The setting says yes or no; ethtool's own words for them are on and off.
			if orig == "yes" {
				return "no", "no"
			}
			return "yes", "yes"
		}, back: func(orig string) any { return orig }, probe: func(b *Box, name, v string) error {
			return ethProbe("--set-eee", "DEV", "eee", "VAL")(b, name, map[string]string{"yes": "on", "no": "off"}[v])
		}},
		{field: "wol", live: true, read: func(b *Box, name string) (string, error) {
			return ethLine(b, name, nil, "", "Wake-on")
		}, pick: func(orig string) (any, string) {
			if orig == "g" {
				return []string{"u"}, "u"
			}
			return []string{"g"}, "g"
		}, back: func(orig string) any { return strings.Split(orig, "") }, probe: ethProbe("-s", "DEV", "wol", "VAL")},
		{field: "mdix", read: func(b *Box, name string) (string, error) {
			// ethtool prints a forced setting as on (forced) or off (forced). Otherwise it prints
			// the crossover in use, which with no link is Unknown, followed by (auto) only once
			// there's a link, as measured on e1000 and e1000e: so anything not forced is auto.
			v, err := ethLine(b, name, nil, "", "MDI-X")
			switch {
			case err != nil:
				return "", err
			case v == "on (forced)":
				return "yes", nil
			case v == "off (forced)":
				return "no", nil
			}
			return "auto", nil
		}, pick: func(orig string) (any, string) {
			if orig == "auto" {
				return "yes", "yes"
			}
			return "auto", "auto"
		}, back: func(orig string) any { return orig }, probe: func(b *Box, name, v string) error {
			// The setting says yes or no; ethtool's words are on and off.
			if w, ok := map[string]string{"yes": "on", "no": "off"}[v]; ok {
				v = w
			}
			return ethProbe("-s", "DEV", "mdix", "VAL")(b, name, v)
		}},
		{field: "fec-mode", read: func(b *Box, name string) (string, error) {
			v, err := ethLine(b, name, []string{"--show-fec"}, "", "Supported/Configured FEC encodings")
			if err != nil {
				v, err = ethLine(b, name, []string{"--show-fec"}, "", "Configured FEC encodings")
			}
			// ethtool says off for what the setting calls none.
			w := strings.ToLower(strings.Fields(v + " x")[0])
			if w == "off" {
				w = "none"
			}
			return w, err
		}, pick: func(orig string) (any, string) {
			if orig == "none" {
				return "auto", "auto"
			}
			return "none", "none"
		}, back: func(orig string) any { return orig }, probe: func(b *Box, name, v string) error {
			if v == "none" {
				v = "off"
			}
			return ethProbe("--set-fec", "DEV", "encoding", "VAL")(b, name, v)
		}},
		{field: "rx-flow-hash", live: true, read: func(b *Box, name string) (string, error) {
			out, err := b.NS.Try("ethtool", "-n", name, "rx-flow-hash", "udp4")
			if err != nil {
				return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
			}
			letters := ""
			for _, f := range []struct{ line, l string }{{"IP SA", "s"}, {"IP DA", "d"}, {"L4 bytes 0 & 1", "f"}, {"L4 bytes 2 & 3", "n"}} {
				if strings.Contains(out, f.line) {
					letters += f.l
				}
			}
			return letters, nil
		}, pick: func(orig string) (any, string) {
			if orig == "sd" {
				return []string{"udp4=sdfn"}, "sdfn"
			}
			return []string{"udp4=sd"}, "sd"
		}, back: func(orig string) any { return []string{"udp4=" + orig} }, probe: ethProbe("-N", "DEV", "rx-flow-hash", "udp4", "VAL")},
		{field: "rss-table", live: true, read: func(b *Box, name string) (string, error) {
			out, err := b.NS.Try("ethtool", "-x", name)
			// The hash key can be unsupported on a driver whose table is not (igb), so "not
			// supported" counts only where the listing has no table at all (A-2540).
			if err != nil || !strings.Contains(out, "indirection table") {
				return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
			}
			// What the table does, not its whole text: how many rings the entries spread over.
			rings := map[string]bool{}
			for _, l := range strings.Split(strings.SplitN(out, "RSS hash key", 2)[0], "\n") {
				if _, rest, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && !strings.Contains(l, "table for") {
					for _, e := range strings.Fields(rest) {
						rings[e] = true
					}
				}
			}
			return "rings-used=" + strconv.Itoa(len(rings)), nil
		}, pick: func(orig string) (any, string) { return "equal 1", "rings-used=1" },
			back: func(orig string) any {
				if n, ok := strings.CutPrefix(orig, "rings-used="); ok {
					return "equal " + n
				}
				return nil
			}, probe: func(b *Box, name, v string) error {
				// The probe is asked for the want ("rings-used=1") and puts back the orig the same way.
				n := strings.TrimPrefix(v, "rings-used=")
				out, err := b.NS.Try("ethtool", "-X", name, "equal", n)
				if err != nil {
					return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
				}
				return nil
			}},
		featureCase("tx-vlan", "tx-vlan-offload", "txvlan", false),
		featureCase("sg", "scatter-gather", "sg", true),
		featureCase("rx-hash", "receive-hashing", "rxhash", false),
		featureCase("ntuple", "ntuple-filters", "ntuple", false),
		{field: "tx-queue-len", live: true, read: func(b *Box, name string) (string, error) {
			return show(b.NS.LinkJSON(name)["txqlen"]), nil
		}, pick: func(orig string) (any, string) { return asInt(orig) + 100, strconv.Itoa(asInt(orig) + 100) },
			back: func(orig string) any { return asInt(orig) }, probe: func(b *Box, name, v string) error {
				_, err := b.NS.Try("ip", "link", "set", name, "txqueuelen", v)
				return err
			}},
		{field: "gso-max-size", live: true, read: func(b *Box, name string) (string, error) {
			return show(b.NS.LinkJSON(name)["gso_max_size"]), nil
		}, pick: func(orig string) (any, string) { return 32768, "32768" },
			back: func(orig string) any { return asInt(orig) }, probe: func(b *Box, name, v string) error {
				_, err := b.NS.Try("ip", "link", "set", name, "gso_max_size", v)
				return err
			}},
		{field: "gro-max-size", live: true, read: func(b *Box, name string) (string, error) {
			return show(b.NS.LinkJSON(name)["gro_max_size"]), nil
		}, pick: func(orig string) (any, string) { return 32768, "32768" },
			back: func(orig string) any { return asInt(orig) }, probe: func(b *Box, name, v string) error {
				_, err := b.NS.Try("ip", "link", "set", name, "gro_max_size", v)
				return err
			}},
		maskCase("rps-cpus", "queues/rx-0/rps_cpus", true),
		maskCase("xps-cpus", "queues/tx-0/xps_cpus", true),
		{field: "rps-flow-count", live: true, read: sysfsFile("queues/rx-0/rps_flow_cnt"),
			pick: func(orig string) (any, string) {
				if orig == "256" {
					return 512, "512"
				}
				return 256, "256"
			}, back: func(orig string) any { return asInt(orig) }, probe: func(b *Box, name, v string) error {
				_, err := b.NS.Try("sh", "-c", "echo "+v+" > /sys/class/net/"+name+"/queues/rx-0/rps_flow_cnt")
				return err
			}},
		{field: "irq-affinity", live: true, read: func(b *Box, name string) (string, error) {
			irq, err := irqOf(b, name)
			if err != nil {
				return "", err
			}
			v, err := os.ReadFile(filepath.Join("/proc/irq", irq, "smp_affinity"))
			return hexTrim(strings.TrimSpace(string(v))), err
		}, pick: func(orig string) (any, string) {
			if orig == "1" {
				return "2", "2"
			}
			return "1", "1"
		}, back: func(orig string) any { return orig }, probe: func(b *Box, name, v string) error {
			irq, err := irqOf(b, name)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join("/proc/irq", irq, "smp_affinity"), []byte(v), 0o644)
		}},
	}
}

// ethRun is what one case did on one NIC, for the log and the README.
type ethRun struct{ nic, driver, field, result string }

func TestEthernetDriverSettings(t *testing.T) {
	var results []ethRun
	for _, nic := range labNICs {
		t.Run(nic.root, func(t *testing.T) {
			if _, err := try("ip", "link", "show", "dev", nic.root); err != nil {
				t.Skipf("this VM has no %s (%s), so its driver isn't tested here", nic.root, nic.driver)
			}
			drv, _ := try("ethtool", "-i", nic.root)
			if !strings.Contains(drv, "driver: "+nic.driver) {
				t.Skipf("%s isn't %s here: %s", nic.root, nic.driver, strings.SplitN(drv, "\n", 2)[0])
			}
			b := newBox(t, "fw")
			b.moveNIC(nic.root, "tpe")
			b.NS.IP("link", "set", "tpe", "up")
			b.Start()
			x := b.Begin()
			sel := x.Add("/interface/ethernet", obj{"default-name": "tpe"})
			x.Commit()
			// A port with no cable never has carrier: the checks that watch it are vacuous there,
			// which the log says; a port with a cable keeps them (A-2540).
			ethNoCable = !carrierUp(b, "tpe") && !waitCarrier(b, "tpe", 6*time.Second)
			defer func() { ethNoCable = false }()
			if ethNoCable {
				t.Logf("%s has no cable: no carrier after 6s, so the carrier-moved checks can't fail on it", nic.root)
			}
			for _, c := range ethCases() {
				res := ethernetCase(t, b, sel, c)
				results = append(results, ethRun{nic.root, nic.driver, c.field, res})
				t.Logf("%s on %s: %s", c.field, nic.driver, res)
			}
		})
	}
	// The table the README keeps.
	var b strings.Builder
	for _, r := range results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.nic, r.driver, r.field, r.result)
	}
	t.Logf("T-SET-1 driver settings:\n%s", b.String())
}

// ethernetCase runs one setting on one port, and says what happened.
func ethernetCase(t *testing.T, b *Box, sel string, c ethCase) string {
	t.Helper()
	const name = "tpe"
	orig, rerr := c.read(b, name)
	var value any
	var want string
	if rerr == nil {
		value, want = c.pick(orig)
	} else {
		value, want = c.pick("")
	}
	if rerr == nil && want == orig {
		t.Fatalf("%s: the value picked, %s, is what's there already, so this can't fail", c.field, want)
	}
	// What the driver takes, asked of ethtool by hand. Anything it changed goes back.
	perr := rerr
	if rerr == nil {
		if perr = c.probe(b, name, want); perr == nil {
			if got, _ := c.read(b, name); got != want {
				perr = fmt.Errorf("ethtool's write didn't stick: it reads %q", got)
			}
			if err := c.probe(b, name, orig); err != nil {
				t.Fatalf("%s: putting %s back by hand: %v", c.field, orig, err)
			}
		}
		if got, _ := c.read(b, name); got != orig {
			t.Fatalf("%s: the probe left %q, not %q", c.field, got, orig)
		}
	}
	if c.live && perr == nil {
		// The last case's set-back, or the probe, may have reset the port, as rx-hash does
		// e1000e, and its carrier comes back in the driver's own time. Down, a reset can't show.
		if !settleCarrier(t, b, name) {
			t.Errorf("%s: the carrier is down before the change, so a reset it causes can't be seen", c.field)
		}
	}
	carrier := carrierChanges(b, name)
	x := b.Begin()
	x.Set("/interface/ethernet", sel, obj{c.field: value})
	r := x.commitAcked()
	if perr != nil {
		// The driver refuses: so must the commit, naming the setting, and nothing changes.
		if r.Status == "applied" {
			t.Errorf("%s=%v: ethtool can't (%v), but the commit applied:\n%s", c.field, value, perr, r)
		} else if !strings.Contains(r.raw, c.field) {
			t.Errorf("%s=%v: the refusal doesn't name the setting:\n%s", c.field, value, r)
		} else if txt := refusalText(r); strings.Contains(txt, ": want ") && strings.Contains(txt, ", got ") {
			// A write the driver took and didn't do is refused as it's written, saying so, as
			// e1000e's tx-vlan is: a difference Verify found says only that something differs.
			t.Errorf("%s=%v: refused only by Verify, not when written: %s", c.field, value, txt)
		}
		if got, err := c.read(b, name); rerr == nil && (err != nil || got != orig) {
			t.Errorf("%s: a refused commit left %q, not %q", c.field, got, orig)
		}
		// A refusal from the driver when written carries the kernel's reason, where it gave one,
		// as ethtool's netlink path shows it (A-2723). One refused at the check, because the driver
		// couldn't read it, has its own words ("the driver refuses ...") and isn't held to it.
		if reason := netlinkReason(perr.Error()); reason != "" && !strings.Contains(r.raw, "the driver refuses "+c.field) && !strings.Contains(r.raw, reason) {
			t.Errorf("%s=%v: ethtool was told %q, and the refusal doesn't carry it:\n%s", c.field, value, reason, r)
		}
		// The positive control: the same port takes a commit that doesn't ask for it.
		y := b.Begin()
		y.Set("/interface/ethernet", sel, obj{"comment": "control " + c.field})
		if r2 := y.commitAcked(); r2.Status != "applied" {
			t.Errorf("%s: the control commit didn't apply:\n%s", c.field, r2)
		}
		return "refused, as ethtool is: " + firstLine(perr.Error()) + ". Flintwall: " + refusalText(r)
	}
	if r.Status != "applied" {
		rx, _ := b.NS.Try("ethtool", "-x", name)
		ch, _ := b.NS.Try("ethtool", "-l", name)
		t.Errorf("%s=%v: ethtool can, but the commit didn't apply:\n%s\nthe port's table and channels then:\n%s\n%s", c.field, value, r, rx, ch)
		return "FAILED to apply"
	}
	if got, err := c.read(b, name); err != nil || got != want {
		t.Errorf("%s=%v: the kernel has %q (%v), not %q", c.field, value, got, err, want)
	}
	if c.live {
		// Counted once it has settled, as a driver can drop and raise it after the call.
		settleCarrier(t, b, name)
		now := carrierChanges(b, name)
		if now != carrier {
			t.Errorf("%s: declared live, but the carrier moved %d times", c.field, now-carrier)
		}
		carrier = now
	}
	// A-3984: unset after the row set it puts back what the port had before the row first set it (the
	// kernel kept the row's value, with the config saying driver, before). Where the original was not
	// captured, which a driver that did not report the setting at that time gives, the setting is left
	// and Verify says so. Then the row sets it again, so what follows runs as it did.
	if c.field != "rss-table" {
		z0 := b.Begin()
		z0.Set("/interface/ethernet", sel, obj{c.field: nil})
		r0 := z0.commitAcked()
		if got, _ := c.read(b, name); got != orig && !strings.Contains(r0.raw, "not captured") {
			t.Errorf("%s: unset after the row set %s, the kernel keeps %q, not the port's own %q, and nothing says why:\n%s", c.field, want, got, orig, r0)
		}
		w0 := b.Begin()
		w0.Set("/interface/ethernet", sel, obj{c.field: value})
		if rw := w0.commitAcked(); rw.Status != "applied" {
			t.Errorf("%s=%v: set again after the unset, the commit didn't apply:\n%s", c.field, value, rw)
		}
		if c.live {
			settleCarrier(t, b, name)
		}
		carrier = carrierChanges(b, name)
	}
	// Set back, to what was there: the default as the control.
	y := b.Begin()
	y.Set("/interface/ethernet", sel, obj{c.field: c.back(orig)})
	y.Commit()
	if got, _ := c.read(b, name); got != orig {
		t.Errorf("%s: set back, the kernel has %q, not %q", c.field, got, orig)
	}
	// Unset leaves the driver's value, and writes nothing.
	z := b.Begin()
	z.Set("/interface/ethernet", sel, obj{c.field: nil})
	z.Commit()
	if got, _ := c.read(b, name); got != orig {
		t.Errorf("%s: unset, the kernel has %q, not %q", c.field, got, orig)
	}
	// Setting back is the other direction, which a driver can reset on alone, as e1000 does
	// for rx-checksum on and not off, so it's counted too, with the unset that writes nothing.
	if c.live {
		settleCarrier(t, b, name)
		if now := carrierChanges(b, name); now != carrier {
			t.Errorf("%s: declared live, but setting it back moved the carrier %d times", c.field, now-carrier)
		}
	}
	if c.field == "rss-table" {
		// The table set back is one this box wrote, which the kernel keeps as the user's, and status
		// says so. default gives it back to the driver, which spreads it over the rings it had, and
		// status says that too (A-2722). The next case, and the next run, start from the driver's own.
		if st := b.Status("/interface/ethernet", sel); show(st["rss-table-source"]) != "written" {
			t.Errorf("rss-table: after a table was written, status says the table is %q's", show(st["rss-table-source"]))
		}
		d := b.Begin()
		d.Set("/interface/ethernet", sel, obj{"rss-table": "default"})
		if r := d.commitAcked(); r.Status != "applied" {
			t.Errorf("rss-table=default didn't apply:\n%s", r)
		}
		if st := b.Status("/interface/ethernet", sel); show(st["rss-table-source"]) != "driver" {
			t.Errorf("rss-table: given back, status says the table is %q's", show(st["rss-table-source"]))
		}
		if got, _ := c.read(b, name); got != orig {
			t.Errorf("rss-table=default: the kernel's table is %q, not the driver's own %q", got, orig)
		}
		u := b.Begin()
		u.Set("/interface/ethernet", sel, obj{"rss-table": nil})
		u.Commit()
	}
	return "set to " + want + ", read back, and set back to " + orig
}

// The energy settings and the hash key have no driver in the lab that takes them, so what's
// proved here is the refusal: named, in the kernel's words, with nothing changed, beside a
// commit that works. And a row that arrives with a port whose driver can't do what it asks, as
// a port swapped for another kind, shows the kernel's error in the port's status, while the rest
// of the row is applied.
func TestEthernetDriverSettingsRefused(t *testing.T) {
	var nic string
	for _, n := range []string{"eth2", "eth3", "eth4"} {
		if _, err := try("ip", "link", "show", "dev", n); err == nil {
			nic = n
			break
		}
	}
	if nic == "" {
		t.Skip("this VM has none of eth2, eth3 and eth4, the ports with no channels")
	}
	if out, err := try("ethtool", "-l", nic); err == nil {
		t.Skipf("%s has channels, so it can't stand for a driver without them: %s", nic, out)
	}
	b := newBox(t, "fw")
	b.Start()
	// The row first, for a port that isn't here yet: config waits for it.
	x := b.Begin()
	sel := x.Add("/interface/ethernet", obj{"default-name": "tpx", "channels": 2, "comment": "arrived"})
	x.Commit()
	b.moveNIC(nic, "tpx")
	eventually(t, 20*time.Second, "the rest of the row applied to the port that arrived", func() bool {
		return show(b.NS.LinkJSON("tpx")["ifalias"]) == "arrived"
	})
	st := b.Status("/interface/ethernet", sel)
	refuses := fmt.Sprint(st["driver-refuses"])
	if !strings.Contains(refuses, "channels") || !strings.Contains(refuses, "not supported") {
		t.Errorf("status should show the driver refusing channels, in the kernel's words: %v", st["driver-refuses"])
	}
	// The control: without it, there's nothing to show.
	y := b.Begin()
	y.Set("/interface/ethernet", sel, obj{"channels": nil})
	y.Commit()
	if st := b.Status("/interface/ethernet", sel); fmt.Sprint(st["driver-refuses"]) != "[]" {
		t.Errorf("with nothing refused, status still shows %v", st["driver-refuses"])
	}
	for _, c := range []struct {
		field string
		value any
	}{{"eee-advertise", []string{"1G-baseT-full"}}, {"eee-tx-lpi", "yes"}, {"eee-tx-timer", 100}, {"rss-key", "6d:5a"}, {"eee", "yes"}} {
		probe := []string{"--show-eee"}
		if c.field == "rss-key" {
			probe = []string{"-x"}
		}
		if out, err := b.NS.Try("ethtool", append(probe, "tpx")...); err == nil && !strings.Contains(out, "not supported") {
			t.Errorf("%s: ethtool reads it on %s, so this port can't show a refusal: %s", c.field, nic, out)
			continue
		}
		z := b.Begin()
		z.Set("/interface/ethernet", sel, obj{c.field: c.value})
		r := z.commitAcked()
		// Refused before anything is applied (A-190), not left to fail when written.
		if r.Status == "applied" || r.Failed == nil || r.Failed.Step == "apply" || !strings.Contains(r.raw, c.field) || !strings.Contains(r.raw, "not supported") {
			t.Errorf("%s: the driver can't, so the commit should be refused before it's applied, naming it, with the kernel's error:\n%s", c.field, r)
		}
		t.Logf("%s on %s: %s", c.field, nic, refusalText(r))
	}
	w := b.Begin()
	w.Set("/interface/ethernet", sel, obj{"comment": "control"})
	if r := w.commitAcked(); r.Status != "applied" {
		t.Errorf("the control commit didn't apply:\n%s", r)
	}
	// Wake-on-LAN: a letter the driver doesn't list is refused at commit, and one it does
	// list is taken, both by what ethtool says it supports.
	supports := ""
	for _, l := range strings.Split(b.NS.Run("ethtool", "tpx"), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "Supports Wake-on:"); ok {
			supports = strings.TrimSpace(s)
		}
	}
	if supports == "" || strings.Contains(supports, "s") {
		t.Fatalf("%s should report Wake-on-LAN without s, as e1000, e1000e and 8139cp do: %q", nic, supports)
	}
	z := b.Begin()
	z.Set("/interface/ethernet", sel, obj{"wol": []string{"s"}})
	r := z.commitAcked()
	if r.Status == "applied" || r.Failed == nil || r.Failed.Step == "apply" || !strings.Contains(r.raw, "wol") || !strings.Contains(r.raw, "can't wake on s") {
		t.Errorf("wol s: %s supports only %s, so the commit should be refused before it's applied, naming it:\n%s", nic, supports, r)
	}
	t.Logf("wol s on %s: %s", nic, refusalText(r))
	if supports == "d" {
		t.Logf("%s supports no wake-up at all, so there's no letter to take as the control", nic)
		return
	}
	// The control: a letter it lists gets past that check. In a VM the device may still
	// not be able to wake, which the driver says when it's written, as ethtool shows.
	letter := supports[len(supports)-1:]
	_, probeErr := b.NS.Try("ethtool", "-s", "tpx", "wol", letter)
	b.NS.Try("ethtool", "-s", "tpx", "wol", "d")
	z = b.Begin()
	z.Set("/interface/ethernet", sel, obj{"wol": []string{letter}})
	r = z.commitAcked()
	switch {
	case probeErr == nil && r.Status != "applied":
		t.Errorf("wol %s is in %s, and ethtool takes it, so it should apply:\n%s", letter, supports, r)
	case probeErr == nil && !strings.Contains(b.NS.Run("ethtool", "tpx"), "\tWake-on: "+letter+"\n"):
		t.Errorf("wol %s applied, and ethtool says:\n%s", letter, b.NS.Run("ethtool", "tpx"))
	case probeErr != nil && (r.Failed == nil || r.Failed.Step != "apply" || strings.Contains(r.raw, "can't wake on")):
		t.Errorf("wol %s is in %s, so only the driver's own write should refuse it, as ethtool's did (%v):\n%s", letter, supports, probeErr, r)
	}
	t.Logf("wol %s on %s, listed as supported: %s (ethtool: %v)", letter, nic, refusalText(r), probeErr)
	z = b.Begin()
	z.Set("/interface/ethernet", sel, obj{"wol": []string{"d"}})
	z.Commit()
}

// netlinkReason is the reason the kernel gave ethtool, from its netlink error lines: the first of
// two, as the second is the errno. A lone line is the errno, with no reason. ethtool adds where in
// the request the kernel pointed, " (offset 32)", which is ethtool's and not the reason's.
func netlinkReason(out string) string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		// Anywhere in the line: the probe's error puts "exit status 1: " ahead of the first.
		if _, v, ok := strings.Cut(l, "netlink error: "); ok {
			v = strings.TrimSpace(v)
			if i := strings.LastIndex(v, " (offset "); i > 0 && strings.HasSuffix(v, ")") {
				v = v[:i]
			}
			lines = append(lines, v)
		}
	}
	if len(lines) < 2 {
		return ""
	}
	return lines[0]
}

func firstLine(s string) string { return strings.SplitN(strings.TrimSpace(s), "\n", 2)[0] }

func refusalText(r *Report) string {
	if r.Failed != nil {
		return firstLine(r.Failed.Error)
	}
	for _, p := range r.Problems {
		if p.Severity == "error" {
			return p.Message
		}
	}
	b, _ := json.Marshal(r.Status)
	return string(b)
}

// waitCarrier waits for a port's carrier to come up.
func waitCarrier(b *Box, name string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if carrierUp(b, name) {
			return true
		}
	}
	return false
}
