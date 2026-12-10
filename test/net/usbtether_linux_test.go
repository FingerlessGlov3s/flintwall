//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/test/net/usbphone"
)

// USB tethering as a WAN (A-3077 to A-3084), with phones emulated over USB/IP (test/net/usbphone): the
// kernel's own rndis_host, cdc_ncm and ipheth drivers bind them, as they would a phone.
//
//	        lan0 -- lan (10.1.0.2, 2001:db8:1001::2)
//	      /
//	   box --wan0-- isp ------\
//	      \                    core (the far host, 198.51.100.250 and 2001:db8:fa::250)
//	       --tether0~~ phone --/
//
// The phone's side is a TAP device in the phone's namespace, where dnsmasq serves DHCPv4 and router
// advertisements on 203.0.113.0/24 and 2001:db8:7e::/64, and which masquerades IPv4 to its carrier,
// as a phone does. A USB device's netdev is born in the VM's root namespace; the cable below moves each
// one into the box's namespace as it appears, under a new name each time, which the box sees as a new
// interface, as on real hardware.

const (
	tpFar4, tpFar6     = "198.51.100.250", "2001:db8:fa::250"
	tpCarrier          = "198.51.100.73" // the phone's carrier address, which its IPv4 NAT shows
	tpPhone4, tpPhone6 = "203.0.113.1", "2001:db8:7e::1"
	tpPrefix6          = "2001:db8:7e:"
	tpWAN4, tpWAN6     = "192.0.2.2", "2001:db8:ff::2"
)

// usbCable moves each emulated phone's netdev from the root namespace into the box's.
type usbCable struct {
	t    *testing.T
	box  *NS
	mu   sync.Mutex
	macs map[string]bool
	n    int
	stop chan struct{}
	done chan struct{}
}

func newUSBCable(t *testing.T, box *NS) *usbCable {
	c := &usbCable{t: t, box: box, macs: map[string]bool{}, stop: make(chan struct{}), done: make(chan struct{})}
	go c.run()
	t.Cleanup(func() { close(c.stop); <-c.done })
	return c
}

func (c *usbCable) watch(mac string) {
	c.mu.Lock()
	c.macs[strings.ToLower(mac)] = true
	c.mu.Unlock()
}

func (c *usbCable) run() {
	defer close(c.done)
	for {
		select {
		case <-c.stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
		ms, _ := filepath.Glob("/sys/class/net/*/address")
		for _, m := range ms {
			b, _ := os.ReadFile(m)
			mac := strings.TrimSpace(string(b))
			c.mu.Lock()
			mine := c.macs[mac]
			c.mu.Unlock()
			if !mine {
				continue
			}
			name := filepath.Base(filepath.Dir(m))
			c.n++
			tmp := fmt.Sprintf("usbt%d", c.n)
			// A new kernel name each time, as the kernel gives one in the order devices appear.
			if out, err := exec.Command("ip", "link", "set", name, "name", tmp).CombinedOutput(); err != nil {
				c.t.Logf("cable: renaming %s: %v %s", name, err, out)
				continue
			}
			if out, err := exec.Command("ip", "link", "set", tmp, "netns", c.box.Name).CombinedOutput(); err != nil {
				c.t.Logf("cable: moving %s: %v %s", tmp, err, out)
			}
		}
	}
}

type tetherLab struct {
	*dhcpLab
	lan   *fwHost
	core  *NS
	phone *NS
	cable *usbCable
	x     *Tx
}

func newTetherLab(t *testing.T) *tetherLab {
	t.Helper()
	if _, err := os.Stat("/sys/module/usbnet"); err != nil {
		for _, m := range []string{"usbnet", "cdc_ether", "rndis_host", "cdc_ncm", "ipheth", "vhci_hcd", "tun"} {
			if out, err := exec.Command("modprobe", m).CombinedOutput(); err != nil {
				prereq(t, "GAP: modprobe %s: %v %s", m, err, out)
			}
		}
	}
	l := &tetherLab{dhcpLab: newDHCPLab(t, true)}
	l.core, l.phone = newNS(t, "core"), newNS(t, "phone")
	l.lan = addHost(t, l.b, "lan0", 1)
	veth(t, l.isp, "c1", l.core, "i1")
	veth(t, l.phone, "up0", l.core, "ph0")
	addr := func(n *NS, dev, a4, a6 string) {
		n.Run("sysctl", "-qw", "net.ipv6.conf."+dev+".keep_addr_on_down=1")
		n.IP("addr", "add", a4, "dev", dev)
		n.IP("-6", "addr", "add", a6, "dev", dev, "nodad")
	}
	addr(l.isp, "c1", "198.51.100.49/30", "2001:db8:c1::1/64")
	addr(l.core, "i1", "198.51.100.50/30", "2001:db8:c1::2/64")
	addr(l.phone, "up0", tpCarrier+"/30", "2001:db8:c7::1/64")
	addr(l.core, "ph0", "198.51.100.74/30", "2001:db8:c7::2/64")
	l.isp.IP("route", "add", "default", "via", "198.51.100.50")
	l.isp.IP("-6", "route", "add", "default", "via", "2001:db8:c1::2")
	l.phone.IP("route", "add", "default", "via", "198.51.100.74")
	l.phone.IP("-6", "route", "add", "default", "via", "2001:db8:c7::2")
	l.core.IP("route", "add", "192.0.2.0/24", "via", "198.51.100.49")
	l.core.IP("-6", "route", "add", "2001:db8:ff::/64", "via", "2001:db8:c1::1")
	l.core.IP("-6", "route", "add", "2001:db8:7e::/64", "via", "2001:db8:c7::1")
	l.core.IP("addr", "add", tpFar4+"/32", "dev", "lo")
	l.core.IP("-6", "addr", "add", tpFar6+"/128", "dev", "lo")
	for _, n := range []*NS{l.isp, l.core, l.phone} {
		n.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	}
	// The phone's carrier NAT, IPv4 only, as a phone's is.
	nftOn(t, l.phone, "table ip carrier {\n\tchain post {\n\t\ttype nat hook postrouting priority 100;\n\t\toifname \"up0\" masquerade\n\t}\n}\n")
	for _, f := range both {
		serve(t, l.core, "tcp", joinPort(f.pick(tpFar4, tpFar6), 7000), "whoami")
	}
	l.cable = newUSBCable(t, l.b.NS)
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.default.keep_addr_on_down=1")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0", "tether0"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	l.lan.addrRows(x)
	x.Add("/ip/address", obj{"address": tpWAN4 + "/24", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": tpWAN6 + "/64", "interface": "wan0", "no-dad": true})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "INTERNET", "name": "out"})
	for _, f := range both {
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-zone": []string{"INTERNET"},
			"src-address": []string{f.pick("10.1.0.0/24", "2001:db8:1001::/64")}, "name": "out-" + f.name})
		// The primary: a static default with a check of its gateway.
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{f.pick("192.0.2.1", "2001:db8:ff::1")}, "check-gateway": "icmp"})
	}
	l.x = x
	return l
}

// phoneServer serves DHCPv4 and router advertisements on the phone's TAP device.
func (l *tetherLab) phoneServer(t *testing.T, tap string) (stop func()) {
	l.phone.IP("link", "set", tap, "up")
	l.phone.IP("addr", "add", tpPhone4+"/24", "dev", tap)
	l.phone.IP("-6", "addr", "add", tpPhone6+"/64", "dev", tap, "nodad")
	log := filepath.Join(l.dir, "srv", "phone.log")
	cmd := exec.Command("ip", "netns", "exec", l.phone.Name, "dnsmasq", "--no-daemon", "--port=0", "--interface="+tap, "--bind-interfaces",
		"--dhcp-range=203.0.113.10,203.0.113.50,2m", "--dhcp-option=3,"+tpPhone4, "--enable-ra", "--dhcp-range=2001:db8:7e::,ra-only,64",
		"--ra-param="+tap+",3", "--dhcp-leasefile="+filepath.Join(l.dir, "srv", "phone.leases"), "--log-dhcp", "--log-facility="+log,
		"--pid-file="+filepath.Join(l.dir, "srv", "phone.pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := false
	stop = func() {
		if !done {
			done = true
			cmd.Process.Kill()
			cmd.Wait()
		}
	}
	t.Cleanup(stop)
	return stop
}

func (l *tetherLab) phoneLog() string {
	b, _ := os.ReadFile(filepath.Join(l.dir, "srv", "phone.log"))
	return string(b)
}

// newPhone makes an emulated phone whose network side is the phone namespace's.
func (l *tetherLab) newPhone(t *testing.T, cfg usbphone.Config, tap string) *usbphone.Phone {
	t.Helper()
	p, err := usbphone.New(cfg, tap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	run(t, "ip", "link", "set", tap, "netns", l.phone.Name)
	return p
}

func (l *tetherLab) plug(t *testing.T, p *usbphone.Phone, mac string) {
	t.Helper()
	hw := macBytes(t, mac)
	l.cable.watch(mac)
	if err := p.Plug(hw); err != nil {
		t.Fatal(err)
	}
}

func macBytes(t *testing.T, s string) []byte {
	var b [6]byte
	if _, err := fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]); err != nil {
		t.Fatal(err)
	}
	return b[:]
}

// way asks the far host from the LAN, and says which way answered: wan0 (the box's own address),
// tether (the phone's carrier on IPv4, the box's address in the phone's prefix on IPv6), or none.
func (l *tetherLab) way(t *testing.T, f family) string {
	seen := ask(t, l.lan.ns, "tcp", joinPort(f.pick(tpFar4, tpFar6), 7000), "", 0)
	switch {
	case seen == "":
		return "none"
	case seen == f.pick(tpWAN4, tpWAN6):
		return "wan0"
	case seen == tpCarrier, strings.HasPrefix(seen, tpPrefix6):
		return "tether"
	}
	return "other " + seen
}

func (l *tetherLab) bothWay(t *testing.T, want string, within time.Duration, what string) time.Duration {
	t.Helper()
	start := time.Now()
	for _, f := range both {
		f := f
		got := ""
		if !poll(within, func() bool { got = l.way(t, f); return got == want }) {
			t.Fatalf("%s, %s: the far host is reached by %s, wanted %s\nbox links:\n%s\nphone's server:\n%s", what, f.name, got, want,
				l.b.NS.IP("-d", "addr"), l.phoneLog())
		}
	}
	return time.Since(start)
}

// The owner's outage flow (A-3077): the primary WAN up, a tether row made in advance with no phone,
// the primary cut, a phone plugged in: the LAN reaches the far host over the phone on both families,
// within a stated time. Unplugged, nothing; plugged back in with a new MAC and a new kernel name, the
// row follows it; each kind of phone works; the primary back takes over again.
//
// The control comes first: a phone plugged in with no row is down, has no address on either family,
// asks the phone's DHCP server nothing and passes nothing, and is shown as an unconfigured tether.
func TestUSBTetherStandbyBackupWAN(t *testing.T) {
	l := newTetherLab(t)
	x := l.x
	x.Commit()
	l.bothWay(t, "wan0", 40*time.Second, "all up")

	rndis := l.newPhone(t, usbphone.Config{Kind: usbphone.RNDIS, Vendor: 0x18d1, Product: 0x4ee3, Serial: "LAB0001", Manufacturer: "Lab", ProductName: "Android"}, "ptap0")
	stopServer := l.phoneServer(t, "ptap0")

	// The control: plugged in, no row.
	l.plug(t, rndis, "02:00:5e:10:00:01")
	var name string
	if !poll(20*time.Second, func() bool {
		for _, r := range l.b.Rows("/rest/interface") {
			if r["type"] == "usb-tether" {
				name = fmt.Sprint(r["name"])
				return true
			}
		}
		return false
	}) {
		t.Fatalf("the plugged-in phone isn't shown in /interface as a usb-tether: %v\n%s", l.b.Rows("/rest/interface"), l.b.NS.IP("link"))
	}
	time.Sleep(8 * time.Second) // RAs every 3 s, and a DHCP client would have asked by now
	for _, r := range l.b.Rows("/rest/interface") {
		if r["name"] == name && (r["dynamic"] != true || r["disabled"] != true) {
			t.Errorf("the unconfigured phone: %v", r)
		}
	}
	if out := l.b.NS.IP("link", "show", name); !strings.Contains(out, "state DOWN") || strings.Contains(out, ",UP") {
		t.Errorf("the unconfigured phone is not down:\n%s", out)
	}
	if out := l.b.NS.IP("addr", "show", "dev", name); strings.Contains(out, "inet") {
		t.Errorf("the unconfigured phone has an address:\n%s", out)
	}
	if strings.Contains(l.phoneLog(), "DHCPDISCOVER") {
		t.Errorf("the unconfigured phone asked for a lease:\n%s", l.phoneLog())
	}
	// Through the tether itself: the box's primary reaches the phone's carrier side on IPv6 by the far
	// end's routes, which says nothing about the tether. The same probe passes once it is configured.
	for _, f := range both {
		if _, err := l.b.NS.Try("ping", f.flag, "-c", "2", "-W", "1", "-I", name, f.pick(tpPhone4, tpPhone6)); err == nil {
			t.Errorf("%s: the box reaches the phone through an unconfigured tether", f.name)
		}
	}
	if tx := txPackets(l.b.NS, name); tx != 0 {
		t.Errorf("the unconfigured phone sent %d packets", tx)
	}
	// And the LAN goes by the primary, not the phone.
	l.bothWay(t, "wan0", 10*time.Second, "an unconfigured phone plugged in")
	if err := rndis.Unplug(); err != nil {
		t.Fatal(err)
	}

	// The standby row, made with no phone: present=no, no alarm.
	x = l.b.Begin()
	tid := x.Add("/interface/usb-tether", obj{"name": "tether0"})
	x.Add("/ip/dhcp-client", obj{"interface": "tether0", "default-route-distance": 5})
	x.Add("/ipv6/settings/interface", obj{"interface": "tether0", "accept-ra": "2"})
	x.Commit()
	until(t, 15*time.Second, "the standby: no device", func() (bool, string) {
		st := l.b.Status("/interface/usb-tether", tid)
		return st["present"] == false && st["state"] == "no-device", fmt.Sprint(st)
	})
	time.Sleep(3 * time.Second)
	if hasAlarm(l.b, "usb-tether-missing:tether0") {
		t.Errorf("a standby tether with no phone alarmed")
	}
	// Positive control of the alarm: expect-present=yes with no phone.
	x = l.b.Begin()
	x.Set("/interface/usb-tether", tid, obj{"expect-present": true})
	x.Commit()
	eventually(t, 20*time.Second, "usb-tether-missing:tether0", func() bool { return hasAlarm(l.b, "usb-tether-missing:tether0") })

	// The outage: the primary cut on both families.
	restore := mwCut(t, l.isp, "isp0")
	l.bothWay(t, "none", 40*time.Second, "the primary cut, no phone")

	// A phone plugged in, with a MAC of its own this time.
	t0 := time.Now()
	l.plug(t, rndis, "02:00:5e:10:00:02")
	l.bothWay(t, "tether", 60*time.Second, "the primary cut, the phone plugged in")
	took := time.Since(t0)
	for _, f := range both {
		if _, err := l.b.NS.Try("ping", f.flag, "-c", "2", "-W", "1", "-I", "tether0", f.pick(tpPhone4, tpPhone6)); err != nil {
			t.Errorf("%s: the probe through the configured tether fails, so its failure above says nothing", f.name)
		}
	}
	t.Logf("the LAN reached the far host over the phone on both families %s after it was plugged in", took.Round(100*time.Millisecond))
	st := l.b.Status("/interface/usb-tether", tid)
	if st["present"] != true || st["state"] != "running" || st["driver"] != "rndis_host" || st["usb-serial"] != "LAB0001" || st["mac-address"] != "02:00:5e:10:00:02" {
		t.Errorf("the tether's status: %v", st)
	}
	eventually(t, 20*time.Second, "the alarm to clear", func() bool { return !hasAlarm(l.b, "usb-tether-missing:tether0") })
	if took > 60*time.Second {
		t.Errorf("the tether took %s", took)
	}

	// Unplugged: nothing, and the alarm.
	rndis.Unplug()
	l.bothWay(t, "none", 30*time.Second, "the phone unplugged")
	eventually(t, 20*time.Second, "usb-tether-missing:tether0 after the unplug", func() bool { return hasAlarm(l.b, "usb-tether-missing:tether0") })

	// Plugged back in with another MAC and under another kernel name: the row follows it.
	l.plug(t, rndis, "02:00:5e:10:00:03")
	l.bothWay(t, "tether", 60*time.Second, "the phone back, a new MAC")
	if st := l.b.Status("/interface/usb-tether", tid); st["mac-address"] != "02:00:5e:10:00:03" {
		t.Errorf("after the replug: %v", st)
	}
	l.unmatchAndBack(t, tid)
	// A second phone while the row has one: the row keeps its own, and the second stays unconfigured.
	second := l.newPhone(t, usbphone.Config{Kind: usbphone.NCM, Vendor: 0x18d1, Product: 0x4eeb, Serial: "LAB0009", Manufacturer: "Lab", ProductName: "Second"}, "ptap9")
	l.plug(t, second, "02:00:5e:10:00:09")
	var other string
	until(t, 30*time.Second, "the second phone shown and listed", func() (bool, string) {
		other = ""
		for _, r := range l.b.Rows("/rest/interface") {
			if r["type"] == "usb-tether" && r["name"] != "tether0" {
				other = fmt.Sprint(r["name"])
			}
		}
		st := l.b.Status("/interface/usb-tether", tid)
		return other != "" && len(fmt.Sprint(st["also-matching"])) > 2, fmt.Sprint(st)
	})
	time.Sleep(5 * time.Second)
	if st := l.b.Status("/interface/usb-tether", tid); st["mac-address"] != "02:00:5e:10:00:03" || st["driver"] != "rndis_host" {
		t.Errorf("the second phone took the row over: %v", st)
	}
	if out := l.b.NS.IP("link", "show", other); !strings.Contains(out, "state DOWN") {
		t.Errorf("the second phone is not down:\n%s", out)
	}
	if out := l.b.NS.IP("addr", "show", "dev", other); strings.Contains(out, "inet") {
		t.Errorf("the second phone has an address:\n%s", out)
	}
	l.bothWay(t, "tether", 10*time.Second, "a second phone plugged in")
	second.Unplug()
	rndis.Unplug()
	stopServer()
	rndis.Close()

	// Each other kind of phone, through the same row: NCM, and an iPhone-style device, whose network
	// configuration the box selects.
	for i, c := range []usbphone.Config{
		{Kind: usbphone.NCM, Vendor: 0x18d1, Product: 0x4eeb, Serial: "LAB0002", Manufacturer: "Lab", ProductName: "Android NCM"},
		{Kind: usbphone.IPhone, Vendor: 0x05ac, Product: 0x12a8, Serial: "LAB0003", Manufacturer: "Lab", ProductName: "iPhone-style"},
	} {
		tap := fmt.Sprintf("ptap%d", i+1)
		if c.Kind == usbphone.NCM {
			// A driver knob of NCM's, written to the device once it's there and read from the driver.
			x = l.b.Begin()
			x.Set("/interface/usb-tether", tid, obj{"ncm-tx-timer": 500})
			x.Commit()
		}
		p := l.newPhone(t, c, tap)
		stopServer = l.phoneServer(t, tap)
		l.plug(t, p, fmt.Sprintf("02:00:5e:20:00:%02x", i+1))
		l.bothWay(t, "tether", 90*time.Second, string(c.Kind)+" phone")
		st := l.b.Status("/interface/usb-tether", tid)
		t.Logf("%s: %v", c.Kind, st)
		want := map[usbphone.Kind]string{usbphone.NCM: "cdc_ncm", usbphone.IPhone: "ipheth"}[c.Kind]
		if st["driver"] != want {
			t.Errorf("%s: driver %v", c.Kind, st["driver"])
		}
		if c.Kind == usbphone.NCM {
			until(t, 10*time.Second, "ncm-tx-timer in the driver", func() (bool, string) {
				v, _ := l.b.NS.Try("cat", "/sys/class/net/tether0/cdc_ncm/tx_timer_usecs")
				return strings.TrimSpace(v) == "500", v
			})
		}
		if c.Kind == usbphone.IPhone && fmt.Sprint(st["usb-configuration"]) != "4" {
			t.Errorf("the iPhone-style device's configuration: %v", st["usb-configuration"])
		}
		p.Unplug()
		l.bothWay(t, "none", 30*time.Second, string(c.Kind)+" phone unplugged")
		stopServer()
		p.Close()
	}

	// The primary back.
	restore()
	l.bothWay(t, "wan0", 60*time.Second, "the primary back")
}

// kLink is one link as ip -j link show has it.
type kLink struct {
	Name  string   `json:"ifname"`
	Index int      `json:"ifindex"`
	Flags []string `json:"flags"`
}

// linkAt reads the box's link with this index from the kernel, whatever its name.
func (l *tetherLab) linkAt(t *testing.T, idx int) (kLink, bool) {
	t.Helper()
	var ls []kLink
	if err := json.Unmarshal([]byte(l.b.NS.IP("-j", "link", "show")), &ls); err != nil {
		t.Fatal(err)
	}
	for _, k := range ls {
		if k.Index == idx {
			return k, true
		}
	}
	return kLink{}, false
}

// dhcpcdOn says whether a dhcpcd runs whose command line names the interface: dhcpcd retitles itself
// with it, and the box starts it with it last.
func dhcpcdOn(name string) bool {
	ps, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range ps {
		b, _ := os.ReadFile(p)
		args := strings.Fields(strings.ReplaceAll(string(b), "\x00", " "))
		if len(args) > 0 && strings.Contains(args[0], "dhcpcd") && slices.Contains(args, name) {
			return true
		}
	}
	return false
}

// dispatchMaps are the ruleset's interface dispatch lines (iifname and oifname vmaps).
func (l *tetherLab) dispatchMaps(t *testing.T) []string {
	t.Helper()
	rs, err := l.b.NS.Try("nft", "list", "ruleset")
	if err != nil {
		t.Fatalf("nft list ruleset: %v %s", err, rs)
	}
	var out []string
	for _, line := range strings.Split(rs, "\n") {
		if strings.Contains(line, "ifname vmap") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

// TETHER-UNMATCH-LIVE-1 (A-3115): the row edited so the running phone no longer matches it takes the
// phone out of service with no reboot: no longer tether0 but a usbN, down, no address of either family,
// no route through it, no dhcpcd, the kernel's default accept_ra, named in no dispatch map, and the
// LAN reaches nothing through it; edited back, the same device (by index) is tether0 again, up, with
// its lease and SLAAC address, and carries the LAN again. The positive control comes first: an edit
// that still matches the phone leaves it as it was. The primary is cut throughout, so "tether" and
// "none" from the LAN say which it is on both families.
func (l *tetherLab) unmatchAndBack(t *testing.T, tid string) {
	t.Helper()
	idx := l.b.NS.Index("tether0")
	lanIdx, wanIdx := l.b.NS.Index("lan0"), l.b.NS.Index("wan0")
	ruleLine := func(name string) []string {
		var hit []string
		for _, m := range l.dispatchMaps(t) {
			if strings.Contains(m, `"`+name+`"`) {
				hit = append(hit, m)
			}
		}
		return hit
	}
	// The reads the out-of-service checks use, each shown to see the configured tether first.
	if len(ruleLine("tether0")) == 0 {
		t.Fatalf("no dispatch map names tether0 while it is configured, so their reading says nothing:\n%s", strings.Join(l.dispatchMaps(t), "\n"))
	}
	if !dhcpcdOn("tether0") {
		t.Fatalf("no dhcpcd names tether0 while it is configured, so the check of it says nothing")
	}
	if v := l.b.NS.Sysctl("net.ipv6.conf.tether0.accept_ra"); v != "2" {
		t.Fatalf("tether0's accept_ra is %s while configured, wanted 2", v)
	}
	v4Before := ""
	for _, a := range l.b.NS.Addrs("tether0") {
		if strings.HasPrefix(a, "203.0.113.") {
			v4Before = a
		}
	}
	if v4Before == "" {
		t.Fatalf("the configured tether has no lease: %v", l.b.NS.Addrs("tether0"))
	}

	// Positive control: the match made explicit, and still the phone's. Nothing changes.
	x := l.b.Begin()
	x.Set("/interface/usb-tether", tid, obj{"vendor-id": "18d1", "product-id": "4ee3", "protocol": "rndis"})
	x.Commit()
	time.Sleep(6 * time.Second)
	if k, ok := l.linkAt(t, idx); !ok || k.Name != "tether0" || !slices.Contains(k.Flags, "UP") {
		t.Fatalf("a row that still matches let go of its phone: %+v", k)
	}
	if !slices.Contains(l.b.NS.Addrs("tether0"), v4Before) {
		t.Errorf("a row that still matches lost its lease %s: %v", v4Before, l.b.NS.Addrs("tether0"))
	}
	l.bothWay(t, "tether", 10*time.Second, "the row edited and still matching")
	if st := l.b.Status("/interface/usb-tether", tid); st["state"] != "running" {
		t.Errorf("the still-matching row: %v", st)
	}

	// The edit that unmatches it.
	x = l.b.Begin()
	x.Set("/interface/usb-tether", tid, obj{"product-id": "ffff"})
	t0 := time.Now()
	x.Commit()
	var gone kLink
	until(t, 30*time.Second, "the unmatched phone named back and down", func() (bool, string) {
		k, ok := l.linkAt(t, idx)
		gone = k
		return ok && k.Name != "tether0" && !slices.Contains(k.Flags, "UP"), fmt.Sprintf("%+v", k)
	})
	name := gone.Name
	t.Logf("unmatched: index %d is %s, down, %s after the commit was sent", idx, name, time.Since(t0).Round(100*time.Millisecond))
	if !strings.HasPrefix(name, "usb") || strings.TrimLeft(name[3:], "0123456789") != "" || name == "usb" {
		t.Errorf("the unmatched phone is named %q, wanted the kernel's usbN", name)
	}
	if l.b.NS.Has("tether0") {
		t.Errorf("an interface named tether0 is still there:\n%s", l.b.NS.IP("link"))
	}
	l.bothWay(t, "none", 30*time.Second, "the row no longer matching the phone")
	until(t, 30*time.Second, "no dhcpcd for tether0", func() (bool, string) { return !dhcpcdOn("tether0") && !dhcpcdOn(name), "" })
	if a := l.b.NS.Addrs(name); len(a) != 0 {
		t.Errorf("the unmatched phone has addresses: %v", a)
	}
	for _, f := range both {
		if r := strings.TrimSpace(l.b.NS.IP(f.flag, "route", "show", "table", "all", "dev", name)); r != "" {
			t.Errorf("%s: routes through the unmatched phone:\n%s", f.name, r)
		}
	}
	if hit := ruleLine(name); len(hit) != 0 {
		t.Errorf("a dispatch map names the unmatched phone %s:\n%s", name, strings.Join(hit, "\n"))
	}
	if rs, _ := l.b.NS.Try("nft", "list", "ruleset"); strings.Contains(rs, `"`+name+`"`) {
		t.Errorf("the ruleset names the unmatched phone %s", name)
	}
	until(t, 30*time.Second, "the kernel's default accept_ra on the unmatched phone", func() (bool, string) {
		got, want := l.b.NS.Sysctl("net.ipv6.conf."+name+".accept_ra"), l.b.NS.Sysctl("net.ipv6.conf.default.accept_ra")
		return got == want, "accept_ra " + got + ", default " + want
	})
	tx := txPackets(l.b.NS, name)
	time.Sleep(8 * time.Second) // RAs every 3 s, and a client would solicit or ask in this time
	if n := txPackets(l.b.NS, name); n != tx {
		t.Errorf("the unmatched phone sent %d packets", n-tx)
	}
	for _, f := range both {
		if _, err := l.b.NS.Try("ping", f.flag, "-c", "2", "-W", "1", "-I", name, f.pick(tpPhone4, tpPhone6)); err == nil {
			t.Errorf("%s: the box reaches the phone through the unmatched device", f.name)
		}
	}
	st := l.b.Status("/interface/usb-tether", tid)
	if st["state"] != "no-device" || st["present"] != false {
		t.Errorf("the unmatched row's status: %v", st)
	}
	eventually(t, 20*time.Second, "usb-tether-missing:tether0 for the unmatched row", func() bool { return hasAlarm(l.b, "usb-tether-missing:tether0") })
	shown := false
	for _, r := range l.b.Rows("/rest/interface") {
		if r["name"] == name {
			shown = r["type"] == "usb-tether" && r["dynamic"] == true
		}
	}
	if !shown {
		t.Errorf("the unmatched phone isn't shown as a dynamic usb-tether: %v", l.b.Rows("/rest/interface"))
	}
	// The other interfaces were not disturbed.
	for n, want := range map[string]int{"lan0": lanIdx, "wan0": wanIdx} {
		if k, ok := l.linkAt(t, want); !ok || k.Name != n || !slices.Contains(k.Flags, "UP") {
			t.Errorf("%s was disturbed: %+v", n, k)
		}
	}

	// Edited back: the same device is the row's again, with no replug.
	x = l.b.Begin()
	x.Set("/interface/usb-tether", tid, obj{"product-id": "4ee3"})
	t0 = time.Now()
	x.Commit()
	l.bothWay(t, "tether", 60*time.Second, "the row matching the phone again")
	t.Logf("matched again: the LAN reaches the far host over the phone on both families %s after the commit was sent", time.Since(t0).Round(100*time.Millisecond))
	if k, ok := l.linkAt(t, idx); !ok || k.Name != "tether0" || !slices.Contains(k.Flags, "UP") {
		t.Fatalf("the phone matched again: %+v", k)
	}
	until(t, 30*time.Second, "tether0's lease, SLAAC address and default routes back", func() (bool, string) {
		has4, has6 := false, false
		for _, a := range l.b.NS.Addrs("tether0") {
			has4 = has4 || strings.HasPrefix(a, "203.0.113.")
			has6 = has6 || strings.HasPrefix(a, tpPrefix6)
		}
		r4 := l.b.NS.IP("-4", "route", "show", "table", "all", "default", "dev", "tether0")
		r6 := l.b.NS.IP("-6", "route", "show", "table", "all", "default", "dev", "tether0")
		return has4 && has6 && strings.Contains(r4, tpPhone4) && strings.Contains(r6, "via fe80:") && dhcpcdOn("tether0"),
			fmt.Sprintf("addrs %v, v4 %q, v6 %q, dhcpcd %v", l.b.NS.Addrs("tether0"), r4, r6, dhcpcdOn("tether0"))
	})
	if v := l.b.NS.Sysctl("net.ipv6.conf.tether0.accept_ra"); v != "2" {
		t.Errorf("tether0's accept_ra is %s after the match came back", v)
	}
	if len(ruleLine("tether0")) == 0 {
		t.Errorf("no dispatch map names tether0 after the match came back")
	}
	if st := l.b.Status("/interface/usb-tether", tid); st["state"] != "running" || st["present"] != true {
		t.Errorf("the row matching again: %v", st)
	}
	eventually(t, 20*time.Second, "the alarm to clear after the match came back", func() bool { return !hasAlarm(l.b, "usb-tether-missing:tether0") })
	// The match fields back to "any phone", which the rest of the test uses.
	x = l.b.Begin()
	x.Set("/interface/usb-tether", tid, obj{"vendor-id": nil, "product-id": nil, "protocol": nil})
	x.Commit()
	l.bothWay(t, "tether", 30*time.Second, "the row back to any phone")
}
