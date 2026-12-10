//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// Router advertisements, M7. IPv6 is the whole of this: IPv4 has no router advertisements,
// so nothing here has an IPv4 half. Everything is read from what a host receives, parsed
// from a capture, and what its kernel made of it, never from the box's own view, with the
// box's status checked against both.

func init() {
	coveredBy(map[string]string{
		"/ipv6/nd interface":                       "TestRAAdvertisesWhatItSays",
		"/ipv6/nd advertise":                       "TestRAAdvertisesWhatItSays, by its effect on a second entry",
		"/ipv6/nd managed-address-configuration":   "TestRAAdvertisesWhatItSays",
		"/ipv6/nd other-configuration":             "TestRAAdvertisesWhatItSays",
		"/ipv6/nd reachable-time":                  "TestRAAdvertisesWhatItSays",
		"/ipv6/nd retransmit-interval":             "TestRAAdvertisesWhatItSays",
		"/ipv6/nd hop-limit":                       "TestRAAdvertisesWhatItSays",
		"/ipv6/nd ra-lifetime":                     "TestRAAdvertisesWhatItSays",
		"/ipv6/nd ra-preference":                   "TestRAAdvertisesWhatItSays",
		"/ipv6/nd ra-interval":                     "TestRAAdvertisesWhatItSays, by the gap between RAs",
		"/ipv6/nd mtu":                             "TestRAAdvertisesWhatItSays",
		"/ipv6/nd advertise-mac-address":           "TestRAAdvertisesWhatItSays",
		"/ipv6/nd advertise-dns":                   "TestRAAdvertisesWhatItSays",
		"/ipv6/nd dns":                             "TestRAAdvertisesWhatItSays",
		"/ipv6/nd dns-lifetime":                    "TestRAAdvertisesWhatItSays",
		"/ipv6/nd dnssl":                           "TestRAAdvertisesWhatItSays",
		"/ipv6/nd dnssl-lifetime":                  "TestRAAdvertisesWhatItSays",
		"/ipv6/nd route":                           "TestRAAdvertisesWhatItSays",
		"/ipv6/nd route-lifetime":                  "TestRAAdvertisesWhatItSays",
		"/ipv6/nd route-preference":                "TestRAAdvertisesWhatItSays",
		"/ipv6/nd advertise-pool-route":            "TestRAAdvertisesWhatItSays",
		"/ipv6/nd remove-adv-on-exit":              "TestRAReloadKeepsHosts",
		"/ipv6/nd pref64":                          "TestRAAdvertisesWhatItSays",
		"/ipv6/nd pref64-lifetime":                 "TestRAAdvertisesWhatItSays",
		"/ipv6/nd captive-portal-url":              "TestRAAdvertisesWhatItSays",
		"/ipv6/nd comment":                         "stored by the control plane only",
		"/ipv6/nd disabled":                        "TestRAReloadKeepsHosts: a zero-lifetime RA, then nothing",
		"/ipv6/nd/prefix prefix":                   "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix from-pool":                "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix subnet-id":                "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix interface":                "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix on-link":                  "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix autonomous":               "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix valid-lifetime":           "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix preferred-lifetime":       "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix decrement-lifetimes":      "TestRAAdvertisesWhatItSays",
		"/ipv6/nd/prefix deprecate-on-remove":      "TestRARemovedPrefixDeprecates",
		"/ipv6/nd/prefix deprecate-for":            "TestRARemovedPrefixDeprecates",
		"/ipv6/nd/prefix deprecate-valid-lifetime": "TestRARemovedPrefixDeprecates",
		"/ipv6/nd/prefix comment":                  "stored by the control plane only",
		"/ipv6/nd/prefix disabled":                 "TestRARemovedPrefixDeprecates",
		"/ipv6/address advertise":                  "TestRAAdvertisesWhatItSays: yes, no and auto",
	})
}

// raPIO is a prefix information option.
type raPIO struct {
	Prefix           string
	OnLink, Auto     bool
	Router, PD       bool
	Written          string // the prefix field as sent, its host bits too
	Valid, Preferred uint32
}

// raOpt is an option with a lifetime: a route, DNS servers, a search list.
type raOpt struct {
	What     string
	Lifetime uint32
	Pref     int
}

// raPacket is one RA, as it was on the wire.
type raPacket struct {
	At                 time.Time
	Src                string
	HopLimit           int
	Managed, Other     bool
	RouterPref         int
	Lifetime           int
	Reachable, Retrans uint32
	MTU                uint32
	SourceLL           bool
	Prefixes           []raPIO
	Routes             []raOpt
	DNS                []raOpt
	DNSSL              []raOpt
	Pref64             []raOpt
	Portal             string
	Dst                string
	Interval           uint32
}

func (p raPacket) prefix(s string) (raPIO, bool) {
	for _, x := range p.Prefixes {
		if x.Prefix == s {
			return x, true
		}
	}
	return raPIO{}, false
}

func optOf(list []raOpt, what string) (raOpt, bool) {
	for _, x := range list {
		if x.What == what {
			return x, true
		}
	}
	return raOpt{}, false
}

// captureRAs captures RAs on dev, and parses them when stopped.
func captureRAs(t testing.TB, n *NS, dev string) (stop func() []raPacket) {
	t.Helper()
	file := filepath.Join(os.TempDir(), fmt.Sprintf("fwra%s%d.pcap", runTag, nsCounter.Add(1)))
	t.Cleanup(func() { os.Remove(file) })
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "-n", "--immediate-mode", "-U", "-Z", "root", "-w", file, "-i", dev, "icmp6 and ip6[40] == 134")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "listening on") {
				close(started)
				break
			}
		}
		io.Copy(io.Discard, stderr)
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("tcpdump on %s didn't start", dev)
	}
	return func() []raPacket {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGINT)
		cmd.Wait()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return parseRAs(t, data)
	}
}

// parseRAs reads the RAs in a pcap of any link type ipOf knows: Ethernet, or a PPP interface's
// or the "any" device's cooked headers.
func parseRAs(t testing.TB, data []byte) []raPacket {
	t.Helper()
	linkType, frames := readPcap(t, data)
	var out []raPacket
	for _, f := range frames {
		ip := ipOf(linkType, f.Data)
		if len(ip) < 40+16 || ip[0]>>4 != 6 {
			continue
		}
		if ip[6] != 58 {
			continue
		}
		icmp := ip[40:]
		if icmp[0] != 134 {
			continue
		}
		src := netip.AddrFrom16([16]byte(ip[8:24]))
		p := raPacket{At: f.At, Src: src.String(), Dst: netip.AddrFrom16([16]byte(ip[24:40])).String(), HopLimit: int(icmp[4]),
			Managed: icmp[5]&0x80 != 0, Other: icmp[5]&0x40 != 0, RouterPref: int(icmp[5]>>3) & 3,
			Lifetime: int(binary.BigEndian.Uint16(icmp[6:])), Reachable: binary.BigEndian.Uint32(icmp[8:]), Retrans: binary.BigEndian.Uint32(icmp[12:])}
		for o := 16; o+2 <= len(icmp); {
			l := int(icmp[o+1]) * 8
			if l == 0 || o+l > len(icmp) {
				break
			}
			b := icmp[o : o+l]
			switch b[0] {
			case 1:
				p.SourceLL = true
			case 3:
				pr := netip.PrefixFrom(netip.AddrFrom16([16]byte(b[16:32])), int(b[2]))
				p.Prefixes = append(p.Prefixes, raPIO{Prefix: pr.Masked().String(), Written: pr.String(), OnLink: b[3]&0x80 != 0, Auto: b[3]&0x40 != 0, Router: b[3]&0x20 != 0, PD: b[3]&0x10 != 0,
					Valid: binary.BigEndian.Uint32(b[4:]), Preferred: binary.BigEndian.Uint32(b[8:])})
			case 7:
				p.Interval = binary.BigEndian.Uint32(b[4:])
			case 5:
				p.MTU = binary.BigEndian.Uint32(b[4:])
			case 24:
				var a [16]byte
				copy(a[:], b[8:])
				pr := netip.PrefixFrom(netip.AddrFrom16(a), int(b[2])).Masked()
				p.Routes = append(p.Routes, raOpt{What: pr.String(), Lifetime: binary.BigEndian.Uint32(b[4:]), Pref: int(b[3]>>3) & 3})
			case 25:
				for i := 8; i+16 <= l; i += 16 {
					p.DNS = append(p.DNS, raOpt{What: netip.AddrFrom16([16]byte(b[i : i+16])).String(), Lifetime: binary.BigEndian.Uint32(b[4:])})
				}
			case 31:
				var names []string
				var label []string
				for i := 8; i < l; {
					n := int(b[i])
					i++
					if n == 0 {
						if len(label) > 0 {
							names = append(names, strings.Join(label, "."))
						}
						label = nil
						continue
					}
					if i+n > l {
						break
					}
					label = append(label, string(b[i:i+n]))
					i += n
				}
				for _, nm := range names {
					p.DNSSL = append(p.DNSSL, raOpt{What: nm, Lifetime: binary.BigEndian.Uint32(b[4:])})
				}
			case 37:
				p.Portal = strings.TrimRight(string(b[2:]), "\x00")
			case 38:
				v := binary.BigEndian.Uint16(b[2:])
				lengths := []int{96, 64, 56, 48, 40, 32}
				plc := int(v & 7)
				if plc < len(lengths) {
					var a [16]byte
					copy(a[:12], b[4:16])
					pr := netip.PrefixFrom(netip.AddrFrom16(a), lengths[plc]).Masked()
					p.Pref64 = append(p.Pref64, raOpt{What: pr.String(), Lifetime: uint32(v>>3) * 8})
				}
			}
			o += l
		}
		out = append(out, p)
	}
	return out
}

// v6Addr is an address as a host's kernel holds it.
type v6Addr struct {
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
	Valid     uint32 `json:"valid_life_time"`
	Preferred uint32 `json:"preferred_life_time"`
	Protocol  string `json:"protocol"`
}

// hostAddrs reads a host's global IPv6 addresses, as its kernel made them.
func hostAddrs(t testing.TB, n *NS, dev string) map[string]v6Addr {
	t.Helper()
	var out []struct {
		AddrInfo []v6Addr `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(n.IP("-6", "-j", "addr", "show", "dev", dev, "scope", "global")), &out); err != nil {
		t.Fatal(err)
	}
	m := map[string]v6Addr{}
	for _, l := range out {
		for _, a := range l.AddrInfo {
			p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
			if err != nil {
				continue
			}
			p = p.Masked()
			m[p.String()] = a
		}
	}
	return m
}

func hostRoute(n *NS, dst string) string {
	out, _ := n.Try("ip", "-6", "route", "show", dst)
	return strings.TrimSpace(out)
}

// raLab is a box advertising on lan0, and a host on the far end of it, h0.
type raLab struct {
	b    *Box
	host *NS
}

func newRALab(t *testing.T) *raLab {
	b := newBox(t, "ra")
	host := newNS(t, "host")
	veth(t, b.NS, "lan0", host, "h0")
	host.Run("sysctl", "-qw", "net.ipv6.conf.h0.accept_ra=1", "net.ipv6.conf.h0.accept_ra_rt_info_max_plen=64", "net.ipv6.conf.h0.accept_ra_pinfo=1")
	// radvd drops to its own user, as shipped, and rereads its config as that user on a reload,
	// so the way down to it has to be open, as /run is on the box.
	if err := os.Chmod(b.dir, 0o711); err != nil {
		t.Fatal(err)
	}
	b.Start()
	return &raLab{b: b, host: host}
}

// waitRA captures until an RA arrives that satisfies ok, or fails.
func (l *raLab) waitRA(t *testing.T, d time.Duration, what string, ok func(raPacket) bool) raPacket {
	t.Helper()
	deadline := time.Now().Add(d)
	var last []raPacket
	for time.Now().Before(deadline) {
		stop := captureRAs(t, l.host, "h0")
		time.Sleep(2 * time.Second)
		for _, p := range stop() {
			last = append(last, p)
			if ok(p) {
				return p
			}
		}
	}
	t.Fatalf("no RA %s in %s: saw %d, last %+v", what, d, len(last), lastOf(last))
	return raPacket{}
}

func lastOf(l []raPacket) any {
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

func (l *raLab) radvdPid(t testing.TB) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(l.b.dir, "wan", "radvd", "radvd.pid"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// What every entry here asks for, read from the wire and from the host's kernel. An address
// with advertise=no and an entry with advertise=no are the controls: they're configured and
// must not go out, beside what does.
func TestRAAdvertisesWhatItSays(t *testing.T) {
	l := newRALab(t)
	veth(t, l.b.NS, "lan1", newNS(t, "host2"), "h1")
	x := l.b.Begin()
	x.Add("/ipv6/pool", obj{"name": "ula", "prefix": "fd00:db8:5::/48"})
	x.Add("/ipv6/pool", obj{"name": "far", "prefix": "fd00:db8:77::/48"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "ula", "subnet-id": "1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:2::1/64", "interface": "lan0", "advertise": "no"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:6:100::1/56", "interface": "lan0", "advertise": "yes"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:6:200::1/56", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:7:1::1/64", "interface": "lan1"})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-5", "ra-lifetime": 600, "default-router": "always", "ra-preference": "high", "hop-limit": 32,
		"other-configuration": true, "reachable-time": 30000, "retransmit-interval": 1500, "mtu": 1400,
		"dns": []string{"lan0@ula"}, "dns-lifetime": 900, "dnssl": []string{"lan.example.net"}, "dnssl-lifetime": 800,
		"route": []string{"2001:db8:9::/48", "far"}, "route-lifetime": 700, "route-preference": "low",
		"pref64": "64:ff9b::/96", "pref64-lifetime": 640, "captive-portal-url": "https://portal.example.net/api"})
	pfx := x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:1::/64", "valid-lifetime": 3600, "preferred-lifetime": 1800})
	x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "from-pool": "ula", "subnet-id": "9", "autonomous": false, "on-link": false, "valid-lifetime": 3000, "preferred-lifetime": 1000, "decrement-lifetimes": true})
	x.Add("/ipv6/nd", obj{"interface": "lan1", "advertise": false})
	x.Commit()
	p := l.waitRA(t, 15*time.Second, "from the box", func(p raPacket) bool { return len(p.Prefixes) > 0 })
	if p.Lifetime != 600 || p.HopLimit != 32 || !p.Other || p.Managed || p.RouterPref != 1 || p.Reachable != 30000 || p.Retrans != 1500 || p.MTU != 1400 || !p.SourceLL {
		t.Errorf("the RA's header and MTU: %+v", p)
	}
	if x, ok := p.prefix("2001:db8:5:1::/64"); !ok || x.Valid != 3600 || x.Preferred != 1800 || !x.OnLink || !x.Auto {
		t.Errorf("the literal prefix row: %+v %v", x, ok)
	}
	if x, ok := p.prefix("fd00:db8:5:1::/64"); !ok || x.Valid != 86400 || x.Preferred != 14400 || !x.Auto {
		t.Errorf("the address from the ULA pool, with an address's defaults: %+v %v", x, ok)
	}
	if x, ok := p.prefix("fd00:db8:5:9::/64"); !ok || x.Auto || x.OnLink || x.Valid > 3000 || x.Valid < 2900 || x.Preferred > 1000 {
		t.Errorf("the pool's piece 9, with no flags, counting down: %+v %v", x, ok)
	}
	if x, ok := p.prefix("2001:db8:6:100::/56"); !ok || x.Auto {
		t.Errorf("a /56 with advertise=yes goes out, and not autonomous: %+v %v", x, ok)
	}
	if _, ok := p.prefix("2001:db8:5:2::/64"); ok {
		t.Error("advertise=no went out")
	}
	if _, ok := p.prefix("2001:db8:6:200::/56"); ok {
		t.Error("advertise=auto on a /56 went out")
	}
	if d, ok := optOf(p.DNS, "fd00:db8:5:1::1"); !ok || d.Lifetime != 900 {
		t.Errorf("RDNSS lan0@ula: %+v", p.DNS)
	}
	if d, ok := optOf(p.DNSSL, "lan.example.net"); !ok || d.Lifetime != 800 {
		t.Errorf("DNSSL: %+v", p.DNSSL)
	}
	if d, ok := optOf(p.Routes, "2001:db8:9::/48"); !ok || d.Lifetime != 700 || d.Pref != 3 {
		t.Errorf("a literal route, low preference: %+v", p.Routes)
	}
	if d, ok := optOf(p.Routes, "fd00:db8:77::/48"); !ok || d.Lifetime != 700 {
		t.Errorf("a pool named in route: %+v", p.Routes)
	}
	if d, ok := optOf(p.Routes, "fd00:db8:5::/48"); !ok || d.Lifetime != 700 {
		t.Errorf("advertise-pool-route, for the pool the ULA prefix comes from: %+v", p.Routes)
	}
	if d, ok := optOf(p.Pref64, "64:ff9b::/96"); !ok || d.Lifetime != 640 {
		t.Errorf("PREF64: %+v", p.Pref64)
	}
	if p.Portal != "https://portal.example.net/api" {
		t.Errorf("captive portal: %q", p.Portal)
	}
	// The gap between unsolicited RAs keeps to ra-interval: none closer than 3 s, none further
	// than 5, after the first few, which radvd sends faster.
	stop := captureRAs(t, l.host, "h0")
	time.Sleep(14 * time.Second)
	got := stop()
	if len(got) < 3 {
		t.Fatalf("%d RAs in 14 s with ra-interval 3-5", len(got))
	}
	for i := 1; i < len(got); i++ {
		if gap := got[i].At.Sub(got[i-1].At); gap < 2500*time.Millisecond || gap > 5100*time.Millisecond {
			t.Errorf("a gap of %s with ra-interval 3-5", gap)
		}
	}
	// The host's kernel made what the RA said: SLAAC in the autonomous /64s, not in piece 9.
	addrs := hostAddrs(t, l.host, "h0")
	if a, ok := addrs["2001:db8:5:1::/64"]; !ok || a.Valid > 3600 || a.Preferred > 1800 || a.Preferred < 1700 {
		t.Errorf("host's address in the literal prefix: %+v %v", a, ok)
	}
	if _, ok := addrs["fd00:db8:5:1::/64"]; !ok {
		t.Errorf("no address in the ULA: %+v", addrs)
	}
	if _, ok := addrs["fd00:db8:5:9::/64"]; ok {
		t.Error("an address in a prefix advertised with autonomous=no")
	}
	if !strings.Contains(hostRoute(l.host, "default"), "via fe80::") || !strings.Contains(hostRoute(l.host, "default"), "mtu 1400") {
		t.Errorf("host's default route: %s", hostRoute(l.host, "default"))
	}
	for _, dst := range []string{"2001:db8:9::/48", "fd00:db8:5::/48", "fd00:db8:77::/48"} {
		if !strings.Contains(hostRoute(l.host, dst), "proto ra") {
			t.Errorf("host's route to %s: %q", dst, hostRoute(l.host, dst))
		}
	}
	// lan1's entry doesn't advertise, so nothing went out there, though its address is set.
	if c := l.b.NS.Run("cat", "/proc/net/dev_snmp6/lan1"); !regexpZero(c) {
		t.Errorf("lan1 sent RAs with advertise=no:\n%s", c)
	}
	// Status says the same.
	st := l.b.Status("/ipv6/nd", "lan0")
	if st["state"] != "running" || toInt(st["ras-sent"]) < 3 || st["last-ra-sent"] == "" || st["last-ra-sent"] == nil {
		t.Errorf("status: %+v", st)
	}
	if s := fmt.Sprint(st["advertised-prefixes"]); !strings.Contains(s, "2001:db8:5:1::/64 valid 3600 preferred 1800") {
		t.Errorf("advertised-prefixes: %s", s)
	}
	if s := l.b.Status("/ipv6/nd", "lan1"); s["state"] != "not-advertising" || toInt(s["ras-sent"]) != 0 {
		t.Errorf("lan1's status: %+v", s)
	}
	// Every status field the schema declares is there, on each object.
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for path, sel := range map[string]string{"/ipv6/nd": "lan0", "/ipv6/nd/prefix": pfx} {
		st := l.b.Status(path, sel)
		for _, f := range reg.Object(path).Status {
			if _, ok := st[f.Name]; !ok {
				t.Errorf("%s status has no %s", path, f.Name)
			}
		}
	}
	if st := l.b.Status("/ipv6/nd/prefix", pfx); st["state"] != "advertised" || st["on-interface"] != true {
		t.Errorf("a prefix row's status: %+v", st)
	}
}

func regexpZero(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "Icmp6OutRouterAdvertisements" {
			return f[1] == "0"
		}
	}
	return false
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	}
	return -1
}

func zeroLifetime(p raPacket) string {
	switch {
	case p.Lifetime == 0:
		return "router lifetime 0"
	}
	for _, x := range p.Prefixes {
		if x.Preferred == 0 || x.Valid == 0 {
			return "prefix " + x.Prefix + " at 0"
		}
	}
	for _, x := range append(append(p.DNS, p.DNSSL...), p.Routes...) {
		if x.Lifetime == 0 {
			return x.What + " at 0"
		}
	}
	return ""
}

// T-RA-2: a reload, and radvd dying and being started again, take nothing from hosts: no RA
// with a zero lifetime, the host keeps its default route, and a reload keeps radvd's pid. The
// control is removing the entry, which does send zero lifetimes, and the host's default goes.
func TestRAReloadKeepsHosts(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	nd := x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "default-router": "always", "dns": []string{"2001:db8:5:1::1"}, "dnssl": []string{"a.example.net"}})
	x.Commit()
	l.waitRA(t, 15*time.Second, "with the prefix", func(p raPacket) bool { _, ok := p.prefix("2001:db8:5:1::/64"); return ok })
	eventually(t, 10*time.Second, "the host's default route", func() bool { return strings.Contains(hostRoute(l.host, "default"), "via fe80::") })
	pid := l.radvdPid(t)
	if pid == 0 {
		t.Fatal("no radvd pid file")
	}
	stop := captureRAs(t, l.host, "h0")
	// A change that reloads.
	x = l.b.Begin()
	x.Set("/ipv6/nd", nd, obj{"dnssl": []string{"b.example.net"}})
	x.Commit()
	time.Sleep(6 * time.Second)
	if now := l.radvdPid(t); now != pid {
		t.Errorf("a reload restarted radvd: pid %d, then %d", pid, now)
	}
	// radvd dies: the box starts it again, with remove-adv-on-exit off so its death sent nothing.
	syscall.Kill(pid, syscall.SIGTERM)
	eventually(t, 5*time.Second, "radvd started again", func() bool { n := l.radvdPid(t); return n != 0 && n != pid })
	time.Sleep(6 * time.Second)
	ras := stop()
	sawB := false
	for _, p := range ras {
		if why := zeroLifetime(p); why != "" {
			t.Errorf("an RA with %s, at %s", why, p.At.Format(time.TimeOnly))
		}
		if _, ok := optOf(p.DNSSL, "b.example.net"); ok {
			sawB = true
		}
	}
	if len(ras) < 3 || !sawB {
		t.Errorf("%d RAs, and the new search list seen: %v", len(ras), sawB)
	}
	if !strings.Contains(hostRoute(l.host, "default"), "via fe80::") {
		t.Error("the host lost its default route over a reload")
	}
	// The control: the entry goes, and its last RAs say so at once.
	stop = captureRAs(t, l.host, "h0")
	x = l.b.Begin()
	x.Del("/ipv6/nd", nd)
	x.Commit()
	time.Sleep(6 * time.Second)
	retire := stop()
	gotZero := false
	for _, p := range retire {
		if p.Lifetime == 0 {
			gotZero = true
			if x, ok := p.prefix("2001:db8:5:1::/64"); !ok || x.Preferred != 0 {
				t.Errorf("retiring, the prefix isn't deprecated: %+v", p.Prefixes)
			}
			if d, ok := optOf(p.DNS, "2001:db8:5:1::1"); !ok || d.Lifetime != 0 {
				t.Errorf("retiring, the DNS server isn't at 0: %+v", p.DNS)
			}
		}
	}
	if !gotZero {
		t.Errorf("removing the entry sent no zero-lifetime RA: %d RAs", len(retire))
	}
	eventually(t, 5*time.Second, "the host's default route to go", func() bool { return hostRoute(l.host, "default") == "" })
	if a := hostAddrs(t, l.host, "h0")["2001:db8:5:1::/64"]; a.Preferred != 0 {
		t.Errorf("the host's address isn't deprecated: %+v", a)
	}
}

// A removed prefix is deprecated for deprecate-for, then goes. One with deprecate-on-remove=no
// goes at once, the control. The deprecation survives a restart of the core.
func TestRARemovedPrefixDeprecates(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	// These two are advertised by their prefix rows alone, so the rows decide.
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:2::1/64", "interface": "lan0", "advertise": "no"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:3::1/64", "interface": "lan0", "advertise": "no"})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "dns": []string{"2001:db8:5:1::1"}})
	p2 := x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:2::/64", "deprecate-for": "75s", "deprecate-valid-lifetime": 600})
	p3 := x.Add("/ipv6/nd/prefix", obj{"interface": "lan0", "prefix": "2001:db8:5:3::/64", "deprecate-on-remove": false})
	x.Commit()
	l.waitRA(t, 15*time.Second, "with three prefixes", func(p raPacket) bool { return len(p.Prefixes) == 3 })
	eventually(t, 10*time.Second, "addresses in all three", func() bool { return len(hostAddrs(t, l.host, "h0")) == 3 })
	x = l.b.Begin()
	x.Set("/ipv6/nd/prefix", p2, obj{"disabled": true})
	x.Del("/ipv6/nd/prefix", p3)
	x.Commit()
	removed := time.Now()
	p := l.waitRA(t, 15*time.Second, "with 5:2 deprecated", func(p raPacket) bool {
		x, ok := p.prefix("2001:db8:5:2::/64")
		return ok && x.Preferred == 0
	})
	if x, _ := p.prefix("2001:db8:5:2::/64"); x.Valid != 600 {
		t.Errorf("deprecating with deprecate-valid-lifetime 600: %+v", x)
	}
	if x, ok := p.prefix("2001:db8:5:1::/64"); !ok || x.Preferred == 0 {
		t.Errorf("the prefix that stays is still preferred, the control: %+v", x)
	}
	if _, ok := p.prefix("2001:db8:5:3::/64"); ok {
		t.Error("deprecate-on-remove=no is still advertised")
	}
	eventually(t, 10*time.Second, "the host to deprecate 5:2", func() bool {
		return hostAddrs(t, l.host, "h0")["2001:db8:5:2::/64"].Preferred == 0
	})
	if a := hostAddrs(t, l.host, "h0")["2001:db8:5:1::/64"]; a.Preferred == 0 {
		t.Error("the host deprecated the prefix that stays")
	}
	if st := l.b.Status("/ipv6/nd/prefix", p2); st["state"] != "deprecating" {
		t.Errorf("the disabled prefix row's state: %+v", st)
	}
	// A restart of the core doesn't cut the deprecation short.
	l.b.Stop()
	l.b.Start()
	p = l.waitRA(t, 15*time.Second, "after a restart", func(p raPacket) bool { return len(p.Prefixes) > 0 })
	if x, ok := p.prefix("2001:db8:5:2::/64"); !ok || x.Preferred != 0 {
		t.Errorf("after a restart, 5:2: %+v %v", x, ok)
	}
	// And once deprecate-for is over, it goes, at a periodic pass.
	time.Sleep(time.Until(removed.Add(75 * time.Second)))
	l.waitRA(t, 45*time.Second, "without 5:2", func(p raPacket) bool {
		_, ok := p.prefix("2001:db8:5:2::/64")
		return !ok && len(p.Prefixes) > 0
	})
	if st := l.b.Status("/ipv6/nd/prefix", p2); st["state"] != "disabled" {
		t.Errorf("after deprecate-for, the row's state: %+v", st)
	}
}

// Another router on an advertising interface raises an alarm naming it and its prefix, and
// shows in status. Before it starts, there's none: the control.
func TestRAOtherRouterIsNoticed(t *testing.T) {
	l := newRALab(t)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/nd", obj{"interface": "lan0", "ra-interval": "3-4", "dns": []string{"2001:db8:5:1::1"}})
	x.Commit()
	l.waitRA(t, 15*time.Second, "from the box", func(p raPacket) bool { return len(p.Prefixes) > 0 })
	time.Sleep(3 * time.Second)
	for _, a := range l.b.alarms() {
		if strings.HasPrefix(a, "ra-other-router:") {
			t.Fatalf("an alarm before any other router: %s", a)
		}
	}
	// The host becomes a router.
	l.host.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	dir := t.TempDir()
	conf := filepath.Join(dir, "radvd.conf")
	os.WriteFile(conf, []byte("interface h0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tprefix 2001:db8:66::/64 { };\n};\n"), 0o644)
	cmd := exec.Command("ip", "netns", "exec", l.host.Name, "radvd", "-n", "-C", conf, "-p", filepath.Join(dir, "pid"), "-m", "stderr")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	eventually(t, 20*time.Second, "the alarm", func() bool { return contains(l.b.alarms(), "ra-other-router:lan0") })
	st := l.b.Status("/ipv6/nd", "lan0")
	if s := fmt.Sprint(st["other-routers"]); !strings.Contains(s, "fe80::") || !strings.Contains(s, "2001:db8:66::/64") {
		t.Errorf("other-routers: %s", s)
	}
	if toInt(st["ras-received"]) < 1 {
		t.Errorf("ras-received: %v", st["ras-received"])
	}
}
