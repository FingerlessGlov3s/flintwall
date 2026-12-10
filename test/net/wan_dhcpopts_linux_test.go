//go:build linux

package nettest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/ip/dhcp-client interface":               "TestDHCPv4LeaseLifecycle",
		"/ip/dhcp-client add-default-route":       "TestDHCPv4ClientOptions, from the kernel's routes",
		"/ip/dhcp-client default-route-distance":  "TestDHCPv4ClientOptions, the kernel's metric",
		"/ip/dhcp-client default-route-table":     "TestDHCPv4ClientOptions, the route in its table",
		"/ip/dhcp-client default-route-pref-src":  "TestDHCPv4ClientOptions, the kernel's prefsrc",
		"/ip/dhcp-client use-peer-dns":            "TestDNSDynamicServersFromDHCP, unbound's own list_forwards and answers through it, with use-dynamic-servers=no as the control",
		"/ip/dhcp-client use-peer-ntp":            "TestDNSDynamicServersFromDHCP, chronyc's sources, with use-peer-ntp=no as the control",
		"/ip/dhcp-client use-peer-routes":         "TestDHCPv4ClientOptions, option 55 and the classless routes in the kernel",
		"/ip/dhcp-client client-id":               "TestDHCPv4ClientOptions, option 61 in each form, from a capture",
		"/ip/dhcp-client host-name":               "TestDHCPv4ClientOptions, option 12, from a capture",
		"/ip/dhcp-client vendor-class":            "TestDHCPv4ClientOptions, option 60, from a capture",
		"/ip/dhcp-client user-class":              "TestDHCPv4ClientOptions, option 77, from a capture",
		"/ip/dhcp-client accept-servers":          "TestDHCPv4ClientOptions, a lease taken or not",
		"/ip/dhcp-client reject-servers":          "TestDHCPv4ClientOptions, a lease taken or not",
		"/ip/dhcp-client anonymous":               "TestDHCPv4ClientOptions, option 12 left out, from a capture",
		"/ip/dhcp-client last-lease":              "TestDHCPv4ClientOptions reads it from dhcpcd's file: what dhcpcd does with a stored lease after a reboot is dhcpcd's",
		"/ip/dhcp-client request-time":            "TestDHCPv4ClientOptions reads it from dhcpcd's file, as for last-lease",
		"/ip/dhcp-client reboot-timeout":          "TestDHCPv4ClientOptions reads it from dhcpcd's file, as for last-lease",
		"/ip/dhcp-client nodelay":                 "TestDHCPv4ClientOptions reads it from dhcpcd's file, as for last-lease",
		"/ip/dhcp-client timeout":                 "TestDHCPv4ClientOptions reads it from dhcpcd's file, as for last-lease",
		"/ipv6/dhcp-client interface":             "TestDHCPv6Delegation",
		"/ipv6/dhcp-client delegation-min-length": "TestDHCPv6ClientDelegationLengths: a /56 refused at a minimum of 60 and taken at 56, from the LAN's /64 on lan0, the pool and the client's refused list; the defaults are the control",
		"/ipv6/dhcp-client delegation-max-length": "TestDHCPv6ClientDelegationLengths: a /56 refused at a maximum of 52 and taken at 56, as the minimum's",
		"/ipv6/dhcp-client pool-name":             "TestDHCPv6Delegation, the pool fed",
		"/ipv6/dhcp-client request":               "TestDHCPv6ClientOptions, IA_NA and IA_PD in the solicit, from a capture",
		"/ipv6/dhcp-client prefix-length":         "TestDHCPv6ClientOptions, the IA_PD's hint, from a capture",
		"/ipv6/dhcp-client iaid":                  "TestDHCPv6ClientOptions, the IAID in the solicit, from a capture",
		"/ipv6/dhcp-client duid-type":             "TestDHCPv6ClientOptions reads it from dhcpcd's file: it only shapes the first DUID made, and the stored one is used after",
		"/ipv6/dhcp-client custom-duid":           "TestDHCPv6ClientOptions, option 1 in the solicit, from a capture",
		"/ipv6/dhcp-client rapid-commit":          "TestDHCPv6ClientOptions, option 14 in the solicit, from a capture",
		"/ipv6/dhcp-client use-peer-dns":          "TestDNSDynamicServersFromDHCP, unbound's own list_forwards and dump_infra",
		"/ipv6/dhcp-client use-peer-domain":       "TestDHCPv6ClientOptions, option 6's list, from a capture",
		"/ipv6/dhcp-client use-peer-ntp":          "TestDNSDynamicServersFromDHCP, chronyc's sources",
		"/ipv6/dhcp-client anonymous":             "TestDHCPv6ClientOptions reads it from dhcpcd's file: RFC 7844's profile is dhcpcd's",
		"/ipv6/pool name":                         "TestDHCPv6Delegation",
		"/ipv6/pool prefix":                       "TestDHCPv6Delegation, a static ULA pool's piece in the kernel",
		"/ipv6/pool prefix-length":                "TestDHCPv6ClientOptions, a pool of /62 pieces in the kernel",
		"/ipv6/address from-pool":                 "TestDHCPv6Delegation, the piece in the kernel",
		"/ipv6/address subnet-id":                 "TestDHCPv6Delegation, explicit, and TestDHCPv6ClientOptions, auto",
		"/ip/dhcp-client use-peer-mtu":            "TestDHCPv4PeerMTU, the VLAN's MTU in the kernel",
		"/ip/dhcp-client vendor-specific":         "TestDHCPv4ClientOptions, option 43, from a capture",
		"/ip/dhcp-client fqdn":                    "TestDHCPv4ClientOptions, option 81, from a capture",
		"/ip/dhcp-client use-broadcast":           "TestDHCPv4ClientOptions, the broadcast flag, from a capture",
		"/ip/dhcp-client allow-reconfigure":       "TestDHCPv4ClientOptions reads it from dhcpcd's file: what a FORCERENEW then does is dhcpcd's, and no lab server sends one",
		"/ip/dhcp-client request-address":         "TestDHCPv4ClientOptions, option 50, from a capture",
		"/ip/dhcp-client lease-time-request":      "TestDHCPv4ClientOptions, option 51, from a capture",
		"/ip/dhcp-client request-options":         "TestDHCPv4ClientOptions, option 55, from a capture",
		"/ip/dhcp-client require-options":         "TestDHCPv4ClientOptions, a lease taken or not",
		"/ip/dhcp-client reject-options":          "TestDHCPv4ClientOptions, a server's option 6 not used",
		"/ip/dhcp-client auth-protocol":           "TestDHCPv4ClientOptions, option 90, from a capture",
		"/ip/dhcp-client auth-realm":              "TestDHCPv4ClientOptions, read from dhcpcd's file: no lab server does RFC 3118",
		"/ip/dhcp-client auth-secret-id":          "TestDHCPv4ClientOptions, read from dhcpcd's file, as auth-realm",
		"/ip/dhcp-client auth-secret":             "TestDHCPv4ClientOptions, in dhcpcd's root-only file and nowhere else",
		"/ip/dhcp-client default-route-check":     "TestDHCPv4ClientOptions, the default route in the kernel while the check is up, and gone while it's down",
		"/ipv6/dhcp-client prefix-hint":           "TestDHCPv6ClientOptions, the IAPREFIX in the solicit, from a capture",
		"/ipv6/dhcp-client custom-iana-id":        "TestDHCPv6ClientOptions, the IA_NA's IAID, from a capture",
		"/ipv6/dhcp-client custom-iapd-id":        "TestDHCPv6ClientOptions, the IA_PD's IAID, from a capture",
		"/ipv6/dhcp-client allow-reconfigure":     "TestDHCPv6ClientOptions reads it from dhcpcd's file: Kea sends no RECONFIGURE",
		"/ipv6/dhcp-client prefix-aliases":        "TestDHCPv6PoolsFollow, the delegation in the alias's nft set, and the next one in its place",
		"/ip/dhcp-client comment":                 "kept by the control plane",
		"/ip/dhcp-client disabled":                "TestDHCPv4ClientOptions: dhcpcd gone, no release, and the address gone",
		"/ipv6/dhcp-client comment":               "kept by the control plane",
		"/ipv6/dhcp-client disabled":              "TestDHCPv6ClientOptions: dhcpcd gone, no release, and the IA_NA address gone",
		"/ipv6/pool comment":                      "kept by the control plane",
		"/ipv6/pool disabled":                     "TestDHCPv6ClientOptions: the pool's piece gone from the kernel, another pool's kept",
		"/firewall/nat inside-pool":               "TestDHCPv6PoolsFollow",
		"/firewall/nat outside-pool":              "TestDHCPv6PoolsFollow",
	})
}

// clientPackets captures what the client sends on the ISP's side, as UDP payloads from a pcap.
func clientPackets(t *testing.T, n *NS, dev string, sport int) (stop func() [][]byte) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.pcap")
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "--immediate-mode", "-U", "-nn", "-i", dev, "-w", file, fmt.Sprintf("udp src port %d", sport))
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		closed := false
		for sc.Scan() {
			if !closed && strings.Contains(sc.Text(), "listening on") {
				close(ready)
				closed = true
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("tcpdump didn't start")
	}
	return func() [][]byte {
		time.Sleep(200 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGINT)
		cmd.Wait()
		data, err := os.ReadFile(file)
		if err != nil || len(data) < 24 {
			t.Fatalf("the capture: %v, %d bytes", err, len(data))
		}
		return udpPayloads(data)
	}
}

// udpPayloads reads each Ethernet frame's UDP payload from a pcap, over IPv4 or IPv6.
func udpPayloads(data []byte) [][]byte {
	order := binary.ByteOrder(binary.LittleEndian)
	if binary.LittleEndian.Uint32(data) == 0xd4c3b2a1 {
		order = binary.BigEndian
	}
	var out [][]byte
	for at := 24; at+16 <= len(data); {
		n := int(order.Uint32(data[at+8:]))
		frame := data[at+16 : min(at+16+n, len(data))]
		at += 16 + n
		if len(frame) < 14 {
			continue
		}
		eth := binary.BigEndian.Uint16(frame[12:])
		ip := frame[14:]
		switch {
		case eth == 0x0800 && len(ip) > 20:
			hl := int(ip[0]&0x0f) * 4
			if ip[9] == 17 && len(ip) >= hl+8 {
				out = append(out, ip[hl+8:])
			}
		case eth == 0x86dd && len(ip) > 48 && ip[6] == 17:
			out = append(out, ip[48:])
		}
	}
	return out
}

// options4 reads a DHCPv4 message's options by code.
func options4(msg []byte) map[int][]byte {
	out := map[int][]byte{}
	if len(msg) < 240 {
		return out
	}
	out[-1] = msg[10:12] // the BOOTP flags, which have the broadcast bit
	for i := 240; i+1 < len(msg) && msg[i] != 255; {
		if msg[i] == 0 {
			i++
			continue
		}
		c, n := int(msg[i]), int(msg[i+1])
		if i+2+n > len(msg) {
			break
		}
		out[c] = append(out[c], msg[i+2:i+2+n]...)
		i += 2 + n
	}
	return out
}

// options6 reads a DHCPv6 message's top-level options by code.
func options6(msg []byte) map[int][]byte {
	out := map[int][]byte{}
	for i := 4; i+4 <= len(msg); {
		c, n := int(binary.BigEndian.Uint16(msg[i:])), int(binary.BigEndian.Uint16(msg[i+2:]))
		if i+4+n > len(msg) {
			break
		}
		out[c] = msg[i+4 : i+4+n]
		i += 4 + n
	}
	return out
}

func codes16(b []byte) []int {
	var out []int
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, int(binary.BigEndian.Uint16(b[i:])))
	}
	return out
}

// sendsAfter commits fields on a client, and returns the first message it sends after.
func sendsAfter(t *testing.T, l *dhcpLab, path, id string, fields obj, sport int, want int) map[int][]byte {
	t.Helper()
	if sport == 546 {
		// With no lease of its own to go back to, dhcpcd solicits, which is where every option is.
		os.Remove(filepath.Join(l.db, "wan0.lease6"))
	}
	stop := clientPackets(t, l.isp, "isp0", sport)
	x := l.b.Begin()
	x.Set(path, id, fields)
	x.Commit()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(time.Second)
		if pk := stop(); len(pk) > 0 {
			for _, p := range pk {
				if sport == 68 {
					return options4(p)
				}
				if len(p) > 0 && int(p[0]) == want {
					return options6(p)
				}
			}
		}
		stop = clientPackets(t, l.isp, "isp0", sport)
	}
	stop()
	t.Fatalf("no message from the client after setting %v", fields)
	return nil
}

func (l *dhcpLab) instanceFile(t *testing.T, key string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(l.b.dir, "wan", "dhcpcd", "dhcpcd-"+strings.ReplaceAll(key, "/", "-")+".conf"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// T-DHCP-3's settings, on IPv4: what the client sends, read from its own messages on the ISP's
// side, each beside the message before the change as its control, and what it puts in the kernel
// from a lease with classless routes. Options 121 and 212 are shown in status raw, as the server
// sent them. The timers dhcpcd alone acts on are read from its file.
func TestDHCPv4ClientOptions(t *testing.T) {
	l := newDHCPLab(t, false)
	l.dnsmasq(t, "192.0.2.100", "192.0.2.110", "--dhcp-option=121,198.51.100.0/24,192.0.2.1,0.0.0.0/0,192.0.2.1",
		"--dhcp-option=212,00:20:20:01:0d:b8:00:00:00:00:00:00:00:00:00:00:00:00:c0:00:02:01", "--dhcp-option=42,192.0.2.123")
	l.b.Start()
	l.b.NS.IP("addr", "add", "203.0.113.9/32", "dev", "lo")
	x := l.b.Begin()
	table := x.Add("/routing/table", obj{"name": "isp"})
	id := x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	stop := clientPackets(t, l.isp, "isp0", 68)
	x.Commit()
	until(t, 20*time.Second, "a lease", func() (bool, string) { _, ok := l.b.NS.addrStarting("wan0", "192.0.2.1"); return ok, "" })
	first := options4(stop()[0])
	mac := l.b.NS.LinkJSON("wan0")["address"].(string)
	// The defaults, which are the controls for each change below.
	if _, ok := first[12]; ok {
		t.Errorf("a host name was sent with none set: %q", first[12])
	}
	if _, ok := first[60]; ok {
		t.Errorf("a vendor class was sent with none set: %q", first[60])
	}
	if id61 := first[61]; len(id61) != 7 || id61[0] != 1 || fmt.Sprintf("%x", id61[1:]) != strings.ReplaceAll(mac, ":", "") {
		t.Errorf("client-id mac should be type 1 with %s: %x", mac, id61)
	}
	// 6 and 42 are always asked for, so status shows them whatever use-peer-dns and use-peer-ntp say (A-481).
	if prl := first[55]; !bytes.Contains(prl, []byte{6}) || !bytes.Contains(prl, []byte{121}) || !bytes.Contains(prl, []byte{42}) {
		t.Errorf("by default the request list asks for 6, 42 and 121: %v", prl)
	}
	// The kernel, from a lease with classless routes: option 3 is ignored, as RFC 3442 says.
	until(t, 10*time.Second, "the classless routes", func() (bool, string) {
		return hasRoute(l.b.NS, ipv4, "main", "198.51.100.0/24", 1000) && dhcpDefaultVia(l.b.NS) == "192.0.2.1", l.b.NS.routeDump()
	})
	st := l.b.Status("/ip/dhcp-client", id)
	opts := fmt.Sprint(st["options"])
	for _, want := range []string{"121 classless_static_routes raw=18c63364c0000201", "212 sixrd raw=002020010db8"} {
		if !strings.Contains(opts, strings.TrimSuffix(want, "8")) {
			t.Errorf("status options should have %s: %s", want, opts)
		}
	}

	for _, c := range []struct {
		fields obj
		check  func(o map[int][]byte) string
	}{
		{obj{"host-name": "box1"}, func(o map[int][]byte) string { return want(string(o[12]) == "box1", "option 12 %q", o[12]) }},
		{obj{"vendor-class": "vc1"}, func(o map[int][]byte) string { return want(string(o[60]) == "vc1", "option 60 %q", o[60]) }},
		{obj{"user-class": "uc1"}, func(o map[int][]byte) string {
			return want(bytes.Contains(o[77], []byte("uc1")), "option 77 %q", o[77])
		}},
		{obj{"client-id": "none"}, func(o map[int][]byte) string { _, ok := o[61]; return want(!ok, "option 61 %x", o[61]) }},
		{obj{"client-id": "duid"}, func(o map[int][]byte) string { return want(len(o[61]) > 5 && o[61][0] == 255, "option 61 %x", o[61]) }},
		{obj{"client-id": "01:02:03:04:05:06:07"}, func(o map[int][]byte) string {
			return want(fmt.Sprintf("%x", o[61]) == "01020304050607", "option 61 %x", o[61])
		}},
		// 6 and 42 are asked for whatever use-peer-dns and use-peer-ntp say, which only decide use (A-481).
		{obj{"use-peer-dns": false, "use-peer-ntp": false, "use-peer-routes": false}, func(o map[int][]byte) string {
			p := o[55]
			return want(bytes.Contains(p, []byte{6}) && bytes.Contains(p, []byte{42}) && !bytes.Contains(p, []byte{121}), "option 55 %v", p)
		}},
		{obj{"vendor-specific": []string{"1,01:02", "7,ff:00"}}, func(o map[int][]byte) string {
			return want(fmt.Sprintf("%x", o[43]) == "010201020702ff00ff", "option 43, with the end dhcpcd puts on it %x", o[43])
		}},
		{obj{"fqdn": "both"}, func(o map[int][]byte) string {
			return want(len(o[81]) > 3 && bytes.Contains(o[81], []byte("box1")), "option 81 %x", o[81])
		}},
		{obj{"use-broadcast": true}, func(o map[int][]byte) string { return want(len(o[-1]) == 2 && o[-1][0]&0x80 != 0, "flags %x", o[-1]) }},
		{obj{"request-address": "192.0.2.105", "lease-time-request": 3600}, func(o map[int][]byte) string {
			return want(fmt.Sprintf("%x %x", o[50], o[51]) == "c0000269 00000e10", "options 50 and 51: %x %x", o[50], o[51])
		}},
		{obj{"request-options": []string{"domain_search"}}, func(o map[int][]byte) string { return want(bytes.Contains(o[55], []byte{119}), "option 55 %v", o[55]) }},
		{obj{"auth-protocol": "delayedrealm", "auth-secret-id": 3, "auth-realm": "example.net", "auth-secret": "test-key-only"}, func(o map[int][]byte) string {
			_, ok := o[90]
			return want(ok, "no option 90")
		}},
		{obj{"anonymous": true}, func(o map[int][]byte) string { _, ok := o[12]; return want(!ok, "option 12 %q with anonymous", o[12]) }},
	} {
		got := sendsAfter(t, l, "/ip/dhcp-client", id, c.fields, 68, 0)
		if why := c.check(got); why != "" {
			t.Errorf("%v: %s", c.fields, why)
		}
	}
	// The key reached dhcpcd's own file, readable by root alone, and nothing else: not the file the
	// plan compares with, not status, not the row as the API gives it.
	if f := l.instanceFile(t, "wan0/4"); !strings.Contains(f, `authtoken 3 "example.net" forever "test-key-only"`) {
		t.Errorf("dhcpcd's file should have the key:\n%s", f)
	}
	compared, _ := os.ReadFile(filepath.Join(l.b.dir, "wan", "dhcpcd", "dhcpcd-wan0-4.conf.want"))
	if fi, err := os.Stat(filepath.Join(l.b.dir, "wan", "dhcpcd", "dhcpcd-wan0-4.conf")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("dhcpcd's file should be root's alone: %v %v", fi.Mode(), err)
	}
	if bytes.Contains(compared, []byte("test-key-only")) || strings.Contains(fmt.Sprint(l.b.Status("/ip/dhcp-client", id)), "test-key-only") ||
		strings.Contains(fmt.Sprint(l.b.Get("/rest/ip/dhcp-client/"+id)), "test-key-only") {
		t.Errorf("the key is somewhere it shouldn't be")
	}
	x = l.b.Begin()
	tid := fmt.Sprintf("%.0f", l.b.Status("/routing/table", table)["id"])
	x.Set("/ip/dhcp-client", id, obj{"anonymous": false, "use-peer-routes": true, "add-default-route": "yes", "default-route-distance": 5,
		"default-route-table": "isp", "default-route-pref-src": "203.0.113.9", "last-lease": true, "request-time": 77, "reboot-timeout": 9, "nodelay": false, "timeout": 300,
		"auth-protocol": "none", "request-address": nil, "lease-time-request": nil, "use-broadcast": false, "allow-reconfigure": true})
	x.Commit()
	until(t, 40*time.Second, "the default in table isp at metric 5000 from 203.0.113.9", func() (bool, string) {
		r := l.b.NS.route(ipv4, tid, "default", 5000)
		return fmt.Sprint(r["gateway"]) == "192.0.2.1" && fmt.Sprint(r["prefsrc"]) == "203.0.113.9", fmt.Sprint(l.b.NS.routes(ipv4, tid)) + l.dhcpcdFiles()
	})
	file := l.instanceFile(t, "wan0/4")
	for _, line := range []string{"lastlease\n", "request_time 77\n", "reboot 9\n", "timeout 300\n", "noauthrequired\n"} {
		if !strings.Contains(file, line) {
			t.Errorf("dhcpcd's file has no %q:\n%s", line, file)
		}
	}
	if strings.Contains(file, "nodelay") {
		t.Errorf("nodelay=no still writes nodelay")
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id, obj{"add-default-route": "no", "last-lease": false})
	x.Commit()
	until(t, 15*time.Second, "no default", func() (bool, string) {
		r := l.b.NS.route(ipv4, tid, "default", 5000)
		_, bound := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return len(r) == 0 && bound, fmt.Sprint(l.b.NS.routes(ipv4, tid))
	})

	// Which servers are taken: a server left out gets no lease taken from it, with the same server
	// let in as the control.
	for _, c := range []struct {
		fields obj
		lease  bool
	}{
		{obj{"reject-servers": []string{"192.0.2.1"}}, false},
		{obj{"reject-servers": nil, "accept-servers": []string{"192.0.2.99"}}, false},
		{obj{"accept-servers": []string{"192.0.2.0/24"}}, true},
	} {
		x := l.b.Begin()
		x.Set("/ip/dhcp-client", id, c.fields)
		x.Commit()
		// The commit restarted dhcpcd: once it's up, a release drops the lease it has, so what it gets
		// next is the server choice's alone.
		time.Sleep(3 * time.Second)
		l.b.Action("/rest/ip/dhcp-client/"+id+"/action/release", obj{})
		time.Sleep(12 * time.Second)
		_, got := l.b.NS.addrStarting("wan0", "192.0.2.1")
		if got != c.lease {
			t.Errorf("%v: a lease %v, want %v:\n%s", c.fields, got, c.lease, l.dhcpcdFiles())
		}
	}
	// reject-options: option 6 comes, and is dropped before anything uses it, with the same lease's
	// option 6 used before as the control.
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id, obj{"accept-servers": nil, "reject-servers": nil, "use-peer-dns": true})
	x.Commit()
	until(t, 30*time.Second, "option 6 used, the control", func() (bool, string) {
		st := l.b.Status("/ip/dhcp-client", id)
		return st["primary-dns"] == "192.0.2.53", fmt.Sprint(st)
	})
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id, obj{"reject-options": []string{"domain_name_servers"}})
	x.Commit()
	time.Sleep(3 * time.Second)
	l.b.Action("/rest/ip/dhcp-client/"+id+"/action/renew", obj{})
	until(t, 30*time.Second, "option 6 dropped", func() (bool, string) {
		st := l.b.Status("/ip/dhcp-client", id)
		_, bound := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return bound && st["primary-dns"] == "", fmt.Sprint(st)
	})
	// require-options: an option the server never sends means no lease is taken, and one it does
	// send, the control, means one is.
	for _, c := range []struct {
		need  string
		lease bool
	}{{"wpad_url", false}, {"routers", true}} {
		x = l.b.Begin()
		x.Set("/ip/dhcp-client", id, obj{"reject-options": nil, "require-options": []string{c.need}, "last-lease": false})
		x.Commit()
		time.Sleep(3 * time.Second)
		l.b.Action("/rest/ip/dhcp-client/"+id+"/action/release", obj{})
		time.Sleep(12 * time.Second)
		if _, got := l.b.NS.addrStarting("wan0", "192.0.2.1"); got != c.lease {
			t.Errorf("require %s: a lease %v, want %v", c.need, got, c.lease)
		}
	}
	// default-route-check: the default stays while its check is up, and goes when the gateway stops
	// answering, with the lease and its address kept.
	x = l.b.Begin()
	check := x.Add("/routing/check", obj{"name": "gw", "type": "icmp", "target": "192.0.2.1", "interval": "1s", "fail-threshold": 2})
	x.Set("/ip/dhcp-client", id, obj{"require-options": nil, "add-default-route": "yes", "default-route-check": check})
	x.Commit()
	until(t, 30*time.Second, "the default, with its check up", func() (bool, string) {
		return len(l.b.NS.route(ipv4, tid, "default", 5000)) > 0, fmt.Sprint(l.b.NS.routes(ipv4, tid))
	})
	l.isp.Run("sysctl", "-qw", "net.ipv4.icmp_echo_ignore_all=1")
	until(t, 20*time.Second, "the default gone with its check", func() (bool, string) {
		_, bound := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return bound && len(l.b.NS.route(ipv4, tid, "default", 5000)) == 0, fmt.Sprint(l.b.NS.routes(ipv4, tid))
	})
	l.isp.Run("sysctl", "-qw", "net.ipv4.icmp_echo_ignore_all=0")
	until(t, 20*time.Second, "the default back", func() (bool, string) {
		return len(l.b.NS.route(ipv4, tid, "default", 5000)) > 0, ""
	})
	// disabled: dhcpcd stops, with no release, and the lease's address and routes go.
	releases := strings.Count(l.serverLog(), "DHCPRELEASE")
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id, obj{"disabled": true})
	x.Commit()
	until(t, 15*time.Second, "the address gone, and dhcpcd with it", func() (bool, string) {
		_, there := l.b.NS.addrStarting("wan0", "192.0.2.1")
		pids, _ := filepath.Glob(filepath.Join(l.b.dir, "wan", "dhcpcd", "*.pid"))
		return !there && len(pids) == 0, fmt.Sprint(l.b.NS.addrsJSON("wan0"), pids)
	})
	if n := strings.Count(l.serverLog(), "DHCPRELEASE"); n != releases {
		t.Errorf("disabling released the lease")
	}
}

func want(ok bool, format string, args ...any) string {
	if ok {
		return ""
	}
	return fmt.Sprintf(format, args...)
}

// T-DHCP6-4's settings, on IPv6: what the client sends, read from its solicits on the ISP's side,
// each against the solicit before as the control. A pool of /62 pieces and an address with
// subnet-id auto, read from the kernel.
func TestDHCPv6ClientOptions(t *testing.T) {
	l := newPDLab(t, false, keaOpts{pdPrefix: "2001:db8:a00::", pdPoolLen: 40, delegatedLen: 56, preferred: 600, valid: 1200, renew: 300, rebind: 480})
	l.waitPrefix(t, "2001:db8:a00:", 30*time.Second)
	// A pool of /62s, and a piece of it at an auto subnet-id. The first number auto gives is 1, which
	// lan0 has by hand, so it waits rather than share lan0's piece, and once lan0 moves it has it.
	lanRow := ""
	for _, r := range l.b.Rows("/rest/ipv6/address") {
		if r["interface"] == "lan0" && r["from-pool"] == "isp" {
			lanRow = r["id"].(string)
		}
	}
	x := l.b.Begin()
	x.Set("/ipv6/pool", "isp", obj{"prefix-length": 62})
	loRow := x.Add("/ipv6/address", obj{"address": "::1/62", "interface": "lo", "from-pool": "isp"})
	x.Set("/ipv6/address", lanRow, obj{"address": "::1/62"})
	x.Commit()
	loAddrs := func() []string {
		var lo []string
		for _, a := range l.b.NS.addrsJSON("lo") {
			if strings.HasPrefix(a.Local, "2001:db8:a00:") {
				lo = append(lo, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
			}
		}
		return lo
	}
	until(t, 15*time.Second, "lan0's /62 at subnet-id 1, and lo waiting", func() (bool, string) {
		_, lan := l.lanAddrs()["2001:db8:a00:4::1/62"]
		st := l.b.Status("/ipv6/address", loRow)
		return lan && len(loAddrs()) == 0 && st["missing-reason"] == "waiting-for-pool", fmt.Sprint(l.lanAddrs(), loAddrs(), st)
	})
	if p := l.b.Status("/ipv6/pool", "isp"); !strings.Contains(fmt.Sprint(p["allocations"]), "subnet-id taken by /ipv6/address "+lanRow) {
		t.Errorf("the pool should say why lo waits: %v", p)
	}
	x = l.b.Begin()
	x.Set("/ipv6/address", lanRow, obj{"subnet-id": "5"})
	x.Commit()
	until(t, 15*time.Second, "lan0 at subnet-id 5 and lo at the auto 1", func() (bool, string) {
		_, lan := l.lanAddrs()["2001:db8:a00:14::1/62"]
		lo := loAddrs()
		return lan && len(lo) == 1 && lo[0] == "2001:db8:a00:4::1/62", fmt.Sprint(l.lanAddrs(), lo)
	})

	oro := func(o map[int][]byte) []int { return codes16(o[6]) }
	for _, c := range []struct {
		fields obj
		check  func(o map[int][]byte) string
	}{
		{obj{"rapid-commit": true}, func(o map[int][]byte) string { _, ok := o[14]; return want(ok, "no option 14") }},
		// 23, 56 and 31 are asked for whatever use-peer-dns and use-peer-ntp say (A-481); 24 follows use-peer-domain.
		{obj{"use-peer-dns": false, "use-peer-domain": false, "use-peer-ntp": false}, func(o map[int][]byte) string {
			r := oro(o)
			return want(slices.Contains(r, 23) && !slices.Contains(r, 24) && slices.Contains(r, 56) && slices.Contains(r, 31) && slices.Contains(r, 82), "option 6 %v", r)
		}},
		{obj{"iaid": 77, "prefix-length": 60}, func(o map[int][]byte) string {
			pd := o[25]
			if len(pd) < 12+4+25 {
				return fmt.Sprintf("IA_PD %x", pd)
			}
			hint := pd[12+4+8] // IAPREFIX: preferred and valid, then the length
			return want(binary.BigEndian.Uint32(pd) == 77 && hint == 60, "IA_PD %x", pd)
		}},
		{obj{"custom-duid": "00:03:00:01:02:00:00:5e:00:53"}, func(o map[int][]byte) string {
			return want(fmt.Sprintf("%x", o[1]) == "000300010200005e0053", "option 1 %x", o[1])
		}},
		{obj{"prefix-hint": "2001:db8:a00:100::/56", "custom-iana-id": 88, "custom-iapd-id": 99}, func(o map[int][]byte) string {
			na, pd := o[3], o[25]
			if len(na) < 4 || len(pd) < 12+4+25 {
				return fmt.Sprintf("IA_NA %x, IA_PD %x", na, pd)
			}
			hint := fmt.Sprintf("%x", pd[12+4+9:12+4+25]) // the IAPREFIX's prefix
			return want(binary.BigEndian.Uint32(na) == 88 && binary.BigEndian.Uint32(pd) == 99 && pd[12+4+8] == 56 &&
				hint == "20010db80a0001000000000000000000", "IA_NA %x, IA_PD %x", na, pd)
		}},
		{obj{"prefix-hint": nil, "custom-iana-id": nil, "custom-iapd-id": nil, "allow-reconfigure": true}, func(o map[int][]byte) string { return "" }},
		{obj{"request": []string{"address"}}, func(o map[int][]byte) string {
			_, na := o[3]
			_, pd := o[25]
			return want(na && !pd, "IA_NA %v, IA_PD %v", na, pd)
		}},
		{obj{"request": []string{"prefix"}}, func(o map[int][]byte) string {
			_, na := o[3]
			_, pd := o[25]
			return want(!na && pd, "IA_NA %v, IA_PD %v", na, pd)
		}},
	} {
		got := sendsAfter(t, l.dhcpLab, "/ipv6/dhcp-client", l.client, c.fields, 546, 1)
		if why := c.check(got); why != "" {
			t.Errorf("%v: %s", c.fields, why)
		}
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-client", l.client, obj{"anonymous": true, "custom-duid": nil, "duid-type": "ll", "request": []string{"address", "prefix"}})
	x.Commit()
	file := l.instanceFile(t, "wan0/6")
	for _, line := range []string{"anonymous\n", "duid ll\n", "noipv6rs\n", "noauthrequired\n"} {
		if !strings.Contains(file, line) {
			t.Errorf("dhcpcd's file has no %q:\n%s", line, file)
		}
	}
	// A disabled pool is no pool: what takes from it waits, and the other pool's piece stays.
	x = l.b.Begin()
	x.Set("/ipv6/pool", "ula", obj{"disabled": true})
	x.Commit()
	until(t, 15*time.Second, "the ULA gone with its pool", func() (bool, string) {
		_, ula := l.lanAddrs()["fd00:db8:9:1::1/64"]
		_, gua := l.lanAddrs()["2001:db8:77::1/64"]
		return !ula && gua, fmt.Sprint(l.lanAddrs())
	})
	// A disabled client stops, with no release, and its IA_NA address goes.
	var na string
	until(t, 30*time.Second, "an IA_NA address, the control", func() (bool, string) {
		na = fmt.Sprint(l.status(t)["address"])
		_, there := l.b.NS.addrStarting("wan0", na)
		return strings.HasPrefix(na, "2001:db8:ff::") && there, na
	})
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-client", l.client, obj{"disabled": true})
	x.Commit()
	until(t, 15*time.Second, "the IA_NA address gone, and dhcpcd with it", func() (bool, string) {
		_, there := l.b.NS.addrStarting("wan0", na)
		pids, _ := filepath.Glob(filepath.Join(l.b.dir, "wan", "dhcpcd", "*.pid"))
		return !there && len(pids) == 0, fmt.Sprint(l.b.NS.addrsJSON("wan0"), pids)
	})
	if strings.Contains(l.keaLog(), "RELEASE") {
		t.Errorf("disabling released the lease")
	}
}
