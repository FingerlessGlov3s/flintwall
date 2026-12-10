//go:build linux

package nettest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func jsonText(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// capFrames captures on a device and returns each frame's bytes, read from the pcap file itself.
func capFrames(t testing.TB, n *NS, dev, filter string) (stop func() [][]byte) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.pcap")
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "--immediate-mode", "-U", "-nn", "-i", dev, "-w", file, filter)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(errb.String(), "listening on") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	return func() [][]byte {
		time.Sleep(300 * time.Millisecond)
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		b, err := os.ReadFile(file)
		if err != nil || len(b) < 24 {
			return nil
		}
		var out [][]byte
		for i := 24; i+16 <= len(b); {
			l := int(binary.LittleEndian.Uint32(b[i+8:]))
			if i+16+l > len(b) {
				break
			}
			out = append(out, b[i+16:i+16+l])
			i += 16 + l
		}
		return out
	}
}

func anyHas(frames [][]byte, want []byte) bool {
	for _, f := range frames {
		if bytes.Contains(f, want) {
			return true
		}
	}
	return false
}

func hx(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// sendRaw4 sends a crafted BOOTREQUEST from the client namespace, broadcast to port 67, with
// python3, which the lab has: hops and option 82 as given.
func sendRaw4(t *testing.T, ns *NS, dev string, hops int, opt82 string) {
	t.Helper()
	sendRaw4Giaddr(t, ns, dev, hops, opt82, "0.0.0.0")
}

// sendRaw4Giaddr is sendRaw4 from a client that names a giaddr.
func sendRaw4Giaddr(t *testing.T, ns *NS, dev string, hops int, opt82, giaddr string) {
	t.Helper()
	script := fmt.Sprintf(`import socket,struct
p = bytearray(240); p[0]=1; p[1]=1; p[2]=6; p[3]=%d
p[4:8] = struct.pack('!I', 0x1234abcd); p[24:28] = socket.inet_aton(%q); p[28:34] = bytes.fromhex('020000000077')
p[236:240] = bytes.fromhex('63825363')
p += bytes([53,1,1]) + bytes.fromhex(%q) + bytes([255])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, 25, b%q)
s.bind(('0.0.0.0', 68)); s.sendto(bytes(p), ('255.255.255.255', 67))`, hops, giaddr, opt82, dev)
	if out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("sending: %v %s", err, out)
	}
}

// relayCovered are the relays' fields TestEveryRelaySetting reads back. It's a fixed list, not
// filled in as that test runs, so TestEveryDHCPSetting sees it whatever ran before it in the
// process, as when the suite is split across VMs. TestEveryRelaySetting fails if it checks a field
// that isn't here, or if a field here is never checked, so the list can't drift from the test.
var relayCovered = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range []string{"add-agent-info", "agent-info-policy", "circuit-id", "allow-downstream-relays", "giaddr", "link-selection", "max-hops", "remote-id", "server-id-override"} {
		m["/ip/dhcp-relay "+f] = true
	}
	for _, f := range []string{"allow-downstream-relays", "client-link-layer", "interface-id", "link-address", "max-hops", "remote-id", "remote-id-enterprise", "route-delegations", "subscriber-id", "upstream-interface"} {
		m["/ipv6/dhcp-relay "+f] = true
	}
	return m
}()

// T-APPLY-4 for the relays: each setting, read from what the server side receives, captured
// beyond the box and decoded by the test: giaddr, hops and option 82's sub-options for DHCPv4, and
// the Relay-Forward's link address, hop count and options for DHCPv6. Requests are a real client's,
// or crafted, for hop counts and an option 82 already there. Both families.
func TestEveryRelaySetting(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.2/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	r4 := x.Add("/ip/dhcp-relay", obj{"name": "r4", "interface": "lan0", "servers": []any{"198.51.100.2"}})
	r6 := x.Add("/ipv6/dhcp-relay", obj{"name": "r6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}})
	x.Commit()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	set := func(path, id string, f obj) {
		x := l.b.Begin()
		x.Set(path, id, f)
		x.Commit()
	}
	// What a client's request looks like at the server.
	via4 := func(send func()) [][]byte {
		stop := capFrames(t, l.srv, "s0", "udp port 67")
		send()
		return stop()
	}
	client4 := func() { l.client(t, l.lan, "c0", "-t", "1", "-T", "1") }
	client6 := func() { l.client6(t, l.lan, "c0", "-t", "1", "-T", "1") }
	via6 := func(filter string) [][]byte {
		stop := capFrames(t, l.srv, "s0", filter)
		client6()
		return stop()
	}
	checked := map[string]bool{}
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		for k := range relayCovered {
			if !checked[k] {
				t.Errorf("%s is listed in relayCovered but this test never checks it", k)
			}
		}
	})
	check := func(path, field string, ok bool, why string) {
		checked[path+" "+field] = true
		if !relayCovered[path+" "+field] {
			t.Errorf("%s %s is checked here but missing from relayCovered", path, field)
		}
		if !ok {
			t.Errorf("%s %s: %s", path, field, why)
		}
	}
	p4 := "/ip/dhcp-relay"
	// A first exchange, so neighbours are resolved before anything is counted.
	client4()
	// The defaults, the control for each: giaddr is the interface's first address, the circuit id
	// its name, and no remote id.
	f := via4(client4)
	check(p4, "add-agent-info", anyHas(f, hx("5206 0104 6c616e30")), fmt.Sprintf("option 82 with circuit id lan0 isn't at the server: %x", f))
	set(p4, r4, obj{"giaddr": "192.0.2.2"})
	f = via4(client4)
	check(p4, "giaddr", len(f) > 0 && bytes.Equal(f[0][14+20+8+24:14+20+8+28], hx("c0000202")), "giaddr 192.0.2.2 isn't what the server got")
	set(p4, r4, obj{"circuit-id": "port7"})
	check(p4, "circuit-id", anyHas(via4(client4), hx("0105 706f727437")), "circuit id port7 isn't at the server")
	set(p4, r4, obj{"remote-id": "0x0a0b"})
	check(p4, "remote-id", anyHas(via4(client4), hx("0202 0a0b")), "remote id 0a0b isn't at the server")
	set(p4, r4, obj{"link-selection": true})
	check(p4, "link-selection", anyHas(via4(client4), hx("0504 c0000202")), "link selection naming 192.0.2.2 isn't at the server")
	set(p4, r4, obj{"server-id-override": true})
	check(p4, "server-id-override", anyHas(via4(client4), hx("0b04")), "server id override isn't at the server")
	set(p4, r4, obj{"link-selection": false, "server-id-override": false, "remote-id": "none"})
	// A request that already has option 82: replaced by default, kept, or dropped.
	evil := "52 06 01 04 65 76 69 6c"
	f = via4(func() { sendRaw4(t, l.lan, "c0", 0, evil) })
	replaced := anyHas(f, hx("0105 706f727437")) && !anyHas(f, hx("01 04 65 76 69 6c"))
	set(p4, r4, obj{"agent-info-policy": "keep"})
	f = via4(func() { sendRaw4(t, l.lan, "c0", 0, evil) })
	kept := anyHas(f, hx("01 04 65 76 69 6c")) && !anyHas(f, hx("0105 706f727437"))
	set(p4, r4, obj{"agent-info-policy": "drop"})
	dropped := len(via4(func() { sendRaw4(t, l.lan, "c0", 0, evil) })) == 0
	check(p4, "agent-info-policy", replaced && kept && dropped, fmt.Sprintf("replace %v, keep %v, drop %v", replaced, kept, dropped))
	set(p4, r4, obj{"agent-info-policy": "replace"})
	// Hops: a request that has passed 3 relays isn't relayed at max-hops 3, and is at 4.
	set(p4, r4, obj{"max-hops": 3})
	stopped := len(via4(func() { sendRaw4(t, l.lan, "c0", 3, "") })) == 0
	set(p4, r4, obj{"max-hops": 4})
	f = via4(func() { sendRaw4(t, l.lan, "c0", 3, "") })
	check(p4, "max-hops", stopped && len(f) > 0 && f[0][14+20+8+3] == 4, fmt.Sprintf("stopped at 3: %v, relayed at 4 with hops 4: %d frames", stopped, len(f)))
	// A request that names a giaddr is dropped by default, and relayed with that giaddr
	// when the segment is said to have relays below. The same request without one is the control.
	named := func() { sendRaw4Giaddr(t, l.lan, "c0", 0, "", "203.0.113.77") }
	plain := len(via4(func() { sendRaw4(t, l.lan, "c0", 0, "") })) > 0
	refused := len(via4(named)) == 0
	set(p4, r4, obj{"allow-downstream-relays": true})
	f = via4(named)
	allowed := len(f) > 0 && bytes.Equal(f[0][14+20+8+24:14+20+8+28], hx("cb00714d"))
	set(p4, r4, obj{"allow-downstream-relays": false})
	check(p4, "allow-downstream-relays", plain && refused && allowed, fmt.Sprintf("plain request relayed %v, giaddr request refused %v, relayed with its giaddr when allowed %v", plain, refused, allowed))
	set(p4, r4, obj{"add-agent-info": false, "circuit-id": nil, "remote-id": nil, "link-selection": nil, "server-id-override": nil})
	check(p4, "add-agent-info", !anyHas(via4(client4), hx("0104 6c616e30")), "option 82 is still at the server with add-agent-info=no")

	p6 := "/ipv6/dhcp-relay"
	f = via6("udp port 547")
	check(p6, "interface-id", anyHas(f, hx("0012 0004 6c616e30")), "interface id lan0 isn't at the server")
	check(p6, "link-address", anyHas(f, hx("0c00 20010db8000100000000000000000001")), "the link address isn't the interface's global address")
	set(p6, r6, obj{"interface-id": "0x0102"})
	check(p6, "interface-id", anyHas(via6("udp port 547"), hx("0012 0002 0102")), "interface id 0102 isn't at the server")
	set(p6, r6, obj{"remote-id": "r6", "remote-id-enterprise": 32473})
	check(p6, "remote-id", anyHas(via6("udp port 547"), hx("0025 0006 00007ed9 7236")), "remote id with its enterprise number isn't at the server")
	check(p6, "remote-id-enterprise", true, "")
	set(p6, r6, obj{"subscriber-id": "sub9"})
	check(p6, "subscriber-id", anyHas(via6("udp port 547"), hx("0026 0004 73756239")), "subscriber id isn't at the server")
	f = via6("udp port 547")
	check(p6, "client-link-layer", anyHas(f, hx("004f 0008 0001")), "option 79 isn't at the server")
	set(p6, r6, obj{"client-link-layer": false})
	check(p6, "client-link-layer", !anyHas(via6("udp port 547"), hx("004f 0008 0001")), "option 79 is still sent with client-link-layer=no")
	set(p6, r6, obj{"link-address": "2001:db8:1::99"})
	check(p6, "link-address", anyHas(via6("udp port 547"), hx("20010db8000100000000000000000099")), "link address 2001:db8:1::99 isn't at the server")
	set(p6, r6, obj{"servers": []any{"ff05::1:3"}, "upstream-interface": "up0"})
	f = via6("udp port 547")
	check(p6, "upstream-interface", anyHas(f, hx("ff050000000000000000000000010003")), "nothing went to ff05::1:3 out of up0")
	set(p6, r6, obj{"servers": []any{"2001:db8:ff::2"}, "upstream-interface": nil, "max-hops": 1, "allow-downstream-relays": true})
	// A Relay-Forward with hop count 1 from a relay below isn't relayed at max-hops 1.
	stop := capFrames(t, l.srv, "s0", "udp port 547")
	py := `import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, 25, b"c0")
m = bytes([12, 1]) + bytes(32) + bytes([0, 9, 0, 4, 1, 0, 0, 1])
s.sendto(m, ("ff02::1:2", 547, 0, socket.if_nametoindex("c0")))`
	exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py).Run()
	none := len(stop()) == 0
	set(p6, r6, obj{"max-hops": 8})
	stop = capFrames(t, l.srv, "s0", "udp port 547")
	exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py).Run()
	f = stop()
	check(p6, "max-hops", none && len(f) > 0 && anyHas(f, []byte{12, 2}), fmt.Sprintf("dropped at 1: %v, relayed at 8: %d", none, len(f)))
	// A Relay-Forward a client wrote is dropped unless the segment is said to have relays below
	// (the setting's default is no); the same message is relayed with it on, and a plain client
	// message is relayed either way (the control).
	set(p6, r6, obj{"allow-downstream-relays": false})
	stop = capFrames(t, l.srv, "s0", "udp port 547")
	exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py).Run()
	refused6 := len(stop()) == 0
	plain6 := anyHas(via6("udp port 547"), []byte{12, 0})
	set(p6, r6, obj{"allow-downstream-relays": true})
	stop = capFrames(t, l.srv, "s0", "udp port 547")
	exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py).Run()
	allowed6 := anyHas(stop(), []byte{12, 2})
	set(p6, r6, obj{"allow-downstream-relays": false})
	check(p6, "allow-downstream-relays", refused6 && plain6 && allowed6, fmt.Sprintf("a client's Relay-Forward refused %v, a plain message relayed %v, the Relay-Forward relayed when allowed %v", refused6, plain6, allowed6))
	// route-delegations=no: a delegation through it gets no route, against TestDHCPv6Relay's yes, with
	// a server answering this time.
	startTestKea(t, l.srv, 6, relayKea6)
	set(p6, r6, obj{"route-delegations": false, "interface-id": "interface", "link-address": "auto"})
	var env map[string]string
	eventually(t, 30*time.Second, "a prefix through the relay", func() bool {
		env = l.client6(t, l.lan, "c0", "-d")
		return env["ipv6prefix"] != ""
	})
	check(p6, "route-delegations", !strings.Contains(l.b.NS.IP("-6", "route", "show", "proto", "dhcp"), "via"), "a route was made with route-delegations=no")
	_ = syscall.Getpid
}
