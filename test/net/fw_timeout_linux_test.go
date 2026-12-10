//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ctTimeout reads the seconds conntrack has left on the one connection to this port, by conntrack's own
// listing: "tcp 6 77 ESTABLISHED ..." or "udp 17 61 src=...".
func ctTimeout(t testing.TB, n *NS, f family, proto string, port int) int {
	t.Helper()
	var hits []string
	for _, l := range ctEntries(n, f, fmt.Sprintf("dport=%d ", port)) {
		if strings.HasPrefix(l, proto+" ") && (proto != "tcp" || strings.Contains(l, " ESTABLISHED ")) {
			hits = append(hits, l)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("%s %s to port %d: %d connections in conntrack, wanted 1: %v", f.name, proto, port, len(hits), hits)
	}
	fs := strings.Fields(hits[0])
	v, err := strconv.Atoi(fs[2])
	if err != nil {
		t.Fatalf("no timeout in %q", hits[0])
	}
	return v
}

// TestHelperUDPTwice sends one datagram from a port of its own and reads the answer, says ONE, waits,
// does it again from the same port, says TWO, and holds the socket.
//
//	FLINTWALL_UDPTWICE=addr:port,gapms
func TestHelperUDPTwice(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_UDPTWICE")
	addr, gapS, _ := strings.Cut(spec, ",")
	gap, _ := strconv.Atoi(gapS)
	c, err := net.Dial("udp", addr)
	if err != nil {
		fmt.Println("ERROR", err)
		return
	}
	buf := make([]byte, 64)
	for _, word := range []string{"ONE", "TWO"} {
		c.Write([]byte("x"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(buf); err != nil {
			fmt.Println("ERROR", err)
			return
		}
		fmt.Println(word)
		time.Sleep(time.Duration(gap) * time.Millisecond)
	}
	time.Sleep(5 * time.Minute)
}

// udpTwice starts one, and returns a function that waits for each word in turn.
func udpTwice(t testing.TB, n *NS, addr string, gap time.Duration) (wait func(word string)) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperUDPTwice$", "-test.v", "-test.timeout=20m")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_UDPTWICE=%s,%d", addr, gap.Milliseconds()))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	words := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "ONE" || l == "TWO" || strings.HasPrefix(l, "ERROR") {
				words <- l
			}
		}
	}()
	return func(word string) {
		t.Helper()
		select {
		case got := <-words:
			if got != word {
				t.Fatalf("UDP to %s: %s, wanted %s", addr, got, word)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("UDP to %s: no %s", addr, word)
		}
	}
}

// within says a timeout read from conntrack is the one set: no more than it, and not far below, as
// the read comes a moment after the last packet.
func within(t testing.TB, what string, got, set int) {
	t.Helper()
	if got > set || got < set-8 {
		t.Errorf("%s: conntrack has %d seconds left, and the policy set %d", what, got, set)
	}
}

// T-MATCH-1 for ct-timeout-policy, A-171, on both families. Each connection's timeout is read from
// conntrack itself. A rule's policy sets TCP's established timeout and UDP's two, on one line, each
// on its own protocol. A policy for IPv6 only is set on an IPv6 connection, and the IPv4 one beside it
// gets the pair's instead, as the kernel itself would set it on either. A pair's policy is what a rule
// with none gets. The control, a pair with no policy, has /firewall/conntrack's established timeout,
// set to 4,321 here. A policy that sets only another state has that 4,321 too, as nft would otherwise
// write its own 432,000 for a state the object leaves out. A changed policy is a new object, which new
// connections get, and the old object goes, with its listing read from nft.
func TestTimeoutPoliciesSetWhatTheySay(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, dmz := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "dmz0", 3)
	for _, f := range fams {
		for _, p := range []int{7001, 7002, 7003} {
			serveStream(t, wan.ns, joinPort(wan.addr(f), p))
		}
		serveStream(t, dmz.ns, joinPort(dmz.addr(f), 7005))
		serveStream(t, dmz.ns, joinPort(dmz.addr(f), 7006))
	}
	serveMany(t, wan.ns, "wan", []string{wan.addr4, wan.addr6}, nil, []int{7001})
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, dmz} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "short", "protocol": "tcp", "tcp-established-timeout": 77})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "udp", "protocol": "udp", "udp-timeout": 61, "udp-stream-timeout": 91})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "six", "protocol": "tcp", "l3proto": "ipv6", "tcp-established-timeout": 66})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "pair", "protocol": "tcp", "tcp-established-timeout": 88})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "cw", "protocol": "tcp", "tcp-close-wait-timeout": 5})
	x.Set("/firewall/conntrack", "", obj{"tcp-established-timeout": 4321})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "ct-timeout-policy": []string{"pair"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "dst-port": []string{"7001"}, "ct-timeout-policy": []string{"short", "udp"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"7002"}, "ct-timeout-policy": []string{"six"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"7003"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"7005"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"7006"}, "ct-timeout-policy": []string{"cw"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	var first []func()
	for _, f := range fams {
		first = append(first, connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 7001)))
		for _, p := range []int{7002, 7003} {
			connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), p))
		}
		connectAndWait(t, lan.ns, lan.addr(f), joinPort(dmz.addr(f), 7005))
		connectAndWait(t, lan.ns, lan.addr(f), joinPort(dmz.addr(f), 7006))
	}
	time.Sleep(time.Second)
	defer func() {
		if t.Failed() {
			t.Logf("the pair's chain:\n%s", chainText(t, b.NS, "pair_LAN.WAN"))
		}
	}()
	for _, f := range fams {
		within(t, f.name+": the rule's TCP policy", ctTimeout(t, b.NS, f, "tcp", 7001), 77)
		six := 88
		if f.v == 6 {
			six = 66
		}
		within(t, f.name+": an IPv6 policy, with the pair's under it", ctTimeout(t, b.NS, f, "tcp", 7002), six)
		within(t, f.name+": the pair's policy, on a rule with none", ctTimeout(t, b.NS, f, "tcp", 7003), 88)
		within(t, f.name+": the control, in a pair with no policy, with /firewall/conntrack's", ctTimeout(t, b.NS, f, "tcp", 7005), 4321)
		within(t, f.name+": a policy that leaves established out takes /firewall/conntrack's", ctTimeout(t, b.NS, f, "tcp", 7006), 4321)
		// UDP: the first exchange is udp-timeout, and once the flow has lasted 2 seconds with replies,
		// the stream timeout.
		wait := udpTwice(t, lan.ns, joinPort(wan.addr(f), 7001), 2500*time.Millisecond)
		wait("ONE")
		within(t, f.name+": the rule's UDP policy, unreplied", ctTimeout(t, b.NS, f, "udp", 7001), 61)
		wait("TWO")
		within(t, f.name+": the rule's UDP policy, as a stream", ctTimeout(t, b.NS, f, "udp", 7001), 91)
	}
	// The objects, from nft's own listing.
	list := nftList(t, b.NS)
	st := b.Status("/firewall/ct-timeout-policy", "short")
	obj1 := fmt.Sprint(st["object"])
	if !strings.Contains(list, "ct timeout "+obj1+" {") || !strings.Contains(list, "established : 1m17s") || st["loaded"] != true {
		t.Fatalf("the object %s isn't listed as the policy says, or status says %v:\n%s", obj1, st["loaded"], list)
	}
	udpObj := fmt.Sprint(b.Status("/firewall/ct-timeout-policy", "udp")["object"])
	// A change is a new object, and the old one goes. The UDP policy didn't change, and its object stays.
	y := b.Begin()
	y.Set("/firewall/ct-timeout-policy", "short", obj{"tcp-established-timeout": 55})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	obj2 := fmt.Sprint(b.Status("/firewall/ct-timeout-policy", "short")["object"])
	list = nftList(t, b.NS)
	if obj2 == obj1 || !strings.Contains(list, "ct timeout "+obj2+" {") || strings.Contains(list, "ct timeout "+obj1+" {") {
		t.Errorf("after a change, %s should be listed and %s gone:\n%s", obj2, obj1, list)
	}
	if !strings.Contains(list, "ct timeout "+udpObj+" {") || fmt.Sprint(b.Status("/firewall/ct-timeout-policy", "udp")["object"]) != udpObj {
		t.Errorf("the UDP policy didn't change, and its object %s should still be there:\n%s", udpObj, list)
	}
	// The first connections end, and leave ESTABLISHED, so what's read next is the new one's.
	for _, stop := range first {
		stop()
	}
	time.Sleep(time.Second)
	for _, f := range fams {
		connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 7001))
	}
	time.Sleep(time.Second)
	for _, f := range fams {
		within(t, f.name+": a new connection under the changed policy", ctTimeout(t, b.NS, f, "tcp", 7001), 55)
	}
}
