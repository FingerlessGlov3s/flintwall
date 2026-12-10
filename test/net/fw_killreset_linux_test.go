//go:build linux

package nettest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestHelperHold connects from an address and reads until the connection ends, saying how many bytes
// it has had every 100 ms and, at the end, how it ended: "END reset" for a reset read from the socket.
// With "send" it also writes a line every 100 ms, as a client that keeps talking; without, it only
// receives, which is the end a reset must reach with nothing of its own to answer.
//
//	FLINTWALL_HOLD=src,[addr]:port,send|quiet
func TestHelperHold(t *testing.T) {
	spec := strings.Split(envOrSkip(t, "FLINTWALL_HOLD"), ",")
	src, addr, send := spec[0], spec[1], spec[2] == "send"
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		fmt.Println("END dial", err)
		return
	}
	fmt.Println("CONNECTED", c.LocalAddr())
	var mu sync.Mutex
	total := 0
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			fmt.Println("BYTES", total)
			mu.Unlock()
		}
	}()
	if send {
		go func() {
			for {
				time.Sleep(100 * time.Millisecond)
				if _, err := c.Write([]byte("more\n")); err != nil {
					return
				}
			}
		}()
	}
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, err := c.Read(buf)
		mu.Lock()
		total += n
		mu.Unlock()
		if err != nil {
			switch {
			case errors.Is(err, syscall.ECONNRESET):
				fmt.Println("END reset")
			case errors.Is(err, syscall.ECONNABORTED):
				fmt.Println("END aborted")
			case errors.Is(err, io.EOF):
				fmt.Println("END eof")
			default:
				fmt.Println("END other", err)
			}
			return
		}
	}
}

// held is a TestHelperHold running in a namespace, read as it goes.
type held struct {
	mu    sync.Mutex
	bytes int
	end   string
	local string
	cmd   *exec.Cmd
}

func hold(t *testing.T, n *NS, src, addr string, send bool) *held {
	t.Helper()
	self, _ := os.Executable()
	h := &held{}
	h.cmd = exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperHold$", "-test.v", "-test.timeout=20m")
	mode := "quiet"
	if send {
		mode = "send"
	}
	h.cmd.Env = append(os.Environ(), "FLINTWALL_HOLD="+src+","+addr+","+mode)
	out, err := h.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.cmd.Process.Kill(); h.cmd.Wait() })
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l := sc.Text()
			h.mu.Lock()
			switch {
			case strings.HasPrefix(l, "BYTES "):
				h.bytes, _ = strconv.Atoi(strings.TrimPrefix(l, "BYTES "))
			case strings.HasPrefix(l, "END ") && h.end == "":
				h.end = strings.TrimPrefix(l, "END ")
			case strings.HasPrefix(l, "CONNECTED "):
				h.local = strings.TrimPrefix(l, "CONNECTED ")
			}
			h.mu.Unlock()
		}
	}()
	// Wait until it is receiving.
	deadline := time.Now().Add(5 * time.Second)
	for h.read() == 0 && h.ended() == "" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if h.read() == 0 {
		t.Fatalf("the held connection to %s isn't receiving: ended %q", addr, h.ended())
	}
	return h
}

func (h *held) read() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bytes
}

func (h *held) ended() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.end
}

// grows is whether the held connection receives more within d.
func (h *held) grows(d time.Duration) bool {
	start := h.read()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if h.read() > start {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// resetLines are a capture's lines with the RST flag.
func resetLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "Flags [R") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

// T-FW-KILLRESET (A-4423, A-4424): kill reset=yes ends a forwarded TCP connection in the middle of a
// transfer, on both families, with no NAT and through a masquerade: the client, which only receives and
// so has nothing of its own to answer, reads a reset from its socket; the server is sent one (captured on
// its cable) and closes; the entry is gone and no new one comes; the reset's table is gone from nft. The
// controls: an unrelated connection keeps receiving and keeps its entry; a kill without reset of a client
// that keeps talking leaves the flow going, and its next packet is tracked again (the kernel's loose
// tracking), which is why a reset is needed; a UDP flow with reset=yes is removed only, and the result
// says why.
func TestKillResetEndsATCPFlow(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "TRUST", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "name": "trust-internet"})
	// Port 6003 alone goes through a masquerade: the server sees the box's address.
	for _, f := range fams {
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"6003"}, "name": "mq-" + f.name})
	}
	x.apply()
	serveMany(t, wan.ns, "wan0", []string{wan.addr4, wan.addr6}, nil, []int{7001})
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			other := joinPort(wan.addr(f), 6002)
			serveStream(t, wan.ns, joinPort(wan.addr(f), 6001))
			serveStream(t, wan.ns, other)
			serveStream(t, wan.ns, joinPort(wan.addr(f), 6003))
			bystander := hold(t, lan.ns, lan.addr(f), other, false)
			for _, c := range []struct {
				port int
				nat  bool
			}{{6001, false}, {6003, true}} {
				what := fmt.Sprintf("%s, port %d, nat %v", f.name, c.port, c.nat)
				target := joinPort(wan.addr(f), c.port)
				dport := fmt.Sprintf("dport=%d", c.port)
				victim := hold(t, lan.ns, lan.addr(f), target, false)
				entries := ctEntries(b.NS, f, dport)
				if len(entries) != 1 {
					t.Fatalf("%s: before the kill: %v, want one entry", what, entries)
				}
				// The NAT case really is translated: the reply goes to the box's address.
				if translated := strings.Contains(entries[0], "dst="+wan.gw(f)+" "); translated != c.nat {
					t.Fatalf("%s: the entry's translation is not what the case is for: %s", what, entries[0])
				}
				clientSide := capText(t, lan.ns, "e0", fmt.Sprintf("tcp port %d", c.port))
				serverSide := capText(t, wan.ns, "e0", fmt.Sprintf("tcp port %d", c.port))
				// The count first: one would go, and it can be reset.
				match := obj{"dst-address": wan.addr(f), "dst-port": c.port, "reset": true}
				if pre := b.Action("/rest/firewall/connection/action/kill", match); num(pre["would-kill"]) != 1 || num(pre["would-reset"]) != 1 {
					t.Errorf("%s: the count: %v", what, pre)
				}
				match["confirm"] = true
				out := b.Action("/rest/firewall/connection/action/kill", match)
				t.Logf("%s: kill reset=yes: %v", what, out)
				if num(out["killed"]) != 1 || num(out["reset"]) != 1 || num(out["removed-only"]) != 0 {
					t.Errorf("%s: the result: %v", what, out)
				}
				// The client's socket says reset, read from the socket itself.
				deadline := time.Now().Add(3 * time.Second)
				for victim.ended() == "" && time.Now().Before(deadline) {
					time.Sleep(50 * time.Millisecond)
				}
				if got := victim.ended(); got != "reset" {
					t.Errorf("%s: the client's connection ended %q, want a reset", what, got)
				}
				cl, sv := resetLines(clientSide()), resetLines(serverSide())
				t.Logf("%s: resets on the client's cable: %v", what, cl)
				t.Logf("%s: resets on the server's cable: %v", what, sv)
				if !hasLine(cl, "> "+lan.addr(f)+".") {
					t.Errorf("%s: no reset reached the client on its cable: %v", what, cl)
				}
				if !hasLine(sv, fmt.Sprintf("> %s.%d:", wan.addr(f), c.port)) {
					t.Errorf("%s: no reset reached the server on its cable: %v", what, sv)
				}
				// The server's socket for it is gone: its writes met the reset.
				time.Sleep(300 * time.Millisecond)
				if ss, _ := wan.ns.Try("ss", "-tnH", "state", "established", fmt.Sprintf("( sport = :%d )", c.port)); strings.TrimSpace(ss) != "" {
					t.Errorf("%s: the server still holds the connection:\n%s", what, ss)
				}
				// The entry is gone, and nothing tracks it again.
				time.Sleep(time.Second)
				if left := ctEntries(b.NS, f, dport); len(left) != 0 {
					t.Errorf("%s: entries for the reset flow: %v", what, left)
				}
				if tables, _ := b.NS.Try("nft", "list", "tables"); strings.Contains(tables, "flintwall_reset") {
					t.Errorf("%s: the reset's table stayed: %s", what, tables)
				}
				// The control: the unrelated connection is untouched.
				if bystander.ended() != "" || !bystander.grows(time.Second) || len(ctEntries(b.NS, f, "dport=6002")) != 1 {
					t.Errorf("%s: the unrelated connection: ended %q, entries %v", what, bystander.ended(), ctEntries(b.NS, f, "dport=6002"))
				}
			}

			// The box's own connection: its socket is destroyed, the program reads an abort, and the server is
			// sent a reset by the box's kernel.
			own := hold(t, b.NS, wan.gw(f), joinPort(wan.addr(f), 6001), false)
			if n := len(ctEntries(b.NS, f, "src="+wan.gw(f)+" dst="+wan.addr(f))); n != 1 {
				t.Fatalf("the box's own connection: %d entries", n)
			}
			serverSide := capText(t, wan.ns, "e0", "tcp port 6001")
			mine := b.Action("/rest/firewall/connection/action/kill", obj{"src-address": wan.gw(f), "dst-address": wan.addr(f), "dst-port": 6001, "reset": true, "confirm": true})
			t.Logf("the box's own, kill reset=yes: %v", mine)
			if num(mine["killed"]) != 1 || num(mine["reset"]) != 1 || !strings.Contains(fmt.Sprint(mine["note"]), "box's own") {
				t.Errorf("the box's own connection: %v", mine)
			}
			deadline := time.Now().Add(3 * time.Second)
			for own.ended() == "" && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if got := own.ended(); got != "aborted" {
				t.Errorf("the box's own socket ended %q, want aborted", got)
			}
			sv := resetLines(serverSide())
			t.Logf("the box's own: resets on the server's cable: %v", sv)
			if !hasLine(sv, wan.gw(f)+".") || !hasLine(sv, fmt.Sprintf("> %s.6001:", wan.addr(f))) {
				t.Errorf("no reset reached the server from the box: %v", sv)
			}
			if bystander.ended() != "" {
				t.Errorf("the unrelated connection ended %q", bystander.ended())
			}

			// The control for the reset itself: a kill without it forgets the entry, and a client that
			// keeps talking goes on and is tracked again at its next packet.
			again := hold(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 6001), true)
			plain := b.Action("/rest/firewall/connection/action/kill", obj{"dst-address": wan.addr(f), "dst-port": 6001, "confirm": true})
			if num(plain["killed"]) != 1 || plain["reset"] != nil {
				t.Errorf("a kill without reset: %v", plain)
			}
			time.Sleep(500 * time.Millisecond)
			if !again.grows(2*time.Second) || again.ended() != "" {
				t.Errorf("without reset the flow should go on: ended %q", again.ended())
			}
			if len(ctEntries(b.NS, f, "dport=6001")) != 1 {
				t.Errorf("without reset the flow's next packet should be tracked again: %v", ctEntries(b.NS, f, "dport=6001"))
			}
			if bystander.ended() != "" {
				t.Errorf("the unrelated connection ended %q", bystander.ended())
			}

			// UDP: reset=yes removes it, and says it could only remove it.
			if got := probe(t, lan.ns, "udp", joinPort(wan.addr(f), 7001)); got != "wan0" {
				t.Fatalf("the UDP flow: answered %q", got)
			}
			if n := len(ctEntries(b.NS, f, "dport=7001")); n != 1 {
				t.Fatalf("the UDP flow's entries: %d", n)
			}
			u := b.Action("/rest/firewall/connection/action/kill", obj{"dst-address": wan.addr(f), "protocol": "udp", "dst-port": 7001, "reset": true, "confirm": true})
			t.Logf("UDP kill reset=yes: %v", u)
			why, _ := u["removed-only-why"].(map[string]any)
			if num(u["killed"]) != 1 || num(u["reset"]) != 0 || num(u["removed-only"]) != 1 || num(why["not-tcp"]) != 1 || !strings.Contains(fmt.Sprint(u["note"]), "UDP") {
				t.Errorf("the UDP result: %v", u)
			}
			if left := ctEntries(b.NS, f, "dport=7001"); len(left) != 0 {
				t.Errorf("the UDP entry stayed: %v", left)
			}
			if tables, _ := b.NS.Try("nft", "list", "tables"); strings.Contains(tables, "flintwall_reset") {
				t.Errorf("the reset's table stayed after the UDP kill: %s", tables)
			}
		})
	}
}

func hasLine(lines []string, part string) bool {
	for _, l := range lines {
		if strings.Contains(l, part) {
			return true
		}
	}
	return false
}
