//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pidsIn lists the processes in a namespace whose command line holds every word.
func pidsIn(n *NS, words ...string) []int {
	out, _ := try("ip", "netns", "pids", n.Name)
	var pids []int
	for _, p := range strings.Fields(out) {
		cmd, err := os.ReadFile("/proc/" + p + "/cmdline")
		if err != nil {
			continue
		}
		line := strings.ReplaceAll(string(cmd), "\x00", " ")
		all := true
		for _, w := range words {
			all = all && strings.Contains(line, w)
		}
		if pid, err := strconv.Atoi(p); all && err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

// iperfRights reads who the one iperf3 process with these words is: its uid and effective capabilities.
func iperfRights(t *testing.T, n *NS, words ...string) (uid, caps string) {
	t.Helper()
	var pids []int
	eventually(t, 5*time.Second, "an iperf3 process with "+strings.Join(words, " "), func() bool {
		pids = pidsIn(n, words...)
		return len(pids) > 0
	})
	return procStatus(pids[0], "Uid"), procStatus(pids[0], "CapEff")
}

// T-TOOL-8: the bandwidth server and the bandwidth test run iperf3 as the unprivileged account with no
// capabilities, not as root, on both families, and still work: the source reaches the
// server on TCP and UDP and a test completes. The control is an iperf3 the test starts itself as
// root, read the same way, so the reading can tell root from not.
func TestToolBandwidthRunsUnprivileged(t *testing.T) {
	want := fmt.Sprintf("%d %d %d %d", bwUID, bwUID, bwUID, bwUID)
	zeroCaps := "0000000000000000"

	b, lan, _ := serverLab(t)
	control := bg(t, b.NS, "iperf3", "-s", "-p", "5240")
	if u, c := iperfRights(t, b.NS, "iperf3", "-s", "5240"); !strings.HasPrefix(u, "0 ") || c == zeroCaps {
		t.Fatalf("control: an iperf3 started as root reads as uid %q caps %q, so this reading can't tell root", u, c)
	}
	control.Process.Kill()
	control.Wait()
	for _, f := range fams {
		t.Run("server "+f.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			port := f.pick2(5241, 5242)
			t.Cleanup(func() { b.Action("/rest/tool/bandwidth-server/action/stop", obj{}) })
			run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "source": lan.addr(f)})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to %s`, port, regexp.QuoteMeta(lan.addr(f))), 10*time.Second)
			uid, caps := iperfRights(t, b.NS, "iperf3", "-s", fmt.Sprint(port))
			if uid != want || caps != zeroCaps {
				t.Errorf("the server runs as uid %q with capabilities %q, want %q and none", uid, caps, want)
			}
			if !reaches(lan, f, port, false) || !reaches(lan, f, port, true) {
				t.Errorf("the source should reach the unprivileged server on TCP and UDP:\n%s", run.text())
			}
			b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
			run.end(t, 10*time.Second)
		})
	}
	// Below 1024 the unprivileged server can't listen, and is refused before anything opens.
	code, data := b.tryStream("/rest/tool/bandwidth-server/action/run", obj{"port": 81})
	if code == 200 || !strings.Contains(string(data), "below 1024") {
		t.Errorf("port 81: %d %s", code, data)
	}
	if chain := toolChain(t, b); strings.Contains(chain, "dport 81") {
		t.Errorf("a refused port was opened:\n%s", chain)
	}

	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run("test "+f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			port := f.pick2(5243, 5244)
			srv := exec.Command("ip", "netns", "exec", l.host.Name, "iperf3", "-s", "-1", "-p", fmt.Sprint(port))
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
			time.Sleep(500 * time.Millisecond)
			done := make(chan int, 1)
			go func() {
				code, _ := l.b.do("POST", "/rest/tool/bandwidth-test/action/run", "", obj{"address": f.host, "port": port, "duration": "6s"})
				done <- code
			}()
			uid, caps := iperfRights(t, l.b.NS, "iperf3", "--json-stream", fmt.Sprint(port))
			if uid != want || caps != zeroCaps {
				t.Errorf("the test runs as uid %q with capabilities %q, want %q and none", uid, caps, want)
			}
			select {
			case code := <-done:
				if code != 200 {
					t.Errorf("the unprivileged test failed: %d", code)
				}
			case <-time.After(30 * time.Second):
				t.Error("the test did not end")
			}
		})
	}
}

// The firewall drops what the capture user sends (its helper chain), so the bandwidth server must not
// fall back to it on a box with no flintiperf: before, it said its port was open and answered nothing.
// On both families the run is refused with E-BANDWIDTH-1 and the reason, nothing is opened and no
// iperf3 starts. The lab has no flintiperf by name, so the default falls back. The control is the same
// box with an account of its own, whose server the source reaches on TCP and UDP.
func TestToolBandwidthRefusesTheCaptureUser(t *testing.T) {
	t.Run("capture user", func(t *testing.T) {
		b, lan, _ := serverLab(t, "--bandwidth-user", "flintiperf")
		if out, err := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "helper_capture"); err != nil || !strings.Contains(out, "drop") {
			t.Fatalf("the capture user's output chain should be there and drop, or this says nothing: %v %s", err, out)
		}
		for _, f := range fams {
			port := f.pick2(5245, 5246)
			code, data := b.tryStream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "source": lan.addr(f)})
			if code == 200 || !strings.Contains(string(data), "E-BANDWIDTH-1") || !strings.Contains(string(data), "drops") {
				t.Errorf("%s: a server as the capture user: %d %s", f.name, code, data)
			}
			if chain := toolChain(t, b); strings.Contains(chain, fmt.Sprintf("dport %d", port)) {
				t.Errorf("%s: a refused server's port was opened:\n%s", f.name, chain)
			}
			if p := pidsIn(b.NS, "iperf3", "-s", fmt.Sprint(port)); len(p) != 0 {
				t.Errorf("%s: iperf3 started: %v", f.name, p)
			}
		}
	})
	t.Run("control", func(t *testing.T) {
		b, lan, _ := serverLab(t)
		for _, f := range fams {
			port := f.pick2(5247, 5248)
			run := b.stream("/rest/tool/bandwidth-server/action/run", obj{"port": port, "source": lan.addr(f)})
			run.wait(t, fmt.Sprintf(`^Port %d, TCP and UDP, is open to %s`, port, regexp.QuoteMeta(lan.addr(f))), 10*time.Second)
			if !reaches(lan, f, port, false) || !reaches(lan, f, port, true) {
				t.Errorf("%s: the source should reach a server with an account of its own on TCP and UDP:\n%s", f.name, run.text())
			}
			b.Action("/rest/tool/bandwidth-server/action/stop", obj{})
			run.end(t, 10*time.Second)
		}
	})
}
