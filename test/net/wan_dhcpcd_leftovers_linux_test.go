//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// PPP-DHCPCD-1. dhcpcd removes its own pid file and control socket (<interface>-<family>.pid and
// .sock) only on a clean exit. One that is killed, as a crash or a torn-down namespace does, leaves
// them, and a later dhcpcd -k can wait on whatever process has that pid since. The core clears
// what a gone dhcpcd left, and logs that it did.

// dhcpcdIn lists the pids of dhcpcd processes in a namespace.
func dhcpcdIn(n *NS) []int {
	out, _ := try("ip", "netns", "pids", n.Name)
	var pids []int
	for _, f := range strings.Fields(out) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			continue
		}
		if comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); strings.TrimSpace(string(comm)) == "dhcpcd" {
			pids = append(pids, pid)
		}
	}
	return pids
}

// pidFileOf reads a pid file, 0 if it isn't there.
func pidFileOf(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

// isDhcpcd says whether a pid is a running dhcpcd.
func isDhcpcd(pid int) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && strings.HasPrefix(filepath.Base(exe), "dhcpcd")
}

// staleDhcpcdFiles lists the pid files in a directory whose pid is not a running dhcpcd, and any
// control socket with no pid file beside it.
func staleDhcpcdFiles(dir string) []string {
	var out []string
	pids, _ := filepath.Glob(filepath.Join(dir, "*.pid"))
	for _, f := range pids {
		if pid := pidFileOf(f); !isDhcpcd(pid) {
			out = append(out, fmt.Sprintf("%s (pid %d)", filepath.Base(f), pid))
		}
	}
	socks, _ := filepath.Glob(filepath.Join(dir, "*.sock"))
	for _, f := range socks {
		if _, err := os.Stat(strings.TrimSuffix(f, ".sock") + ".pid"); err != nil {
			out = append(out, filepath.Base(f)+" (no pid file)")
		}
	}
	return out
}

// dhcpcdCrash runs the scenario on a box whose dhcpcd for one interface and family is running and
// whose own files are in ownDir: the core and every dhcpcd in its namespace are killed, the files
// they leave are read as the control that the crash does leave them, the core starts again and
// says it removed them and starts a new dhcpcd, and ending the client leaves no process and no file.
func dhcpcdCrash(t *testing.T, b *Box, ownDir, name string, end func()) {
	t.Helper()
	pidFile := filepath.Join(ownDir, name+".pid")
	var old int
	eventually(t, 60*time.Second, "dhcpcd's pid file "+name+".pid naming a running dhcpcd", func() bool {
		old = pidFileOf(pidFile)
		return isDhcpcd(old)
	})
	b.Kill()
	for _, pid := range dhcpcdIn(b.NS) {
		syscall.Kill(pid, syscall.SIGKILL)
	}
	eventually(t, 10*time.Second, "the killed dhcpcd to be gone", func() bool { return len(dhcpcdIn(b.NS)) == 0 })
	if got := staleDhcpcdFiles(ownDir); len(got) == 0 {
		t.Fatalf("the control failed: killing dhcpcd left nothing in %s, so this checks nothing", ownDir)
	}

	b.Start()
	eventually(t, 60*time.Second, "a new dhcpcd named in "+name+".pid", func() bool {
		pid := pidFileOf(pidFile)
		return pid != old && isDhcpcd(pid)
	})
	if !strings.Contains(b.Log(), "removed files dhcpcd left behind") {
		t.Errorf("the core cleared dhcpcd's stale files and didn't say so:\n%s", tail(b.Log(), 30))
	}
	if got := staleDhcpcdFiles(ownDir); len(got) != 0 {
		t.Errorf("stale dhcpcd files after the restart: %v", got)
	}

	end()
	eventually(t, 30*time.Second, "no dhcpcd left in the namespace", func() bool { return len(dhcpcdIn(b.NS)) == 0 })
	left, _ := filepath.Glob(filepath.Join(ownDir, name+".*"))
	if len(left) != 0 {
		t.Errorf("files left for an interface whose client was removed: %v", left)
	}
	if got := staleDhcpcdFiles(ownDir); len(got) != 0 {
		t.Errorf("stale dhcpcd files at the end: %v", got)
	}
}

// IPv6: dhcpcd's DHCPv6 on a PPP session, over several sessions' worth of the same interface name
// run back to back, as the PPP tests do. dhcpcd's own files are in the machine's /run/dhcpcd here,
// which is where a PPP test's were found stale.
func TestPPPDhcpcdLeavesNothing(t *testing.T) {
	for run := 1; run <= 2; run++ {
		t.Run(fmt.Sprintf("run%d", run), func(t *testing.T) {
			b := newBox(t, "fw")
			isp := newNS(t, "isp")
			trunk(t, b, isp, 1508)
			startConcentrator(t, isp, concConf{Iface: "isp0.7", Pool4: "198.51.100.10-10", Delegate: "2001:db8:a10::/56,56"})
			b.Start()
			x := b.Begin()
			wanVLAN(x, 1508)
			x.Add("/interface/pppoe-client", pppoeClient(nil))
			x.Add("/ipv6/pool", obj{"name": "isp"})
			client := x.Add("/ipv6/dhcp-client", obj{"interface": "ppp0", "pool-name": "isp", "prefix-length": 56})
			x.Commit()
			waitConnected(t, b, "ppp0", 60*time.Second)
			dhcpcdCrash(t, b, "/run/dhcpcd", "ppp0-6", func() {
				x := b.Begin()
				x.Del("/ipv6/dhcp-client", client)
				x.Commit()
			})
		})
	}
}

// IPv4: the same on an Ethernet interface, with dhcpcd's own files in the lab's directory.
func TestDHCPv4DhcpcdLeavesNothing(t *testing.T) {
	l := newDHCPLab(t, false)
	l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	l.b.Start()
	id, _ := l.b.One("/ip/dhcp-client", obj{"interface": "wan0"})
	until(t, 30*time.Second, "a lease's address on wan0", func() (bool, string) {
		_, ok := l.b.NS.addrStarting("wan0", "192.0.2.1")
		return ok, fmt.Sprint(l.b.NS.addrsJSON("wan0"))
	})
	dhcpcdCrash(t, l.b, filepath.Join(l.dir, "run"), "wan0-4", func() {
		x := l.b.Begin()
		x.Del("/ip/dhcp-client", id)
		x.Commit()
	})
}
