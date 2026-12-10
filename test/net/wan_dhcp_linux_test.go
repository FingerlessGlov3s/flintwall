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
	"syscall"
	"testing"
	"time"
)

// The DHCP clients, against dnsmasq for IPv4 and Kea for DHCPv6 with prefix delegation, each in the
// ISP's namespace with its own files. What the box did is read from the kernel with iproute2, and
// what it sent from captures and the servers' own lease files.

// dhcpLab is a box with a WAN cable to an ISP namespace, and dhcpcd isolated to the box's own
// directories: dhcpcd keeps its files at paths fixed when it was built, so the wrapper binds the
// box's own over them, and every run of it, the daemon's and a renew's alike, sees the same ones.
type dhcpLab struct {
	b   *Box
	isp *NS
	dir string
	db  string
}

func newDHCPLab(t *testing.T, firewall bool) *dhcpLab {
	t.Helper()
	var b *Box
	if firewall {
		b = newFWBox(t, "fw")
	} else {
		b = newBox(t, "fw")
	}
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.IP("addr", "add", "192.0.2.1/24", "dev", "isp0")
	isp.IP("-6", "addr", "add", "2001:db8:ff::1/64", "dev", "isp0", "nodad")
	dir, err := os.MkdirTemp("", "fwdhcp")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	t.Cleanup(func() { os.RemoveAll(dir) })
	l := &dhcpLab{b: b, isp: isp, dir: dir, db: filepath.Join(dir, "db")}
	for _, d := range []string{"run", "db", "srv"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	os.MkdirAll("/run/dhcpcd", 0o755)
	os.MkdirAll("/var/lib/dhcpcd", 0o755)
	wrapper := filepath.Join(dir, "dhcpcd")
	script := fmt.Sprintf("#!/bin/sh\nexec unshare -m sh -c 'mount --bind \"$0\" /run/dhcpcd && mount --bind \"$1\" /var/lib/dhcpcd && shift && exec /sbin/dhcpcd \"$@\"' %s %s \"$@\"\n",
		filepath.Join(dir, "run"), l.db)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--dhcpcd", wrapper, "--dhcpcd-db", l.db, "--dhcpcd-run-dir", filepath.Join(dir, "run"))
	return l
}

// dnsmasq serves DHCPv4 from the ISP's side, with a 2-minute lease, the shortest it gives: T1 is
// at 60 seconds and T2 at 105.
func (l *dhcpLab) dnsmasq(t *testing.T, lo, hi string, extra ...string) (stop func()) {
	t.Helper()
	return l.dnsmasqOn(t, "isp0", lo, hi, extra...)
}

// dnsmasqOn is dnsmasq on another of the ISP's interfaces.
func (l *dhcpLab) dnsmasqOn(t *testing.T, iface, lo, hi string, extra ...string) (stop func()) {

	leases := filepath.Join(l.dir, "srv", "dnsmasq.leases")
	// The router is 192.0.2.1 unless extra gives option 3 itself.
	router := "--dhcp-option=3,192.0.2.1"
	for _, e := range extra {
		if strings.HasPrefix(e, "--dhcp-option=3,") {
			router = e
		}
	}
	args := []string{"netns", "exec", l.isp.Name, "dnsmasq", "--no-daemon", "--port=0", "--interface=" + iface, "--bind-interfaces",
		"--dhcp-range=" + lo + "," + hi + ",2m", router, "--dhcp-option=6,192.0.2.53,192.0.2.54",
		"--dhcp-leasefile=" + leases, "--log-dhcp", "--log-facility=" + filepath.Join(l.dir, "srv", "dnsmasq.log"),
		"--pid-file=" + filepath.Join(l.dir, "srv", "dnsmasq.pid")}
	extra = slices.DeleteFunc(slices.Clone(extra), func(e string) bool { return e == router })
	cmd := exec.Command("ip", append(args, extra...)...)
	if out, err := cmd.StderrPipe(); err == nil {
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := out.Read(buf); err != nil {
					return
				}
			}
		}()
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := false
	stop = func() {
		if done {
			return
		}
		done = true
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
	}
	t.Cleanup(stop)
	return stop
}

func (l *dhcpLab) serverLog() string {
	b, _ := os.ReadFile(filepath.Join(l.dir, "srv", "dnsmasq.log"))
	return string(b)
}

// kea6 serves DHCPv6 from the ISP's side: an address from 2001:db8:ff::/64 and a delegation of
// delegatedLen from pdPrefix, with the lifetimes given, and the options given.
type keaOpts struct {
	pdPrefix         string
	pdPoolLen        int
	delegatedLen     int
	preferred, valid int
	renew, rebind    int
	options          string // extra option-data entries, JSON
}

func (l *dhcpLab) kea(t *testing.T, o keaOpts) (stop func()) {
	t.Helper()
	srv := filepath.Join(l.dir, "srv", "kea")
	os.MkdirAll(srv, 0o750)
	os.Chmod(srv, 0o750)
	opts := `{"name": "dns-servers", "data": "2001:db8:ff::53"}, {"name": "domain-search", "data": "example.net"}`
	if o.options != "" {
		opts += ", " + o.options
	}
	conf := fmt.Sprintf(`{"Dhcp6": {
 "interfaces-config": {"interfaces": ["isp0"], "service-sockets-max-retries": 40, "service-sockets-retry-wait-time": 250},
 "lease-database": {"type": "memfile", "name": "%[1]s/leases6.csv", "lfc-interval": 0},
 "control-sockets": [{"socket-type": "unix", "socket-name": "%[1]s/kea6.sock"}],
 "preferred-lifetime": %[2]d, "valid-lifetime": %[3]d, "renew-timer": %[4]d, "rebind-timer": %[5]d,
 "subnet6": [{"id": 1, "subnet": "2001:db8:ff::/64", "interface": "isp0",
   "pools": [{"pool": "2001:db8:ff::100-2001:db8:ff::1ff"}],
   "pd-pools": [{"prefix": "%[6]s", "prefix-len": %[7]d, "delegated-len": %[8]d}],
   "option-data": [%[9]s]}],
 "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "%[1]s/kea.log"}], "severity": "DEBUG", "debuglevel": 40}]}}`,
		srv, o.preferred, o.valid, o.renew, o.rebind, o.pdPrefix, o.pdPoolLen, o.delegatedLen, opts)
	file := filepath.Join(srv, "kea6.json")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", l.isp.Name, "env", "KEA_LOCKFILE_DIR="+srv, "KEA_DHCP_DATA_DIR="+srv, "KEA_CONTROL_SOCKET_DIR="+srv,
		"KEA_PIDFILE_DIR="+srv, "KEA_LOG_FILE_DIR="+srv, "kea-dhcp6", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := false
	stop = func() {
		if done {
			return
		}
		done = true
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
	}
	t.Cleanup(stop)
	return stop
}

// keaLeases reads Kea's lease file: one line per lease, with the address or prefix first.
func (l *dhcpLab) keaLeases() string {
	b, _ := os.ReadFile(filepath.Join(l.dir, "srv", "kea", "leases6.csv"))
	return string(b)
}

func (l *dhcpLab) keaLog() string {
	b, _ := os.ReadFile(filepath.Join(l.dir, "srv", "kea", "kea.log"))
	return string(b)
}

// until polls until ok says yes, or fails with the last thing it said.
func until(t *testing.T, within time.Duration, what string, ok func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(within)
	last := ""
	for time.Now().Before(deadline) {
		done, why := ok()
		if done {
			return
		}
		last = why
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s: not within %s: %s", what, within, last)
}

// kaddr is one address as `ip -j addr` has it.
type kaddr struct {
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
	Valid     any    `json:"valid_life_time"`
	Preferred any    `json:"preferred_life_time"`
	Family    string `json:"family"`
	Scope     string `json:"scope"`
}

func (n *NS) addrsJSON(dev string) []kaddr {
	var out []struct {
		AddrInfo []kaddr `json:"addr_info"`
	}
	text, err := n.Try("ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return nil
	}
	json.Unmarshal([]byte(text), &out)
	var list []kaddr
	for _, l := range out {
		list = append(list, l.AddrInfo...)
	}
	return list
}

func lifeSecs(v any) int {
	f, ok := v.(float64)
	if !ok {
		return -1
	}
	return int(f)
}

// addrIn finds an address of a family in a prefix's text, such as "192.0.2.1".
func (n *NS) addrStarting(dev, start string) (kaddr, bool) {
	for _, a := range n.addrsJSON(dev) {
		if strings.HasPrefix(a.Local, start) && a.Scope == "global" {
			return a, true
		}
	}
	return kaddr{}, false
}
