//go:build linux

package nettest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The DHCP servers on Kea (A-301). Clients are busybox's udhcpc and udhcpc6 in their own
// namespaces, which decode what they're given themselves: their scripts write every variable they
// got, and a capture says what was on the wire. Kea's own state is read from its control socket by
// the test, speaking Kea's JSON itself, never through the product's code.

// dhcpLAN is a box with one LAN cable to a namespace of clients.
type dhcpLAN struct {
	b   *Box
	lan *NS
	dir string
}

func newDHCPLAN(t *testing.T, firewall bool) *dhcpLAN {
	t.Helper()
	requireKea(t)
	var b *Box
	if firewall {
		b = newFWBox(t, "fw")
	} else {
		b = newBox(t, "fw")
	}
	lan := newNS(t, "lan")
	veth(t, b.NS, "lan0", lan, "c0")
	dir, err := os.MkdirTemp("", "fwkeatest")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return &dhcpLAN{b: b, lan: lan, dir: dir}
}

func requireKea(t *testing.T) {
	t.Helper()
	requireLab(t)
	for _, bin := range []string{"/usr/sbin/kea-dhcp4", "/usr/sbin/kea-dhcp6"} {
		if _, err := os.Stat(bin); err != nil {
			prereq(t, "%s isn't installed: apk add kea-dhcp4 kea-dhcp6 and the hooks the README lists", bin)
		}
	}
}

// keaCall sends a command to one of the box's Kea servers on its control socket, as Kea's own
// tools would.
func (l *dhcpLAN) keaCall(t *testing.T, family int, command string, args any) map[string]any {
	t.Helper()
	sock := filepath.Join(l.b.dir, "kea", "run", fmt.Sprintf("kea%d.sock", family))
	c, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err != nil {
		t.Fatalf("kea-dhcp%d's control socket: %v", family, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	req := map[string]any{"command": command}
	if args != nil {
		req["arguments"] = args
	}
	json.NewEncoder(c).Encode(req)
	var buf bytes.Buffer
	chunk := make([]byte, 65536)
	for !json.Valid(bytes.TrimSpace(buf.Bytes())) {
		n, err := c.Read(chunk)
		buf.Write(chunk[:n])
		if err != nil {
			break
		}
	}
	var out map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &out); err != nil {
		t.Fatalf("%s: %v: %s", command, err, buf.String())
	}
	return out
}

// keaConfig is the config kea-dhcpN really runs, from config-get.
func (l *dhcpLAN) keaConfig(t *testing.T, family int) map[string]any {
	t.Helper()
	a := l.keaCall(t, family, "config-get", nil)
	args, _ := a["arguments"].(map[string]any)
	root, _ := args[fmt.Sprintf("Dhcp%d", family)].(map[string]any)
	if root == nil {
		t.Fatalf("config-get: %v", a)
	}
	return root
}

// keaLogs is what kea-dhcpN said, and the config it was given, for a failure's message.
func (l *dhcpLAN) keaLogs(family int) string {
	var b strings.Builder
	for _, f := range []string{"kea-dhcp%d.log", "kea-dhcp%d.out", "kea-dhcp%d.conf"} {
		data, _ := os.ReadFile(filepath.Join(l.b.dir, "kea", "run", fmt.Sprintf(f, family)))
		fmt.Fprintf(&b, "--- %s\n%s\n", fmt.Sprintf(f, family), data)
	}
	return b.String()
}

// keaPID is this box's running kea-dhcpN, from its pid file, checked against the process: 0 if
// it isn't running.
func (l *dhcpLAN) keaPID(family int) int {
	name := fmt.Sprintf("kea-dhcp%d", family)
	b, err := os.ReadFile(filepath.Join(l.b.dir, "kea", "run", name+"."+name+".pid"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", n)); err != nil || !strings.Contains(string(cmd), l.b.dir) {
		return 0
	}
	return n
}

// client runs udhcpc once on the client side, with a script that writes every variable it was
// given, and returns them. Extra arguments go to udhcpc, such as -V for a vendor class.
func (l *dhcpLAN) client(t *testing.T, ns *NS, dev string, extra ...string) map[string]string {
	t.Helper()
	out := filepath.Join(l.dir, fmt.Sprintf("udhcpc-%d.env", time.Now().UnixNano()))
	script := filepath.Join(l.dir, "udhcpc.sh")
	os.WriteFile(script, []byte("#!/bin/sh\n[ \"$1\" = bound ] || exit 0\nenv > "+out+".tmp\nmv "+out+".tmp "+out+"\n"), 0o755)
	args := append([]string{"netns", "exec", ns.Name, "busybox", "udhcpc", "-i", dev, "-f", "-q", "-n", "-t", "4", "-T", "2", "-s", script}, extra...)
	cmd := exec.Command("ip", args...)
	res, _ := cmd.CombinedOutput()
	b, err := os.ReadFile(out)
	if err != nil {
		return map[string]string{"error": strings.TrimSpace(string(res))}
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	return env
}

// lanConfig is a LAN on 192.0.2.0/24 with the box on .1 and a pool of .100-.149.
func lanConfig(x *Tx) {
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/pool", obj{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.149"}})
	x.Add("/ip/dhcp-server/network", obj{"address": "192.0.2.0/24", "domain": "lan.example.net", "dns-server": []any{"self", "198.51.100.53"},
		"ntp-server": []any{"self"}, "routes": []any{"198.51.100.0/24,192.0.2.254", "0.0.0.0/0,192.0.2.1"}, "mtu": 1400})
	x.Add("/ip/dhcp-server", obj{"name": "lan", "interface": "lan0", "address-pool": "lanpool", "lease-time": "10m"})
}

// T-DHCP-0: a client on the LAN gets an address from the pool and every option the network
// gives, decoded by the client itself; the lease shows in Kea's own store and in the box's, and
// kea-dhcp4 runs as its own user with only the capabilities it needs. With the server disabled,
// the control, the same client gets nothing, and no Kea runs.
func TestDHCPServerGivesALease(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s\n%s", r, l.keaLogs(4))
	}
	env := l.client(t, l.lan, "c0", "-x", "hostname:laptop1", "-O", "26", "-O", "121", "-O", "42")
	ip := env["ip"]
	if !strings.HasPrefix(ip, "192.0.2.1") || ip < "192.0.2.100" || ip > "192.0.2.149" {
		t.Fatalf("the client got %q: %v\n%s\n%s", ip, env, l.b.Log(), l.keaLogs(4))
	}
	for k, want := range map[string]string{"router": "192.0.2.1", "dns": "192.0.2.1 198.51.100.53", "domain": "lan.example.net",
		"mtu": "1400", "lease": "600", "subnet": "255.255.255.0", "ntpsrv": "192.0.2.1", "serverid": "192.0.2.1",
		"staticroutes": "198.51.100.0/24 192.0.2.254 0.0.0.0/0 192.0.2.1"} {
		if got := strings.TrimSpace(env[k]); got != want {
			t.Errorf("the client's %s is %q, not %q", k, got, want)
		}
	}
	// Kea's own lease store has it, with the host name the client sent.
	leases := l.keaCall(t, 4, "lease4-get-all", nil)
	if !strings.Contains(fmt.Sprint(leases), ip) || !strings.Contains(fmt.Sprint(leases), "laptop1") {
		t.Errorf("Kea's leases: %v", leases)
	}
	// The box's view of it comes from the hook's event, and the history has the binding.
	eventually(t, 10*time.Second, "the lease in /ip/dhcp-server/active", func() bool {
		return strings.Contains(fmt.Sprint(l.b.Rows("/rest/ip/dhcp-server/active")), ip)
	})
	rows := l.b.Rows("/rest/ip/dhcp-server/active")
	if len(rows) != 1 || rows[0]["active-server"] != "lan" || rows[0]["status"] != "bound" || rows[0]["host-name"] != "laptop1" {
		t.Errorf("%v", rows)
	}
	if h := l.b.Rows("/rest/ip/dhcp-server/lease-history"); len(h) != 1 || h[0]["address"] != ip || h[0]["end"] != "" {
		t.Errorf("history: %v", h)
	}
	// A lease held, in the v4 server's status and history, held to the declared types (A-3462).
	assertStatusTypes(t, l.b)
	// Kea runs as kea, with only CAP_NET_BIND_SERVICE and CAP_NET_RAW.
	pid := l.keaPID(4)
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	uid := ""
	capEff := ""
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			uid = strings.Fields(line)[1]
		}
		if strings.HasPrefix(line, "CapEff:") {
			capEff = strings.Fields(line)[1]
		}
	}
	// The uid the box was given for Kea: the image's kea account, by number (keaUser).
	keaUID, _, _ := strings.Cut(keaUser, ":")
	if uid != keaUID {
		t.Errorf("kea-dhcp4 runs as uid %s, not kea's %s", uid, keaUID)
	}
	if capEff != "0000000000002400" {
		t.Errorf("kea-dhcp4's effective capabilities are %s, not CAP_NET_BIND_SERVICE and CAP_NET_RAW alone", capEff)
	}
	st := l.b.Status("/ip/dhcp-server", "lan")
	if st["state"] != "running" || num(st["active-leases"]) != 1 || num(st["pool-total"]) != 50 {
		t.Errorf("status: %v\n%s\n%s", st, l.b.Log(), l.keaLogs(4))
	}
	// The control: disabled, Kea stops, and the client gets nothing.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"disabled": true})
	x.Commit()
	eventually(t, 5*time.Second, "kea-dhcp4 to stop", func() bool { return l.keaPID(4) == 0 })
	l.lan.IP("addr", "flush", "dev", "c0")
	if env := l.client(t, l.lan, "c0"); env["ip"] != "" {
		t.Errorf("with the server disabled the client still got %s", env["ip"])
	}
}

// client6 runs udhcpc6 once, as client does: -d asks for a prefix too.
func (l *dhcpLAN) client6(t *testing.T, ns *NS, dev string, extra ...string) map[string]string {
	t.Helper()
	out := filepath.Join(l.dir, fmt.Sprintf("udhcpc6-%d.env", time.Now().UnixNano()))
	script := filepath.Join(l.dir, "udhcpc6.sh")
	os.WriteFile(script, []byte("#!/bin/sh\n[ \"$1\" = bound ] || exit 0\nenv > "+out+".tmp\nmv "+out+".tmp "+out+"\n"), 0o755)
	args := append([]string{"netns", "exec", ns.Name, "busybox", "udhcpc6", "-i", dev, "-f", "-q", "-n", "-t", "4", "-T", "2", "-s", script}, extra...)
	res, _ := exec.Command("ip", args...).CombinedOutput()
	b, err := os.ReadFile(out)
	if err != nil {
		return map[string]string{"error": strings.TrimSpace(string(res))}
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	return env
}

// T-DHCP6-1 and T-DHCP6-2: a client gets an address from the interface's /64, with the DNS
// server and search list, and a router behind the LAN gets a /60 of the pool, never the box's own
// /64, with a route to it by the router's link-local address. Read from the client's own decoding,
// Kea's store and the kernel's routes. With the server disabled, the control, nothing answers and
// the route goes. IPv6 only: DHCPv4 is TestDHCPServerGivesALease.
func TestDHCPv6ServerAddressesAndDelegation(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:0:100::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "fd00:1:2:3::1/64", "interface": "lan0"})
	x.Add("/ipv6/dhcp-server", obj{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "2001:db8:0:100::/56",
		"delegate-length": 60, "domain-search": []any{"lan.example.net"}, "address-prefixes": "global"})
	x.Commit()
	// DAD on the box's addresses, and its link-local, has to finish before Kea can bind.
	eventually(t, 10*time.Second, "lan0 to have no tentative address", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "tentative")
	})
	var env map[string]string
	eventually(t, 30*time.Second, "an address and a prefix", func() bool {
		env = l.client6(t, l.lan, "c0", "-d")
		return env["ipv6"] != "" && env["ipv6prefix"] != ""
	})
	// A v6 lease and a delegation held: the v6 server's status, leases and history held to the declared types (A-3462).
	assertStatusTypes(t, l.b)
	// udhcpc6 writes addresses in full. They're compared as addresses.
	if a, err := netip.ParseAddr(env["ipv6"]); err == nil {
		env["ipv6"] = a.String()
	}
	if p, err := netip.ParsePrefix(env["ipv6prefix"]); err == nil {
		env["ipv6prefix"] = p.String()
	}
	var dns []string
	for _, d := range strings.Fields(env["dns"]) {
		if a, err := netip.ParseAddr(d); err == nil {
			dns = append(dns, a.String())
		}
	}
	env["dns"] = strings.Join(dns, " ")
	if a, err := netip.ParseAddr(env["ipv6"]); err != nil || !netip.MustParsePrefix("2001:db8:0:100::/64").Contains(a) {
		t.Errorf("the client's address is %q: %v", env["ipv6"], env)
	}
	if !strings.Contains(env["dns"], "2001:db8:0:100::1") || !strings.Contains(env["search"], "lan.example.net") {
		t.Errorf("dns %q, search %q", env["dns"], env["search"])
	}
	pfx := env["ipv6prefix"]
	if !strings.HasSuffix(pfx, "/60") || !strings.HasPrefix(pfx, "2001:db8:0:1") || strings.HasPrefix(pfx, "2001:db8:0:100::") {
		t.Errorf("the client was delegated %q", pfx)
	}
	// Kea's store holds both, as an IA_NA and an IA_PD.
	leases := fmt.Sprint(l.keaCall(t, 6, "lease6-get-all", nil))
	if !strings.Contains(leases, env["ipv6"]) || !strings.Contains(leases, "IA_PD") {
		t.Errorf("Kea's leases: %s", leases)
	}
	// The route to the delegation, by the client's link-local address, from the kernel.
	ll := ""
	for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
			ll = strings.Split(f[1], "/")[0]
		}
	}
	eventually(t, 20*time.Second, "the route to "+pfx, func() bool {
		return strings.Contains(l.b.NS.IP("-6", "route", "show", pfx), "via "+ll+" dev lan0 proto dhcp")
	})
	st := l.b.Status("/ipv6/dhcp-server", "lan6")
	if !strings.Contains(fmt.Sprint(st["delegations"]), pfx) || num(st["active-leases"]) != 1 {
		t.Errorf("status: %v", st)
	}
	// Traffic from behind the router reaches the box by the route: a host part of the delegation,
	// put on the router, answers the box's ping.
	host := netip.MustParsePrefix(pfx).Addr().Next().String()
	l.lan.IP("-6", "addr", "add", host+"/128", "dev", "lo")
	l.lan.IP("-6", "route", "add", "2001:db8:0:100::/64", "dev", "c0")
	if !l.b.NS.Ping(host) {
		t.Errorf("the box can't reach %s behind the router", host)
	}
	// The control: disabled, Kea stops, the route goes, and a client gets nothing.
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-server", "lan6", obj{"disabled": true})
	x.Commit()
	eventually(t, 5*time.Second, "kea-dhcp6 to stop", func() bool { return l.keaPID(6) == 0 })
	eventually(t, 30*time.Second, "the route to go", func() bool { return !strings.Contains(l.b.NS.IP("-6", "route", "show", pfx), "via") })
	if env := l.client6(t, l.lan, "c0"); env["ipv6"] != "" {
		t.Errorf("with the server disabled the client still got %s", env["ipv6"])
	}
}

var _ = context.Background
