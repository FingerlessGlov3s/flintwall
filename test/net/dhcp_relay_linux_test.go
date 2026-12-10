//go:build linux

package nettest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The DHCP relays (A-304), against a Kea of the test's own in a server namespace beyond the box:
// what the server received is read from its lease store, with Kea's own record of the relay's
// options, and what the client got from the client.

// testKea runs a Kea server of the test's own in a namespace, as root, with its files in dir.
type testKea struct {
	dir    string
	family int
	cmd    *exec.Cmd
}

func startTestKea(t *testing.T, ns *NS, family int, config string) *testKea {
	t.Helper()
	dir, err := os.MkdirTemp("", "fwtestkea")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, d := range []string{"run", "db"} {
		os.MkdirAll(filepath.Join(dir, d), 0o750)
	}
	k := &testKea{dir: dir, family: family}
	config = strings.ReplaceAll(config, "@DIR@", dir)
	conf := filepath.Join(dir, "run", "k.conf")
	if err := os.WriteFile(conf, []byte(config), 0o640); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", ns.Name, fmt.Sprintf("/usr/sbin/kea-dhcp%d", family), "-c", conf)
	run := filepath.Join(dir, "run")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "KEA_CONTROL_SOCKET_DIR=" + run, "KEA_PIDFILE_DIR=" + run, "KEA_LOCKFILE_DIR=" + run,
		"KEA_LOG_FILE_DIR=" + run, "KEA_DHCP_DATA_DIR=" + filepath.Join(dir, "db")}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	k.cmd = cmd
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
	})
	eventually(t, 15*time.Second, "the test's Kea to answer", func() bool {
		_, err := os.Stat(filepath.Join(run, "k.sock"))
		return err == nil
	})
	return k
}

func (k *testKea) call(t *testing.T, command string) map[string]any {
	t.Helper()
	c, err := net.DialTimeout("unix", filepath.Join(k.dir, "run", "k.sock"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	json.NewEncoder(c).Encode(map[string]any{"command": command})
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
	json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &out)
	return out
}

// relayLab is a client namespace, the box, and a server namespace beyond it.
type relayLab struct {
	*dhcpLAN
	srv *NS
}

func newRelayLab(t *testing.T) *relayLab { return newRelayLabFW(t, false) }

// newRelayLabFW is newRelayLab with the firewall's box when firewall is true.
func newRelayLabFW(t *testing.T, firewall bool) *relayLab {
	t.Helper()
	l := newDHCPLAN(t, firewall)
	srv := newNS(t, "srv")
	veth(t, l.b.NS, "up0", srv, "s0")
	srv.IP("addr", "add", "198.51.100.2/24", "dev", "s0")
	srv.IP("-6", "addr", "add", "2001:db8:ff::2/64", "dev", "s0", "nodad")
	srv.IP("route", "add", "192.0.2.0/24", "via", "198.51.100.1")
	srv.IP("-6", "route", "add", "2001:db8:1::/64", "via", "2001:db8:ff::1")
	return &relayLab{dhcpLAN: l, srv: srv}
}

const relayKea4 = `{"Dhcp4": {"interfaces-config": {"interfaces": ["s0"], "dhcp-socket-type": "udp"},
 "control-sockets": [{"socket-type": "unix", "socket-name": "@DIR@/run/k.sock"}],
 "lease-database": {"type": "memfile", "name": "@DIR@/db/l4.csv"}, "store-extended-info": true,
 "hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"}],
 "subnet4": [{"id": 1, "subnet": "192.0.2.0/24", "relay": {"ip-addresses": ["192.0.2.1"]},
  "pools": [{"pool": "192.0.2.100-192.0.2.149"}], "option-data": [{"name": "routers", "data": "192.0.2.1"}]}]}}`

// T-RELAY-1: a client behind the box gets an address from a server two hops away, through
// /ip/dhcp-relay. The server saw giaddr and the relay's option 82, with its circuit id, the
// interface's name, and its remote id, read from Kea's own record of the request; the client's
// reply has no option 82, read from the client. With the relay disabled, the control, the
// client gets nothing. IPv4 only: the IPv6 relay is TestDHCPv6Relay.
func TestDHCPRelay(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	k := startTestKea(t, l.srv, 4, relayKea4)
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "remote-id": "r1"})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	env := l.client(t, l.lan, "c0", "-O", "82")
	if a, err := netip.ParseAddr(env["ip"]); err != nil || !netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
		t.Fatalf("through the relay, the client got %q: %v\n%s", env["ip"], env, l.b.Log())
	}
	if env["router"] != "192.0.2.1" {
		t.Errorf("router %q", env["router"])
	}
	if v, ok := env["opt82"]; ok {
		t.Errorf("the client's reply still had option 82: %s", v)
	}
	leases := fmt.Sprint(k.call(t, "lease4-get-all"))
	// Circuit id lan0 and remote id r1, as sub-options 1 and 2.
	if !strings.Contains(leases, env["ip"]) || !strings.Contains(strings.ToLower(leases), "0x01046c616e300202") && !strings.Contains(strings.ToLower(leases), "01046c616e300202") {
		t.Errorf("the server's lease doesn't show the relay's option 82: %s", leases)
	}
	st := l.b.Status("/ip/dhcp-relay", "lan")
	if num(st["requests"]) < 2 || num(st["replies"]) < 2 || st["giaddr"] != "192.0.2.1" || st["state"] != "running" {
		t.Errorf("status: %v", st)
	}
	// The control: disabled, nothing relays.
	x = l.b.Begin()
	x.Set("/ip/dhcp-relay", "lan", obj{"disabled": true})
	x.Commit()
	if env := l.client(t, l.lan, "c0"); env["ip"] != "" {
		t.Errorf("with the relay disabled the client still got %s", env["ip"])
	}
}

const relayKea6 = `{"Dhcp6": {"interfaces-config": {"interfaces": ["s0/2001:db8:ff::2"]},
 "control-sockets": [{"socket-type": "unix", "socket-name": "@DIR@/run/k.sock"}],
 "lease-database": {"type": "memfile", "name": "@DIR@/db/l6.csv"}, "store-extended-info": true,
 "hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"}],
 "subnet6": [{"id": 1, "subnet": "2001:db8:1::/64", "interface-id": "lan0",
  "pools": [{"pool": "2001:db8:1::100-2001:db8:1::1ff"}],
  "pd-pools": [{"prefix": "2001:db8:2::", "prefix-len": 56, "delegated-len": 60}],
  "option-data": [{"name": "dns-servers", "data": "2001:db8:1::1"}]}]}}`

// T-RELAY-2: a client behind the box gets an address and a prefix from a DHCPv6 server two hops
// away, through /ipv6/dhcp-relay, which the server found by the interface id the relay sent, and
// the box has a route to the delegated prefix by the client's link-local address (RFC 8987). The
// server's lease shows the relay's remote id. With the relay disabled, the control, nothing.
// IPv6 only.
func TestDHCPv6Relay(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	k := startTestKea(t, l.srv, 6, relayKea6)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "remote-id": "r6", "remote-id-enterprise": 32473})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	var env map[string]string
	eventually(t, 30*time.Second, "an address and a prefix through the relay", func() bool {
		env = l.client6(t, l.lan, "c0", "-d")
		return env["ipv6"] != "" && env["ipv6prefix"] != ""
	})
	a, _ := netip.ParseAddr(env["ipv6"])
	p, _ := netip.ParsePrefix(env["ipv6prefix"])
	if !netip.MustParsePrefix("2001:db8:1::/64").Contains(a) || !netip.MustParsePrefix("2001:db8:2::/56").Contains(p.Addr()) || p.Bits() != 60 {
		t.Errorf("address %s, prefix %s", a, p)
	}
	leases := strings.ToLower(fmt.Sprint(k.call(t, "lease6-get-all")))
	if !strings.Contains(leases, a.String()) || !strings.Contains(leases, "00007ed97236") && !strings.Contains(leases, "7ed97236") {
		t.Errorf("the server's leases don't show the relay's remote id: %s", leases)
	}
	ll := ""
	for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
			ll = strings.Split(f[1], "/")[0]
		}
	}
	eventually(t, 10*time.Second, "the relay's route to "+p.String(), func() bool {
		return strings.Contains(l.b.NS.IP("-6", "route", "show", p.String()), "via "+ll+" dev lan0 proto dhcp")
	})
	st := l.b.Status("/ipv6/dhcp-relay", "lan6")
	if num(st["requests"]) < 2 || num(st["replies"]) < 2 || !strings.Contains(fmt.Sprint(st["delegations"]), p.String()) {
		t.Errorf("status: %v", st)
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-relay", "lan6", obj{"disabled": true})
	x.Commit()
	if env := l.client6(t, l.lan, "c0"); env["ipv6"] != "" {
		t.Errorf("with the relay disabled the client still got %s", env["ipv6"])
	}
}

// T-RELAY-3: the form Kea stores a relayed lease's circuit id in. The relay adds
// circuit id lan0 and remote id r1 (option 82 sub-options 1 and 2); the lease's user context is
// read from Kea as the box runs it (store-extended-info on, lease_cmds), and the test fails unless
// the circuit id is in one member, in one spelling.
func TestKeaRelayCircuitForm(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	k := startTestKea(t, l.srv, 4, relayKea4)
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "remote-id": "r1"})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	env := l.client(t, l.lan, "c0", "-O", "82")
	if env["ip"] == "" {
		t.Fatalf("no lease through the relay: %v", env)
	}
	raw, _ := json.Marshal(k.call(t, "lease4-get-all"))
	t.Logf("lease4-get-all: %s", raw)
	var res struct {
		Arguments struct {
			Leases []struct {
				Address string          `json:"ip-address"`
				UserCtx json.RawMessage `json:"user-context"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	var uc json.RawMessage
	for _, ls := range res.Arguments.Leases {
		if ls.Address == env["ip"] {
			uc = ls.UserCtx
		}
	}
	if len(uc) == 0 {
		t.Fatalf("lease %s has no user context: %s", env["ip"], raw)
	}
	t.Logf("user context: %s", uc)
	var ctx struct {
		ISC struct {
			RAI map[string]any `json:"relay-agent-info"`
		} `json:"ISC"`
	}
	if err := json.Unmarshal(uc, &ctx); err != nil {
		t.Fatal(err)
	}
	// The circuit id is in "sub-options" only: option 82 whole, "0x" and hex, as type, length, data.
	if _, ok := ctx.ISC.RAI["circuit-id"]; ok {
		t.Errorf("Kea stored a circuit-id member of its own: %s", uc)
	}
	sub, _ := ctx.ISC.RAI["sub-options"].(string)
	if want := "0x01046C616E3002027231"; sub != want {
		t.Errorf("sub-options %q, want %q (circuit id lan0 and remote id r1)", sub, want)
	}
	// The code's reading of it: the bytes of lan0, and a reservation by text or 0x hex names it.
	if got := dhcpsrv.CircuitFromSubOptions(sub); got != "6c616e30" {
		t.Errorf("the code reads circuit id %q from %q, want 6c616e30", got, sub)
	}
	if !dhcpsrv.LeaseAgentIDMatches("lan0", dhcpsrv.CircuitFromSubOptions(sub)) || dhcpsrv.LeaseAgentIDMatches("lan1", dhcpsrv.CircuitFromSubOptions(sub)) {
		t.Error("a reservation for lan0 must match the lease and one for lan1 must not")
	}
}

// T-RELAY-4: DHCPv6 has no circuit id (option 82 is DHCPv4's). Kea keeps the relay's own message
// for a relayed DHCPv6 lease, under "relay-info", and the test reads that it has no circuit id
// member and no sub-options one: what the box reads for DHCPv6 leases has nothing to look for.
func TestKeaRelayV6HasNoCircuitID(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	k := startTestKea(t, l.srv, 6, relayKea6)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "remote-id": "r6", "remote-id-enterprise": 32473})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	var env map[string]string
	eventually(t, 30*time.Second, "an address through the relay", func() bool {
		env = l.client6(t, l.lan, "c0", "-d")
		return env["ipv6"] != ""
	})
	raw, _ := json.Marshal(k.call(t, "lease6-get-all"))
	t.Logf("lease6-get-all: %s", raw)
	if !strings.Contains(string(raw), "relay-info") && !strings.Contains(string(raw), "relays") {
		t.Errorf("Kea kept no record of the relay (the control: the lease must show one): %s", raw)
	}
	for _, bad := range []string{"circuit-id", "sub-options"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("a DHCPv6 lease has a %q member: %s", bad, raw)
		}
	}
}
