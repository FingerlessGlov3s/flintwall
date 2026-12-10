//go:build linux

package nettest

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// TestHelperSendRA sends one router advertisement from a link-local address, out of an interface,
// at hop limit 255 to ff02::1.
//
//	FLINTWALL_SENDRA=dev,fe80::source
func TestHelperSendRA(t *testing.T) {
	spec := os.Getenv("FLINTWALL_SENDRA")
	if spec == "" {
		t.Skip("a helper, run by the failsafe tests")
	}
	dev, src, _ := strings.Cut(spec, ",")
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, o := range []int{unix.IPV6_MULTICAST_HOPS, unix.IPV6_UNICAST_HOPS} {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, o, 255); err != nil {
			t.Fatal(err)
		}
	}
	var from, to [16]byte
	copy(from[:], net.ParseIP(src).To16())
	copy(to[:], net.ParseIP("ff02::1").To16())
	if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: from, ZoneId: uint32(ifi.Index)}); err != nil {
		t.Fatal(err)
	}
	// Type 134, code 0, checksum (the kernel fills it in for ICMPv6), hop limit 64, flags 0, router
	// lifetime 1800 s, reachable and retransmit timers 0.
	ra := []byte{134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}
	if err := unix.Sendto(fd, ra, 0, &unix.SockaddrInet6{Addr: to, ZoneId: uint32(ifi.Index)}); err != nil {
		t.Fatal(err)
	}
	t.Log("sent")
}

// What the failsafe still answers over IPv6. With the table loaded, from a neighbour on the
// management interface, which has a link-local and a global address: neighbour discovery works
// (neighbours flushed first, so every probe has to resolve), echo is answered, ssh is open, on the
// global address and on the link-local one, and a router advertisement is taken (a default route
// appears). From a neighbour on another interface: neighbour discovery still works (the box answers
// and learns it, so the link stays up), and echo, ssh and a router advertisement are refused, the
// control being the management interface in the same run.
func TestFailsafeICMPv6(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_FAILSAFE6_INNER") == "" {
		box, cli, up := newNS(t, "f6box"), newNS(t, "f6cli"), newNS(t, "f6up")
		veth(t, box, "b0", cli, "c0")
		veth(t, box, "b1", up, "u0")
		for _, a := range []struct {
			n    *NS
			dev  string
			addr []string
		}{
			{box, "b0", []string{"fe80::1/64", "2001:db8:1::1/64"}},
			{cli, "c0", []string{"fe80::2/64", "2001:db8:1::10/64"}},
			{box, "b1", []string{"fe80::11/64", "2001:db8:2::1/64"}},
			{up, "u0", []string{"fe80::12/64", "2001:db8:2::10/64"}},
		} {
			for _, ad := range a.addr {
				a.n.IP("-6", "addr", "add", ad, "dev", a.dev, "nodad")
			}
		}
		// The kernel takes router advertisements on both, so what decides is the failsafe.
		box.Run("sysctl", "-qw", "net.ipv6.conf.b0.accept_ra=2", "net.ipv6.conf.b1.accept_ra=2")
		serveMany(t, box, "box", []string{"2001:db8:1::1", "2001:db8:2::1", "fe80::1%b0", "fe80::11%b1"}, []int{22}, nil)
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", box.Name, self, "-test.run=^TestFailsafeICMPv6$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_FAILSAFE6_INNER="+cli.Name+","+up.Name+","+box.Name)
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatal("the inner run failed", err)
		}
		return
	}
	names := strings.Split(os.Getenv("FLINTWALL_FAILSAFE6_INNER"), ",")
	cli, up, box := &NS{t: t, Name: names[0]}, &NS{t: t, Name: names[1]}, &NS{t: t, Name: names[2]}
	dir := t.TempDir()
	key := store.KeyFile{Path: filepath.Join(dir, "keys", "master.key")}
	secrets, err := store.OpenSecrets(filepath.Join(dir, "secrets"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fw.New(fw.Options{Root: dir, Nft: "nft", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := recon.NewGraph(f)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: dir, Registry: reg, KeySource: key, Secrets: secrets, Graph: graph,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	if _, err := e.Boot(ctx); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("nft", "delete", "table", "inet", "flintwall").Run()
	admin := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	c, err := e.NewCandidate(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, c.ID, "/firewall/zone", map[string]any{"name": "MGMT", "interfaces": []any{"b0"}, "management": []any{"ssh"}}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, c.ID, "/firewall/zone", map[string]any{"name": "OTHER", "interfaces": []any{"b1"}}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.Commit(ctx, commit.Request{Actor: admin, Candidate: c.ID, Message: "t", Confirm: commit.MaxConfirm})
	if err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("%v %+v", err, rep)
	}
	if err := e.Confirm(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := f.Failsafe(ctx); err != nil {
		t.Fatal(err)
	}
	table, _ := exec.Command("nft", "list", "table", "inet", "flintwall").CombinedOutput()
	if !strings.Contains(string(table), "policy drop") || strings.Contains(string(table), "from_MGMT") {
		t.Fatalf("this isn't the failsafe's table:\n%s", table)
	}
	t.Logf("the failsafe's table:\n%s", table)

	flush := func() {
		t.Helper()
		for _, x := range []struct {
			n   *NS
			dev string
		}{{box, "b0"}, {box, "b1"}, {cli, "c0"}, {up, "u0"}} {
			x.n.IP("-6", "neigh", "flush", "dev", x.dev)
		}
	}
	// resolved reads a neighbour entry from the kernel: it has a link-layer address and isn't failed.
	resolved := func(n *NS, dev, addr string) bool {
		t.Helper()
		out := n.IP("-6", "neigh", "show", "to", addr, "dev", dev)
		return strings.Contains(out, "lladdr") && !strings.Contains(out, "FAILED") && !strings.Contains(out, "INCOMPLETE")
	}
	ra := func(n *NS, dev, src string) {
		t.Helper()
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperSendRA$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_SENDRA="+dev+","+src)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "sent") {
			t.Fatalf("sending a router advertisement from %s: %v\n%s", dev, err, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
	defaultVia := func(dev string) bool {
		t.Helper()
		return strings.Contains(box.IP("-6", "route", "show", "default", "dev", dev), "default via fe80::")
	}

	// The management interface: neighbours resolve, echo and ssh work on the global and the
	// link-local addresses, and a router advertisement installs a default route.
	flush()
	if !cli.Ping("2001:db8:1::1") {
		t.Error("management: no echo reply on the global address")
	}
	if !resolved(cli, "c0", "2001:db8:1::1") || !resolved(box, "b0", "2001:db8:1::10") {
		t.Error("management: neighbours did not resolve (neighbour discovery refused)")
	}
	flush()
	if !cli.Ping("fe80::1%c0") {
		t.Error("management: no echo reply on the link-local address")
	}
	if !resolved(cli, "c0", "fe80::1") || !resolved(box, "b0", "fe80::2") {
		t.Error("management: link-local neighbours did not resolve")
	}
	if got := ask(t, cli, "tcp", "[2001:db8:1::1]:22", "2001:db8:1::10", 0); got != "box" {
		t.Errorf("management: ssh over the global address answered by %q", got)
	}
	if got := ask(t, cli, "tcp", "[fe80::1%c0]:22", "", 0); got != "box" {
		t.Errorf("management: ssh over the link-local address answered by %q", got)
	}
	ra(cli, "c0", "fe80::2")
	if !defaultVia("b0") {
		t.Error("management: a router advertisement was not taken (no default route via fe80::)")
	}

	// Another interface, the same box and the same stack. Neighbour discovery still works both
	// ways, so the link stays usable, and nothing else is answered.
	flush()
	if up.Ping("2001:db8:2::1") {
		t.Error("other interface: echo answered")
	}
	if !resolved(up, "u0", "2001:db8:2::1") {
		t.Error("other interface: the neighbour did not resolve (neighbour solicitation or advertisement refused)")
	}
	if !resolved(box, "b1", "2001:db8:2::10") {
		t.Error("other interface: the box did not learn the neighbour")
	}
	if up.Ping("fe80::11%u0") {
		t.Error("other interface: echo answered on the link-local address")
	}
	if got := ask(t, up, "tcp", "[2001:db8:2::1]:22", "2001:db8:2::10", 0); got != "" {
		t.Errorf("other interface: ssh answered by %q", got)
	}
	if got := ask(t, up, "tcp", "[fe80::11%u0]:22", "", 0); got != "" {
		t.Errorf("other interface: ssh over the link-local address answered by %q", got)
	}
	ra(up, "u0", "fe80::12")
	if defaultVia("b1") {
		t.Error("other interface: a router advertisement was taken")
	}
}
