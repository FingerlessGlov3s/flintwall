//go:build linux

package nettest

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A-3835: the cost of a status listing of 200 users (two state files read for each
// row) and of 500 configured addresses the kernel does not hold (a copy of the owned-address map for each
// absent one), on a real daemon. The stated line is 100 ms. The numbers are logged; the test fails over
// the line, and has a control that the listings are really that long (the row counts are read).
func TestListingCostOf200UsersAnd500AbsentAddresses(t *testing.T) {
	b := newFWBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "1h")
	addHost(t, b, "lan0", 1)
	b.Start()
	x := b.Begin()
	for i := 0; i < 200; i++ {
		x.Add("/system/user", obj{"name": fmt.Sprintf("u%03d", i), "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8"}})
	}
	x.Commit()
	x = b.Begin()
	for i := 0; i < 250; i++ {
		x.Add("/ip/address", obj{"address": fmt.Sprintf("198.51.100.%d/32", i%250+1), "interface": "lan0"})
		x.Add("/ipv6/address", obj{"address": fmt.Sprintf("2001:db8:77::%x/128", i+1), "interface": "lan0", "no-dad": true})
	}
	x.Commit()
	// The kernel loses them (the reconcile is an hour away): they are configured and absent.
	b.NS.IP("addr", "flush", "dev", "lan0")
	b.NS.IP("-6", "addr", "flush", "dev", "lan0")
	time_ := func(path string, want int) time.Duration {
		best := time.Hour
		for i := 0; i < 5; i++ {
			start := time.Now()
			rows := b.Rows(path)
			d := time.Since(start)
			if len(rows) < want {
				t.Fatalf("%s lists %d rows, want at least %d", path, len(rows), want)
			}
			if d < best {
				best = d
			}
		}
		return best
	}
	users := time_("/rest/system/user?view=status", 200)
	// 250 absent addresses in each family's table (IPv4 and IPv6 are separate tables): the slower listing counts.
	addrs := max(time_("/rest/ip/address?view=status", 250), time_("/rest/ipv6/address?view=status", 250))
	t.Logf("a status listing of 200 users (fastest of 5): %v; of 250 absent addresses in each table (the slower): %v", users, addrs)
	if users > 100*time.Millisecond {
		t.Errorf("200 users: %v, over the 100 ms line", users)
	}
	if addrs > 100*time.Millisecond {
		t.Errorf("250 absent addresses in a table: %v, over the 100 ms line", addrs)
	}
}

// A-3269: a WireGuard tunnel on listen-port auto has its allocated port in the namespace's
// ip_local_reserved_ports while it is enabled, and not when it is disabled (the control: the list is read
// from the kernel, not from the plan). With the tunnel disabled and its old port held by another socket,
// enabling it says so at the commit and does not apply a tunnel on the wrong port.
func TestAutoWireGuardPortIsReservedInTheKernel(t *testing.T) {
	b := newFWBox(t, "fw")
	b.Start()
	x := b.Begin()
	tun := x.Add("/interface/wireguard", obj{"name": "wg1"})
	x.Commit()
	port := fmt.Sprint(b.Status("/interface/wireguard", "wg1")["listen-port"])
	kernelPort := strings.TrimSpace(b.NS.Run("wg", "show", "wg1", "listen-port"))
	if port == "" || port != kernelPort {
		t.Fatalf("the tunnel's port: status %q, the kernel's %q", port, kernelPort)
	}
	reserved := func() string {
		out, _ := b.NS.Try("sysctl", "-n", "net.ipv4.ip_local_reserved_ports")
		return strings.TrimSpace(out)
	}
	has := func(list, p string) bool {
		for _, f := range strings.Split(list, ",") {
			if f == p || strings.HasPrefix(f, p+"-") || (strings.Contains(f, "-") && inRange(f, p)) {
				return true
			}
		}
		return false
	}
	if got := reserved(); !has(got, port) {
		t.Errorf("enabled, auto port %s: the kernel's reserved list is %q", port, got)
	}
	x = b.Begin()
	x.Set("/interface/wireguard", tun, obj{"disabled": true})
	x.Commit()
	if got := reserved(); has(got, port) {
		t.Errorf("disabled: the kernel's reserved list still holds %s: %q", port, got)
	}
	t.Logf("auto port %s; reserved list while disabled: %q", port, reserved())
	// Another socket holds the port; enabling is read, not assumed.
	p, _ := strconv.Atoi(port)
	var holder net.PacketConn
	var herr error
	inNetns(t, b.NS, func() { holder, herr = net.ListenPacket("udp", fmt.Sprintf(":%d", p)) })
	if herr != nil {
		t.Fatalf("holding the port: %v", herr)
	}
	defer holder.Close()
	x = b.Begin()
	x.Set("/interface/wireguard", tun, obj{"disabled": false})
	r := x.commitAcked()
	t.Logf("enabling with %s held by another socket: %s %s", port, r.Status, r.raw)
	if r.Status == "applied" {
		if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg1", "listen-port")); got == port {
			t.Errorf("the tunnel is on %s, a port another socket holds", port)
		}
	}
}

func inRange(f, p string) bool {
	var lo, hi, v int
	if _, err := fmt.Sscanf(f, "%d-%d", &lo, &hi); err != nil {
		return false
	}
	v, _ = strconv.Atoi(p)
	return v >= lo && v <= hi
}
