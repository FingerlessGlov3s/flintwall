package fw

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/listeners"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// vlanWorld is a box with n VLAN interfaces of one zone, each with one IPv4, one global IPv6 and one
// link-local address.
func vlanWorld(n int) (World, []string) {
	w := World{MTU: map[string]int{}, Addrs: map[string][]IfAddr{}}
	var names []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("vlan%d", i)
		names = append(names, name)
		w.MTU[name] = 1500
		w.Addrs[name] = []IfAddr{
			{Addr: netip.MustParseAddr(fmt.Sprintf("192.0.%d.%d", 2+i/200, 1+i%200)), Bits: 24, Global: true},
			{Addr: netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", i+1)), Bits: 64, Global: true},
			{Addr: netip.MustParseAddr(fmt.Sprintf("fe80::%x", i+1)), Bits: 64},
		}
	}
	return w, names
}

// The listener view at 200 interfaces. The sockets are ones no rule opens, which never leave
// the loops early. Before the fix this took 21.9 s on the development PC.
//
// The bound is on the shape of the cost, not on a clock that a loaded machine moves: the same view at 25
// interfaces is timed on the same machine in the same run, and 200 interfaces (eight times as many) must not
// cost more than sixty-four times as much: no worse than the square. The cost today is about thirty-four times
// on a quiet machine (each socket is judged against every address, so it is not linear), and a loaded CI VM
// has measured forty-seven; the old cost grew past sixty-four. A bound between those two failed on a loaded
// runner, so the bound is the square itself, and each size is timed at its fastest of five runs after a
// collection. A wide absolute limit stays as well, at about half the old cost on a faster machine.
func TestListenerViewAtTwoHundredInterfaces(t *testing.T) {
	lk := Lookup{Alias: func(string, netip.Addr) AliasAnswer { return AliasAnswer{} }}
	var socks []listeners.Socket
	for i := 0; i < 10; i++ {
		socks = append(socks, listeners.Socket{Proto: "tcp", Addr: netip.MustParseAddr("::"), Port: uint16(9000 + i), Dual: true})
	}
	// The control: a socket on a port the rule opens is exposed, so the view does answer.
	socks = append(socks, listeners.Socket{Proto: "tcp", Addr: netip.MustParseAddr("::"), Port: 8080, Dual: true})
	// view times the fastest of five runs at n interfaces, each after a collection, and checks what each
	// socket's row says.
	view := func(n int) time.Duration {
		w, names := vlanWorld(n)
		c := mustConfig(t, map[string][]map[string]any{
			fwschema.ZonePath: {{"name": "LAN", "interfaces": names}},
			fwschema.RulePath: {{"name": "lan-8080", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}}},
		})
		tbl, err := CompileConfig(c, lk)
		if err != nil {
			t.Fatal(err)
		}
		took := time.Duration(1<<62 - 1)
		for i := 0; i < 5; i++ {
			runtime.GC()
			start := time.Now()
			rows := ListenerRows(c, tbl, socks, w, lk, [2]uint16{32768, 60999})
			took = min(took, time.Since(start))
			for j, r := range rows {
				want := "none"
				if j == len(rows)-1 {
					want = "exposed"
				}
				if r["exposure"] != want {
					t.Errorf("%d interfaces, socket %d: %v, want %s", n, j, r["exposure"], want)
				}
			}
		}
		return took
	}
	small, big := view(25), view(200)
	t.Logf("%d wildcard sockets: %v at 25 interfaces, %v at 200", len(socks), small, big)
	if big > 64*max(small, time.Millisecond) {
		t.Errorf("200 interfaces took %v, more than sixty-four times the %v of 25: the cost grows faster than the square of the interfaces", big, small)
	}
	if big > 10*time.Second {
		t.Errorf("the listener view took %v", big)
	}
}

// Trying one address of each kind must give what trying every address gives. The table is
// every shape the kernel could tell addresses apart by: a rule on one interface naming an address of
// another, a prefix over several addresses, a rule that names nothing of the box, and an alias.
func TestListenerExposureAgreesWithTryingEveryAddress(t *testing.T) {
	w, names := vlanWorld(12)
	lk := Lookup{Alias: func(name string, a netip.Addr) AliasAnswer {
		return AliasAnswer{Match: name == "box-v6" && a == netip.MustParseAddr("2001:db8:7::1")}
	}}
	mk := func(rules ...map[string]any) map[string][]map[string]any {
		return map[string][]map[string]any{
			fwschema.ZonePath:  {{"name": "LAN", "interfaces": names[:6]}, {"name": "DMZ", "interfaces": names[6:]}},
			fwschema.RulePath:  rules,
			fwschema.AliasPath: {{"name": "box-v6", "type": "host"}},
		}
	}
	rule := func(extra map[string]any) map[string]any {
		r := map[string]any{"name": "r", "from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	for _, tc := range []struct {
		name string
		cfg  map[string][]map[string]any
		want string
	}{
		{"no rule", mk(), "none"},
		{"an address of another interface, from one interface", mk(rule(map[string]any{"in-interface": "vlan3", "dst-address": []string{"192.0.2.9"}})), "exposed"},
		{"an address no interface has", mk(rule(map[string]any{"dst-address": []string{"192.0.2.250"}})), "none"},
		{"a prefix over several addresses", mk(rule(map[string]any{"dst-address": []string{"192.0.2.0/28"}})), "exposed"},
		{"one IPv6 address", mk(rule(map[string]any{"dst-address": []string{"2001:db8:5::1"}})), "exposed"},
		{"a link-local address", mk(rule(map[string]any{"dst-address": []string{"fe80::4"}})), "exposed"},
		{"an interface in the other zone's address", mk(rule(map[string]any{"from": "DMZ", "dst-address": []string{"192.0.2.2"}})), "exposed"},
		{"an alias that holds one address", mk(rule(map[string]any{"dst-alias": "box-v6"})), "exposed"},
	} {
		c := mustConfig(t, tc.cfg)
		sock := listeners.Socket{Proto: "tcp", Addr: netip.MustParseAddr("::"), Port: 8080, Dual: true}
		fast := ExposureOf(c, nil, sock, w, lk)
		exposureFullProbe = true
		full := ExposureOf(c, nil, sock, w, lk)
		exposureFullProbe = false
		if !slices.Equal(fast.Exposed, full.Exposed) || !slices.Equal(fast.Management, full.Management) {
			t.Errorf("%s: one address of each kind says %v and %v, every address says %v and %v", tc.name, fast.Exposed, fast.Management, full.Exposed, full.Management)
		}
		if full.Kind() != tc.want {
			t.Errorf("%s: every address says %s (%v), the test expected %s", tc.name, full.Kind(), full.Detail, tc.want)
		}
	}
}
