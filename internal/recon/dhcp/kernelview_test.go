package dhcp

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/wan/hook"
)

func kp(prefix, iface, origin string) KernelPrefix {
	return KernelPrefix{Prefix: pfx(prefix), Iface: iface, Origin: origin}
}

// A-2440: a delegation is refused when it overlaps a prefix the kernel holds, whoever put it there,
// and the refusal says what. Each refusal has an accepted case beside it in the same table.
func TestKernelFaultRefusesWhatTheKernelHolds(t *testing.T) {
	deleg := pfx("2001:db8:100::/56")
	guard := KernelPrefix{Prefix: pfx("2001:db8::/32"), Origin: "unreachable static", Unreach: true}
	cases := []struct {
		name  string
		peers Peers
		want  string // "" is accepted; otherwise what the message must hold
	}{
		{"nothing held (control)", Peers{}, ""},
		{"a prefix elsewhere (control)", Peers{Kernel: []KernelPrefix{kp("2001:db8:200::/64", "lan1", "connected")}}, ""},
		{"a router advertisement's prefix inside", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:5::/64", "wan1", "slaac")}}, "2001:db8:100:5::/64"},
		{"a connected prefix inside", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:1::/64", "lan1", "connected")}}, "lan1"},
		{"a PPP route equal to it", Peers{Kernel: []KernelPrefix{kp("2001:db8:100::/56", "ppp0", "ppp")}}, "ppp"},
		{"a routing protocol's route inside", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:80::/57", "", "bird")}}, "bird"},
		{"another table's route inside", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:9::/64", "lan2", "static, table 100")}}, "table 100"},
		{"an address inside", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:7::1/128", "lan3", "an address")}}, "2001:db8:100:7::1/128"},
		{"a forwarding route that holds it", Peers{Kernel: []KernelPrefix{kp("2001:db8::/32", "tun0", "static")}}, "tun0"},
		{"a null route that holds it is a guard (control)", Peers{Kernel: []KernelPrefix{guard}}, ""},
		{"a null route inside it", Peers{Kernel: []KernelPrefix{{Prefix: pfx("2001:db8:100:3::/64"), Origin: "blackhole static", Unreach: true}}}, "blackhole"},
		{"an IPv4 prefix is another family (control)", Peers{Kernel: []KernelPrefix{kp("192.0.2.0/24", "wan0", "connected")}}, ""},
		{"a default route holds nothing back (control)", Peers{Kernel: []KernelPrefix{kp("::/0", "wan0", "slaac")}}, ""},
		{"the kernel could not be read", Peers{KernelErr: errors.New("netlink: permission denied")}, "could not be read"},
		{"inside what this client held (control)", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:1::/64", "lan1", "connected"), kp("2001:db8:100::/56", "", "unreachable static")}, Mine: []netip.Prefix{deleg}}, ""},
		{"inside what this client held, with one foreign route beside it", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:1::/64", "lan1", "connected"), kp("2001:db8:100:2::/64", "wan1", "slaac")}, Mine: []netip.Prefix{pfx("2001:db8:100:1::/64")}}, "wan1"},
		{"a wider foreign route that starts where this client's block does", Peers{Kernel: []KernelPrefix{kp("2001:db8:100::/52", "tun0", "static")}, Mine: []netip.Prefix{deleg}}, "tun0"},
		{"inside another client's delegation (control)", Peers{Kernel: []KernelPrefix{kp("2001:db8:100:4::/64", "lan2", "connected")}, Prefixes: []netip.Prefix{pfx("2001:db8:100::/52")}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := kernelFault(deleg, c.peers)
			if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// kernelFake is a kernel read that counts itself.
type kernelFake struct {
	held  []KernelPrefix
	err   error
	reads int
}

func (k *kernelFake) read() ([]KernelPrefix, error) {
	k.reads++
	return k.held, k.err
}

func renew6(env map[string]string) map[string]string {
	env["reason"] = "RENEW6"
	return env
}

// A-2440, through the hook: the kernel's prefixes refuse a delegation from a reply, with the
// refusal on the client's record, and a clean kernel takes the same reply.
func TestDelegationIsCheckedAgainstTheKernel(t *testing.T) {
	e := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}}})
	for _, c := range []struct {
		name string
		held []KernelPrefix
		err  error
		ok   bool
		why  string
	}{
		{"a quiet kernel (control)", []KernelPrefix{kp("2001:db8:900::/64", "lan1", "connected")}, nil, true, ""},
		{"a router advertisement's prefix on another WAN", []KernelPrefix{kp("2001:db8:100:20::/64", "wan1", "slaac")}, nil, false, "wan1"},
		{"a PPP client's route", []KernelPrefix{kp("2001:db8:100::/56", "ppp0", "ppp")}, nil, false, "ppp0"},
		{"a routing protocol's route", []KernelPrefix{kp("2001:db8:100:44::/64", "", "bird")}, nil, false, "bird"},
		{"an unreadable kernel", nil, errors.New("netlink: busy"), false, "could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := newTestClients(t)
			k := &kernelFake{held: c.held, err: c.err}
			cl.SetKernel(k.read)
			cl.mu.Lock()
			cl.learn(e, e.Config)
			cl.mu.Unlock()
			cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
			snap, _ := cl.Snapshot(Key("wan0", 6))
			got := snap.L6 != nil && snap.L6.Prefix.IsValid()
			if got != c.ok {
				t.Fatalf("kept %v, want %v (refused: %v)", got, c.ok, cl.refused6[Key("wan0", 6)])
			}
			if !c.ok && !strings.Contains(strings.Join(cl.refused6[Key("wan0", 6)], ";"), c.why) {
				t.Errorf("the refusal does not say %q: %v", c.why, cl.refused6[Key("wan0", 6)])
			}
			if k.reads != 1 {
				t.Errorf("%d kernel reads for one reply", k.reads)
			}
		})
	}
}

// A-2440: what the box put in the kernel for its own delegation is not an overlap. A renewal of the
// same delegation passes, reads nothing from the kernel and so cannot be refused by it, and a
// delegation another WAN holds, or the kernel shows another WAN's routes for, is refused.
func TestOwnRoutesOfADelegationAreNotAnOverlap(t *testing.T) {
	e := effective(t, map[string][]map[string]any{
		"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp", "delegation-min-length": 32}, {"interface": "wan1", "pool-name": "isp2", "delegation-min-length": 32}},
		"/ipv6/pool":        {{"name": "isp"}, {"name": "isp2"}},
	})
	own := []KernelPrefix{ // what the box did with 2001:db8:100::/56 once it had it
		kp("2001:db8:100::/56", "", "unreachable static"),
		kp("2001:db8:100:1::/64", "lan1", "connected"),
		kp("2001:db8:100:2::1/128", "lan2", "an address"),
	}
	setup := func() (*Clients, *kernelFake) {
		cl := newTestClients(t)
		k := &kernelFake{}
		cl.SetKernel(k.read)
		cl.mu.Lock()
		cl.learn(e, e.Config)
		cl.mu.Unlock()
		return cl, k
	}
	held := func(cl *Clients, iface string) netip.Prefix {
		s, _ := cl.Snapshot(Key(iface, 6))
		if s.L6 == nil {
			return netip.Prefix{}
		}
		return s.L6.Prefix
	}
	t.Run("a renewal passes and reads nothing", func(t *testing.T) {
		cl, k := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
		if held(cl, "wan0") != pfx("2001:db8:100::/56") {
			t.Fatalf("the first reply was refused: %v", cl.refused6[Key("wan0", 6)])
		}
		k.held, k.reads = own, 0
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: renew6(reply6("", "2001:db8:100::", 56))})
		if held(cl, "wan0") != pfx("2001:db8:100::/56") {
			t.Errorf("the renewal was refused: %v", cl.refused6[Key("wan0", 6)])
		}
		if k.reads != 0 {
			t.Errorf("a renewal read the kernel %d times", k.reads)
		}
		// Control: the same routes refuse the same prefix when it is a new delegation to a client that holds nothing.
		other, ko := setup()
		ko.held = own
		other.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
		if held(other, "wan0").IsValid() {
			t.Error("the routes of a delegation another client's reply claimed did not refuse a new one")
		}
	})
	t.Run("a wider delegation over the old one passes on the box's own routes", func(t *testing.T) {
		cl, k := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
		k.held = own
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 48)})
		if held(cl, "wan0") != pfx("2001:db8:100::/48") {
			t.Errorf("the replacement was refused: %v", cl.refused6[Key("wan0", 6)])
		}
		// Control: a foreign route in the new block but outside the old one refuses it.
		cl2, k2 := setup()
		cl2.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
		k2.held = append(append([]KernelPrefix{}, own...), kp("2001:db8:100:100::/64", "wan1", "slaac"))
		cl2.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 48)})
		if held(cl2, "wan0") != pfx("2001:db8:100::/56") {
			t.Errorf("a foreign route in the wider block did not refuse it: held %v", held(cl2, "wan0"))
		}
	})
	t.Run("a delegation held by another WAN is refused", func(t *testing.T) {
		cl, k := setup()
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:b::", 56)})
		if !held(cl, "wan1").IsValid() {
			t.Fatalf("the first WAN's delegation was refused: %v", cl.refused6[Key("wan1", 6)])
		}
		k.held = []KernelPrefix{kp("2001:db8:b::/56", "", "unreachable static"), kp("2001:db8:b:1::/64", "lan1", "connected")}
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:b::", 56)})
		if held(cl, "wan0").IsValid() {
			t.Error("the second WAN took the first WAN's delegation")
		}
		// Control: a block of its own beside it is taken.
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:c::", 56)})
		if held(cl, "wan0") != pfx("2001:db8:c::/56") {
			t.Errorf("a block of its own was refused: %v", cl.refused6[Key("wan0", 6)])
		}
	})
	t.Run("another WAN's routes in the kernel alone refuse it", func(t *testing.T) {
		cl, k := setup()
		k.held = []KernelPrefix{kp("2001:db8:b:1::/64", "lan1", "connected")}
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:b::", 56)})
		if held(cl, "wan0").IsValid() {
			t.Error("a delegation over a connected prefix the lease records do not know of was taken")
		}
	})
}
