package netdev

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// An address the kernel marked dadfailed is taken out and put back after a wait, and
// until then it is said, not only shown as drift once.
func TestDADFailedAddressIsRetriedAndSaid(t *testing.T) {
	const key = "2001:db8:1::10/64 on eth0"
	x := AddrSpec{Addr: "2001:db8:1::10/64", Iface: "eth0", Preferred: -1, Valid: -1}
	d := AddrsDesired{Addrs: []AddrSpec{x}}
	kernel := func(flags int) AddrInfo {
		return AddrInfo{Addr: x.Addr, Iface: "eth0", Flags: flags | ifaPermanent, Preferred: -1, Valid: -1}
	}
	at := baseTime
	actual := func(flags int, since time.Duration, owned bool) *AddrsActual {
		a := &AddrsActual{Addrs: map[string]AddrInfo{key: kernel(flags)}, Ifaces: map[string]IfState{"eth0": {MTU: 1500, Up: true}},
			Owned: map[string]OwnedAddr{}, Now: at.Add(since), Boot: "b1"}
		if owned {
			a.Owned[key] = OwnedAddr{Preferred: -1, Valid: -1, At: at, Boot: "b1"}
		}
		return a
	}
	s := &Addresses{}
	kinds := func(a *AddrsActual) (out []string) {
		for _, op := range s.Plan(d, a) {
			out = append(out, op.Kind+":"+op.Data.(addrAction).Do)
		}
		return
	}

	// Failed and old enough: replaced.
	if got := kinds(actual(ifaDadFailed, dadRetryAfter+time.Second, true)); len(got) != 1 || got[0] != "update:replace" {
		t.Errorf("a failed address after the wait: %v", got)
	}
	// Controls: not yet due, no failure flag, the same flag on IPv4 (DAD is IPv6's), and an
	// address a runtime owner gives (its owner retries).
	if got := kinds(actual(ifaDadFailed, dadRetryAfter-time.Second, true)); len(got) != 0 {
		t.Errorf("a failed address too soon: %v", got)
	}
	if got := kinds(actual(0, 24*time.Hour, true)); len(got) != 0 {
		t.Errorf("a healthy address: %v", got)
	}
	x4 := AddrSpec{Addr: "192.0.2.10/24", Iface: "eth0", Preferred: -1, Valid: -1, Broadcast: "auto"}
	k4 := "192.0.2.10/24 on eth0"
	a4 := actual(ifaDadFailed, 24*time.Hour, false)
	a4.Addrs = map[string]AddrInfo{k4: {Addr: x4.Addr, Iface: "eth0", Flags: ifaDadFailed | ifaPermanent, Preferred: -1, Valid: -1, Broadcast: "192.0.2.255"}}
	a4.Owned[k4] = OwnedAddr{Preferred: -1, Valid: -1, At: at, Boot: "b1"}
	for _, op := range s.Plan(AddrsDesired{Addrs: []AddrSpec{x4}}, a4) {
		t.Errorf("IPv4 with the flag set got %v", op.Data)
	}
	lease := x
	lease.Refresh = true
	if ops := s.Plan(AddrsDesired{Addrs: []AddrSpec{lease}}, actual(ifaDadFailed, 24*time.Hour, true)); len(ops) != 0 {
		t.Errorf("a lease's address: %v", ops)
	}

	// Said, for as long as it stays failed, by address.
	al := s.alerts(d, actual(ifaDadFailed, time.Second, true))
	if len(al) != 1 || al[0].Kind != "dad-failed:"+key || !strings.Contains(al[0].Detail, "2001:db8:1::10/64") {
		t.Errorf("alerts %+v", al)
	}
	if al := s.alerts(d, actual(0, time.Second, true)); len(al) != 0 {
		t.Errorf("a healthy address is alerted: %+v", al)
	}
	var _ []recon.Alert = al
}
