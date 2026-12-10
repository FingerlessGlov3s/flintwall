package netdev

import (
	"testing"
	"time"
)

// The plan retries a failed address once a minute from the time on record, so the
// time has to move when the retry is made. Each half was tested alone; this joins them: plan,
// write the record the way an apply does, plan again.
func TestDADRetryWaitStartsAgainAfterATry(t *testing.T) {
	const key = "2001:db8:1::10/64 on eth0"
	x := AddrSpec{Addr: "2001:db8:1::10/64", Iface: "eth0", Preferred: -1, Valid: -1}
	d := AddrsDesired{Addrs: []AddrSpec{x}}
	links := map[string]LinkInfo{"eth0": {Index: 2, Name: "eth0", MTU: 1500}}
	k := recordKernel(t, 0, 0, 0)
	k.st.Addrs[key] = OwnedAddr{Preferred: -1, Valid: -1, At: baseTime, Boot: "b1"}
	s := &Addresses{}
	plan := func(now time.Time) []string {
		a := &AddrsActual{Addrs: map[string]AddrInfo{key: {Addr: x.Addr, Iface: "eth0", Flags: ifaDadFailed | ifaPermanent, Preferred: -1, Valid: -1}},
			Ifaces: map[string]IfState{"eth0": {MTU: 1500, Up: true}}, Owned: map[string]OwnedAddr{}, Now: now, Boot: "b1"}
		for kk, v := range k.st.Addrs {
			a.Owned[kk] = v
		}
		var out []string
		for _, op := range s.Plan(d, a) {
			out = append(out, op.Detail)
		}
		return out
	}
	now := baseTime.Add(dadRetryAfter + time.Second)
	ops := func() []string { return plan(now) }
	first := s.Plan(d, &AddrsActual{Addrs: map[string]AddrInfo{key: {Addr: x.Addr, Iface: "eth0", Flags: ifaDadFailed | ifaPermanent, Preferred: -1, Valid: -1}},
		Ifaces: map[string]IfState{"eth0": {MTU: 1500, Up: true}}, Owned: map[string]OwnedAddr{key: k.st.Addrs[key]}, Now: now, Boot: "b1"})
	if len(ops()) != 1 || len(first) != 1 {
		t.Fatalf("the failed address isn't retried once the wait is over: %v", ops())
	}
	// The apply writes the record.
	if err := k.ownAddrs(addrsToOwn(first, links, now, "b1", 0)); err != nil {
		t.Fatal(err)
	}
	if got := plan(now.Add(dadRetryAfter / 2)); len(got) != 0 {
		t.Errorf("retried again inside the wait: %v", got)
	}
	// Control: the wait does end, and the retry comes again.
	if got := plan(now.Add(dadRetryAfter + time.Second)); len(got) != 1 {
		t.Errorf("never retried again: %v", got)
	}
}
