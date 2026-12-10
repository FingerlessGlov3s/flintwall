package netdev

import (
	"fmt"
	"testing"
	"time"
)

func TestOwnRouteWritesOnlyWhatChanged(t *testing.T) {
	k := recordKernel(t, 0, 0, 0)
	base := k.saves
	for i := 0; i < 3; i++ {
		if err := k.ownRoute("main|192.0.2.0/24|metric 32"); err != nil {
			t.Fatal(err)
		}
		if err := k.ownRoute("main|2001:db8:1::/48|metric 1024"); err != nil {
			t.Fatal(err)
		}
	}
	if got := k.saves - base; got != 2 {
		t.Fatalf("%d writes for two routes ensured three times each, want 2", got)
	}
	k.read(func(st *record) {
		if !st.Routes["main|192.0.2.0/24|metric 32"] || !st.Routes["main|2001:db8:1::/48|metric 1024"] {
			t.Errorf("a route is not on the record: %v", st.Routes)
		}
	})
}

func TestForgetRouteIsOneWrite(t *testing.T) {
	k := recordKernel(t, 0, 1000, 0)
	base := k.saves
	for key := range k.st.Routes {
		k.forgetRoute(key)
	}
	if k.saves != base {
		t.Fatalf("forgetting wrote %d times before the flush", k.saves-base)
	}
	if err := k.flush(); err != nil {
		t.Fatal(err)
	}
	if k.saves-base != 1 {
		t.Fatalf("%d writes for 1000 routes forgotten, want 1", k.saves-base)
	}
	if err := k.flush(); err != nil || k.saves-base != 1 {
		t.Fatalf("a flush with nothing waiting wrote: %d writes, %v", k.saves-base, err)
	}
	// What was written is the record without them: a second kernel reads the same directory.
	var back record
	if ok, err := k.dir.Load(stateFile, &back); err != nil || !ok || len(back.Routes) != 0 {
		t.Fatalf("on disk: found %t, %d routes, %v", ok, len(back.Routes), err)
	}
}

func TestCarrierTimesGoOutTogether(t *testing.T) {
	old := carrierFlush
	carrierFlush = 50 * time.Millisecond
	t.Cleanup(func() { carrierFlush = old })
	k := recordKernel(t, 0, 0, 0)
	base := k.saves
	for i := 0; i < 500; i++ {
		k.carrierSeen("eth0", i%2 == 0, baseTime.Add(time.Duration(i)*time.Second))
	}
	if k.saves != base {
		t.Fatalf("the event loop wrote %d times", k.saves-base)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		k.mu.Lock()
		n, dirty := k.saves-base, k.dirty
		k.mu.Unlock()
		if n == 1 && !dirty {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the wait: %d writes, dirty %t", n, dirty)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var back record
	if _, err := k.dir.Load(stateFile, &back); err != nil {
		t.Fatal(err)
	}
	if !back.LinkUp["eth0"].Equal(baseTime.Add(498*time.Second)) || !back.LinkDown["eth0"].Equal(baseTime.Add(499*time.Second)) {
		t.Errorf("last up %v, last down %v", back.LinkUp["eth0"], back.LinkDown["eth0"])
	}
}

func TestForgetLinksKeepsWhatIsThere(t *testing.T) {
	old := carrierFlush
	carrierFlush = 10 * time.Millisecond
	t.Cleanup(func() { carrierFlush = old })
	k := recordKernel(t, 0, 0, 100)
	k.forgetLinks(func(n string) bool { return n != "veth00007" })
	k.read(func(st *record) {
		if len(st.LinkUp) != 1 || len(st.LinkDown) != 1 || len(st.Baselines) != 1 {
			t.Fatalf("kept %d up, %d down, %d baselines, want 1 each", len(st.LinkUp), len(st.LinkDown), len(st.Baselines))
		}
		if _, ok := st.Baselines["veth00007"]; !ok {
			t.Error("the one that is there was dropped")
		}
	})
}

func TestOwnAddrsIsOneWrite(t *testing.T) {
	k := recordKernel(t, 0, 0, 0)
	want := map[string]OwnedAddr{}
	for i := 0; i < 1000; i++ {
		// Half IPv4, half IPv6; the lifetimes have no end.
		key := fmt.Sprintf("192.0.2.%d/24 on eth0", i%250)
		if i%2 == 1 {
			key = fmt.Sprintf("2001:db8::%x/64 on eth0", i)
		}
		want[key] = OwnedAddr{Preferred: -1, Valid: -1, At: baseTime, Boot: "b1"}
	}
	base := k.saves
	if err := k.ownAddrs(want); err != nil {
		t.Fatal(err)
	}
	if k.saves-base != 1 || len(k.st.Addrs) != len(want) {
		t.Fatalf("%d writes, %d on record for %d wanted", k.saves-base, len(k.st.Addrs), len(want))
	}
	// Ensured again with no end to the lifetime, in the same boot: nothing to write.
	again := map[string]OwnedAddr{}
	for key, o := range want {
		o.At = baseTime.Add(time.Hour)
		again[key] = o
	}
	if err := k.ownAddrs(again); err != nil || k.saves-base != 1 {
		t.Fatalf("an address already on record was written again: %d writes, %v", k.saves-base, err)
	}
	// A positive control: a lifetime that ends is written each time, as its start is part of it.
	for key, o := range again {
		o.Valid, o.Preferred = 3600, 1800
		again[key] = o
	}
	if err := k.ownAddrs(again); err != nil || k.saves-base != 2 {
		t.Fatalf("a changed lifetime was not written: %d writes, %v", k.saves-base, err)
	}
	if err := k.ownAddrs(again); err != nil || k.saves-base != 3 {
		t.Fatalf("an address with a lifetime that ends should refresh its time: %d writes, %v", k.saves-base, err)
	}
	// A different boot is a change too.
	for key, o := range want {
		o.Boot = "b2"
		want[key] = o
	}
	if err := k.ownAddrs(want); err != nil || k.saves-base != 4 {
		t.Fatalf("a new boot was not written: %d writes, %v", k.saves-base, err)
	}
}
