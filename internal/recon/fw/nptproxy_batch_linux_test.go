//go:build linux

package fw

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/store"
)

// fakeProxyKernel stands in for the kernel's proxy table, and checks at each add that the record on
// disk already names the entry.
func fakeProxyKernel(t *testing.T, dir *store.Dir) map[proxyKey]bool {
	t.Helper()
	kernel := map[proxyKey]bool{}
	savedSet, savedList := proxySet, proxyList
	t.Cleanup(func() { proxySet, proxyList = savedSet, savedList })
	proxySet = func(k proxyKey, add bool) error {
		if add {
			var rec nptRecord
			if _, err := dir.Load(nptRecordFile, &rec); err != nil {
				t.Errorf("the record can't be read at an add: %v", err)
			}
			named := false
			for _, e := range rec.Entries {
				if e.Iface == k.iface && e.Addr == k.addr.String() {
					named = true
				}
			}
			if !named {
				t.Errorf("%s was made before the record named it", k.addr)
			}
			kernel[k] = true
		} else {
			delete(kernel, k)
		}
		return nil
	}
	proxyList = func([]string) (map[proxyKey]bool, error) {
		out := map[proxyKey]bool{}
		for k := range kernel {
			out[k] = true
		}
		return out, nil
	}
	return kernel
}

// A-4066: a burst of new outside addresses (2,000 inside hosts' connections, each from its own
// address, translated by an nptv6 row with proxy-ndp) is one write of the record, ahead of every entry,
// where it was one write of the whole record per address. Controls: nothing is made before the batch is
// flushed, every address gets its entry after, and the record names each one before it is made.
func TestAProxyBurstIsOneWriteOfTheRecord(t *testing.T) {
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kernel := fakeProxyKernel(t, dir)
	n := newNPTProxy(nil, dir)
	n.rules = []nft.NPTProxy{{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:71::/64")}}
	far := netip.MustParseAddr("2001:db8:ffff::1")
	const hosts = 2000
	for i := 1; i <= hosts; i++ {
		in := netip.MustParseAddr(fmt.Sprintf("fd00:db8:1::%x", i))
		out := netip.MustParseAddr(fmt.Sprintf("2001:db8:71::%x", i))
		n.add(uint32(i), tuple{src: in, dst: far}, tuple{src: far, dst: out})
	}
	if len(kernel) != 0 || n.saves != 0 {
		t.Fatalf("before the flush: %d entries, %d writes", len(kernel), n.saves)
	}
	n.flushPending()
	if len(kernel) != hosts {
		t.Errorf("%d entries made, want %d", len(kernel), hosts)
	}
	if n.saves != 1 {
		t.Errorf("the burst wrote the record %d times, want once", n.saves)
	}
	// A second flush with nothing new writes nothing.
	n.flushPending()
	if n.saves != 1 {
		t.Errorf("an empty flush wrote the record: %d writes", n.saves)
	}
}

// A-4066: a record that can't be read at start is set aside, never written over, and its alarm
// stands through passes that work, until the set-aside file is gone. Control: a readable record raises
// nothing, and the new record holds what this process made.
func TestAnUnreadableProxyRecordIsSetAsideAndSaid(t *testing.T) {
	root := t.TempDir()
	dir, err := store.OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, nptRecordFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	kernel := fakeProxyKernel(t, dir)
	n := newNPTProxy(nil, dir)
	said := func() bool {
		for _, a := range n.Alerts() {
			if strings.Contains(a, "can't be read") && strings.Contains(a, nptRecordFile+".unreadable") {
				return true
			}
		}
		return false
	}
	if !said() {
		t.Fatalf("an unreadable record raises nothing: %q", n.Alerts())
	}
	n.rules = []nft.NPTProxy{{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:71::/64"), Forever: true, Always: []netip.Addr{netip.MustParseAddr("2001:db8:71::100")}}}
	n.sync()
	if !kernel[proxyKey{"wan0", netip.MustParseAddr("2001:db8:71::100")}] {
		t.Fatalf("the wanted entry was not made: %v", kernel)
	}
	if !said() {
		t.Errorf("a pass that worked cleared the alarm of the unreadable record: %q", n.Alerts())
	}
	if data, _ := os.ReadFile(filepath.Join(root, nptRecordFile+".unreadable")); string(data) != "{not json" {
		t.Errorf("the set-aside record was written over: %q", data)
	}
	os.Remove(filepath.Join(root, nptRecordFile+".unreadable"))
	if said() {
		t.Errorf("the alarm stays after the set-aside file is gone: %q", n.Alerts())
	}
	// Control: the record this process wrote is readable, and a new start raises nothing.
	again := newNPTProxy(nil, dir)
	if len(again.Alerts()) != 0 || !again.mine[proxyKey{"wan0", netip.MustParseAddr("2001:db8:71::100")}] {
		t.Errorf("a readable record: alerts %q, mine %v", again.Alerts(), again.mine)
	}
}
