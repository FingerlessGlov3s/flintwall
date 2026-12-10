package dhcpd

import (
	"fmt"
	"net"
	"testing"
)

// The served interfaces' indexes come from one listing of the links for the whole tick, not
// one listing for each interface (measured on a lab VM: 50 lookups among 507 links took 140 ms, one
// listing 3 ms). An interface that is not there is left out.
func TestSnoopIndexesListsTheLinksOnce(t *testing.T) {
	calls := 0
	list := func() ([]net.Interface, error) {
		calls++
		var out []net.Interface
		for i := 1; i <= 500; i++ {
			out = append(out, net.Interface{Index: i, Name: fmt.Sprintf("v%d", i)})
		}
		return out, nil
	}
	var names []string
	for i := 1; i <= 50; i++ {
		names = append(names, fmt.Sprintf("v%d", i*2))
	}
	names = append(names, "gone0")
	got, _ := snoopIndexes(list, names)
	if calls != 1 {
		t.Errorf("%d listings of the links for one tick", calls)
	}
	if len(got) != 50 || got["v2"] != 2 || got["v100"] != 100 {
		t.Errorf("indexes: %d entries, v2=%d v100=%d", len(got), got["v2"], got["v100"])
	}
	if _, ok := got["gone0"]; ok {
		t.Error("an interface that is not there has an index")
	}
	// Nothing served: the links are not listed at all.
	calls = 0
	if got, ok := snoopIndexes(list, nil); !ok || len(got) != 0 || calls != 0 {
		t.Errorf("no names: %v, %d listings", got, calls)
	}
	// A listing that fails is said, so the caller keeps its sockets.
	if _, ok := snoopIndexes(func() ([]net.Interface, error) { return nil, fmt.Errorf("no") }, names); ok {
		t.Error("a failed listing read as ok")
	}
}
