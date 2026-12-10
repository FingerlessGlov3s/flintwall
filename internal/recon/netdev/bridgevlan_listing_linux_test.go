package netdev

import (
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A listing of bridge VLAN rows reads the bridge's VLAN table once, not once for each row, and
// each row's status is what the row asked alone says. BridgeVlanList took 1.2 ms with 500 ports, so 500
// rows paid 0.6 s. A kernel test: root, in a namespace of its own.
func TestBridgeVLANListingReadsTheTableOnce(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	var b strings.Builder
	b.WriteString("link add br0 type bridge vlan_filtering 1\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "link add d%d type dummy\nlink set d%d master br0\n", i, i)
	}
	c := exec.Command("ip", "-batch", "-")
	c.Stdin = strings.NewReader(b.String())
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("ip: %v %s", err, out)
	}
	var vb strings.Builder
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&vb, "vlan add vid %d dev d%d\nvlan add vid %d dev d%d pvid untagged\n", 100+i, i, 200+i, i)
	}
	c = exec.Command("bridge", "-batch", "-")
	c.Stdin = strings.NewReader(vb.String())
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("bridge: %v %s", err, out)
	}
	lk, _, _ := fakeSubsystems(t)
	e := effective(t, func(bd *schema.Builder, o map[string]*schema.Object) {
		for i := 0; i < 6; i++ {
			bd.Put("/interface/bridge/vlan", row(t, o["/interface/bridge/vlan"], fmt.Sprintf("01J000000000000000000000%02d", i),
				map[string]any{"bridge": "br0", "vlan-ids": []any{fmt.Sprint(100 + i), fmt.Sprint(200 + i)}, "tagged": []any{fmt.Sprintf("d%d", i)}}))
		}
	})
	rows := e.Rows("/interface/bridge/vlan")
	if len(rows) != 6 {
		t.Fatalf("%d rows", len(rows))
	}
	before := statusReads.bridgeVlans.Load()
	got := lk.StatusRows(t.Context(), "/interface/bridge/vlan", rows)
	if d := statusReads.bridgeVlans.Load() - before; d != 1 {
		t.Errorf("the listing read the VLAN table %d times, want 1", d)
	}
	before = statusReads.bridgeVlans.Load()
	var withVLANs int
	for i, r := range rows {
		want, err := lk.Status(t.Context(), r)
		if err != nil || got[i].Err != nil {
			t.Fatalf("row %d: %v %v", i, err, got[i].Err)
		}
		if !reflect.DeepEqual(want, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, want)
		}
		if s := fmt.Sprint(want); strings.Contains(s, fmt.Sprintf("d%d:%d", i, 100+i)) {
			withVLANs++
		}
	}
	if withVLANs != 6 {
		t.Errorf("only %d rows show their own port's VLAN: the statuses are not the kernel's", withVLANs)
	}
	if d := statusReads.bridgeVlans.Load() - before; d != 6 {
		t.Errorf("the rows one at a time read the table %d times, want 6", d)
	}
}
