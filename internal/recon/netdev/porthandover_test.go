package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// A-5735 (MCP-22): one commit that removes a port's row and adds another for the same port, as a restore
// of another box's export does (its rows carry that box's ids), must not release the port. A release runs
// after the new row is applied and puts the port back as it was before the first row touched it, down when
// it was down then, so the box was left with the port down and the commit was reverted at verify. The
// expected result is the policy that a port some row stands for stays configured by that row: no release,
// and the record (with the port as it first was) goes to the new row. Controls: with no row for the port,
// or a row for another port, the old record's port is released as before.

const (
	hoOld = "01J0000000000000000000E0OA" // the row on record for the port, which the commit removes
	hoNew = "01J0000000000000000000E0NB" // the row the commit adds, for the same port
	hoOth = "01J0000000000000000000E0XC" // a row for another port
)

func ethDesired(t *testing.T, rows map[string]map[string]any) LinksDesired {
	t.Helper()
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for id, f := range rows {
			b.Put(iface.Ethernet.Path, row(t, o[iface.Ethernet.Path], id, f))
		}
	})
	d, err := (&Links{}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d.(LinksDesired)
}

// portsActual is two ports, eth1 configured by the row on record (up now, down before the row first
// touched it) and eth2 with no row.
func portsActual() *LinksActual {
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Ports: map[string]string{}, Members: map[string]string{}, FDB: map[string][]string{}}
	for i, n := range []string{"eth1", "eth2"} {
		mac := "02:00:5e:00:01:0" + string(rune('1'+i))
		a.Links[n] = LinkInfo{Index: 3 + i, Name: n, Kind: "ethernet", MAC: mac, PermMAC: mac, MTU: 1500, Up: true}
		a.Ports[mac] = n
	}
	a.Owned[hoOld] = OwnedLink{Name: "eth1", Kind: "ethernet", Path: iface.Ethernet.Path, Index: 3, Base: &PortBase{Up: false, MTU: 1500}}
	return a
}

func releasesOf(ops []string) []string {
	var out []string
	for _, o := range ops {
		if strings.HasPrefix(o, "release ") {
			out = append(out, o)
		}
	}
	return out
}

func TestAPortsRowReplacedInOneCommitKeepsThePort(t *testing.T) {
	d := ethDesired(t, map[string]map[string]any{hoNew: {"default-name": "eth1"}})
	a := portsActual()
	ops := planLinks(&d, d.Links, a)
	var strs []string
	var hand *linkAction
	for _, op := range ops {
		strs = append(strs, op.Kind+" "+op.Object+": "+op.Detail)
		if la, ok := op.Data.(linkAction); ok && la.Do == "handover" {
			hand = &la
		}
	}
	if r := releasesOf(strs); len(r) != 0 {
		t.Errorf("the port a new row stands for is released (it would go back down after the row brought it up): %q", r)
	}
	if hand == nil || hand.Spec.ID != hoOld || hand.To != hoNew {
		t.Fatalf("no handover of the port's record from the old row to the new: %q", strs)
	}
	if _, still := a.Owned[hoOld]; !still || len(a.Owned) != 1 {
		t.Errorf("planning changed the actual state it was given: %+v", a.Owned)
	}
	// What the kernel holds after the plan is applied: the port up, its record under the new row. Verify finds
	// nothing that must hold, as the commit's verify step must (the step that reverted the restore).
	after := portsActual()
	after.Owned = map[string]OwnedLink{hoNew: a.Owned[hoOld]}
	for _, dr := range verifyLinks(&d, after) {
		if dr.MustHold {
			t.Errorf("verify after the handover: %+v", dr)
		}
	}
	// And the verify that failed, as the kernel was left by the release: the port down. It must fail, or the
	// check above could not have.
	down := portsActual()
	l := down.Links["eth1"]
	l.Up = false
	down.Links["eth1"] = l
	down.Owned = map[string]OwnedLink{}
	failed := false
	for _, dr := range verifyLinks(&d, down) {
		failed = failed || (dr.MustHold && dr.Field == "up")
	}
	if !failed {
		t.Error("control: verify with the port left down finds nothing, so the check above proves nothing")
	}

	// Control: no row stands for the port: it is released, and nothing is handed over.
	d0 := ethDesired(t, nil)
	if got := planStrings(d0, portsActual()); len(releasesOf(got)) != 1 || !strings.Contains(releasesOf(got)[0], "eth1") || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, the row gone and no other: want eth1 released, got %q", got)
	}
	// Control: the new row is for the other port: eth1 is released, eth2 takes no record of eth1's.
	d2 := ethDesired(t, map[string]map[string]any{hoOth: {"default-name": "eth2"}})
	if got := planStrings(d2, portsActual()); len(releasesOf(got)) != 1 || !strings.Contains(releasesOf(got)[0], "eth1") || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, a row for another port: want eth1 released, got %q", got)
	}
	// Control: the row on record stays and a second row is added for another port: nothing moves.
	d3 := ethDesired(t, map[string]map[string]any{hoOld: {"default-name": "eth1"}, hoOth: {"default-name": "eth2"}})
	if got := planStrings(d3, portsActual()); len(releasesOf(got)) != 0 || len(opsFor(got, "takes over")) != 0 {
		t.Errorf("control, the row kept: %q", got)
	}
}
