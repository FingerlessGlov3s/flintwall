package ppp

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A-5749 (MCP-25): one commit that removes a PPPoE or L2TP client's row and adds a row of the same interface
// name. The policy (owner, 2026-12-10): the new row is a new object, so its pppd restarts: the old client is
// stopped first, in the same op, and the new one starts with the new row's settings and a record of its own.
// Before, the new pppd was started beside the old one (the old one's stop came in the reverse pass, after),
// and the two fought for the interface's name and the session. Controls: no row, a row for another
// interface, the row kept, and an L2TP client next to a PPPoE one.
func TestAClientReplacedInOneCommitIsStoppedBeforeTheNewOneStarts(t *testing.T) {
	s := &Subsystem{}
	old := Spec{ID: "01J00000000000000000000P0A", Kind: KindPPPoE, Name: "wan0", Parent: "eth1", Restart: "r-old", VLANPriority: 3}
	nw := Spec{ID: "01J00000000000000000000P0B", Kind: KindPPPoE, Name: "wan0", Parent: "eth1", Restart: "r-new", VLANPriority: -1}
	a := Actual{Specs: map[string]Spec{old.ID: old}}
	str := func(ops []recon.Op) []string {
		var out []string
		for _, op := range ops {
			out = append(out, op.Kind+" "+op.Object)
		}
		return out
	}

	ops := s.Plan(Desired{Specs: map[string]Spec{nw.ID: nw}}, a)
	if len(ops) != 1 {
		t.Fatalf("want one op that stops the old client and starts the new one, got %q", str(ops))
	}
	d := ops[0].Data.(opData)
	if d.Do != "replace" || d.From != old.ID || d.ID != nw.ID || d.Spec.Restart != "r-new" || d.Old.VLANPriority != 3 || ops[0].Remove {
		t.Errorf("the op: %+v (remove %v), want replace of %s by %s with the new settings in the forward pass", d, ops[0].Remove, old.ID, nw.ID)
	}
	if !strings.Contains(ops[0].Detail, "new row") {
		t.Errorf("the preview does not say the session restarts for a new row: %q", ops[0].Detail)
	}

	// Controls. No row: the old client is stopped, in the reverse pass.
	if ops := s.Plan(Desired{Specs: map[string]Spec{}}, a); len(ops) != 1 || ops[0].Data.(opData).Do != "stop" || !ops[0].Remove {
		t.Errorf("control, no row: %q", str(ops))
	}
	// A row for another interface: started on its own, and the old one stopped on its own.
	other := nw
	other.Name = "wan1"
	ops = s.Plan(Desired{Specs: map[string]Spec{other.ID: other}}, a)
	if got := str(ops); len(ops) != 2 || ops[0].Data.(opData).Do != "start" || ops[1].Data.(opData).Do != "stop" {
		t.Errorf("control, another interface: %q", got)
	}
	// The row kept: nothing.
	if ops := s.Plan(Desired{Specs: map[string]Spec{old.ID: old}}, a); len(ops) != 0 {
		t.Errorf("control, the row kept: %q", str(ops))
	}
	// Two old clients and one new row of one of their names: only that one is replaced.
	l2 := Spec{ID: "01J00000000000000000000P0C", Kind: KindL2TP, Name: "l2tp0", Restart: "r-l2"}
	l2new := l2
	l2new.ID, l2new.Restart = "01J00000000000000000000P0D", "r-l2b"
	a2 := Actual{Specs: map[string]Spec{old.ID: old, l2.ID: l2}}
	ops = s.Plan(Desired{Specs: map[string]Spec{l2new.ID: l2new}}, a2)
	var replaced, stopped []string
	for _, op := range ops {
		switch d := op.Data.(opData); d.Do {
		case "replace":
			replaced = append(replaced, d.From+">"+d.ID)
		case "stop":
			stopped = append(stopped, d.ID)
		}
	}
	if len(replaced) != 1 || replaced[0] != l2.ID+">"+l2new.ID || len(stopped) != 1 || stopped[0] != old.ID {
		t.Errorf("an L2TP client replaced beside a PPPoE client removed: replaced %v, stopped %v (%q)", replaced, stopped, str(ops))
	}
}
