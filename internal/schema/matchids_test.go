package schema

import (
	"fmt"
	"testing"
)

// T-MCP-13, A-5748 (MCP-25, option B): a JSON import keeps the box's own ids. The expected result is the policy, written
// out by hand per row below, not computed from MatchIDs: a row that stands for one of the box's (same id, same
// key, or for a keyless row the same fields) carries the box's id, and every reference to it in the file is
// rewritten to that id, including a key or a content that is itself a reference. Controls beside each: a row
// with no counterpart, a row whose immutable field differs, a box row already taken by its own id, a keyless
// row with other content, a second copy of a keyless row the box has once, and a word in a reference field.

func matchReg(t *testing.T) *Registry {
	t.Helper()
	reg, err := NewRegistry([]*Object{
		{Path: "/m/link", Title: "L", Help: "Link.", Kind: Collection, Key: "name", Fields: []Field{
			{Name: "name", Type: String(32), Required: true, Help: "N."},
			{Name: "mtu", Type: Int(68, 9000), Help: "M."},
			{Name: "kind", Type: String(16), Immutable: true, Help: "K."},
		}},
		{Path: "/m/tun", Title: "T", Help: "Tunnel.", Kind: Collection, Key: "name", Fields: []Field{
			{Name: "name", Type: String(32), Required: true, Help: "N."},
			{Name: "parent", Type: Ref("/m/link"), Help: "P."},
			{Name: "members", Type: ListType{Elem: Ref("/m/link"), MaxLen: 8}, Help: "M."},
			{Name: "via", Type: OrType{Words: []string{"none"}, Elem: Ref("/m/link")}, Help: "V."},
		}},
		{Path: "/m/attach", Title: "A", Help: "Keyed by a reference.", Kind: Collection, Key: "link", Fields: []Field{
			{Name: "link", Type: Ref("/m/link"), Required: true, Help: "L."},
			{Name: "cost", Type: Int(0, 100), Help: "C."},
		}},
		{Path: "/m/rule", Title: "R", Help: "Keyless.", Kind: Ordered, Fields: []Field{
			{Name: "link", Type: Ref("/m/link"), Help: "L."},
			{Name: "action", Type: String(16), Help: "A."},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func mid(tag string, n int) string { return fmt.Sprintf("01J%s%021d", tag, n) }

type mrow struct {
	path, id, pos string
	f             map[string]Value
}

func mconfig(rows ...mrow) *Config {
	b := EmptyConfig().Edit()
	for _, r := range rows {
		row := NewRow(r.id, r.pos)
		for k, v := range r.f {
			row = row.With(k, v)
		}
		b.Put(r.path, row)
	}
	return b.Done()
}

func ms(v string) Value { return strValue(v) }

func ml(v ...string) Value {
	items := make([]Value, len(v))
	for i, x := range v {
		items[i] = strValue(x)
	}
	return listValue(items)
}

func TestMatchIDsKeepsTheBoxsIDs(t *testing.T) {
	reg := matchReg(t)
	// The box: link eth-x (immutable kind a), link eth-y, tunnel t0 on eth-x, an attachment keyed by eth-x,
	// one keyless rule on eth-x.
	bL1, bL2, bT1, bA1, bR1 := mid("B", 1), mid("B", 2), mid("B", 3), mid("B", 4), mid("B", 5)
	box := mconfig(
		mrow{"/m/link", bL1, "", map[string]Value{"name": ms("eth-x"), "mtu": intValue(1500), "kind": ms("a")}},
		mrow{"/m/link", bL2, "", map[string]Value{"name": ms("eth-y"), "kind": ms("a")}},
		mrow{"/m/tun", bT1, "", map[string]Value{"name": ms("t0"), "parent": ms(bL1)}},
		mrow{"/m/attach", bA1, "", map[string]Value{"link": ms(bL1), "cost": intValue(5)}},
		mrow{"/m/rule", bR1, "a0", map[string]Value{"link": ms(bL1), "action": ms("accept")}},
	)
	// The file: the same objects under other ids (eth-x with another mtu), plus controls.
	fL1, fL2, fL3, fT1, fT2, fA1, fR1, fR2, fR3 := mid("F", 1), mid("F", 2), mid("F", 3), mid("F", 4), mid("F", 5), mid("F", 6), mid("F", 7), mid("F", 8), mid("F", 9)
	file := mconfig(
		mrow{"/m/link", fL1, "", map[string]Value{"name": ms("eth-x"), "mtu": intValue(9000), "kind": ms("a")}},
		// Control: eth-y with another immutable kind is another object, and keeps its id.
		mrow{"/m/link", fL2, "", map[string]Value{"name": ms("eth-y"), "kind": ms("b")}},
		// Control: a name the box does not have.
		mrow{"/m/link", fL3, "", map[string]Value{"name": ms("eth-new")}},
		mrow{"/m/tun", fT1, "", map[string]Value{"name": ms("t0"), "parent": ms(fL1), "members": ml(fL1, fL3, fL2), "via": ms("none")}},
		mrow{"/m/tun", fT2, "", map[string]Value{"name": ms("t-new"), "parent": ms(fL3), "via": ms(fL1)}},
		// Keyed by a reference: matched once its key is rewritten.
		mrow{"/m/attach", fA1, "", map[string]Value{"link": ms(fL1), "cost": intValue(5)}},
		// Keyless: the box's rule once its reference is rewritten; then a second copy (the box has one), and
		// one with other content.
		mrow{"/m/rule", fR1, "b0", map[string]Value{"link": ms(fL1), "action": ms("accept")}},
		mrow{"/m/rule", fR2, "c0", map[string]Value{"link": ms(fL1), "action": ms("accept")}},
		mrow{"/m/rule", fR3, "d0", map[string]Value{"link": ms(fL1), "action": ms("drop")}},
	)
	got := MatchIDs(reg, file, box)
	want := mconfig(
		mrow{"/m/link", bL1, "", map[string]Value{"name": ms("eth-x"), "mtu": intValue(9000), "kind": ms("a")}},
		mrow{"/m/link", fL2, "", map[string]Value{"name": ms("eth-y"), "kind": ms("b")}},
		mrow{"/m/link", fL3, "", map[string]Value{"name": ms("eth-new")}},
		mrow{"/m/tun", bT1, "", map[string]Value{"name": ms("t0"), "parent": ms(bL1), "members": ml(bL1, fL3, fL2), "via": ms("none")}},
		mrow{"/m/tun", fT2, "", map[string]Value{"name": ms("t-new"), "parent": ms(fL3), "via": ms(bL1)}},
		mrow{"/m/attach", bA1, "", map[string]Value{"link": ms(bL1), "cost": intValue(5)}},
		mrow{"/m/rule", bR1, "b0", map[string]Value{"link": ms(bL1), "action": ms("accept")}},
		mrow{"/m/rule", fR2, "c0", map[string]Value{"link": ms(bL1), "action": ms("accept")}},
		mrow{"/m/rule", fR3, "d0", map[string]Value{"link": ms(bL1), "action": ms("drop")}},
	)
	if !got.Equal(want) {
		for _, p := range want.Paths() {
			t.Logf("want %s %v", p, want.Rows(p))
			t.Logf("got  %s %v", p, got.Rows(p))
		}
		t.Fatal("the matched config is not the expected one")
	}
	// The input is not changed.
	if _, ok := file.Row("/m/link", fL1); !ok {
		t.Error("MatchIDs changed the file's config")
	}
	// A re-import of the box's own config is the same config, not a copy with anything moved.
	if again := MatchIDs(reg, box, box); !again.Equal(box) {
		t.Error("the box's own config matched against itself changed")
	}
}

// A row the box has by id stays that row, renamed or not, and the box's row of its new name is not taken by
// another row of the file: it is removed, as a direct rename and delete would do.
func TestMatchIDsARowTakenByItsIDIsNotTakenAgain(t *testing.T) {
	reg := matchReg(t)
	bL1, bL2, fL9 := mid("B", 1), mid("B", 2), mid("F", 9)
	box := mconfig(
		mrow{"/m/link", bL1, "", map[string]Value{"name": ms("eth-x")}},
		mrow{"/m/link", bL2, "", map[string]Value{"name": ms("eth-y")}},
	)
	// The file renamed bL1 to eth-y, and has a new row named eth-x.
	file := mconfig(
		mrow{"/m/link", bL1, "", map[string]Value{"name": ms("eth-y")}},
		mrow{"/m/link", fL9, "", map[string]Value{"name": ms("eth-x")}},
	)
	got := MatchIDs(reg, file, box)
	if _, ok := got.Row("/m/link", bL1); !ok {
		t.Error("the row the box has by id lost it")
	}
	// eth-x's box row is bL1, already taken by id: the file's eth-x keeps its own id.
	if r, ok := got.Row("/m/link", fL9); !ok || r.Get("name").Str() != "eth-x" {
		t.Errorf("a row whose box counterpart is taken by id was given it: %v", got.Rows("/m/link"))
	}
	// Control: with no row holding bL1 by id, eth-x takes it.
	file2 := mconfig(mrow{"/m/link", fL9, "", map[string]Value{"name": ms("eth-x")}})
	if _, ok := MatchIDs(reg, file2, box).Row("/m/link", bL1); !ok {
		t.Error("control: eth-x alone does not take the box's id")
	}
}
