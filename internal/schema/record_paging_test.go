package schema

import (
	"strings"
	"testing"
)

// An action's paging arguments (A-4661): each shape a table can drive is taken, each it cannot is refused.
func TestCheckActionsPaging(t *testing.T) {
	off := Field{Name: "offset", Paging: PagingOffset}
	lim := Field{Name: "limit", Paging: PagingLimit}
	aft := Field{Name: "after", Paging: PagingAfter}
	flt := Field{Name: "filter", Paging: PagingFilter}
	refused := []struct {
		name string
		a    Action
		want string
	}{
		{"unknown word", Action{Shows: ShowsTable, Args: []Field{{Name: "x", Paging: "page"}}}, "unknown Paging"},
		{"twice", Action{Shows: ShowsTable, Args: []Field{lim, {Name: "l2", Paging: PagingLimit}}}, "two arguments are Paging limit"},
		{"not a table", Action{Shows: ShowsLines, Args: []Field{off, lim}}, "for an answer shown as a table"},
		{"offset with no limit", Action{Shows: ShowsTable, Args: []Field{off}}, "needs a Paging limit"},
		{"offset and cursor", Action{Shows: ShowsTable, PageNext: "next", Args: []Field{off, aft, lim}}, "not both"},
		{"cursor with no next", Action{Shows: ShowsTable, Args: []Field{aft, lim}}, "go together"},
		{"next with no cursor", Action{Shows: ShowsTable, PageNext: "next", Args: []Field{off, lim}}, "go together"},
		{"next with no paging", Action{Shows: ShowsTable, PageNext: "next"}, "PageNext needs"},
		{"required", Action{Shows: ShowsTable, Args: []Field{{Name: "limit", Paging: PagingLimit, Required: true}}}, "never required"},
	}
	for _, c := range refused {
		err := checkActions(showsObject(c.a))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %q, want it to say %q", c.name, err, c.want)
		}
	}
	for _, a := range []Action{
		{Shows: ShowsTable, Args: []Field{off, lim, flt}},
		{Shows: ShowsTable, PageNext: "next-after", Args: []Field{aft, lim}},
		{Shows: ShowsTable, Args: []Field{lim}},
		{Shows: ShowsTable, Args: []Field{flt}},
		{},
	} {
		if err := checkActions(showsObject(a)); err != nil {
			t.Errorf("%+v: refused: %v", a.Args, err)
		}
	}
	aft.Type, lim.Type = String(64), Int(1, 100)
	m := actionMetas(showsObject(Action{Shows: ShowsTable, PageNext: "next-after", Args: []Field{aft, lim}, Returns: []StatusField{{Name: "total", Type: Gauge("count")}}}))
	if m[0].Args[0].Paging != PagingAfter || m[0].PageNext != "next-after" || len(m[0].Returns) != 1 || m[0].Returns[0].Type.Unit != "count" {
		t.Errorf("meta = %+v", m[0])
	}
}

var diskRec = Record(
	StatusField{Name: "name", Type: String(64)},
	StatusField{Name: "used", Type: Gauge("bytes")},
	StatusField{Name: "when", Type: Time},
	StatusField{Name: "addr", Type: IP},
)

// A record (A-4660): its parts are checked by their own types, a part it does not declare is refused, and the
// normalising brings a part a producer still sends as text to its type, and leaves out one that is not known.
func TestRecordStatusType(t *testing.T) {
	good := map[string]any{"name": "zroot/data", "used": int64(52695040), "when": "2026-11-24T10:00:00Z", "addr": "2001:db8::1"}
	if err := CheckStatusValue(diskRec, good); err != nil {
		t.Fatalf("control: a good record is refused: %v", err)
	}
	if err := CheckStatusValue(List(diskRec, 0), []map[string]any{good, {"name": "x"}}); err != nil {
		t.Fatalf("control: a list of good records is refused: %v", err)
	}
	for name, bad := range map[string]any{
		"text for bytes":   map[string]any{"used": "52695040 bytes"},
		"an extra part":    map[string]any{"name": "x", "colour": "red"},
		"not canonical v6": map[string]any{"addr": "2001:DB8::1"},
		"not a record":     "zroot/data used 1",
		"a null":           nil,
	} {
		if err := CheckStatusValue(diskRec, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	n, keep := NormalizeStatusValue(diskRec, map[string]any{"used": "4096", "when": "never", "addr": "2001:DB8::1", "name": "a"})
	m, _ := n.(map[string]any)
	if !keep || m["used"] != int64(4096) || m["addr"] != "2001:db8::1" || m["when"] != nil {
		t.Errorf("normalised: %v", n)
	}
	if _, has := m["when"]; has {
		t.Error("a part that is not known is left out of the record")
	}
	meta := diskRec.Meta()
	if meta.Kind != "record" || len(meta.Fields) != 4 || meta.Fields[1].Type.Unit != "bytes" {
		t.Errorf("meta %+v", meta)
	}
}
