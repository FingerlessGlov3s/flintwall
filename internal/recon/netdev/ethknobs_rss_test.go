package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/iface"
)

// rss-table=default (A-2722) is satisfied by the driver's own table, whatever it holds, and planned
// against a table this box wrote. A table the row spells out is compared as before, which is the
// control: the same port and table, asked for something else, is planned.
func TestRSSDefaultDiff(t *testing.T) {
	e := EthInfo{Knobs: map[string]string{"rss-table": "0 0 1 1"}, KnobErr: map[string]string{}, RSSSize: 4}
	if cs := diffKnobs(map[string]string{"rss-table": "default"}, e); len(cs) != 0 {
		t.Errorf("the driver's own table, asked for default: %+v", cs)
	}
	e.RSSWritten = true
	cs := diffKnobs(map[string]string{"rss-table": "default"}, e)
	if len(cs) != 1 || cs[0].Knob != "rss-table" || cs[0].To != "default" || cs[0].Refused != "" {
		t.Errorf("a written table, asked for default: %+v", cs)
	}
	// Control: equal 2 over four entries is 0 1 0 1, not this table, whoever wrote it.
	e.RSSWritten = false
	if cs := diffKnobs(map[string]string{"rss-table": "equal 2"}, e); len(cs) != 1 {
		t.Errorf("equal 2 against 0 0 1 1: %+v", cs)
	}
	// A driver with no table has nothing to give back, written or not.
	none := EthInfo{Knobs: map[string]string{}, KnobErr: map[string]string{"rss-table": "the driver has no indirection table"}, RSSWritten: true}
	if cs := diffKnobs(map[string]string{"rss-table": "default"}, none); len(cs) != 0 {
		t.Errorf("no table, asked for default: %+v", cs)
	}
	if _, ok := rssExpand("default", 4); ok {
		t.Error("default is no table to expand")
	}
}

// A port's baseline gives the driver's table back as default, rather than the list of queues read,
// which rss-table would take as weights; a table this box wrote isn't in it, so releasing the port
// leaves it (A-2722).
func TestRSSBaseline(t *testing.T) {
	e := EthInfo{Knobs: map[string]string{"rss-table": "0 1 0 1", "rx-ring": "256"}, KnobErr: map[string]string{}}
	if got := ethSpecOf(e).Knobs["rss-table"]; got != "default" {
		t.Errorf("the driver's table in a baseline: %q", got)
	}
	e.RSSWritten = true
	if got, ok := ethSpecOf(e).Knobs["rss-table"]; ok {
		t.Errorf("a written table in a baseline: %q", got)
	}
	// Control: the rest of the baseline is as read.
	if got := ethSpecOf(e).Knobs["rx-ring"]; got != "256" {
		t.Errorf("rx-ring in a baseline: %q", got)
	}
}

// Whose table a port has is on record by its index, in the boot it was written in.
func TestRSSRecord(t *testing.T) {
	var st record
	if st.rssWritten(7, "b1") {
		t.Fatal("nothing on record reads as written")
	}
	st.markRSS(7, "b1", true)
	st.markRSS(8, "b1", true)
	if !st.rssWritten(7, "b1") || !st.rssWritten(8, "b1") {
		t.Fatalf("written in b1: %v", st.RSSTables)
	}
	if st.rssWritten(7, "b2") {
		t.Error("a table written in another boot is the driver's after the reboot")
	}
	if st.rssWritten(9, "b1") {
		t.Error("another index, as a port probed again gets, is the driver's")
	}
	if st.rssWritten(7, "") {
		t.Error("with no boot id nothing can be told, so nothing is written")
	}
	st.markRSS(7, "b1", false)
	if st.rssWritten(7, "b1") || !st.rssWritten(8, "b1") {
		t.Errorf("default given back on 7 only: %v", st.RSSTables)
	}
	// A write in a new boot drops the old boot's entries.
	st.markRSS(3, "b2", true)
	if len(st.RSSTables) != 1 || !st.rssWritten(3, "b2") {
		t.Errorf("after a write in b2: %v", st.RSSTables)
	}
}

func TestRSSTableField(t *testing.T) {
	f := iface.Ethernet.Field("rss-table")
	if f == nil {
		t.Fatal("no rss-table field")
	}
	for _, v := range []string{"default", "equal 2", "2 1 1"} {
		if _, err := f.Type.Normalize(v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	// Control: a word that isn't one.
	if _, err := f.Type.Normalize("defaults"); err == nil {
		t.Error("defaults is taken")
	}
}
