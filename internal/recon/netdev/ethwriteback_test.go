package netdev

import (
	"slices"
	"testing"
)

// A-3984 (NIC-DRIVER-UNSET-1): a setting a row has written and then leaves to the driver is put back to
// what the port had before the row first set it. Controls: a setting the row never wrote is left to the
// driver however it differs from the original; a setting with no captured original is said and left.
func TestAnEthernetSettingBackToDriverIsWrittenBack(t *testing.T) {
	base := &EthSpec{Autoneg: true, RxPause: "auto", TxPause: "auto",
		Features: map[string]string{"gro": "on", "tso": "on"}, Knobs: map[string]string{"rx-ring": "256"}}
	o := OwnedLink{Base: &PortBase{Eth: base}, Written: []string{"gro", "rx-ring", "rx-flow-control"}}
	row := &EthSpec{Autoneg: true, RxPause: "driver", TxPause: "driver", Features: map[string]string{}, Knobs: map[string]string{}}
	// The kernel has them as the row set them.
	e := EthInfo{Autoneg: true, AutonegSupported: true, RxPause: "off", TxPause: "auto", PauseSupported: true,
		Features: map[string]string{"gro": "off", "tso": "off"}, Knobs: map[string]string{"rx-ring": "512"}}
	put := withWriteBack(row, o)
	got := map[string]string{}
	for _, c := range diffEth(put, e) {
		got[c.Field] = c.To
	}
	if got["gro"] != "on" || got["rx-ring"] != "256" || got["rx-flow-control"] != "auto" {
		t.Errorf("the originals are not written back: %v", got)
	}
	if _, touched := got["tso"]; touched {
		t.Errorf("tso, which the row never wrote, was put back: %v", got)
	}
	// Without the record the same row writes nothing, which is the fault.
	if cs := diffEth(row, e); len(cs) != 0 {
		t.Errorf("control: a row at driver with no record writes %v", cs)
	}
	// A setting the row sets again is the row's value, not the original.
	row2 := &EthSpec{Autoneg: true, RxPause: "driver", TxPause: "driver", Features: map[string]string{"gro": "off"}, Knobs: map[string]string{}}
	if v := withWriteBack(row2, o).Features["gro"]; v != "off" {
		t.Errorf("a row's own value was replaced: %q", v)
	}
	if slices.Contains(withWriteBack(row2, o).WriteBack, "gro") {
		t.Error("gro listed as put back while the row sets it")
	}
	// The record: what was put back is no longer written, what the row writes is.
	rec := OwnedLink{Written: []string{"gro", "rx-ring"}}
	recordWritten(&rec, []change{{Field: "gro"}, {Field: "tso"}, {Field: "rx-ring", Knob: "rx-ring"}}, &EthSpec{WriteBack: []string{"gro"}})
	if !slices.Equal(rec.Written, []string{"rx-ring", "tso"}) {
		t.Errorf("Written = %v", rec.Written)
	}
	// A setting back at its original is dropped from the record; one that is not stays, as does one
	// whose original was never captured.
	back := EthInfo{Autoneg: true, RxPause: "auto", TxPause: "auto", PauseSupported: true, Features: map[string]string{"gro": "on", "tso": "on"}, Knobs: map[string]string{"rx-ring": "512"}}
	o2 := OwnedLink{Base: &PortBase{Eth: base}, Written: []string{"gro", "rx-ring", "mdix"}}
	if keep := stillChanged(o2, back, LinkInfo{}); !slices.Equal(keep, []string{"rx-ring", "mdix"}) {
		t.Errorf("stillChanged = %v, want rx-ring (differs) and mdix (no original)", keep)
	}
	// With no captured original the setting is not put back, and it is said.
	o3 := OwnedLink{Base: &PortBase{Eth: base}, Written: []string{"mdix"}}
	if len(withWriteBack(row, o3).WriteBack) != 0 {
		t.Error("a setting with no captured original was put back")
	}
	if u := writtenUncaptured(row, o3); !slices.Equal(u, []string{"mdix"}) {
		t.Errorf("writtenUncaptured = %v", u)
	}
	if u := writtenUncaptured(row, o); len(u) != 0 {
		t.Errorf("control: captured settings reported as uncaptured: %v", u)
	}
}

// The queue settings (tx-queue-len and the GSO and GRO sizes) are written back the same way: the row set
// them, and now leaves them to the kernel (-1). Controls: a queue the row never wrote is left; one with no
// captured original is said and left.
func TestAQueueSettingBackToTheKernelIsWrittenBack(t *testing.T) {
	o := OwnedLink{Base: &PortBase{Queues: [3]int{1000, 65536, 0}, Eth: &EthSpec{}}, Written: []string{"tx-queue-len", "gso-max-size", "gro-max-size"}}
	l := LinkSpec{Kind: "ethernet", Eth: &EthSpec{}, TxQLen: -1, GSOMax: -1, GROMax: -1}
	got := withQueueWriteBack(l, o)
	if got.TxQLen != 1000 || got.GSOMax != 65536 {
		t.Errorf("the originals are not written back: %d %d", got.TxQLen, got.GSOMax)
	}
	if got.GROMax != -1 {
		t.Errorf("a queue with no captured original was given %d", got.GROMax)
	}
	if !slices.Equal(got.Eth.WriteBack, []string{"tx-queue-len", "gso-max-size"}) {
		t.Errorf("WriteBack = %v", got.Eth.WriteBack)
	}
	if u := queueUncaptured(l, o); !slices.Equal(u, []string{"gro-max-size"}) {
		t.Errorf("uncaptured = %v", u)
	}
	// Control: the row never wrote them.
	if got := withQueueWriteBack(l, OwnedLink{Base: o.Base}); got.TxQLen != -1 || got.GSOMax != -1 {
		t.Errorf("queues the row never wrote were put back: %d %d", got.TxQLen, got.GSOMax)
	}
	// A row that sets one keeps its own value.
	l.TxQLen = 2000
	if got := withQueueWriteBack(l, o); got.TxQLen != 2000 {
		t.Errorf("the row's own value was replaced: %d", got.TxQLen)
	}
	// Back at the original, the record forgets it; at another value, or with no original, it keeps it.
	keep := stillChanged(o, EthInfo{}, LinkInfo{TxQLen: 1000, GSOMax: 32768, GROMax: 65536})
	if !slices.Equal(keep, []string{"gso-max-size", "gro-max-size"}) {
		t.Errorf("stillChanged = %v", keep)
	}
}
