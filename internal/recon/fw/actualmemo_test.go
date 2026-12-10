package fw

import (
	"testing"
	"time"
)

// A-4605: the last read is given back only under the key it was read under and while under fullReadEvery old,
// as a copy the caller may change. A different key (the generation moved, an interface went, the core's alias
// sets changed), an old read, a clock set back and a forgotten read each give nothing, so the table is read.
func TestActualMemoHoldsOnlyUnderItsKeyAndAge(t *testing.T) {
	var m actualMemo
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if m.get("k", t0) != nil {
		t.Fatal("an empty memo gave a read")
	}
	a := &Actual{Exists: true, Chains: map[string]tableBlock{"fw_forward": {Hash: "h1"}}, Sets: map[string]tableBlock{}, Counters: map[string]bool{"c_x": true}, Devices: []string{"eth1"}}
	m.put("gen=1", a, t0)
	a.Chains["fw_forward"] = tableBlock{Hash: "changed after the put"}
	got := m.get("gen=1", t0.Add(fullReadEvery-time.Second))
	if got == nil || !got.Exists || got.Chains["fw_forward"].Hash != "h1" || !got.Counters["c_x"] || len(got.Devices) != 1 {
		t.Fatalf("the read under its key: %+v", got)
	}
	got.Chains["fw_forward"] = tableBlock{Hash: "changed by the caller"}
	got.Devices[0] = "other"
	if again := m.get("gen=1", t0); again.Chains["fw_forward"].Hash != "h1" || again.Devices[0] != "eth1" {
		t.Fatalf("a caller's change reached the memo: %+v", again)
	}
	for name, c := range map[string]struct {
		key string
		at  time.Time
	}{
		"another generation": {"gen=2", t0},
		"at its age":         {"gen=1", t0.Add(fullReadEvery)},
		"a clock set back":   {"gen=1", t0.Add(-time.Second)},
	} {
		if m.get(c.key, c.at) != nil {
			t.Errorf("%s: a read was given", name)
		}
	}
	m.forget()
	if m.get("gen=1", t0) != nil {
		t.Error("a forgotten read was given")
	}
}
