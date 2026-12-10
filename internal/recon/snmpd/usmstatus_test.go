package snmpd

import (
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/services"
	"flintwall.org/flintwall/internal/schema/statuscheck"
)

// The USM counters in status are lines, "name count", for every counter in the order read, and what the
// core sends for them fits the type the object declares (A-3591): they were a map under a string.
func TestUSMErrorsFitTheirType(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int64{}
	for i, c := range USMCounters {
		m[c.Name] = int64(i * 3)
	}
	lines := usmLines(m)
	if len(lines) != len(USMCounters) {
		t.Fatalf("%d lines for %d counters: %v", len(lines), len(USMCounters), lines)
	}
	for i, c := range USMCounters {
		if want := c.Name + " " + strconv.Itoa(i*3); lines[i] != want {
			t.Errorf("line %d is %q, want %q", i, lines[i], want)
		}
	}
	o := reg.Object(services.SNMPPath)
	for what, v := range map[string]any{"counters": lines, "none read yet": []string{}, "unavailable": []string{"unavailable: snmpget: exit status 1: Timeout"}} {
		if seen := statuscheck.Check(t, o, map[string]any{"usm-errors": v}); len(seen) != 1 {
			t.Errorf("%s: %v", what, seen)
		}
	}
	// The control: the old form, a map, does not fit.
	var ty schema.Type
	for _, f := range o.Status {
		if f.Name == "usm-errors" {
			ty = f.Type
		}
	}
	if err := schema.CheckStatusValue(ty, map[string]int64{"wrong-digests": 1}); err == nil {
		t.Error("a map was let through for usm-errors")
	}
}
