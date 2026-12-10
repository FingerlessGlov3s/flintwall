package keepalived

import "testing"

// Lines written from keepalived 2.3.4's vrrp_notify.c, not yet from a real FIFO: the first lab
// round replaces them with captured lines.
func TestParseEvent(t *testing.T) {
	good := []struct {
		line string
		want Event
	}{
		{`INSTANCE "fw_01j0000000000000000000vr01" MASTER 100`, Event{Type: "INSTANCE", Name: "fw_01j0000000000000000000vr01", State: "master", Priority: 100}},
		{`INSTANCE "fw_01j0000000000000000000vr01" BACKUP 90` + "\n", Event{Type: "INSTANCE", Name: "fw_01j0000000000000000000vr01", State: "backup", Priority: 90}},
		{`INSTANCE "fw_x" FAULT 0`, Event{Type: "INSTANCE", Name: "fw_x", State: "fault", Priority: 0}},
		{`INSTANCE "fw_x" DELETED 100`, Event{Type: "INSTANCE", Name: "fw_x", State: "deleted", Priority: 100}},
		{`INSTANCE "fw_x" MASTER_PRIORITY 80`, Event{Type: "INSTANCE", Name: "fw_x", State: "master", Priority: 80, PriorityChange: true}},
		{`GROUP "flintwall" MASTER`, Event{Type: "GROUP", Name: "flintwall", State: "master", Priority: -1}},
		{`GROUP "a name" STOP`, Event{Type: "GROUP", Name: "a name", State: "stop", Priority: -1}},
	}
	for _, c := range good {
		got, err := ParseEvent(c.line)
		if err != nil || got != c.want {
			t.Errorf("%q: %+v, %v", c.line, got, err)
		}
	}
	if id := (Event{Type: "INSTANCE", Name: "fw_01j0000000000000000000vr01"}).ID(); id != "01J0000000000000000000VR01" {
		t.Errorf("id %q", id)
	}
	if id := (Event{Type: "GROUP", Name: "fw_x"}).ID(); id != "" {
		t.Errorf("a group gave id %q", id)
	}
	for _, bad := range []string{"", "INSTANCE", `INSTANCE fw_x MASTER 100`, `INSTANCE "fw_x MASTER 100`, `INSTANCE "fw_x" LEADER 100`, `INSTANCE "fw_x" MASTER 300`, `INSTANCE "fw_x" MASTER x`, `HELLO "x" MASTER`} {
		if e, err := ParseEvent(bad); err == nil {
			t.Errorf("%q read as %+v", bad, e)
		}
	}
}

// What the generator names, the parser maps back.
func TestNameRoundTrip(t *testing.T) {
	id := "01J0000000000000000000VR03"
	e, err := ParseEvent(`INSTANCE "` + InstanceName(id) + `" BACKUP 100`)
	if err != nil || e.ID() != id {
		t.Fatalf("%+v %v", e, err)
	}
}
