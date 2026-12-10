package notification

import (
	"testing"

	"flintwall.org/flintwall/internal/notify"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// A destination's allow-local reaches the sender: on for the row that says yes, off for the one that says
// nothing (the control, the default) and for the one that says no.
func TestNotificationRowsCarryAllowLocal(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, f := range []map[string]any{{"name": "yes", "allow-local": true}, {"name": "no", "allow-local": false}, {"name": "unset"}} {
		row := schema.NewRow("01J00000000000000000000A0"+string(rune('A'+i)), "")
		f["server"], f["from"], f["to"] = "127.0.0.1", "fw@example.net", []any{"ops@example.net"}
		for k, v := range f {
			nv, err := reg.Object(system.NotificationPath).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			row = row.With(k, nv)
		}
		b.Put(system.NotificationPath, row)
	}
	st, _ := New(notify.New(nil, nil), nil).Desired(&schema.Effective{Registry: reg, Config: b.Done()})
	got := map[string]bool{}
	for _, d := range st.([]notify.Destination) {
		got[d.Name] = d.AllowLocal
	}
	if len(got) != 3 || !got["yes"] || got["no"] || got["unset"] {
		t.Errorf("allow-local by destination: %v", got)
	}
}
