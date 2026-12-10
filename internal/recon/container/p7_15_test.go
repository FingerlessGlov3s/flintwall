package container

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

func statusCalls(m *fakeMgr) int {
	n := 0
	for _, r := range m.reqs {
		if strings.HasPrefix(r, "status") {
			n++
		}
	}
	return n
}

// A manager that fails with something other than "no socket yet" is the row's own error, and the
// settings row does not count it as none running. A listing asks the manager once for all rows.
// Controls: no socket yet is still "starting"; an answering manager gives each row its own state.
func TestContainerStatusOfAFailedCallAndOfAListing(t *testing.T) {
	s, o, m := setup()
	o.running = true
	e := eff(t, true, web())
	row, _ := e.Row(ct.Path, "01J00000000000000000000C00")
	settings, _ := e.Row(ct.SettingsPath, schema.SingletonID)

	// A manager that times out: the row has an error, not a stand-in state.
	m.statusErr = errors.New("read unix: i/o timeout")
	if out, err := s.Status(context.Background(), row); err == nil || out != nil {
		t.Errorf("a failed call gave %v, %v", out, err)
	}
	if got, _ := s.Status(context.Background(), settings); !strings.HasPrefix(got["containers-running"].(string), "unknown") {
		t.Errorf("containers-running with a failed call: %v", got["containers-running"])
	}
	// Control: no socket yet is starting, and counts as none running (it is true).
	m.statusErr = errors.New("dial unix: connect: no such file or directory")
	if out, err := s.Status(context.Background(), row); err != nil || out["state"] != "starting" {
		t.Errorf("no socket yet: %v %v", out, err)
	}
	if got, _ := s.Status(context.Background(), settings); got["containers-running"] != 0 {
		t.Errorf("containers-running with no socket yet: %v", got["containers-running"])
	}

	// A listing of rows asks once and each row has its own state, as the row asked alone.
	m.statusErr = nil
	m.statuses = []ctl.Status{{ID: row.ID, State: "running"}}
	m.reqs = nil
	got := s.StatusRows(context.Background(), ct.Path, []schema.EffRow{row, row, row})
	if n := statusCalls(m); n != 1 {
		t.Errorf("a listing of three rows called status %d times", n)
	}
	for i, g := range got {
		if g.Err != nil || g.Status["state"] != "running" {
			t.Errorf("row %d: %v %v", i, g.Status, g.Err)
		}
	}
	m.statusErr = errors.New("read unix: i/o timeout")
	for i, g := range s.StatusRows(context.Background(), ct.Path, []schema.EffRow{row, row}) {
		if g.Err == nil {
			t.Errorf("row %d of a failed listing has no error: %v", i, g.Status)
		}
	}
}
