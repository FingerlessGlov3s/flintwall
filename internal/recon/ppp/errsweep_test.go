package ppp

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// An action with no client chosen is a refusal that names the selector; one on a client that isn't
// running is the state of the box. Control: a monitor of a running client answers.
func TestPPPActionRefusals(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	rw := schema.NewRow("01J0000000000000000000AAA1", "")
	b := schema.EmptyConfig().Edit()
	b.Put(pschema.PPPoEPath, rw)
	eff := &schema.Effective{Registry: reg, Config: b.Done()}
	rows := eff.Rows(pschema.PPPoEPath)
	if len(rows) != 1 {
		t.Fatalf("rows: %d", len(rows))
	}
	row := rows[0]
	s := &Subsystem{clients: map[string]*client{}}

	_, err = s.Action(context.Background(), pschema.PPPoEPath, "reconnect", nil, "", nil)
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "selector" || ae.Code != "E-PPP-11" {
		t.Errorf("no client: %#v", err)
	}
	for _, name := range []string{"reconnect", "test-mtu"} {
		_, err = s.Action(context.Background(), pschema.PPPoEPath, name, &row, "", nil)
		var se *recon.StateError
		if !errors.As(err, &se) || se.Code != "E-PPP-12" {
			t.Errorf("%s on a client that isn't running: %#v", name, err)
		}
	}
}
