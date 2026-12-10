package mdns

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A wait that isn't a duration is a refusal that names it. A good wait on a disabled rule is a refusal of
// another kind, so the control shows the wait was read.
func TestBrowseRefusals(t *testing.T) {
	s := New(nil)
	row := relayRow()
	row.fields["disabled"] = true
	eff := aliasEff(t, row)
	rows := eff.Rows("/ip/mdns-relay")
	if len(rows) != 1 {
		t.Fatalf("rows: %d", len(rows))
	}
	r := rows[0]

	_, err := s.Action(context.Background(), "", "browse", &r, "", map[string]any{"wait": "soon"})
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "wait" || ae.Code != "E-MDNS-5" {
		t.Errorf("a wait that isn't a duration: %#v", err)
	}
	_, err = s.Action(context.Background(), "", "browse", &r, "", map[string]any{"wait": "1s"})
	var se *recon.StateError
	if errors.As(err, &ae) || !errors.As(err, &se) || se.Code != "E-MDNS-6" {
		t.Errorf("a disabled rule: %#v", err)
	}
}
