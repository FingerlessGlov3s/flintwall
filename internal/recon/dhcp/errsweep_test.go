package dhcp

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
)

func TestActionNeedsAClient(t *testing.T) {
	s := &Subsystem{proc: &slowRelease{}}
	var a *recon.ArgError
	if _, err := s.Action(context.Background(), dschema.DHCP4ClientPath, "renew", nil, "", nil); !errors.As(err, &a) || a.Arg != "selector" || a.Code != "E-DHCP-31" {
		t.Fatalf("got %#v, want an ArgError", err)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	v, err := reg.Object(dschema.DHCP4ClientPath).Field("interface").Type.Normalize("wan0")
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(dschema.DHCP4ClientPath, schema.NewRow("c1", "").With("interface", v))
	e := &schema.Effective{Registry: reg, Config: b.Done()}
	r, ok := e.Row(dschema.DHCP4ClientPath, "c1")
	if !ok {
		t.Fatal("no row")
	}
	if _, err := s.Action(context.Background(), dschema.DHCP4ClientPath, "renew", &r, "", nil); err != nil {
		t.Fatalf("a client is refused: %v", err)
	}
}
