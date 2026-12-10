package dhcpd

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

func TestActionRefusalsSayWhoseFaultItIs(t *testing.T) {
	s := &Subsystem{}
	ctx := context.Background()

	var u *recon.UnavailableError
	if _, err := s.Action(ctx, dhcpsrv.ActivePath, "reregister", nil, "", nil); !errors.As(err, &u) || u.Code != "E-DHCPD-1" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}

	var a *recon.ArgError
	if _, err := s.Action(ctx, dhcpsrv.ActivePath, "probe", nil, "", nil); !errors.As(err, &a) || a.Arg != "selector" || a.Code != "E-DHCPD-2" {
		t.Fatalf("got %#v, want an ArgError", err)
	}
	if _, err := s.Action(ctx, dhcpsrv.ActivePath, "make-static", nil, "192.0.2.9", nil); !errors.As(err, &a) || a.Arg != "candidate" {
		t.Fatalf("got %#v, want an ArgError for the candidate", err)
	}

	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	e := &schema.Effective{Registry: reg, Config: schema.EmptyConfig()}
	if _, err := Export(e, 4, "nonesuch", ""); err != nil {
		var a *recon.ArgError
		if !errors.As(err, &a) || a.Arg != "format" || a.Code != "E-DHCPD-12" {
			t.Fatalf("got %#v, want an ArgError for the format", err)
		}
	} else {
		t.Fatal("an unknown format was accepted")
	}
	// Control: a known format is not refused.
	if _, err := Export(e, 4, "csv", ""); err != nil {
		t.Fatal(err)
	}
}
