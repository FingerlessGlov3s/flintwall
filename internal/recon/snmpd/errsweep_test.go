package snmpd

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/services"
)

func TestAcknowledgeNeedsSnmpd(t *testing.T) {
	s := New(Options{Dir: t.TempDir()})
	var u *recon.UnavailableError
	if _, err := s.Action(context.Background(), services.SNMPPath, "acknowledge-usm-errors", nil, "", nil); !errors.As(err, &u) || u.Code != "E-SNMP-14" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}
	if _, err := s.Action(context.Background(), services.SNMPPath, "nope", nil, "", nil); err != recon.ErrNoAction {
		t.Fatalf("got %v", err)
	}
}
