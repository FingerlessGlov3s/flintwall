package chrony

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/services"
)

func TestStepNowNeedsChronyd(t *testing.T) {
	s := New(Options{Dir: t.TempDir()})
	var u *recon.UnavailableError
	if _, err := s.Action(context.Background(), services.NTPClientPath, "step-now", nil, "", nil); !errors.As(err, &u) || u.Code != "E-NTP-9" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}
	if _, err := s.Action(context.Background(), services.NTPClientPath, "nope", nil, "", nil); err != recon.ErrNoAction {
		t.Fatalf("got %v", err)
	}
}
