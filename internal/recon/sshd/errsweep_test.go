package sshd

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
)

func TestActionNeedsTheCore(t *testing.T) {
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/d", Helper: "/h"})
	var u *recon.UnavailableError
	if _, err := s.Action(context.Background(), system.SSHServicePath, "regenerate-host-keys", nil, "", nil); !errors.As(err, &u) || u.Code != "E-SSH-7" {
		t.Fatalf("got %#v, want an UnavailableError", err)
	}
	// Control: an action the service doesn't have is not that refusal.
	if _, err := s.Action(context.Background(), system.SSHServicePath, "nope", nil, "", nil); err != recon.ErrNoAction {
		t.Fatalf("got %v", err)
	}
}
