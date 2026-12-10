package logging

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon"
)

// downClient is a logd that isn't answering.
type downClient struct{ fake }

func (downClient) Read(context.Context, logd.Filter) ([]logd.Entry, error) {
	return nil, fmt.Errorf("%w: connection refused", logd.ErrUnreachable)
}
func (downClient) Act(context.Context, string, string) error {
	return fmt.Errorf("%w: connection refused", logd.ErrUnreachable)
}

// A caller's mistake and a daemon that isn't running are refusals that say so; a call made right, to
// a daemon that answers, is not refused.
func TestLoggingActionRefusals(t *testing.T) {
	ctx := context.Background()
	s := New(Options{Client: &fake{}})

	// No row: the action is run on one action, and the selector is what is missing.
	_, err := s.Action(ctx, "", "test", nil, "", nil)
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "selector" || ae.Code != "E-LOG-7" {
		t.Errorf("no row: %#v", err)
	}

	// The control: the view reads when logd answers, and says the daemon is not running when it doesn't.
	if _, err := s.View(ctx, "", map[string]string{}); err != nil {
		t.Errorf("control: %v", err)
	}
	down := New(Options{Client: &downClient{}})
	_, err = down.View(ctx, "", map[string]string{})
	var ue *recon.UnavailableError
	if !errors.As(err, &ue) || ue.Code != "E-LOG-9" {
		t.Errorf("logd down: %#v", err)
	}
}
