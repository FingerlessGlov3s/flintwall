package main

import (
	"context"
	"strings"
	"testing"

	addonrecon "flintwall.org/flintwall/internal/recon/addon"
)

type fakeRunner struct {
	running map[string]addonrecon.Want
	log     []string
}

func (f *fakeRunner) Running() map[string]addonrecon.Want { return f.running }
func (f *fakeRunner) Run(_ context.Context, n string, w addonrecon.Want) error {
	f.log = append(f.log, "run "+n)
	f.running[n] = w
	return nil
}
func (f *fakeRunner) Stop(_ context.Context, n string) error {
	f.log = append(f.log, "stop "+n)
	delete(f.running, n)
	return nil
}

// A restore stops the addon, and starts it again only if it was running, with the settings it had.
// Controls: an addon that was not running stays stopped, and a container is refused.
func TestRestoreHooksStopAndStartAnAddon(t *testing.T) {
	w := addonrecon.Want{}
	f := &fakeRunner{running: map[string]addonrecon.Want{"dns2": w}}
	h := &restoreHooks{r: f}
	ctx := context.Background()
	if err := h.stop(ctx, "addon", "dns2"); err != nil {
		t.Fatal(err)
	}
	if err := h.start(ctx, "addon", "dns2"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, ","); got != "stop dns2,run dns2" {
		t.Errorf("a running addon: %s", got)
	}
	f.log = nil
	if err := h.stop(ctx, "addon", "idle"); err != nil {
		t.Fatal(err)
	}
	if err := h.start(ctx, "addon", "idle"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, ","); got != "stop idle" {
		t.Errorf("an addon that was not running was started: %s", got)
	}
	if err := h.stop(ctx, "container", "web"); err == nil {
		t.Error("a container was stopped for a restore")
	}
}
