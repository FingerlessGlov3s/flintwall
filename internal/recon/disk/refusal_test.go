package disk

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

func argOf(err error) *recon.ArgError {
	var ae *recon.ArgError
	if errors.As(err, &ae) {
		return ae
	}
	return nil
}

// A caller's wrong argument is a 400 naming it, the box's state a 409, and what is not there a 503;
// the same call made right is refused as none of them.
func TestPoolActionRefusalsAreTyped(t *testing.T) {
	out, fail := espOK, false
	var calls []string
	p, _ := espPool(t, &out, &fail, &calls)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		args map[string]any
		arg  string
		code string
	}{
		{"scrub", map[string]any{"action": "bounce"}, "action", "E-DISK-9"},
		{"trim", map[string]any{"action": "pause"}, "action", "E-DISK-9"},
		{"offline", nil, "disk", "E-DISK-10"},
		{"offline", map[string]any{"disk": "serial:NOPE"}, "disk", "E-DISK-6"},
		{"wipe", map[string]any{"partition": "serial:AAA:3"}, "force", "E-DISK-8"},
	} {
		p.o.FWPlatform = "fw-platform"
		_, err := p.Action(ctx, "", c.name, nil, "", c.args)
		if ae := argOf(err); ae == nil || ae.Arg != c.arg || ae.Code != c.code {
			t.Errorf("%s %v: %v", c.name, c.args, err)
		}
	}
	var pr *schema.Problem
	_, err := p.Action(ctx, "", "wipe", nil, "", map[string]any{"partition": "serial:AAA:3"})
	if !errors.As(err, &pr) {
		t.Errorf("the refusal lost its problem: %v", err)
	}
	// Busy is the box's state.
	if err := p.begin("scrub"); err != nil {
		t.Fatal(err)
	}
	_, err = p.Action(ctx, "", "trim", nil, "", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-DISK-7" {
		t.Errorf("a second action: %v", err)
	}
	p.end()
	// No fw-platform is not running.
	p.o.FWPlatform = ""
	_, err = p.Action(ctx, "", "sync-esp", nil, "", nil)
	var ue *recon.UnavailableError
	if !errors.As(err, &ue) || ue.Code != "E-DISK-11" {
		t.Errorf("no fw-platform: %v", err)
	}
	// Controls: the valid calls are not refused.
	p.o.FWPlatform = "fw-platform"
	if _, err := p.Action(ctx, "", "scrub", nil, "", map[string]any{"action": "start"}); recon.IsActionRefusal(err) {
		t.Errorf("a valid scrub: %v", err)
	}
	if _, err := p.Action(ctx, "", "sync-esp", nil, "", nil); err != nil {
		t.Errorf("a valid sync-esp: %v", err)
	}
}

// A long action says how far it is.
func TestSyncESPReportsProgress(t *testing.T) {
	out, fail := espOK, false
	var calls []string
	p, _ := espPool(t, &out, &fail, &calls)
	var seen []recon.ActionProgress
	ctx := recon.WithReport(context.Background(), func(a recon.ActionProgress) { seen = append(seen, a) })
	if _, err := p.Action(ctx, "", "sync-esp", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0].Done != 0 || seen[1].Done != 1 || seen[1].Total != 1 {
		t.Errorf("progress %+v", seen)
	}
	// Control: nobody listening is no failure.
	if _, err := p.Action(context.Background(), "", "sync-esp", nil, "", nil); err != nil {
		t.Fatal(err)
	}
}
