package container

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	ct "flintwall.org/flintwall/internal/schema/container"
)

func asArg(err error) *recon.ArgError {
	var ae *recon.ArgError
	if errors.As(err, &ae) {
		return ae
	}
	return nil
}

// A caller's wrong argument is a 400 that names it, the box's state a 409, and what is not running a
// 503. Each has a control: the call made right is refused as none of them.
func TestActionRefusalsAreTyped(t *testing.T) {
	s, o, _ := setup()
	ctx := context.Background()
	// A publish with no protocol names the protocol; a full one is not refused for its arguments.
	e := eff(t, true, web())
	cfg := e.Config
	raw := cfg.Rows(ct.Path)[0]
	if _, err := PublishRows(cfg, raw, map[string]any{"port": 80, "from-zone": "wan"}); asArg(err) == nil || asArg(err).Arg != "protocol" || asArg(err).Code != "E-CT-80" {
		t.Errorf("no protocol: %v", err)
	}
	if _, err := PublishRows(cfg, raw, map[string]any{"protocol": "tcp", "from-zone": "wan"}); asArg(err) == nil || asArg(err).Arg != "port" {
		t.Errorf("no port: %v", err)
	}
	if _, err := PublishRows(cfg, raw, map[string]any{"protocol": "tcp", "port": 80, "from-zone": "wan"}); asArg(err) != nil && asArg(err).Code == "E-CT-80" {
		t.Errorf("a complete publish was refused for its arguments: %v", err)
	}
	// The manager is not running: 503. Running, a destroy that names no dataset: 400 naming it.
	_, err := s.Action(ctx, ct.MountPath, "destroy", nil, "", map[string]any{"dataset": "x"})
	var ue *recon.UnavailableError
	if !errors.As(err, &ue) || ue.Code != "E-CT-88" {
		t.Errorf("no manager: %v", err)
	}
	o.running = true
	_, err = s.Action(ctx, ct.MountPath, "destroy", nil, "", nil)
	if ae := asArg(err); ae == nil || ae.Arg != "dataset" || ae.Code != "E-CT-91" {
		t.Errorf("no dataset: %v", err)
	}
	if _, err := s.Action(ctx, ct.MountPath, "destroy", nil, "", map[string]any{"dataset": "zroot/data/container/x"}); recon.IsActionRefusal(err) {
		t.Errorf("a valid destroy was refused: %v", err)
	}
	// A file name that is a path is the argument's fault.
	if _, err := s.uploaded("../x"); asArg(err) == nil || asArg(err).Arg != "file" {
		t.Errorf("an uploaded path: %v", err)
	}
	// An uninstall while enabled is the box's state.
	s2, _, _ := setup()
	s2.o.OS = &instOS{fakeOS: o}
	en := effWith(t, true, nil)
	_, err = s2.Action(ctx, ct.SettingsPath, "uninstall", settingsRow(en), "", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-CT-93" {
		t.Errorf("an uninstall while enabled: %v", err)
	}
}

// A rollback with no older version kept is refused as the box's state; an update says its steps.
func TestComponentRefusalAndProgress(t *testing.T) {
	s, o, _, env, e := running(t)
	_, err := s.rollbackComponent(context.Background(), env, o)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-CT-97" {
		t.Errorf("rollback with nothing older: %v", err)
	}
	var seen []recon.ActionProgress
	ctx := recon.WithReport(context.Background(), func(p recon.ActionProgress) { seen = append(seen, p) })
	if _, err := s.updateComponent(ctx, env, o, settingsRow(e), "1.1.0"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 || seen[2].Done != 2 || seen[2].Total != 3 {
		t.Errorf("progress %+v", seen)
	}
	// And one that is not newer is the box's state, with nobody listening.
	_, err = s.updateComponent(context.Background(), env, o, settingsRow(e), "1.0.5")
	if !errors.As(err, &se) || se.Code != "E-CT-95" {
		t.Errorf("an older bundle: %v", err)
	}
}
