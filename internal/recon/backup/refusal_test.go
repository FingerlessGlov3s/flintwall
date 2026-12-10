package backup

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
)

// A caller's wrong argument is a 400 that names it, and the box's state a 409; the same call made
// right is neither.
func TestActionRefusalsAreTyped(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	ctx := recon.WithActionEnv(context.Background(), r.env)
	act := func(name string, args map[string]any) (map[string]any, error) {
		return r.s.Action(ctx, system.BackupPath, name, nil, "", args)
	}
	for _, c := range []struct {
		name string
		args map[string]any
		code string
	}{
		{"download", map[string]any{"file": "../x.fwbak"}, "E-BACKUP-1"},
		{"delete", map[string]any{"file": "x"}, "E-BACKUP-1"},
		{"delete", map[string]any{"file": "gone.fwbak"}, "E-BACKUP-7"},
		{"download", map[string]any{"file": "gone.fwbak"}, "E-BACKUP-7"},
		{"restore-preview", map[string]any{"file": "gone.fwbak"}, "E-BACKUP-7"},
	} {
		_, err := act(c.name, c.args)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != "file" || ae.Code != c.code {
			t.Errorf("%s %v: %v", c.name, c.args, err)
		}
	}
	// A target that is not there is the argument's fault.
	out, err := act("create", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = act("restore-preview", map[string]any{"file": out["file"], "target": "nope"})
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "target" || ae.Code != "E-BACKUP-8" {
		t.Errorf("an unknown target: %v", err)
	}
	// Control: the file made is downloaded.
	if _, err := act("download", map[string]any{"file": out["file"]}); err != nil {
		t.Errorf("a valid download: %v", err)
	}
	// No passphrase is the box's state.
	r2 := newRig(t, map[string]any{"local-keep": 3}, sftpTarget("a", 5))
	ctx2 := recon.WithActionEnv(context.Background(), r2.env)
	_, err = r2.s.Action(ctx2, system.BackupPath, "create", nil, "", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-BACKUP-2" {
		t.Errorf("no passphrase: %v", err)
	}
}

// A backup says how far it is: the volumes it sends and the targets it pushes to.
func TestARunReportsProgress(t *testing.T) {
	r, _ := withVolumes(t, mountA)
	var seen []recon.ActionProgress
	ctx := recon.WithReport(context.Background(), func(p recon.ActionProgress) { seen = append(seen, p) })
	if _, err := r.s.runAll(ctx, r.env, "", "run-now"); err != nil {
		t.Fatal(err)
	}
	units := map[string]bool{}
	for _, p := range seen {
		units[p.Unit] = true
	}
	if !units["volumes"] || !units["targets"] {
		t.Errorf("progress %+v", seen)
	}
	// Control: with nobody listening it is the same run.
	r.advance(time.Minute)
	if _, err := r.s.runAll(context.Background(), r.env, "", "run-now"); err != nil {
		t.Fatal(err)
	}
}
