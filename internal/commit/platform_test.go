package commit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// Preferences are each user's own: written at once, with no candidate or revision, seen only by
// their owner, checked by type, and refused as a candidate edit.
func TestPreferencesArePersonal(t *testing.T) {
	b := testbox.New(t)
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	revBefore, _ := b.Engine.Running()
	if _, err := b.Engine.SetPersonal(alice, system.PreferencesPath, map[string]any{"history-size": testbox.Num(50), "width": "auto", "theme": "dark"}); err != nil {
		t.Fatal(err)
	}
	mine, err := b.Engine.Personal(alice, system.PreferencesPath)
	if err != nil || mine.Get("history-size").Int() != 50 || mine.Get("theme").Str() != "dark" {
		t.Errorf("alice's own: %v %v", mine, err)
	}
	theirs, _ := b.Engine.Personal(bob, system.PreferencesPath)
	if !theirs.Get("history-size").IsZero() || !theirs.Get("theme").IsZero() {
		t.Errorf("bob sees alice's: %v", theirs)
	}
	if rev, _ := b.Engine.Running(); rev != revBefore {
		t.Errorf("a preference made revision %d", rev)
	}
	if _, err := b.Engine.SetPersonal(alice, system.PreferencesPath, map[string]any{"history-size": testbox.Num(-1)}); err == nil {
		t.Error("a history-size below 0 was taken")
	}
	if _, err := b.Engine.SetPersonal(alice, system.PreferencesPath, map[string]any{"no-such": "x"}); err == nil {
		t.Error("an unknown field was taken")
	}
	if _, err := b.Engine.SetPersonal(alice, system.PreferencesPath, map[string]any{"history-size": nil}); err != nil {
		t.Fatal(err)
	}
	if mine, _ = b.Engine.Personal(alice, system.PreferencesPath); !mine.Get("history-size").IsZero() || mine.Get("theme").Str() != "dark" {
		t.Errorf("unset goes back to the default and keeps the rest: %v", mine)
	}
	c := b.Candidate(alice)
	if _, _, err := b.Engine.Set(alice, c, system.PreferencesPath, "", map[string]any{"theme": "light"}, false); err == nil {
		t.Error("a preference staged in a candidate")
	}
	// Survives a restart: it's on the state dataset.
	b.Restart()
	if mine, _ = b.Engine.Personal(alice, system.PreferencesPath); mine.Get("theme").Str() != "dark" {
		t.Errorf("after a restart: %v", mine)
	}
}

// A reboot or shutdown with a commit waiting for /confirm is refused unless force, as the next
// boot reverts that commit (A-18). It needs the reboot permission. The control: with nothing
// pending, it runs.
func TestRebootWaitsForAConfirm(t *testing.T) {
	var did []string
	b := testbox.New(t, func(o *commit.Options) {
		o.Power = func(_ context.Context, what string) error { did = append(did, what); return nil }
	})
	root := testbox.Admin("root")
	ctx := context.Background()
	if _, err := b.Engine.RunAction(ctx, root, system.RebootPath, "", "reboot", nil); err != nil || len(did) != 1 || did[0] != "reboot" {
		t.Fatalf("with nothing pending: %v %v", err, did)
	}
	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", testbox.F{"port": []any{testbox.Num(2222)}})
	b.MustApply(root, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })
	_, err := b.Engine.RunAction(ctx, root, system.RebootPath, "", "shutdown", nil)
	var ce *commit.Error
	if !errors.As(err, &ce) || len(ce.Problems) == 0 || ce.Problems[0].Code != "E-REBOOT-1" || len(did) != 1 {
		t.Fatalf("with a confirm pending: %v %v", err, did)
	}
	if _, err := b.Engine.RunAction(ctx, root, system.RebootPath, "", "shutdown", map[string]any{"force": true}); err != nil || len(did) != 2 || did[1] != "shutdown" {
		t.Errorf("with force: %v %v", err, did)
	}
	reader := commit.Actor{User: "bob", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if _, err := b.Engine.RunAction(ctx, reader, system.RebootPath, "", "reboot", map[string]any{"force": true}); err == nil || len(did) != 2 {
		t.Errorf("without the reboot permission: %v %v", err, did)
	}
}

// The console's settings that the kernel's command line or the boot menu hold are changed through
// fw-platform. A test box has none, so a change from the defaults is refused at check, E-CONSOLE-3,
// naming the setting and committing nothing, rather than accepted and never done (A-31). The controls: the
// settings the core applies itself commit, the defaults written out commit, and the same change
// is not refused by anything but the missing fw-platform (the platform package's tests take it with one).
func TestConsoleSettingsNeedFWPlatform(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	revBefore, _ := b.Engine.Running()
	for _, f := range []testbox.F{{"serial-speed": "9600"}, {"boot-menu-timeout": testbox.Num(10)}, {"primary": "display"}, {"boot-menu": false}, {"serial-stop-bits": "2"}} {
		c := b.Candidate(root)
		b.Set(root, c, system.ConsolePath, "", f)
		rep := b.Commit(root, c)
		// The menu's warning has to be acknowledged before the check runs, so it stops there first.
		if _, off := f["boot-menu"]; off {
			if rep.Status != commit.StatusNeedsAck || !hasCode(rep, "W-CONSOLE-2") {
				t.Errorf("%v: %s %v", f, rep.Status, rep.Problems)
			}
			b.Engine.Discard(root, c)
			continue
		}
		if rep.Status != commit.StatusRejected || !hasCode(rep, "E-CONSOLE-3") {
			t.Errorf("%v: %s %v", f, rep.Status, rep.Problems)
		}
		for _, p := range rep.Problems {
			if p.Code == "E-CONSOLE-3" && (p.Field == "" || !strings.Contains(p.Message, p.Field)) {
				t.Errorf("%v: the refusal doesn't name the setting: %+v", f, p)
			}
		}
		b.Engine.Discard(root, c)
	}
	if rev, _ := b.Engine.Running(); rev != revBefore {
		t.Errorf("a console change was committed as revision %d", rev)
	}
	c := b.Candidate(root)
	b.Set(root, c, system.ConsolePath, "", testbox.F{"idle-timeout": "5m", "sysrq": "no", "ctrl-alt-del": "ignore", "kernel-messages": "err", "serial-speed": "115200", "boot-menu-timeout": testbox.Num(5)})
	b.MustApply(root, c)
}

// The console's warnings and a port that is not a serial device. Each warning has its control: the
// same row with the fault put right says nothing.
func TestConsoleWarningsAndPorts(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	check := func(f testbox.F) *commit.Report {
		c := b.Candidate(root)
		defer b.Engine.Discard(root, c)
		b.Set(root, c, system.ConsolePath, "", f)
		return b.Commit(root, c, func(r *commit.Request) { r.DryRun = true })
	}
	for _, w := range []struct {
		code      string
		bad, good testbox.F
	}{
		{"W-CONSOLE-1", testbox.F{"serial": false, "display": false}, testbox.F{"serial": false, "display": true}},
		{"W-CONSOLE-2", testbox.F{"boot-menu": false}, testbox.F{"boot-menu": true}},
		{"W-CONSOLE-3", testbox.F{"primary": "display", "display": false}, testbox.F{"primary": "display", "display": true}},
		{"W-CONSOLE-4", testbox.F{"serial-port": "ttyACM0"}, testbox.F{"serial-port": "ttyS1"}},
		{"W-CONSOLE-4", testbox.F{"serial-port": "ttyUSB0", "display": false}, testbox.F{"serial-port": "ttyUSB0", "display": true, "primary": "display"}},
		{"W-CONSOLE-5", testbox.F{"serial-port": "ttyUSB0", "display": false, "boot-menu-timeout": -1}, testbox.F{"serial-port": "ttyUSB0", "display": false, "boot-menu-timeout": 5}},
		{"W-CONSOLE-5", testbox.F{"serial-port": "ttyACM0", "display": false, "boot-menu-timeout": -1}, testbox.F{"serial-port": "ttyACM0", "display": true, "boot-menu-timeout": -1}},
	} {
		if rep := check(w.bad); !hasCode(rep, w.code) {
			t.Errorf("%v: no %s: %s %v", w.bad, w.code, rep.Status, rep.Problems)
		}
		if rep := check(w.good); hasCode(rep, w.code) {
			t.Errorf("control %v: %s said anyway: %v", w.good, w.code, rep.Problems)
		}
	}
	// The default primary, serial, with serial off is the display, and says nothing.
	if rep := check(testbox.F{"serial": false}); hasCode(rep, "W-CONSOLE-3") {
		t.Errorf("serial off with the default primary: %v", rep.Problems)
	}
	for port, ok := range map[string]bool{"ttyS1": true, "ttyUSB0": true, "ttyACM0": true, "ttyAMA0": true, "tty1": false, "tty0": false, "ttyS": false, "console": false, "ttyS0 console=tty0": false} {
		c := b.Candidate(root)
		_, _, err := b.Engine.Set(root, c, system.ConsolePath, "", testbox.F{"serial-port": port}, false)
		if (err == nil) != ok {
			t.Errorf("serial-port %q: %v", port, err)
		}
		b.Engine.Discard(root, c)
	}
}

// /diff from=N is the candidate, or running with none, against revision N: two commits after N,
// both show; against the latest, only what's staged does.
func TestDiffFromARevision(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	base, _ := b.Engine.Running()
	for _, name := range []string{"one", "two"} {
		c := b.Candidate(root)
		b.Set(root, c, "/system/identity", "", testbox.F{"name": name})
		b.MustApply(root, c)
	}
	latest, _ := b.Engine.Running()
	d, err := b.Engine.DiffFrom(root, "", base)
	if err != nil || len(d.Rows) != 1 || d.Rows[0].Path != "/system/identity" {
		t.Fatalf("running against %d: %v %+v", base, err, d)
	}
	if d, _ := b.Engine.DiffFrom(root, "", latest); len(d.Rows) != 0 {
		t.Errorf("running against itself: %+v", d.Rows)
	}
	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", testbox.F{"max-sessions": testbox.Num(7)})
	d, _ = b.Engine.DiffFrom(root, c, latest)
	if len(d.Rows) != 1 || d.Rows[0].Path != system.SSHServicePath {
		t.Errorf("the candidate against running: %+v", d.Rows)
	}
	if d, _ = b.Engine.DiffFrom(root, c, base); len(d.Rows) != 2 {
		t.Errorf("the candidate against %d: %+v", base, d.Rows)
	}
	if _, err := b.Engine.DiffFrom(root, "", latest+10); err == nil {
		t.Error("a revision that doesn't exist")
	}
}

// The password policy in /system/user/settings decides which passwords are taken, each rule with
// a password that breaks only it and one that keeps them all as the control.
func TestPasswordPolicy(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	c := b.Candidate(root)
	b.Set(root, c, system.UserSettingsPath, "", testbox.F{"minimum-password-length": testbox.Num(14), "minimum-categories": testbox.Num(3),
		"reject-username-in-password": true})
	b.MustApply(root, c)
	for pw, ok := range map[string]bool{
		"Short-1aA":               false, // 9 characters
		"onlylowercaseanddigits1": false, // two kinds
		"Has-Mallory-in-it-1":     false, // the name
		"Correct-Horse-9-Battery": true,
	} {
		c := b.Candidate(root)
		_, _, err := b.Engine.Add(root, c, system.UserPath, map[string]any{"name": "mallory", "group": "full", "password": pw}, commit.Placement{})
		if (err == nil) != ok {
			t.Errorf("%q: %v", pw, err)
		}
		b.Engine.Discard(root, c)
	}
}

// A test box has no fw-platform, as a daemon without --fw-platform hasn't, so smt=no is refused
// at check, E-SETTINGS-1, as a problem on the field, and nothing is committed: it would never take
// effect (A-31). /commit check says the same in advance. The control: the same candidate with
// smt=yes, the default written out, commits its other change.
func TestSMTOffNeedsFWPlatform(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	revBefore, _ := b.Engine.Running()
	c := b.Candidate(root)
	b.Set(root, c, system.SettingsPath, "", testbox.F{"smt": false})
	b.Set(root, c, system.NotePath, "", testbox.F{"note": "spare disks are in the rack"})
	if rep := b.Commit(root, c, func(r *commit.Request) { r.DryRun = true }); rep.Status != commit.StatusRejected || !hasCode(rep, "E-SETTINGS-1") {
		t.Errorf("a dry run of smt=no: %s %v %+v", rep.Status, rep.Problems, rep.Failed)
	}
	rep := b.Commit(root, c)
	if rep.Status != commit.StatusRejected || !hasCode(rep, "E-SETTINGS-1") || rep.Failed == nil || rep.Failed.Subsystem != "platform" {
		t.Errorf("smt=no: %s %v %+v", rep.Status, rep.Problems, rep.Failed)
	}
	if rev, _ := b.Engine.Running(); rev != revBefore {
		t.Errorf("smt=no was committed as revision %d", rev)
	}
	b.Set(root, c, system.SettingsPath, "", testbox.F{"smt": true})
	b.MustApply(root, c)
	if rev, _ := b.Engine.Running(); rev == revBefore {
		t.Error("the control committed nothing")
	}
}

// /system/cpu through a commit: the schema's rules reach the report with the catalogue's text, and a
// near-miss of each says nothing (T-LINT-1, T-LINT-2). The test box has no cpufreq, and no commit
// warnings wired, so W-CPU-1 and the machine's own lists are tested in internal/recon/platform. IPv6 does
// not apply: nothing here touches the network.
func TestCPUPolicyCommitRules(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	check := func(f testbox.F) *commit.Report {
		c := b.Candidate(root)
		defer b.Engine.Discard(root, c)
		b.Set(root, c, system.CPUPath, "", f)
		return b.Commit(root, c, func(r *commit.Request) { r.DryRun = true })
	}
	for _, w := range []struct {
		code      string
		bad, good testbox.F
	}{
		{"E-CPU-2", testbox.F{"min-frequency": "2GHz", "max-frequency": "1.2GHz"}, testbox.F{"min-frequency": "1.2GHz", "max-frequency": "2GHz"}},
		{"W-CPU-2", testbox.F{"governor": "performance", "min-frequency": "800MHz"}, testbox.F{"governor": "powersave", "min-frequency": "800MHz"}},
	} {
		if rep := check(w.bad); !hasCode(rep, w.code) {
			t.Errorf("%v: no %s: %s %v", w.bad, w.code, rep.Status, rep.Problems)
		}
		if rep := check(w.good); hasCode(rep, w.code) {
			t.Errorf("control %v: %s said anyway: %v", w.good, w.code, rep.Problems)
		}
	}
}
