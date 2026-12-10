package addon_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/addon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/sign"
)

type stateRunner struct {
	addon.Runner
	st map[string]addon.RunStatus
}

func (s stateRunner) Status(n string) addon.RunStatus { return s.st[n] }

// An addon down for good, or crash-looping, is an alarm that names it; a running one, and one that
// is only waiting to start again, are not.
func TestAddonAlerts(t *testing.T) {
	r := stateRunner{st: map[string]addon.RunStatus{
		"a": {State: supervisor.Failed, LastExit: "not started: no space"},
		"b": {State: supervisor.CrashLooping, LastExit: "exit 1"},
		"c": {State: supervisor.Running},
		"d": {State: supervisor.Degraded},
	}}
	s := addon.New(addon.Options{Runner: r})
	got := map[string]string{}
	for _, a := range s.Alerts(context.Background(), addon.State{"a": {}, "b": {}, "c": {}, "d": {}}) {
		got[a.Kind] = a.Detail
		if _, ok := alarm.Lookup(a.Kind); !ok {
			t.Fatalf("%s is not a registered alarm kind", a.Kind)
		}
	}
	if len(got) != 2 || got["addon-failed:a"] == "" || got["addon-crash-looping:b"] == "" {
		t.Fatalf("alerts: %v", got)
	}
}

// An addon set aside is an alarm that names it and says why, and nothing else is said of a
// store with none.
func TestAnAddonSetAsideIsAnAlarm(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := host.Open(dir, nil, host.Datasets{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s := addon.New(addon.Options{Runner: stateRunner{}, Host: h})
	alerts := s.Alerts(context.Background(), addon.State{})
	if len(alerts) != 1 || alerts[0].Kind != "addon-unreadable:broken" || !strings.Contains(alerts[0].Detail, "broken") {
		t.Fatalf("alerts: %+v", alerts)
	}
	if _, ok := alarm.Lookup(alerts[0].Kind); !ok {
		t.Errorf("%s is not a registered alarm kind", alerts[0].Kind)
	}
	// Control: a store with nothing set aside says nothing.
	h2, _ := host.Open(t.TempDir(), nil, host.Datasets{}, time.Now)
	if a := addon.New(addon.Options{Runner: stateRunner{}, Host: h2}).Alerts(context.Background(), addon.State{}); len(a) != 0 {
		t.Errorf("an empty store: %+v", a)
	}
}

// A /system/addon row that names an addon set aside is no reason to refuse the config: it
// is not run, and the row stays. A row naming an addon that is neither installed nor set aside is
// still refused, which is the control.
func TestARowNamingAnAddonSetAsideIsKept(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := host.Open(dir, nil, host.Datasets{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := schema.NewRegistry([]*schema.Object{&system.Addon})
	if err != nil {
		t.Fatal(err)
	}
	desired := func(name string) (recon.State, error) {
		nm, err := schema.Label.Normalize(name)
		if err != nil {
			t.Fatal(err)
		}
		b := schema.EmptyConfig().Edit()
		b.Put(system.AddonPath, schema.NewRow(schema.NewID(), "").With("name", nm))
		return addon.New(addon.Options{Runner: stateRunner{}, Host: h}).Desired(&schema.Effective{Registry: reg, Config: b.Done()})
	}
	if st, err := desired("broken"); err != nil || len(st.(addon.State)) != 0 {
		t.Errorf("a row naming the addon set aside: %v %v", st, err)
	}
	if _, err := desired("nobody"); err == nil {
		t.Error("control: a row naming no addon was taken")
	}
}

// A-5121: a stored trusted-keys entry that can't be read is an alarm that names its position, and a
// config with only good entries says nothing.
func TestUnreadableTrustedKeyIsAnAlarm(t *testing.T) {
	reg, err := schema.NewRegistry([]*schema.Object{&system.AddonSettings})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := sign.Generate()
	eff := func(keys ...any) *schema.Effective {
		v, err := system.AddonSettings.Field("trusted-keys").Type.Normalize(keys)
		if err != nil {
			t.Fatal(err)
		}
		b := schema.EmptyConfig().Edit()
		b.Put(system.AddonSettingsPath, schema.NewRow(schema.SingletonID, "").With("trusted-keys", v))
		return &schema.Effective{Registry: reg, Config: b.Done(), Running: true}
	}
	good, badKey := "lab:"+k.Public().String(), "lab:"+strings.Repeat("A", 56)
	s := addon.New(addon.Options{Runner: stateRunner{}})
	if _, err := s.Desired(eff(good)); err != nil {
		t.Fatal(err)
	}
	if a := s.Alerts(context.Background(), addon.State{}); len(a) != 0 { // the control
		t.Fatalf("a good key says: %+v", a)
	}
	if _, err := s.Desired(eff(good, badKey)); err != nil {
		t.Fatal(err)
	}
	a := s.Alerts(context.Background(), addon.State{})
	if len(a) != 1 || a[0].Kind != "addon-trusted-key-unreadable" || !strings.Contains(a[0].Detail, "entry 2") {
		t.Fatalf("a bad key: %+v", a)
	}
	if _, ok := alarm.Lookup(a[0].Kind); !ok {
		t.Errorf("%s is not a registered alarm kind", a[0].Kind)
	}
	// Corrected, it clears.
	if _, err := s.Desired(eff(good)); err != nil {
		t.Fatal(err)
	}
	if a := s.Alerts(context.Background(), addon.State{}); len(a) != 0 {
		t.Fatalf("after correcting: %+v", a)
	}
}
