package dns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// fakeUnbound is unbound and unbound-control, one instance per config file: its pid while it
// runs, whether fast_reload fails, and what it last loaded.
type fakeUnbound struct {
	mu      sync.Mutex
	pid     map[string]int
	loaded  map[string]string
	refuse  bool
	nextPID int
}

func newFakeUnbound() *fakeUnbound {
	return &fakeUnbound{pid: map[string]int{}, loaded: map[string]string{}, nextPID: 100}
}

func (f *fakeUnbound) exec(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(args) < 2 || args[0] != "-c" {
		return nil, nil // unbound-checkconf
	}
	conf := args[1]
	if name == "unbound" {
		f.nextPID++
		f.pid[conf] = f.nextPID
		b, _ := os.ReadFile(conf)
		f.loaded[conf] = string(b)
		return nil, nil
	}
	pid := f.pid[conf]
	switch args[2] {
	case "status":
		if pid == 0 {
			return []byte("unbound is stopped"), errors.New("exit 1")
		}
		return []byte(fmt.Sprintf("version: 1.24.0\nunbound (pid %d) is running...", pid)), nil
	case "stop":
		delete(f.pid, conf)
		return []byte("ok"), nil
	case "fast_reload":
		if f.refuse {
			return []byte("error could not fast_reload: zone blocklist.rpz.flintwall. failed to load"), errors.New("exit 1")
		}
		b, _ := os.ReadFile(conf)
		f.loaded[conf] = string(b)
		return []byte("start fast_reload\nok"), nil
	}
	return []byte("ok"), nil
}

// restart is someone else restarting an instance: a new pid, reading the files as they are.
func (f *fakeUnbound) restart(conf string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextPID++
	f.pid[conf] = f.nextPID
	b, _ := os.ReadFile(conf)
	f.loaded[conf] = string(b)
}

func (f *fakeUnbound) setRefuse(v bool) { f.mu.Lock(); f.refuse = v; f.mu.Unlock() }

func dnsEff(t *testing.T, servers ...string) *schema.Effective {
	t.Helper()
	return effOf(t, map[string][]map[string]any{dnss.Path: {{"servers": servers}}})
}

func unboundRig(t *testing.T) (*Subsystem, *fakeUnbound) {
	t.Helper()
	f := newFakeUnbound()
	dir := t.TempDir()
	s := New(Options{Paths: Paths{Dir: dir + "/u"}, ViewDir: dir + "/v", Exec: f.exec, Now: func() time.Time { return tNow },
		Neighbours: func() []Neigh { return nil }})
	return s, f
}

// unboundPass is one reconcile pass: desired, actual, plan, apply. It returns the main unbound's
// op kinds and the apply's error.
func unboundPass(t *testing.T, s *Subsystem, e *schema.Effective) (string, error) {
	t.Helper()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(d, a)
	var k []string
	for _, o := range ops {
		k = append(k, o.Kind)
	}
	return strings.Join(k, ","), s.Apply(context.Background(), ops)
}

func configDrift(ds []recon.Drift, object string) bool {
	for _, d := range ds {
		if d.Object == object && d.Field == "config" {
			return true
		}
	}
	return false
}

// A fast_reload unbound refuses isn't recorded as applied, though the file is written. The
// next pass plans the reload again and Verify shows the difference; once unbound takes it, the
// pass after is empty (the control). Servers of both families.
func TestRefusedReloadIsRetried(t *testing.T) {
	s, f := unboundRig(t)
	before := dnsEff(t, "192.0.2.53", "2001:db8::53")
	after := dnsEff(t, "198.51.100.53", "2001:db8:1::53")
	if k, err := unboundPass(t, s, before); k != "start" || err != nil {
		t.Fatalf("first pass: %s, %v", k, err)
	}
	if k, _ := unboundPass(t, s, before); k != "" {
		t.Fatalf("an unchanged config: %s", k)
	}
	f.setRefuse(true)
	if k, err := unboundPass(t, s, after); k != "reload" || err == nil {
		t.Fatalf("a refused reload: %s, %v", k, err)
	}
	if k, _ := unboundPass(t, s, after); k != "reload" {
		t.Fatalf("the pass after a refused reload plans %q, not the reload again", k)
	}
	d, _ := s.Desired(after)
	if !configDrift(s.Verify(context.Background(), d), "unbound") {
		t.Error("Verify finds nothing while unbound runs the old config")
	}
	f.setRefuse(false)
	if k, err := unboundPass(t, s, after); k != "reload" || err != nil {
		t.Fatalf("an accepted reload: %s, %v", k, err)
	}
	if k, _ := unboundPass(t, s, after); k != "" {
		t.Fatalf("after unbound took it: %s", k)
	}
	if configDrift(s.Verify(context.Background(), d), "unbound") {
		t.Error("drift after unbound took it")
	}
	if !strings.Contains(f.loaded[s.o.Config()], "198.51.100.53") || !strings.Contains(f.loaded[s.o.Config()], "2001:db8:1::53") {
		t.Errorf("unbound loaded:\n%s", f.loaded[s.o.Config()])
	}
}

// An unbound started by something else, under a new pid, read the files: they are what it runs,
// so a record from the old process doesn't make a reload for nothing. And with no record at all,
// as on a box that ran the code before A-951, a running unbound is taken to run its files.
func TestAnotherUnboundReadsTheFiles(t *testing.T) {
	s, f := unboundRig(t)
	e := dnsEff(t, "192.0.2.53", "2001:db8::53")
	unboundPass(t, s, e)
	f.restart(s.o.Config())
	if k, _ := unboundPass(t, s, e); k != "" {
		t.Fatalf("an unbound restarted from the same files: %s", k)
	}
	os.Remove(appliedFile(s.o.Dir))
	if k, _ := unboundPass(t, s, e); k != "" {
		t.Fatalf("no record, and the files as desired: %s", k)
	}
	// With no record, a refused reload still keeps what unbound had.
	f.setRefuse(true)
	after := dnsEff(t, "198.51.100.53")
	unboundPass(t, s, after)
	if k, _ := unboundPass(t, s, after); k != "reload" {
		t.Fatalf("a refused reload with no record before it: %q", k)
	}
}

// The registrar's own fast_reload records what unbound took, so a commit's next pass doesn't plan
// a reload for lease records unbound already holds; one that fails leaves the record as it was.
func TestRegistrarRecordsItsReload(t *testing.T) {
	s, f := unboundRig(t)
	e := dnsEff(t, "192.0.2.53")
	unboundPass(t, s, e)
	rec, ok := readApplied(s.o.Dir)
	if !ok || rec.Config == "" {
		t.Fatalf("no record after a start: %+v", rec)
	}
	os.WriteFile(s.o.LeaseFile(), []byte("# changed by hand\n"), 0o644)
	f.setRefuse(true)
	s.refreshLeases(context.Background(), true)
	if got, _ := readApplied(s.o.Dir); got.Leases != rec.Leases {
		t.Error("a failed registrar reload changed the record")
	}
	f.setRefuse(false)
	s.refreshLeases(context.Background(), true)
	got, _ := readApplied(s.o.Dir)
	if b, _ := os.ReadFile(s.o.LeaseFile()); got.Leases != string(b) {
		t.Errorf("the registrar's reload isn't recorded: %q, file %q", got.Leases, b)
	}
}

// A view's unbound, the same: a refused fast_reload is planned again, and the control is taken.
func TestRefusedViewReloadIsRetried(t *testing.T) {
	s, f := unboundRig(t)
	ctx := context.Background()
	v := ViewRendered{Name: "vpn", Run: true, StartKey: "k", Text: "server:\n\tinterface: 192.0.2.1\n\tinterface: 2001:db8::1\n"}
	pass := func(v ViewRendered) (string, error) {
		before, after := planViews([]ViewRendered{v}, s.viewsActual(ctx))
		var k []string
		for _, o := range append(before, after...) {
			k = append(k, o.Kind)
			if err := s.applyView(ctx, o); err != nil {
				return strings.Join(k, ","), err
			}
		}
		return strings.Join(k, ","), nil
	}
	if k, err := pass(v); k != "view-start" || err != nil {
		t.Fatalf("start: %s %v", k, err)
	}
	v.Text += "\tinterface: 198.51.100.1\n"
	f.setRefuse(true)
	if k, err := pass(v); k != "view-reload" || err == nil {
		t.Fatalf("a refused reload: %s %v", k, err)
	}
	if k, _ := pass(v); k != "view-reload" {
		t.Fatalf("after a refused reload: %q", k)
	}
	if !configDrift(s.verifyViews(ctx, []ViewRendered{v}), "view vpn") {
		t.Error("verify finds nothing")
	}
	f.setRefuse(false)
	if k, err := pass(v); k != "view-reload" || err != nil {
		t.Fatalf("an accepted reload: %s %v", k, err)
	}
	if k, _ := pass(v); k != "" {
		t.Fatalf("after it was taken: %s", k)
	}
}
