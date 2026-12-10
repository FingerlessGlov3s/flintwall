package container

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/schema"
)

// poolOS is the fake OS with datasets: a pool-dataset and total-quota are read and set on it.
type poolOS struct {
	*fakeOS
	pool    string
	quotas  map[string]int64
	inUse   map[string]bool
	missing map[string]bool // datasets whose parent isn't there
}

func (p *poolOS) StartManager(v, pool string) error {
	p.pool = pool
	if _, ok := p.quotas[pool]; !ok {
		p.quotas[pool] = 0
	}
	return p.fakeOS.StartManager(v, pool)
}
func (p *poolOS) StopManager() error {
	p.pool = ""
	return p.fakeOS.StopManager()
}
func (p *poolOS) ManagerPool() string { return p.pool }
func (p *poolOS) QuotaOf(ds string) (int64, bool) {
	q, ok := p.quotas[ds]
	return q, ok
}
func (p *poolOS) SetQuota(ds string, q int64) error { p.quotas[ds] = q; return nil }
func (p *poolOS) PoolUsable(ds string) error {
	if p.missing[ds] {
		return errors.New("no parent")
	}
	return nil
}
func (p *poolOS) PoolInUse(ds string) bool { return p.inUse[ds] }

func poolSetup() (*Subsystem, *poolOS) {
	f := &fakeOS{installed: []component.Index{{Version: "1.0.0", MinCore: "1.0.0", MaxCore: "1.9.0"}}, cgroup: map[string]string{}, chains: map[string]bool{}, mem: 4 << 30, cpus: 4}
	p := &poolOS{fakeOS: f, quotas: map[string]int64{}, inUse: map[string]bool{}, missing: map[string]bool{}}
	return New(Options{OS: p, Manager: &fakeMgr{}, Secrets: secrets{sref: "s3cret"}, Core: "1.2.0", Pool: "zroot/data/own"}), p
}

// CT-TOTALQUOTA-1: total-quota is put on the pool dataset, changed live and removed again; an
// unchanged pass does nothing (the control), and the dataset's quota is what's compared.
func TestTotalQuotaIsAppliedToThePoolDataset(t *testing.T) {
	s, o := poolSetup()
	pass(t, s, effWith(t, true, map[string]any{"total-quota": "40G"}, web()))
	const want = int64(40) << 30
	if o.quotas["zroot/data/own"] != want {
		t.Fatalf("quota on the pool dataset reads %d, want %d", o.quotas["zroot/data/own"], want)
	}
	if ops := pass(t, s, effWith(t, true, map[string]any{"total-quota": "40G"}, web())); len(ops) != 0 {
		t.Errorf("unchanged pass did %s", kinds(ops))
	}
	pass(t, s, effWith(t, true, map[string]any{"total-quota": "50G"}, web()))
	if o.quotas["zroot/data/own"] != 50<<30 {
		t.Errorf("changed quota reads %d", o.quotas["zroot/data/own"])
	}
	if o.running != true || o.log[len(o.log)-1] == "stop" {
		t.Errorf("a quota change restarted the manager: %v", o.log)
	}
	// Taken off, it goes back to none.
	pass(t, s, effWith(t, true, nil, web()))
	if o.quotas["zroot/data/own"] != 0 {
		t.Errorf("quota after removal reads %d", o.quotas["zroot/data/own"])
	}
	// Drift is seen.
	o.quotas["zroot/data/own"] = 7
	d, _ := s.Desired(effWith(t, true, nil, web()))
	if dr := s.Verify(context.Background(), d); len(dr) != 1 || dr[0].Object != "total-quota" {
		t.Errorf("drift: %v", dr)
	}
}

// CT-POOL-1: pool-dataset reaches the manager; a move with images or containers in the old one is
// refused, one to a dataset whose parent is missing is too, and an empty one is followed.
func TestPoolDatasetReachesTheManager(t *testing.T) {
	s, o := poolSetup()
	pass(t, s, eff(t, true, web()))
	if o.pool != "zroot/data/own" {
		t.Fatalf("default means the core's own dataset: manager has %q", o.pool)
	}
	set := map[string]any{"pool-dataset": "tank/ct"}
	plan := func() ([]string, error) {
		d, _ := s.Desired(effWith(t, true, set, web()))
		a, _ := s.Actual(context.Background())
		ops := s.Plan(d, a)
		err := s.Check(context.Background(), ops)
		if err == nil {
			err = s.Apply(context.Background(), ops)
		}
		return []string{kinds(ops)}, err
	}
	o.inUse["zroot/data/own"] = true
	if _, err := plan(); err == nil || code(err) != "E-CT-75" {
		t.Errorf("a move with data: %v", err)
	}
	if o.pool != "zroot/data/own" {
		t.Errorf("a refused move changed the manager's pool to %q", o.pool)
	}
	o.inUse["zroot/data/own"] = false
	o.missing["tank/ct"] = true
	if _, err := plan(); err == nil || code(err) != "E-CT-76" {
		t.Errorf("a missing parent: %v", err)
	}
	o.missing["tank/ct"] = false
	if _, err := plan(); err != nil {
		t.Fatal(err)
	}
	if o.pool != "tank/ct" {
		t.Errorf("the manager has %q after the move", o.pool)
	}
	if ops := pass(t, s, effWith(t, true, set, web())); len(ops) != 0 {
		t.Errorf("after the move a pass did %s", kinds(ops))
	}
}

func code(err error) string {
	var p *schema.Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}
