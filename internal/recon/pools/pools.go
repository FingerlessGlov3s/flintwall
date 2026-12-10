// Package pools reports /ipv6/pool: what each pool holds, where from, and what's taken from
// it, and carries out generate-ula. It changes nothing in the kernel itself: what's taken from
// a pool reaches the kernel through the dynamic layer, as the address subsystem applies it.
package pools

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/pool"
)

// Subsystem is the pools' subsystem.
type Subsystem struct {
	rt     *wan.Runtime
	mu     sync.Mutex
	alerts []recon.Alert
}

// New returns the subsystem, and registers what pools put in the dynamic layer.
func New(rt *wan.Runtime) *Subsystem {
	rt.Add(wan.PiecesContributor{})
	return &Subsystem{rt: rt}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "pools" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem. There's nothing of its own to apply.
func (s *Subsystem) Desired(*schema.Effective) (recon.State, error) { return struct{}{}, nil }

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) { return struct{}{}, nil }

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(recon.State, recon.State) []recon.Op { return nil }

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(context.Context, recon.State) []recon.Drift { return nil }

// IDsNeeded implements recon.IDNeeder: a subnet-id for each address taking auto's.
func (s *Subsystem) IDsNeeded(c *schema.Config) map[schema.PoolName][]string {
	need := wan.SubnetIDsNeeded(c)
	if len(need) == 0 {
		return nil
	}
	return map[schema.PoolName][]string{schema.PoolSubnetID: need}
}

// Alerts implements recon.Alerter: a delegation too small for what takes from it, as RFC 7084
// WPD-3 asks, names what's waiting. Nothing is renumbered to fit (A-105).
func (s *Subsystem) Alerts(_ context.Context, _ recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alerts
}

// noteAlerts works out the alerts from a compile's input, and keeps them when it is the running
// config's: a candidate's waiting pieces are no alert (A-4005). Called by Prepare.
func (s *Subsystem) noteAlerts(e *schema.Effective) {
	pools := s.rt.Pools(e.Config)
	waiting := map[string][]string{}
	for _, pc := range wan.Pieces(e.Config, e.IDs, pools) {
		if pc.Waiting == "subnet-id outside prefix" || strings.HasPrefix(pc.Waiting, "subnet-id taken") {
			waiting[pc.Pool] = append(waiting[pc.Pool], fmt.Sprintf("%s on %s (subnet-id %x)", wan.AddressPath+" "+pc.Row, pc.Iface, pc.SubnetID))
		}
	}
	var out []recon.Alert
	names := make([]string, 0, len(waiting))
	for n := range waiting {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, recon.Alert{Kind: "pool-subnet-waiting:" + n, Detail: fmt.Sprintf("pool %s holds %s, and %s can't have the subnet-id they ask for, so they wait: it's outside the prefix, or another network has it", n, pools[n].Prefix, strings.Join(waiting[n], ", "))})
	}
	if e.Running {
		s.mu.Lock()
		s.alerts = out
		s.mu.Unlock()
	}
}

// Prepare implements recon.Preparer.
func (s *Subsystem) Prepare(_ context.Context, e *schema.Effective) { s.noteAlerts(e) }

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{dhcp.PoolPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	e := row.Effective()
	pools := s.rt.Pools(e.Config)
	name := row.Get("name").Str()
	p := pools[name]
	now := s.rt.Now()
	return Report(p, wan.Pieces(e.Config, e.IDs, pools), now), nil
}

// Report is a pool's status. Pure.
func Report(p pool.Pool, pieces []wan.Piece, now time.Time) map[string]any {
	out := map[string]any{"dynamic": p.Dynamic, "fed-by": p.FedBy}
	switch {
	case !p.Dynamic:
		out["state"] = "static"
	case !p.Has():
		out["state"] = "waiting-for-delegation"
	case !p.Usable:
		out["state"] = "delegation-unusable"
	default:
		out["state"] = "delegated"
	}
	if p.Has() {
		out["actual-prefix"] = p.Prefix.String()
	}
	out["valid-lifetime"] = left(p.Valid, now, p.Has())
	out["preferred-lifetime"] = left(p.Preferred, now, p.Has())
	if !p.ChangedAt.IsZero() {
		out["changed-at"] = p.ChangedAt.UTC().Format(time.RFC3339)
	}
	prev := []string{}
	for _, o := range p.Previous {
		prev = append(prev, fmt.Sprintf("%s until %s", o.Prefix, o.Until.UTC().Format(time.RFC3339)))
	}
	out["previous-prefix"] = prev
	alloc := []string{}
	for _, pc := range pieces {
		if pc.Pool != p.Name {
			continue
		}
		sid := fmt.Sprintf("%x", pc.SubnetID)
		if pc.Auto {
			sid += " (auto)"
		}
		holder := wan.AddressPath + " " + pc.Row + " on " + pc.Iface
		if pc.Waiting != "" {
			alloc = append(alloc, fmt.Sprintf("subnet-id %s: %s, waiting-for-pool: %s", sid, holder, pc.Waiting))
		} else {
			alloc = append(alloc, fmt.Sprintf("%s subnet-id %s: %s, address %s", pc.Prefix, sid, holder, pc.Addr))
		}
	}
	sort.Strings(alloc)
	out["allocations"] = alloc
	return out
}

func left(deadline, now time.Time, has bool) string {
	if !has {
		return ""
	}
	d := pool.Left(deadline, now)
	if d < 0 {
		return "forever"
	}
	return schema.FormatDuration(d.Truncate(time.Second))
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{dhcp.PoolPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	if name != "generate-ula" {
		return nil, recon.ErrNoAction
	}
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.StageSet == nil {
		return nil, errors.New("there's no way to reach a candidate from here")
	}
	cand, _ := args["candidate"].(string)
	if cand == "" {
		return nil, recon.BadArg("candidate", "E-POOL-5", "generate-ula fills a candidate's prefix, so it needs candidate")
	}
	if row == nil && selector == "" {
		return nil, recon.BadArg("selector", "E-POOL-5", "generate-ula needs the pool to fill")
	}
	ula, err := NewULA()
	if err != nil {
		return nil, err
	}
	sel := selector
	if row != nil {
		sel = row.ID
	}
	if err := env.StageSet(cand, dhcp.PoolPath, sel, map[string]any{"prefix": ula.String()}); err != nil {
		return nil, err
	}
	return map[string]any{"prefix": ula.String()}, nil
}

// NewULA makes a ULA /48 from a random 40-bit global id, fd00::/8 with L set (RFC 4193 3.2).
func NewULA() (netip.Prefix, error) {
	var b [16]byte
	b[0] = 0xfd
	if _, err := rand.Read(b[1:6]); err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), 48), nil
}

// IsULA says whether a prefix is in fc00::/7.
func IsULA(p netip.Prefix) bool {
	return strings.HasPrefix(p.Addr().StringExpanded(), "fd") || strings.HasPrefix(p.Addr().StringExpanded(), "fc")
}
