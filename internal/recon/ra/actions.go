package ra

import (
	"context"
	"net/netip"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/nd"
)

// finalFor is how long remove-now's last 0/0 announcement stays in the config: long enough
// for the reload's own RA, which radvd sends at once, and a pass to take it out.
const finalFor = 10 * time.Second

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{nd.NDPath, nd.PrefixPath} }

// Action implements recon.ActionSource: send-now, and remove-now.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	switch {
	case path == nd.NDPath && name == "send-now":
		if _, up := s.o.Proc.Running(); !up {
			return nil, recon.Unavailable("E-RA-1", "radvd isn't running: nothing advertises")
		}
		// A reread sends an RA on every interface at once, measured on radvd 2.21 (A-220).
		if err := s.o.Proc.Reload(); err != nil {
			return nil, err
		}
		return map[string]any{"sent": true}, nil
	case path == nd.PrefixPath && name == "remove-now":
		if row == nil {
			return nil, recon.BadArg("selector", "E-RA-2", "remove-now needs the prefix row")
		}
		return s.removeNow(ctx, *row)
	}
	return nil, recon.ErrNoAction
}

// removeNow ends a deprecation at once: the prefix goes out with lifetimes of 0, then not at all.
func (s *Subsystem) removeNow(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	iface := row.Get("interface").Str()
	lit, _ := netip.ParsePrefix(row.Get("prefix").Str())
	now := s.now()
	s.mu.Lock()
	var done []string
	for k, p := range s.rec.Deprecating {
		if Key(iface, p.Prefix) != k || (lit.IsValid() && p.Prefix != lit.Masked()) || (!lit.IsValid() && p.FromPool != row.Get("from-pool").Str()) {
			continue
		}
		p.Valid, p.Preferred, p.ValidUntil, p.PreferredUntil, p.Decrement = 0, 0, time.Time{}, time.Time{}, false
		p.DeprecatingUntil = now.Add(finalFor)
		s.rec.Deprecating[k] = p
		done = append(done, p.Prefix.String())
	}
	rec := s.rec
	s.mu.Unlock()
	if len(done) == 0 {
		return nil, recon.Refused("E-RA-3", "this prefix isn't deprecating, so there's nothing to cut short")
	}
	if err := s.dir.Save(recordFile, rec); err != nil {
		return nil, err
	}
	if env := recon.ActionEnvFrom(ctx); env != nil && env.Reconcile != nil {
		if err := env.Reconcile(ctx, "remove-now on "+iface); err != nil {
			return nil, err
		}
	}
	return map[string]any{"removed": done}, nil
}
