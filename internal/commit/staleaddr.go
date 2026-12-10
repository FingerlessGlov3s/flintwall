package commit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/store"
)

// staleAddressWarnings is W-ADDR-1 for a commit: a literal address or prefix in the config this commit
// adds or changes that is inside a prefix now delegated, or is an address a client holds now. It needs
// what the box holds at this moment, so it can't be a rule of the config alone. A literal the running
// config already had, to the same value, is not said again: it would need acknowledging on every commit
// after.
func (e *Engine) staleAddressWarnings(req Request, before, cfg *schema.Config) []schema.Problem {
	if req.Actor.Source == schemaha.ReplicaSource {
		return nil
	}
	// With nothing that learns an address, nothing is held, and the effective config is not built for it.
	if e.opts.Dynamic == nil && e.opts.HeldAddresses == nil {
		return nil
	}
	var extra map[netip.Addr]string
	if e.opts.HeldAddresses != nil {
		extra = e.opts.HeldAddresses()
	}
	al := &store.Allocation{IDs: e.ids.Owned()}
	eff := e.effective(cfg, al)
	h := liveaddr.HeldNow(eff, extra)
	now := liveaddr.StaleLiterals(eff, h)
	if len(now) == 0 {
		return nil
	}
	had := map[string]bool{}
	if before != nil {
		for _, p := range liveaddr.StaleLiterals(e.effective(before, al), h) {
			had[p.Path+"|"+p.ID+"|"+p.Field+"|"+p.Shown] = true
		}
	}
	var out []schema.Problem
	for _, p := range now {
		if !had[p.Path+"|"+p.ID+"|"+p.Field+"|"+p.Shown] {
			out = append(out, p)
		}
	}
	return out
}

// staleLiteralRows is /system/addresses/stale-literals: W-ADDR-1 for the running config as it is now, whole,
// where the commit warning says only what a commit adds. A row of an object the reader may not read is left
// out, so the view says nothing about a setting the reader could not read directly (A-3615).
func (e *Engine) staleLiteralRows(a Actor) []map[string]any {
	rows := []map[string]any{}
	if e.opts.Dynamic == nil && e.opts.HeldAddresses == nil {
		return rows
	}
	var extra map[netip.Addr]string
	if e.opts.HeldAddresses != nil {
		extra = e.opts.HeldAddresses()
	}
	_, cfg := e.Running()
	eff := e.effective(cfg, &store.Allocation{IDs: e.ids.Owned()})
	for _, p := range liveaddr.StaleLiterals(eff, liveaddr.HeldNow(eff, extra)) {
		if a.requirePath(PermRead, p.Path) != nil {
			continue
		}
		sum := sha256.Sum256([]byte(p.Path + "|" + p.ID + "|" + p.Field + "|" + p.Shown))
		rows = append(rows, map[string]any{"id": hex.EncodeToString(sum[:8]), "object": p.Path, "row": p.ID, "field": p.Field, "value": p.Shown, "advice": p.Message})
	}
	return rows
}
