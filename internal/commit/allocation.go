package commit

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// allocationRows is /system/allocation: every number the allocator has given out.
func (e *Engine) allocationRows() []map[string]any {
	out := []map[string]any{}
	for _, n := range e.ids.Numbers() {
		state := "in-use"
		if n.Retired {
			state = "retired"
		}
		out = append(out, map[string]any{"pool": string(n.Pool), "owner": n.Owner, "number": strconv.FormatUint(uint64(n.N), 10), "state": state})
	}
	return out
}

// purgeNumbers frees retired numbers in a pool, one owner's or all of them. A number a
// retained revision's rows need is kept unless forced: a rollback to that revision would give the
// row a new number. It's audited before anything is freed, and refused if the audit can't be written.
func (e *Engine) purgeNumbers(ctx context.Context, a Actor, args map[string]any) (map[string]any, error) {
	pool, _ := args["pool"].(string)
	owner, _ := args["owner"].(string)
	force := false
	if v, err := schema.Bool.Normalize(orDefault(args["force"], false)); err == nil {
		force = v.Bool()
	}
	// Which retained revisions would bring each owner back. Read before the lock, as Housekeep reads
	// them: a revision never changes, and decoding every one of them held commits and reconcile passes
	// for as long as it took (A-2938). Under the lock only revisions made since are read.
	usedBy := map[string][]int{}
	scanned := map[int]bool{}
	scan := func(revs []int) error {
		for _, rev := range revs {
			if scanned[rev] {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			cfg, err := e.configAt(rev)
			if err != nil {
				// A revision that can't be read might use any of them.
				return &Error{Kind: ErrFailure, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-ALLOC", Rule: "revision", Path: system.AllocationPath,
					Message: fmt.Sprintf("revision %d can't be read, so it isn't known which numbers it uses: %v", rev, err)}}}
			}
			scanned[rev] = true
			for _, o := range e.idsNeeded(cfg)[schema.PoolName(pool)] {
				usedBy[o] = append(usedBy[o], rev)
			}
		}
		return nil
	}
	if err := scan(e.commits.Revisions()); err != nil {
		return nil, err
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	retained := e.commits.Revisions()
	if err := scan(retained); err != nil {
		return nil, err
	}
	// One pruned since the first read no longer holds a number back.
	still := make(map[int]bool, len(retained))
	for _, r := range retained {
		still[r] = true
	}
	for o, revs := range usedBy {
		usedBy[o] = slices.DeleteFunc(revs, func(r int) bool { return !still[r] })
	}
	var retired []store.AllocNumber
	for _, n := range e.ids.Numbers() {
		if string(n.Pool) != pool || (owner != "" && n.Owner != owner) {
			continue
		}
		if !n.Retired {
			if owner != "" {
				return nil, refuse(ErrInvalid, "E-ALLOC", "in-use", system.AllocationPath, fmt.Sprintf("%s's number %d in pool %s is in use by the running config", owner, n.N, pool))
			}
			continue
		}
		retired = append(retired, n)
	}
	if owner != "" && len(retired) == 0 {
		return nil, refuse(ErrNotFound, "E-ALLOC", "owner", system.AllocationPath, fmt.Sprintf("pool %s has no number for %s", pool, owner))
	}
	var free []store.AllocNumber
	kept := []string{}
	for _, n := range retired {
		revs := usedBy[n.Owner]
		if len(revs) > 0 && !force {
			slices.Sort(revs)
			kept = append(kept, fmt.Sprintf("%s (%d): used by revisions %d to %d", n.Owner, n.N, revs[0], revs[len(revs)-1]))
			continue
		}
		free = append(free, n)
	}
	if owner != "" && len(free) == 0 {
		return nil, refuse(ErrInvalid, "E-ALLOC", "retained", system.AllocationPath, "not purged: "+kept[0]+"; force=yes frees it anyway")
	}
	names := make([]string, 0, len(free))
	for _, n := range free {
		names = append(names, n.Owner+"="+strconv.FormatUint(uint64(n.N), 10))
	}
	en := a.entry("identity.purge")
	en.Path, en.Result = system.AllocationPath, "success"
	en.Detail = fmt.Sprintf("pool %s, force %v: %s", pool, force, strings.Join(names, " "))
	if len(free) > 0 {
		if err := e.audit.Append(en); err != nil {
			return nil, err // no audit, no change
		}
	}
	purged := []string{}
	for _, n := range free {
		if err := e.ids.Purge(n.Pool, n.Owner); err != nil {
			fe := a.entry("identity.purge")
			fe.Path, fe.Result, fe.Detail = system.AllocationPath, "failed", fmt.Sprintf("pool %s %s: %v; purged before it: %s", pool, n.Owner, err, strings.Join(purged, " "))
			e.mustAudit(fe)
			return nil, &Error{Kind: ErrFailure, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-ALLOC", Rule: "purge", Path: system.AllocationPath, Message: err.Error()}}}
		}
		purged = append(purged, n.Owner+"="+strconv.FormatUint(uint64(n.N), 10))
	}
	return map[string]any{"purged": purged, "kept": kept}, nil
}
