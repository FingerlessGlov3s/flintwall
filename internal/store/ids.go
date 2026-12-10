package store

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"

	"flintwall.org/flintwall/internal/schema"
)

// Allocator hands out marks, table ids and conntrack zones (R-12). A number is
// assigned once to an owner, which is a row's permanent id, and never moves. When
// the owner goes away the number is retired, not freed: a rollback that brings the
// row back gets the same number, and nothing else can pick up a mark that old
// connections might still carry. Only an explicit Purge frees it.
type Allocator struct {
	mu    sync.Mutex
	dir   *Dir
	state allocState
	// gen counts changes to state. A proposal carries the gen it was resolved at, and Commit refuses
	// one from an older gen, so an adoption or purge in between isn't overwritten.
	gen uint64
	// onDisk is set once ids.json holds the current state, so a commit that changes nothing can skip
	// the write.
	onDisk bool
}

type allocState struct {
	Pools map[schema.PoolName]*poolState `json:"pools"`
}

type poolState struct {
	Next   uint32                `json:"next"`
	Owners map[string]allocEntry `json:"owners"`
	Free   []uint32              `json:"free,omitempty"`
}

type allocEntry struct {
	N       uint32 `json:"n"`
	Retired bool   `json:"retired,omitempty"`
}

const allocFile = "ids.json"

// ErrAllocationStale is Commit refusing a proposal whose state changed under it since Resolve: an
// HA adoption or a purge came in between, and saving the proposal would undo it.
var ErrAllocationStale = errors.New("identity: the numbers changed since this commit resolved them, by an HA adoption or a purge, so it has to resolve them again")

// OpenAllocator loads the allocator's state.
func OpenAllocator(d *Dir) (*Allocator, error) {
	a := &Allocator{dir: d, state: allocState{Pools: map[schema.PoolName]*poolState{}}}
	existed, err := d.Load(allocFile, &a.state)
	if err != nil {
		return nil, err
	}
	a.onDisk = existed
	return a, nil
}

// equal reports whether two states would be saved as the same file.
func (s allocState) equal(o allocState) bool {
	if len(s.Pools) != len(o.Pools) {
		return false
	}
	for name, p := range s.Pools {
		q := o.Pools[name]
		if q == nil || p.Next != q.Next || !slices.Equal(p.Free, q.Free) || len(p.Owners) != len(q.Owners) {
			return false
		}
		for k, v := range p.Owners {
			if w, ok := q.Owners[k]; !ok || w != v {
				return false
			}
		}
	}
	return true
}

func (s allocState) clone() allocState {
	c := allocState{Pools: make(map[schema.PoolName]*poolState, len(s.Pools))}
	for name, p := range s.Pools {
		owners := make(map[string]allocEntry, len(p.Owners))
		for k, v := range p.Owners {
			owners[k] = v
		}
		c.Pools[name] = &poolState{Next: p.Next, Owners: owners, Free: slices.Clone(p.Free)}
	}
	return c
}

// Allocation is a proposed state: numbers for one config. A dry run computes one
// and throws it away, and a commit saves it, so both see the same numbers.
type Allocation struct {
	IDs  map[schema.PoolName]map[string]uint32
	next allocState
	gen  uint64
}

// Resolve gives every owner in need a number, reusing the one it already has, and
// marks owners no longer needed as retired. Nothing is saved.
func (a *Allocator) Resolve(need map[schema.PoolName][]string) (*Allocation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.state.clone()
	al := &Allocation{IDs: map[schema.PoolName]map[string]uint32{}, next: next, gen: a.gen}
	names := make([]schema.PoolName, 0, len(next.Pools)+len(need))
	seen := map[schema.PoolName]bool{}
	for name := range next.Pools {
		names, seen[name] = append(names, name), true
	}
	for name := range need {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	for _, name := range names {
		pool, ok := schema.Pools[name]
		if !ok {
			return nil, fmt.Errorf("identity: unknown pool %s", name)
		}
		p := next.Pools[name]
		if p == nil {
			p = &poolState{Next: pool.Min, Owners: map[string]allocEntry{}}
			next.Pools[name] = p
		}
		owners := slices.Clone(need[name])
		sort.Strings(owners)
		wanted := map[string]bool{}
		al.IDs[name] = map[string]uint32{}
		for _, owner := range owners {
			wanted[owner] = true
			e, ok := p.Owners[owner]
			if !ok {
				n, err := p.take(name, pool)
				if err != nil {
					return nil, err
				}
				e = allocEntry{N: n}
			}
			e.Retired = false
			p.Owners[owner] = e
			al.IDs[name][owner] = e.N
		}
		for owner, e := range p.Owners {
			if !wanted[owner] && !e.Retired {
				e.Retired = true
				p.Owners[owner] = e
			}
		}
	}
	return al, nil
}

func (p *poolState) take(name schema.PoolName, pool schema.Pool) (uint32, error) {
	// Fresh numbers first, so a purged number comes back only when there's no
	// other choice.
	if p.Next <= pool.Max && p.Next >= pool.Min {
		n := p.Next
		p.Next++
		return n, nil
	}
	if len(p.Free) > 0 {
		n := p.Free[0]
		p.Free = p.Free[1:]
		return n, nil
	}
	return 0, fmt.Errorf("identity: pool %s is exhausted: %d to %d are all in use or retired; /system/allocation lists them, and its purge action frees retired ones",
		name, pool.Min, pool.Max)
}

// Commit saves a proposed state. It's written before the commit record that relies
// on it, so a crash can leave an unused number, and never a used one unrecorded. A
// proposal is the whole state as Resolve saw it, so one resolved before another change
// (an adoption, a purge, another commit) is refused with ErrAllocationStale rather than
// saved over it.
func (a *Allocator) Commit(al *Allocation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if al.gen != a.gen {
		return ErrAllocationStale
	}
	if a.onDisk && al.next.equal(a.state) {
		// Nothing changed, so the file is already right: a reconcile pass does this every 30 s and
		// after each kernel event, and each save is two fsyncs.
		return nil
	}
	if err := a.dir.Save(allocFile, al.next); err != nil {
		return err
	}
	a.onDisk = true
	a.state = al.next.clone()
	a.gen++
	return nil
}

// Purge frees a retired number. It refuses an owner that's still using it.
func (a *Allocator) Purge(name schema.PoolName, owner string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.state.Pools[name]
	if p == nil {
		return fmt.Errorf("identity: pool %s has no owner %s", name, owner)
	}
	e, ok := p.Owners[owner]
	if !ok {
		return fmt.Errorf("identity: pool %s has no owner %s", name, owner)
	}
	if !e.Retired {
		return fmt.Errorf("identity: %s in pool %s is still in use", owner, name)
	}
	next := a.state.clone()
	np := next.Pools[name]
	delete(np.Owners, owner)
	np.Free = append(np.Free, e.N)
	if err := a.dir.Save(allocFile, next); err != nil {
		return err
	}
	a.state = next
	a.onDisk = true
	a.gen++
	return nil
}

// Owned is every owner's number that isn't retired, by pool: what an HA primary sends with its
// shared tree, so the secondary's marks, tables and zones mean the same as its own.
func (a *Allocator) Owned() map[schema.PoolName]map[string]uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[schema.PoolName]map[string]uint32{}
	for name, p := range a.state.Pools {
		for owner, e := range p.Owners {
			if e.Retired {
				continue
			}
			if out[name] == nil {
				out[name] = map[string]uint32{}
			}
			out[name][owner] = e.N
		}
	}
	return out
}

// Adopt gives each owner the number another allocator, an HA primary's, gave it. Connection marks
// travel with the state conntrackd syncs, and the firewall reads zones from them, so a number has to
// mean the same on both boxes (the lab: a flow synced to the secondary carried the primary's zone
// mark, the secondary's rules another, and its replies were dropped). An owner here that holds one
// of those numbers already gives it up: a retired one is forgotten, as only this box's own
// connections, from before it was paired, could carry it; a live one takes a fresh number. Saved at
// once, as a commit's Resolve then keeps what's adopted.
func (a *Allocator) Adopt(ids map[schema.PoolName]map[string]uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.state.clone()
	names := make([]schema.PoolName, 0, len(ids))
	for name := range ids {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	for _, name := range names {
		pool, ok := schema.Pools[name]
		if !ok {
			return fmt.Errorf("identity: unknown pool %s", name)
		}
		p := next.Pools[name]
		if p == nil {
			p = &poolState{Next: pool.Min, Owners: map[string]allocEntry{}}
			next.Pools[name] = p
		}
		want := ids[name]
		owners := make([]string, 0, len(want))
		for o := range want {
			owners = append(owners, o)
		}
		sort.Strings(owners)
		taken := map[uint32]bool{}
		for _, o := range owners {
			n := want[o]
			if n < pool.Min || n > pool.Max {
				return fmt.Errorf("identity: %d for %s is outside pool %s", n, o, name)
			}
			taken[n] = true
			p.Owners[o] = allocEntry{N: n}
			p.Free = slices.DeleteFunc(p.Free, func(f uint32) bool { return f == n })
			if n >= p.Next {
				p.Next = n + 1
			}
		}
		// Anyone else holding an adopted number gives it up.
		others := make([]string, 0, len(p.Owners))
		for o := range p.Owners {
			if _, adopted := want[o]; !adopted && taken[p.Owners[o].N] {
				others = append(others, o)
			}
		}
		sort.Strings(others)
		for _, o := range others {
			if p.Owners[o].Retired {
				delete(p.Owners, o)
				continue
			}
			n, err := p.take(name, pool)
			for err == nil && taken[n] {
				n, err = p.take(name, pool)
			}
			if err != nil {
				return err
			}
			p.Owners[o] = allocEntry{N: n}
		}
	}
	if err := a.dir.Save(allocFile, next); err != nil {
		return err
	}
	a.state = next
	a.onDisk = true
	a.gen++
	return nil
}

// AllocNumber is one number given out, for the view of them.
type AllocNumber struct {
	Pool    schema.PoolName
	Owner   string
	N       uint32
	Retired bool
}

// Numbers lists every number given out, in use or retired, by pool, then number.
func (a *Allocator) Numbers() []AllocNumber {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []AllocNumber
	for name, p := range a.state.Pools {
		for owner, e := range p.Owners {
			out = append(out, AllocNumber{Pool: name, Owner: owner, N: e.N, Retired: e.Retired})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pool != out[j].Pool {
			return out[i].Pool < out[j].Pool
		}
		return out[i].N < out[j].N
	})
	return out
}
