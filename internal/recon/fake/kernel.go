// Package fake is a stand-in kernel and a set of subsystems that manage it, so the
// engine can be tested end to end with no real kernel, on any OS. It behaves the way
// a real kernel does where that matters to the engine:
//
//   - State outlives the daemon, in a file, the way the kernel keeps forwarding after
//     flintwalld dies. Deleting the file is a power cut.
//   - Order matters: a tunnel needs its parent link, and a route needs its tunnel.
//   - Destroying a thing destroys what depends on it, silently, so a route can vanish
//     because its tunnel was recreated (R-02), and only reading back shows it.
//   - An op can fail, or report success and not take effect (R-08).
//
// It's also the independent witness for tests: its op log records what was really
// done, whatever the engine believes it did.
package fake

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/store"
)

// Obj is one thing in the kernel.
type Obj struct {
	Kind  string            `json:"kind"`
	Name  string            `json:"name"`
	Attrs map[string]string `json:"attrs"`
	// Index stands for an ifindex: it changes only if the object is destroyed.
	Index int `json:"index"`
	// Disturbance counters. A test reads these to see what an apply really did.
	Flaps      int `json:"flaps,omitempty"`
	PeerResets int `json:"peer-resets,omitempty"`
	Restarts   int `json:"restarts,omitempty"`
}

// LogEntry is one thing the kernel did.
type LogEntry struct {
	Seq   int               `json:"seq"`
	Boot  int               `json:"boot"`
	Op    string            `json:"op"`
	Key   string            `json:"key"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

type kernelFile struct {
	NextIndex int             `json:"next-index"`
	Seq       int             `json:"seq"`
	Boot      int             `json:"boot"`
	Objects   map[string]*Obj `json:"objects"`
	Log       []LogEntry      `json:"log"`
}

// FaultKind says how an injected fault shows itself.
type FaultKind int

const (
	// FailApply makes the op return an error.
	FailApply FaultKind = iota
	// SilentDrop makes the op report success while changing nothing.
	SilentDrop
	// Vanish lets the op succeed, then quietly removes the object, like a tunnel
	// rebuilt just after its route went in.
	Vanish
	// HiddenChange lets the op succeed, and also makes a change no op asked for.
	// A preview-versus-reality test must catch this one.
	HiddenChange
	// FailCheck makes the daemon validator refuse.
	FailCheck
	// FailActual makes reading the kernel fail.
	FailActual
	// DropAttr lets the op succeed, but one attribute doesn't take.
	DropAttr
)

// Fault is one injected failure.
type Fault struct {
	Kind FaultKind
	// KeyPrefix selects objects by key. Empty matches all.
	KeyPrefix string
	// Op selects by operation. Empty matches all.
	Op string
	// Attr names the attribute for DropAttr.
	Attr string
	// Times limits how many times it fires. Zero means always.
	Times int
	fired int
}

// Kernel is the stand-in kernel. Safe for concurrent use.
type Kernel struct {
	mu     sync.Mutex
	path   string
	state  kernelFile
	faults []*Fault
	follow map[string]string

	// Hook is called before and after each op: the crash tests kill the process here.
	Hook func(point string)
	// Gate is called before each op with no lock held. A test can block in it to hold
	// an apply open, and it receives the op's name and key.
	Gate func(op, key string)
	// Strict makes the kernel refuse what a real one refuses: a create over an object that exists
	// (EEXIST) and a delete of one that does not (ENOENT). Off by default, as a full apply, which a
	// revert's retry and a boot after a failure make, creates everything it wants, and the real
	// subsystems take that as "make sure it is there". A test of a differential plan turns it on, so
	// a plan that creates what is already there fails it.
	Strict bool
	// Dups and Missing count the creates over an existing object and the deletes of a missing one
	// that a lenient kernel let through, for a test that wants none.
	Dups, Missing int
}

// Open loads the kernel's state, or starts empty if there's none, as after a power
// cut. Path empty keeps it in memory only.
func Open(path string) (*Kernel, error) {
	k := &Kernel{path: path, state: kernelFile{NextIndex: 1, Objects: map[string]*Obj{}}}
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			if err := json.Unmarshal(data, &k.state); err != nil {
				return nil, err
			}
		}
	}
	k.state.Boot++
	return k, k.save()
}

func (k *Kernel) save() error {
	if k.path == "" {
		return nil
	}
	data, err := json.Marshal(k.state)
	if err != nil {
		return err
	}
	return store.WriteAtomic(k.path, data, 0o600)
}

// Inject adds a fault.
func (k *Kernel) Inject(f Fault) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.faults = append(k.faults, &f)
}

// ClearFaults removes all faults.
func (k *Kernel) ClearFaults() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.faults = nil
}

// FollowKey makes the verify of an object missing from the kernel report it as following a state of its own
// (a route held out by its check), not as a difference. An empty reason clears it.
func (k *Kernel) FollowKey(key, reason string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.follow == nil {
		k.follow = map[string]string{}
	}
	if reason == "" {
		delete(k.follow, key)
		return
	}
	k.follow[key] = reason
}

func (k *Kernel) followOf(key string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.follow[key]
}

func (k *Kernel) fault(kind FaultKind, op, key string) *Fault {
	for _, f := range k.faults {
		if f.Kind != kind || (f.Op != "" && f.Op != op) || !strings.HasPrefix(key, f.KeyPrefix) {
			continue
		}
		if f.Times > 0 && f.fired >= f.Times {
			continue
		}
		f.fired++
		return f
	}
	return nil
}

func (k *Kernel) record(op, key string, attrs map[string]string) {
	k.state.Seq++
	var a map[string]string
	if attrs != nil {
		a = make(map[string]string, len(attrs))
		for n, v := range attrs {
			a[n] = v
		}
	}
	k.state.Log = append(k.state.Log, LogEntry{Seq: k.state.Seq, Boot: k.state.Boot, Op: op, Key: key, Attrs: a})
}

// parents are the attributes that make one object depend on another.
var parentAttrs = []string{"parent", "via", "table"}

func (k *Kernel) checkParents(key string, attrs map[string]string) error {
	for _, p := range parentAttrs {
		if target, ok := attrs[p]; ok && k.state.Objects[target] == nil {
			return fmt.Errorf("%s: %s %s: no such device", key, p, target)
		}
	}
	return nil
}

// destroyChildren removes everything that depends on key. A real kernel does this
// with no message to whoever installed the route, which is the point.
func (k *Kernel) destroyChildren(key string) {
	for _, child := range k.childrenLocked(key) {
		delete(k.state.Objects, child)
		k.record("cascade-delete", child, nil)
	}
}

func (k *Kernel) childrenLocked(key string) []string {
	var out []string
	for ck, o := range k.state.Objects {
		for _, p := range parentAttrs {
			if o.Attrs[p] == key {
				out = append(out, ck)
				out = append(out, k.childrenLocked(ck)...)
				break
			}
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Children lists everything that would be destroyed along with key.
func (k *Kernel) Children(key string) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.childrenLocked(key)
}

// Do performs one op. The op names mirror the impact classes: update is live,
// peer-reset touches one peer, flap bounces the object, restart restarts a daemon,
// and recreate destroys and remakes it, taking its children with it.
func (k *Kernel) Do(op, key string, attrs map[string]string) error {
	if k.Gate != nil {
		k.Gate(op, key)
	}
	if k.Hook != nil {
		k.Hook("op:" + op + ":" + key + ":before")
	}
	k.mu.Lock()
	err := k.doLocked(op, key, attrs)
	k.mu.Unlock()
	if err != nil {
		return err
	}
	if k.Hook != nil {
		k.Hook("op:" + op + ":" + key + ":after")
	}
	return nil
}

func (k *Kernel) doLocked(op, key string, attrs map[string]string) error {
	if k.fault(FailApply, op, key) != nil {
		return fmt.Errorf("%s %s: operation not permitted (injected)", op, key)
	}
	if k.fault(SilentDrop, op, key) != nil {
		// Reports success and does nothing: the worst kind of kernel behaviour.
		return nil
	}
	if f := k.fault(DropAttr, op, key); f != nil {
		attrs = dropAttr(attrs, f.Attr)
	}

	kind, name, _ := strings.Cut(key, "/")
	o := k.state.Objects[key]
	switch op {
	case "create":
		if err := k.checkParents(key, attrs); err != nil {
			return err
		}
		if o != nil {
			if k.Strict {
				return fmt.Errorf("create %s: object exists", key)
			}
			k.Dups++
		}
		if o == nil {
			o = &Obj{Kind: kind, Name: name, Attrs: map[string]string{}, Index: k.state.NextIndex}
			k.state.NextIndex++
			k.state.Objects[key] = o
		}
		o.Attrs = copyAttrs(attrs)
	case "update", "peer-reset", "flap", "restart":
		if o == nil {
			return fmt.Errorf("%s %s: no such object", op, key)
		}
		if err := k.checkParents(key, attrs); err != nil {
			return err
		}
		o.Attrs = copyAttrs(attrs)
		switch op {
		case "peer-reset":
			o.PeerResets++
		case "flap":
			o.Flaps++
		case "restart":
			o.Restarts++
		}
	case "recreate":
		if err := k.checkParents(key, attrs); err != nil {
			return err
		}
		k.destroyChildren(key)
		o = &Obj{Kind: kind, Name: name, Attrs: copyAttrs(attrs), Index: k.state.NextIndex}
		k.state.NextIndex++
		k.state.Objects[key] = o
	case "delete":
		if o == nil {
			if k.Strict {
				return fmt.Errorf("delete %s: no such object", key)
			}
			k.Missing++
			return nil // already gone: an apply re-run after a crash lands here
		}
		k.destroyChildren(key)
		delete(k.state.Objects, key)
	default:
		return fmt.Errorf("unknown op %s", op)
	}
	k.record(op, key, attrs)
	if k.fault(Vanish, op, key) != nil {
		k.destroyChildren(key)
		delete(k.state.Objects, key)
		k.record("vanish", key, nil)
	}
	if f := k.fault(HiddenChange, op, key); f != nil {
		hidden := "hidden/" + name
		k.state.Objects[hidden] = &Obj{Kind: "hidden", Name: name, Attrs: map[string]string{}, Index: k.state.NextIndex}
		k.state.NextIndex++
		k.record("hidden", hidden, nil)
	}
	return k.save()
}

func dropAttr(attrs map[string]string, name string) map[string]string {
	out := copyAttrs(attrs)
	delete(out, name)
	return out
}

func copyAttrs(a map[string]string) map[string]string {
	out := make(map[string]string, len(a))
	for k, v := range a {
		out[k] = v
	}
	return out
}

// Check is the fake daemon validator.
func (k *Kernel) Check(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fault(FailCheck, "", key) != nil {
		return fmt.Errorf("%s: config check failed (injected)", key)
	}
	return nil
}

// Read returns a copy of every object of a kind.
func (k *Kernel) Read(kind string) (map[string]Obj, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fault(FailActual, "", kind+"/") != nil {
		return nil, fmt.Errorf("reading %s: input/output error (injected)", kind)
	}
	out := map[string]Obj{}
	for key, o := range k.state.Objects {
		if o.Kind == kind {
			c := *o
			c.Attrs = copyAttrs(o.Attrs)
			out[key] = c
		}
	}
	return out, nil
}

// Object returns a copy of one object.
func (k *Kernel) Object(key string) (Obj, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	o := k.state.Objects[key]
	if o == nil {
		return Obj{}, false
	}
	c := *o
	c.Attrs = copyAttrs(o.Attrs)
	return c, true
}

// Dump returns every object's attributes by key: what a test compares with what it
// expects.
func (k *Kernel) Dump() map[string]map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[string]map[string]string{}
	for key, o := range k.state.Objects {
		out[key] = copyAttrs(o.Attrs)
	}
	return out
}

// Log returns the ops performed so far.
func (k *Kernel) Log() []LogEntry {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.state.Log)
}

// LogLen returns how many ops have been performed, for reading only newer ones.
func (k *Kernel) LogLen() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.state.Log)
}

// BreakObject removes an object behind the engine's back, like someone in a shell.
func (k *Kernel) BreakObject(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.destroyChildren(key)
	delete(k.state.Objects, key)
	k.record("external-delete", key, nil)
	if err := k.save(); err != nil {
		panic(err)
	}
}
