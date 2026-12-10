package netdev

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// What each check knows is kept in a file on a tmpfs, so a restart of the core starts each check
// where it was, and a reboot starts it at initial-state, as a reboot is what initial-state is for
// A state is taken back only for as long as the check itself couldn't have changed it, and
// only for what the check still proves.

// checkSeed is one check's state as the file keeps it.
type checkSeed struct {
	State string    `json:"state"`
	Since time.Time `json:"since"`
	// Proves is the provesKey of what the state is about.
	Proves string `json:"proves"`
	// Until is when the state stops being worth anything: the last probe, plus the probes the check
	// would have needed to change it, an interval apart, and a timeout.
	Until     time.Time `json:"until"`
	Confirmed time.Time `json:"confirmed"`
	Fails     int       `json:"fails,omitempty"`
	Oks       int       `json:"oks,omitempty"`
	// Stopped is a disabled check, whose dependents keep its last state for as long as it stays
	// disabled, so its state has no end.
	Stopped bool `json:"stopped,omitempty"`
	// Targets is each target's own state and run, in the check's order (A-5173).
	Targets []targetSeed `json:"targets,omitempty"`
}

// targetSeed is one target's state as the file keeps it.
type targetSeed struct {
	Addr  string `json:"addr"`
	State string `json:"state"`
	Fails int    `json:"fails,omitempty"`
	Oks   int    `json:"oks,omitempty"`
}

// checkStateWrite is how long a change waits, so a burst of probes is one write.
var checkStateWrite = time.Second

// provesKey is proves() as a short string, for comparing across a restart or an edit: what a probe
// does, then "@", then the targets it is aimed at. The two halves are compared apart by keysCarry.
func (s CheckSpec) provesKey() string {
	return s.pathKey() + "@" + strings.Join(s.targetList(), ",")
}

// pathKey is what a probe proves apart from where it is aimed.
func (s CheckSpec) pathKey() string {
	p := s.proves()
	p.Target, p.Targets = "", ""
	sum := sha256.Sum256(fmt.Appendf(nil, "%#v", p))
	return hex.EncodeToString(sum[:12])
}

// keysCarry says whether what a check knew under key a is still worth something under key b: the same
// path, and the same targets or at least one of them in common, so editing a check's targets, or
// adding one, keeps what the others have shown instead of starting the check again (N1). A path or
// request that changed, or targets with none left in common, carries nothing.
func keysCarry(a, b string) bool {
	pa, ta, _ := strings.Cut(a, "@")
	pb, tb, _ := strings.Cut(b, "@")
	if pa != pb || pa == "" {
		return false
	}
	if ta == tb {
		return true
	}
	for _, x := range strings.Split(ta, ",") {
		if x != "" && slices.Contains(strings.Split(tb, ","), x) {
			return true
		}
	}
	return false
}

// seed is what a run would leave in the file, if anything: a state a probe or a seed gave.
func (r *checkRun) seed() (checkSeed, bool) {
	if r.seeded != "" || (r.state != "up" && r.state != "down") {
		return checkSeed{}, false
	}
	at := r.confirmed
	if at.IsZero() {
		at = r.since
	}
	r.ensureTargets()
	// The probes it would take to change the verdict: for an up check, the failures the down-when-th
	// nearest target needs to go down; for a down one, the successes the up-when-th nearest needs to come
	// up (A-5173). With one target, the failures or successes it needs, as before.
	down, up := r.spec.quorum()
	var need []int
	var targets []targetSeed
	for _, t := range r.targets {
		n := max(r.spec.Fail-t.fails, 0)
		if t.state == "down" {
			n = 0
		}
		if r.state == "down" {
			n = max(r.spec.Recover-t.oks, 0)
			if t.state == "up" {
				n = 0
			}
		}
		need = append(need, n)
		targets = append(targets, targetSeed{Addr: t.addr, State: t.state, Fails: t.fails, Oks: t.oks})
	}
	sort.Ints(need)
	k := down
	if r.state == "down" {
		k = up
	}
	left := 1
	if k >= 1 && k <= len(need) {
		left = need[k-1]
	}
	s := checkSeed{State: r.state, Since: r.since, Proves: r.spec.provesKey(), Until: at.Add(time.Duration(max(left, 1))*r.spec.Interval + r.spec.Timeout), Confirmed: at,
		Stopped: r.spec.Stopped, Targets: targets}
	if len(r.targets) == 1 {
		s.Fails = r.targets[0].fails
		if r.state == "down" {
			s.Oks = r.targets[0].oks
		}
	}
	return s, true
}

// changedLocked asks for a write soon. Called with m.mu held.
func (m *checkManager) changedLocked() {
	if m.file == "" || m.saving != nil {
		return
	}
	m.saving = time.AfterFunc(checkStateWrite, func() { _ = m.save() })
}

// save writes the file now, whole, by a rename so a crash leaves the old one or the new one.
func (m *checkManager) save() error {
	m.mu.Lock()
	m.saving = nil
	out := map[string]checkSeed{}
	for id, r := range m.runs {
		if s, ok := r.seed(); ok {
			out[id] = s
		}
	}
	file := m.file
	m.mu.Unlock()
	if file == "" {
		return nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// load reads the file at start, before anything is configured, and keeps each state still worth
// something as a seed: a run with no spec, which configure takes for the check that proves the
// same, and drops otherwise. A file that can't be read is no file: every check starts at
// initial-state, as on a reboot.
func (m *checkManager) load(file string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.file = file
	if file == "" {
		return
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return
	}
	var seeds map[string]checkSeed
	if json.Unmarshal(b, &seeds) != nil {
		return
	}
	now := m.now()
	for id, s := range seeds {
		if (s.State != "up" && s.State != "down") || s.Proves == "" || (!s.Stopped && now.After(s.Until)) {
			continue
		}
		r := &checkRun{state: s.State, since: s.Since, seeded: s.Proves, confirmed: s.Confirmed}
		for _, t := range s.Targets {
			r.targets = append(r.targets, &targetRun{addr: t.Addr, state: t.State, fails: t.Fails, oks: t.Oks})
		}
		if len(r.targets) == 0 {
			// A file with the check's run alone: one target, in the check's state.
			r.targets = []*targetRun{{state: s.State, fails: s.Fails, oks: s.Oks}}
		}
		m.runs[id] = r
	}
}
