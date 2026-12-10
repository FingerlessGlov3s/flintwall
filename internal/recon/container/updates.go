package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
	"flintwall.org/flintwall/internal/store"
)

// Committer is the engine's side of update-policy=auto: the box committing by itself, as the
// system, only while no operator has a candidate open, safe mode held or a confirm pending. A
// revert doesn't wait: it puts back what an operator committed.
type Committer interface {
	Quiet() string
	Commit(ctx context.Context, rows []Staged, message string, whenQuiet bool) error
}

// updates is what notify and auto know between checks. When a tag is looked at next, what it names
// and the last check's error are in memory: after a restart every container is checked again on the
// first tick. auto's health waits, the digests it reverted from and why are kept in a file on the
// state dataset as well (M13-5, A-699), written whole on each change, so a core restart carries on a
// wait with its deadline and never retakes a reverted digest.
type updates struct {
	mu        sync.Mutex
	next      map[string]time.Time // when each container's tag is looked at next
	checked   map[string]string    // the policy, pin and interval next was set for
	available map[string]string    // the digest a tag names, when it isn't the pinned one
	checkErr  map[string]string    // the last check's failure
	refused   map[string][]string  // the digests auto reverted from, newest last, never taken again by auto
	watching  map[string]watch     // auto's health wait
	reverted  map[string]string    // why the last auto update was reverted, for the alert
	// file is where the kept part lives; "" keeps it in memory only. loaded says it has been read,
	// and bad why it couldn't be: auto then takes no update at all, as any digest might be one it
	// reverted, until the file reads again or is removed.
	file   string
	loaded bool
	bad    string
}

type watch struct {
	name, old, new, digest string
	deadline               time.Time
	// fromFile says the wait was read back from the kept file after a restart: its deadline is a wall-clock
	// time that a reboot, or a clock that stepped, may have passed while the container was not running.
	fromFile bool
}

func (u *updates) init() {
	if u.next == nil {
		u.next, u.available, u.checkErr, u.refused, u.watching, u.reverted =
			map[string]time.Time{}, map[string]string{}, map[string]string{}, map[string][]string{}, map[string]watch{}, map[string]string{}
		u.checked = map[string]string{}
	}
}

// maxRefused is how many reverted digests are kept for a container: a tag that flaps among bad
// digests is not taken again at any of them, and the list stays bounded.
const maxRefused = 16

// refusedList is a container's reverted digests. The kept file held one string before; it still
// reads.
type refusedList []string

func (l *refusedList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = refusedList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

func (u *updates) refuse(id, digest string) {
	if u.isRefused(id, digest) {
		return
	}
	l := append(u.refused[id], digest)
	if len(l) > maxRefused {
		l = l[len(l)-maxRefused:]
	}
	u.refused[id] = l
}

func (u *updates) isRefused(id, digest string) bool {
	return slices.Contains(u.refused[id], digest)
}

// updatesVersion is the kept file's format.
const updatesVersion = 1

type keptWatch struct {
	Name     string    `json:"name"`
	Old      string    `json:"old"`
	New      string    `json:"new"`
	Digest   string    `json:"digest"`
	Deadline time.Time `json:"deadline"`
}

type keptUpdates struct {
	Version  int                    `json:"version"`
	Watching map[string]keptWatch   `json:"watching"`
	Refused  map[string]refusedList `json:"refused"`
	Reverted map[string]string      `json:"reverted"`
}

// load reads the kept part once, and again each tick while it can't be read. No file is a first
// start, with nothing kept. Anything else that doesn't read whole is bad, and the file is left as
// it is for the operator to look at.
func (u *updates) load() {
	u.init()
	if u.file == "" || u.loaded {
		return
	}
	b, err := os.ReadFile(u.file)
	if errors.Is(err, fs.ErrNotExist) {
		u.loaded, u.bad = true, ""
		return
	}
	var k keptUpdates
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&k); err == nil && dec.More() {
			err = errors.New("data after the object")
		}
	}
	if err == nil && k.Version != updatesVersion {
		err = fmt.Errorf("format %d, not %d", k.Version, updatesVersion)
	}
	if err == nil {
		for id, w := range k.Watching {
			if w.Digest == "" || w.Old == "" || w.Deadline.IsZero() {
				err = fmt.Errorf("container %s's health wait is incomplete", id)
			}
		}
	}
	if err != nil {
		u.bad = err.Error()
		return
	}
	for id, w := range k.Watching {
		u.watching[id] = watch{name: w.Name, old: w.Old, new: w.New, digest: w.Digest, deadline: w.Deadline, fromFile: true}
	}
	for id, d := range k.Refused {
		u.refused[id] = d
	}
	for id, why := range k.Reverted {
		u.reverted[id] = why
	}
	u.loaded, u.bad = true, ""
}

// save writes the kept part whole, atomically. Never over a file that didn't read.
func (u *updates) save() error {
	if u.file == "" {
		return nil
	}
	if !u.loaded {
		return fmt.Errorf("%s can't be read (%s), and isn't written over", u.file, u.bad)
	}
	k := keptUpdates{Version: updatesVersion, Watching: map[string]keptWatch{}, Refused: map[string]refusedList{}, Reverted: u.reverted}
	for id, d := range u.refused {
		k.Refused[id] = d
	}
	for id, w := range u.watching {
		k.Watching[id] = keptWatch{Name: w.name, Old: w.old, New: w.new, Digest: w.digest, Deadline: w.deadline.UTC()}
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(u.file), 0o700); err != nil {
		return err
	}
	return store.WriteAtomic(u.file, b, 0o600)
}

// saveOrSay saves, and on failure says so in the container's check error: what's kept in memory
// still holds until the core restarts.
func (u *updates) saveOrSay(id string) {
	if err := u.save(); err != nil {
		u.checkErr[id] = "keeping update-policy=auto's state: " + err.Error()
	}
}

// Run checks tags as they fall due, once a minute, until ctx ends.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv, c Committer) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if env != nil && env.Running != nil {
			s.CheckUpdates(ctx, env.Running().Config, c)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// CheckUpdates is one tick: auto's health waits first, then each notify or auto container whose
// check is due. Only with the manager running, as it does the resolving.
func (s *Subsystem) CheckUpdates(ctx context.Context, cfg *schema.Config, c Committer) {
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	if s.up.file == "" {
		s.up.file = s.o.UpdatesFile
	}
	s.up.load()
	if cfg == nil || !s.o.OS.ManagerRunning() {
		return
	}
	now := s.now()
	statuses := map[string]ctl.Status{}
	if resp, err := s.o.Manager.Call(ctl.Request{Op: "status"}); err == nil {
		for _, st := range resp.Statuses {
			statuses[st.ID] = st
		}
	}
	pinned := map[string]string{} // each container's pinned digest in config
	for _, r := range cfg.Rows(ct.Path) {
		if ref, ok := ct.ParseRef(ct.Get(ct.Path, r, "image").Str()); ok {
			pinned[r.ID] = ref.Digest
		} else {
			pinned[r.ID] = ""
		}
	}
	// What's kept for a container that's gone goes with it.
	for id := range s.up.refused {
		if _, ok := pinned[id]; !ok {
			delete(s.up.refused, id)
			s.up.saveOrSay(id)
		}
	}
	for id := range s.up.reverted {
		if _, ok := pinned[id]; !ok {
			delete(s.up.reverted, id)
			s.up.saveOrSay(id)
		}
	}
	for id, w := range s.up.watching {
		if d, ok := pinned[id]; !ok || d != w.digest {
			// The update's commit never landed (a restart between writing the wait and committing),
			// or someone has pinned something else since: nothing of auto's to watch or put back.
			delete(s.up.watching, id)
			s.up.saveOrSay(id)
			continue
		}
		st := statuses[id]
		if w.fromFile {
			// After a restart the wait is counted from now, not by a clock that kept going while the container was
			// down: a reboot that outlasts it must not revert an update that was healthy. A container
			// that has failed outright is still reverted below.
			if r, ok := cfg.Row(ct.Path, id); ok {
				wait, _ := schema.ParseDuration(ct.Get(ct.Path, r, "update-health-wait").Str())
				w.deadline = now.Add(wait)
			}
			w.fromFile = false
			s.up.watching[id] = w
			s.up.saveOrSay(id)
		}
		switch {
		case st.State == "running" && st.Health == "healthy" && st.Digest == w.digest:
			// Healthy on the new digest, not the old one still running before the restart.
			delete(s.up.watching, id)
			delete(s.up.reverted, id)
			s.up.saveOrSay(id)
		case st.State == "failed" || st.State == "unhealthy" || st.State == "image-missing" || !now.Before(w.deadline):
			why := fmt.Sprintf("%s was %s/%s, not healthy within update-health-wait", w.new, st.State, st.Health)
			// The refusal is kept before the revert, so a restart in between can't take it again.
			s.up.refuse(id, w.digest)
			s.up.saveOrSay(id)
			rows := []Staged{{Path: ct.Path, ID: id, Fields: map[string]any{"image": w.old}}}
			if err := s.commitUnlocked(ctx, c, rows, fmt.Sprintf("update-policy=auto: %s back to %s: %s", w.name, w.old, why), false); err != nil {
				s.up.reverted[id] = why + "; the revert failed: " + err.Error()
				s.up.saveOrSay(id)
				continue // tried again next tick
			}
			s.up.reverted[id] = why
			delete(s.up.watching, id)
			s.up.saveOrSay(id)
		}
	}
	for _, r := range cfg.Rows(ct.Path) {
		g := func(n string) schema.Value { return ct.Get(ct.Path, r, n) }
		policy := g("update-policy").Str()
		if policy != "notify" && policy != "auto" || g("disabled").Bool() {
			delete(s.up.next, r.ID)
			delete(s.up.available, r.ID)
			continue
		}
		// A changed policy, pin or interval is looked at on this tick, not when the old check falls
		// due: on the lab, notify turned to auto with an update already seen waited out the hour.
		interval, _ := schema.ParseDuration(g("update-check-interval").Str())
		if key := policy + " " + g("image").Str() + " " + interval.String(); s.up.checked[r.ID] != key {
			s.up.checked[r.ID] = key
			delete(s.up.next, r.ID)
		}
		if now.Before(s.up.next[r.ID]) {
			continue
		}
		s.up.next[r.ID] = now.Add(interval)
		ref, ok := ct.ParseRef(g("image").Str())
		if !ok || ref.Tag == "" {
			s.up.checkErr[r.ID] = "the image has no tag to follow"
			continue
		}
		pinned := ref.Digest
		ref.Digest = ""
		var digest string
		var err error
		s.unlocked(func() { digest, err = s.resolve(cfg, ref) })
		if err != nil {
			s.up.checkErr[r.ID] = err.Error()
			continue
		}
		delete(s.up.checkErr, r.ID)
		if digest == pinned {
			delete(s.up.available, r.ID)
			continue
		}
		s.up.available[r.ID] = digest
		if policy != "auto" || s.up.isRefused(r.ID, digest) {
			continue
		}
		if _, busy := s.up.watching[r.ID]; busy {
			continue
		}
		if s.up.bad != "" {
			// Fail closed: with the kept state unreadable, this digest may be one auto reverted.
			s.up.checkErr[r.ID] = "update-policy=auto holds: " + s.up.file + " can't be read (" + s.up.bad + "); remove it to let auto update again"
			continue
		}
		if why := c.Quiet(); why != "" {
			s.up.next[r.ID] = now.Add(time.Minute) // looked at again once the operator's done
			continue
		}
		var rows []Staged
		var out map[string]any
		s.unlocked(func() { rows, out, err = s.updateRows(cfg, r) })
		if err != nil {
			s.up.checkErr[r.ID] = err.Error()
			continue
		}
		name := g("name").Str()
		ref.Digest = fmt.Sprint(out["new-digest"])
		newImage := ref.String()
		// The wait is kept before the commit, so a restart just after it still watches. A wait whose
		// commit never landed is dropped on the next tick, as config doesn't pin its digest. If it
		// can't be kept, auto doesn't update: a restart would leave the update unwatched.
		wait, _ := schema.ParseDuration(g("update-health-wait").Str())
		s.up.watching[r.ID] = watch{name: name, old: g("image").Str(), new: newImage, digest: ref.Digest, deadline: now.Add(wait)}
		if err := s.up.save(); err != nil {
			delete(s.up.watching, r.ID)
			s.up.checkErr[r.ID] = "update-policy=auto holds: keeping its health wait: " + err.Error()
			continue
		}
		if err := s.commitUnlocked(ctx, c, rows, fmt.Sprintf("update-policy=auto: %s to %s", name, newImage), true); err != nil {
			delete(s.up.watching, r.ID)
			s.up.saveOrSay(r.ID)
			s.up.checkErr[r.ID] = "the update's commit: " + err.Error()
			// Looked at again next tick, not after update-check-interval (A-2520): two containers that follow
			// one tag are updated in one tick from one view of the config, and the second one's row for the
			// same digest was refused as a duplicate of the first's, which left it a day behind.
			s.up.next[r.ID] = now.Add(time.Minute)
			continue
		}
		delete(s.up.available, r.ID)
	}
}

// commitUnlocked commits without holding the updates' lock: a commit runs a reconcile pass, which
// reads this subsystem's alerts and status, and those take the lock. On the lab, holding it
// deadlocked the core at auto's first commit. CheckUpdates is the only writer, from one goroutine.
func (s *Subsystem) commitUnlocked(ctx context.Context, c Committer, rows []Staged, msg string, whenQuiet bool) error {
	var err error
	s.unlocked(func() { err = c.Commit(ctx, rows, msg, whenQuiet) })
	return err
}

// unlocked runs a slow call without the updates' lock: a registry that is slow to answer, or a pull, takes
// up to the pull-timeout, and every commit and every container's status read waits on the lock.
// The maps are written only by CheckUpdates, from one goroutine, so they hold still while the lock is off;
// what is read from them before the call is read again after it where it could have moved.
func (s *Subsystem) unlocked(fn func()) {
	s.up.mu.Unlock()
	defer s.up.mu.Lock()
	fn()
}

// resolve asks the manager what a tag names now, its signature checked as a pull's would be.
func (s *Subsystem) resolve(cfg *schema.Config, ref ct.Ref) (string, error) {
	if err := prefixCheck(cfg, ref); err != nil {
		return "", err
	}
	ra, err := s.registryArgs(cfg, ref)
	if err != nil {
		return "", err
	}
	resp, err := s.o.Manager.Call(ctl.Request{Op: "resolve", Args: map[string]any{"registry": ra, "reference": ref.String()}, Wait: registryWait(ra)})
	s.noteRegistry(ref.Host, err, "")
	if err != nil {
		return "", netHint(err)
	}
	var rec struct {
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(resp.Result, &rec); err != nil || rec.Digest == "" {
		return "", fmt.Errorf("the manager named no digest")
	}
	return rec.Digest, nil
}

// updateStatus is a container's update fields for its status.
func (s *Subsystem) updateStatus(id string, out map[string]any) {
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	if d := s.up.available[id]; d != "" {
		out["update-available"] = d
	}
	if e := s.up.checkErr[id]; e != "" {
		out["update-check-error"] = e
	}
	if w, ok := s.up.watching[id]; ok {
		out["update-health-wait-until"] = w.deadline
	}
	if r := s.up.reverted[id]; r != "" {
		out["update-reverted"] = r
	}
}

// updateAlerts: notify's event is an alarm while the tag names another digest; auto's revert is one
// until a later update comes up healthy.
func (s *Subsystem) updateAlerts(cfg *schema.Config) []recon.Alert {
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	var out []recon.Alert
	if s.up.bad != "" {
		out = append(out, recon.Alert{Kind: "container-update-state-unreadable", Detail: fmt.Sprintf("%s can't be read (%s): update-policy=auto takes no update until it reads or is removed, as it can't tell which digests it reverted", s.up.file, s.up.bad)})
	}
	for _, r := range cfg.Rows(ct.Path) {
		name := r.Get("name").Str()
		if d := s.up.available[r.ID]; d != "" && ct.Get(ct.Path, r, "update-policy").Str() == "notify" {
			out = append(out, recon.Alert{Kind: "container-update-available:" + r.ID, Detail: fmt.Sprintf("container %s: its tag now names %s", name, d)})
		}
		if why := s.up.reverted[r.ID]; why != "" {
			out = append(out, recon.Alert{Kind: "container-update-reverted:" + r.ID, Detail: fmt.Sprintf("container %s: update-policy=auto reverted: %s", name, why)})
		}
	}
	return out
}
