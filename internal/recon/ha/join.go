package ha

import (
	"context"
	"os"
	"regexp"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/keepalived"
)

// Joining the sync group (A-811). keepalived 2.4.3 takes every member of a sync group through
// backup when a reload adds a member, as the new one starts as backup and the group follows it: on
// the lab, adding an instance on the active box dropped every VIP for most of a second, the role
// machine saw the box give up and take over again, and the active-only list stopped and started.
// An instance added outside the group starts alone and touches nothing else, and moving it into
// the group once its state matches the group's is a reload with nothing to change (both measured
// on the lab). So a reload that adds instances to a running keepalived on an active or standby box
// writes them outside the group, and the next poll that finds each of them in the group's state, or
// the box's role moved, or the time up, writes them in and reloads again.

// joinTarget is the state an instance joining a box of this role should reach: "" for none.
func joinTarget(r string) string {
	switch r {
	case "active":
		return "master"
	case "standby":
		return "backup"
	}
	return ""
}

var instanceLine = regexp.MustCompile(`(?m)^vrrp_instance (\S+) \{`)

// runningInstances are the instance names in the file keepalived last read.
func (s *Subsystem) runningInstances() map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(s.keepalivedConf())
	if err != nil {
		return out
	}
	for _, m := range instanceLine.FindAllStringSubmatch(string(data), -1) {
		out[m[1]] = true
	}
	return out
}

// stageJoin decides, for a write of keepalived's file, which instances run outside the sync group,
// and returns their names. A start or restart starts every instance as backup together: none.
func (s *Subsystem) stageJoin(d State, reload bool) map[string]bool {
	var running map[string]bool
	if reload {
		running = s.runningInstances()
	}
	s.mu.Lock()
	now := s.o.Now()
	target := joinTarget(s.machine.Role())
	still := map[string]bool{}
	for _, id := range s.joining {
		still[id] = true
	}
	var ids []string
	added := false
	for _, id := range d.machine.Instances {
		switch {
		case still[id]:
			ids = append(ids, id)
		case reload && !running[keepalived.InstanceName(id)] && !s.ranAsLocked(running, id):
			ids = append(ids, id)
			added = true
		}
	}
	// Nothing left in the group to keep, or no role to keep: they all go in.
	if !reload || target == "" || len(ids) == 0 || len(ids) >= len(d.machine.Instances) {
		ids = nil
	}
	if added && ids != nil {
		s.joinTarget = target
		// keepalived's master-down interval is three adverts and a skew under one: four adverts and
		// some, for a peer that's slow to answer.
		s.joinBy = now.Add(4*d.maxAdvert + 5*time.Second)
	}
	changed := len(ids) != len(s.joining)
	s.joining = ids
	if changed || ids != nil {
		s.pending = append(s.pending, s.machine.SetJoining(ids, now)...)
	}
	s.mu.Unlock()
	if ids != nil {
		s.o.Log.Info("ha: instances added outside the sync group until they join it", "instances", ids, "until", s.joinTarget)
	}
	out := map[string]bool{}
	for _, id := range ids {
		out[keepalived.InstanceName(id)] = true
	}
	return out
}

// ranAsLocked says whether keepalived runs the instance already under a row id it had before a rename:
// keepalived carries it across the reload with its state, so it is not added (A-2210).
func (s *Subsystem) ranAsLocked(running map[string]bool, id string) bool {
	for _, old := range s.machine.RenamedFrom(id) {
		if running[keepalived.InstanceName(old)] {
			return true
		}
	}
	return false
}

// joinSyncGroup moves the joining instances into the sync group once each is in the group's state,
// the box's role has moved, or the time is up: the file without them outside, and a reload.
func (s *Subsystem) joinSyncGroup(ctx context.Context) {
	s.mu.Lock()
	if len(s.joining) == 0 {
		s.mu.Unlock()
		return
	}
	now := s.o.Now()
	states := s.machine.Instances()
	why := "each is " + s.joinTarget
	done := true
	for _, id := range s.joining {
		if states[id].State != s.joinTarget {
			done = false
		}
	}
	switch r := s.machine.Role(); {
	case done:
	case joinTarget(r) != s.joinTarget:
		done, why = true, "the box's role is now "+r
	case now.After(s.joinBy):
		done, why = true, "the time was up, so the sync group may follow them"
	}
	if !done {
		s.mu.Unlock()
		return
	}
	ids := s.joining
	s.joining = nil
	steps := s.machine.SetJoining(nil, now)
	hold := s.machine.HoldPreempt()
	s.mu.Unlock()
	s.o.Log.Info("ha: instances join the sync group", "instances", ids, "because", why)
	if err := s.rewriteConf(hold, nil); err != nil {
		s.o.Log.Error("ha: the sync group can't be joined", "err", err)
	}
	s.runSteps(ctx, steps)
}

// rewriteConf writes keepalived's file from the model, with the runtime's part, and reloads it.
func (s *Subsystem) rewriteConf(hold bool, joining map[string]bool) error {
	data, err := os.ReadFile(s.keepalivedModel())
	if err != nil {
		return err
	}
	text := confText(strings.TrimPrefix(string(data), "# keep-vip\n"), hold, joining)
	if err := writeFile(s.keepalivedConf(), []byte(text), 0o600); err != nil {
		return err
	}
	if dm := s.keepalivedDaemon(false); dm.PID() != 0 {
		return dm.Signal("HUP")
	}
	return nil
}

// confText is the file as written: the model with the runtime's preempt hold put in, and the
// joining instances left out of the sync group.
func confText(model string, hold bool, joining map[string]bool) string {
	if hold {
		model = holdPreempt(model)
	}
	if len(joining) == 0 {
		return model
	}
	lines := strings.Split(model, "\n")
	out := lines[:0]
	inGroup := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "vrrp_sync_group "):
			inGroup = true
		case inGroup && strings.HasPrefix(l, "}"):
			inGroup = false
		case inGroup && joining[t]:
			continue
		}
		out = append(out, l)
	}
	return keepalived.DropLoneSyncGroup(strings.Join(out, "\n"))
}

// joiningNames are the joining instances' names in keepalived's file.
func (s *Subsystem) joiningNamesLocked() map[string]bool {
	out := map[string]bool{}
	for _, id := range s.joining {
		out[keepalived.InstanceName(id)] = true
	}
	return out
}
