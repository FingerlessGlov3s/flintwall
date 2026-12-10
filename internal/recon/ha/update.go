package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/update"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// update-pair (A-396, A-654). The procedure is internal/ha/update's; what each step does to an
// image, the peer or this box is M10's update mechanism, given here with SetUpdater. Without it,
// update-pair says so and nothing is frozen.

func (s *Subsystem) updateFile() string {
	if s.o.StateDir != "" {
		return filepath.Join(s.o.StateDir, "update.json")
	}
	return s.legacyUpdateFile()
}

// legacyUpdateFile is where an earlier version kept it: the config, which is each boot environment's own.
func (s *Subsystem) legacyUpdateFile() string { return filepath.Join(s.o.Dir, "update.json") }

// newUpdateRunner makes the runner, with what was kept across this box's reboot: an update that
// ended in this box's own reboot finishes its record here.
func (s *Subsystem) newUpdateRunner() *update.Runner {
	u := &update.Runner{Now: s.o.Now, Save: func(st update.State) error {
		data, err := json.Marshal(st)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(s.updateFile()), 0o700); err != nil {
			return err
		}
		if err := writeFile(s.updateFile(), data, 0o600); err != nil {
			return err
		}
		// What an earlier version left in the config is superseded, and must not come back after a revert.
		if s.o.StateDir != "" {
			_ = os.Remove(s.legacyUpdateFile())
		}
		return nil
	}}
	data, err := os.ReadFile(s.updateFile())
	if err != nil && s.o.StateDir != "" && os.IsNotExist(err) {
		// One release reads the old place too (A-1396).
		data, err = os.ReadFile(s.legacyUpdateFile())
	}
	if err == nil {
		var st update.State
		if json.Unmarshal(data, &st) == nil {
			if st.Running && st.Step == update.StepUpdateSelf {
				// Only the update mechanism knows which release came up: SetUpdater finishes it.
				s.pendingUpdate = &st
			} else {
				u.Restore(st)
			}
		}
	}
	return u
}

// SetUpdater gives update-pair its steps, M10's update mechanism. An update kept across a reboot
// is finished again with it, as only it knows the release this box runs.
func (s *Subsystem) SetUpdater(d update.Driver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upd.D = d
	if s.pendingUpdate != nil && d != nil {
		s.upd.Restore(*s.pendingUpdate)
		s.pendingUpdate = nil
	}
}

// CommitHold is why a commit can't go now: update-pair's freeze, on this box or the peer. Empty
// when it can. The commit engine asks before each commit.
func (s *Subsystem) CommitHold() string {
	if by, ok := s.upd.Frozen(); ok {
		return fmt.Sprintf("update-pair, started by %s, has frozen commits on this pair until it ends: abort-update lifts the freeze", by)
	}
	if r := s.rep(); r != nil {
		if f := r.PeerFreeze(); f != "" {
			return "the peer's update-pair has frozen commits on this pair: " + f + ". abort-update on the peer lifts the freeze"
		}
	}
	return ""
}

// freezeView is this box's freeze for the heartbeat.
func (s *Subsystem) freezeView() string {
	by, ok := s.upd.Frozen()
	if !ok {
		return ""
	}
	return fmt.Sprintf("started by %s, at %s", by, s.upd.Status().Step)
}

// updateState is update-state.
func (s *Subsystem) updateState() string { return s.updateStateWith(s.rep()) }

// updateStateLocked is update-state for a caller holding s.mu.
func (s *Subsystem) updateStateLocked() string { return s.updateStateWith(s.replica) }

func (s *Subsystem) updateStateWith(r Replica) string {
	st := s.upd.Status()
	var parts []string
	switch {
	case st.Running:
		parts = append(parts, fmt.Sprintf("running, at %s, started by %s at %s", st.Step, st.By, st.Started.UTC().Format(time.RFC3339)))
		if st.Image.Version != "" {
			parts = append(parts, "to "+st.Image.Version)
		}
	case st.Result != "":
		parts = append(parts, "not running; the last: "+st.Result)
	default:
		parts = append(parts, "no update has run")
	}
	if st.Waiting != "" {
		parts = append(parts, "waiting for "+st.Waiting)
	}
	if st.Frozen {
		parts = append(parts, "commits frozen")
	}
	if r != nil {
		if f := r.PeerFreeze(); f != "" {
			parts = append(parts, "the peer's update-pair has commits frozen: "+f)
		}
	}
	if s.upd.D == nil {
		parts = append(parts, "update-pair needs the update mechanism (M10), which isn't on this build")
	}
	return strings.Join(parts, "; ")
}

// updateAction is update-pair and abort-update.
func (s *Subsystem) updateAction(ctx context.Context, name string, row *schema.EffRow, by string, args map[string]any) (map[string]any, error) {
	switch name {
	case "abort-update":
		if err := s.upd.Abort(by); err != nil {
			return nil, err
		}
		return map[string]any{"update-state": s.updateState(), "next": "The freeze is lifted. The step that was running finishes; nothing after it runs."}, nil
	case "update-pair":
		if s.Role() != "active" {
			return nil, recon.Refused("E-HA-56", "run update-pair on the active box: it updates the standby first, fails over to it, and updates itself last")
		}
		soak := s.soakTime(row)
		// The acknowledgements go to both boxes' preflights, through the driver (UPD-PAIR-ACK-1), and only
		// to the run that starts: a second update-pair that is refused changes nothing of the one running.
		acks := ackArg(args["ack"])
		if err := s.upd.StartWith(ctx, by, soak, func() {
			if as, ok := s.upd.D.(interface{ SetAcks([]string) }); ok {
				as.SetAcks(acks)
			}
		}); err != nil {
			return nil, err
		}
		return map[string]any{"update-state": s.updateState(), "next": "Commits are frozen on both boxes until it ends. update-state follows it; abort-update stops it before its next step."}, nil
	}
	return nil, errors.New("not an update action: " + name)
}

// ackArg reads update-pair's ack argument: a list, or the comma separated text a CLI gives.
func ackArg(v any) []string {
	var out []string
	switch v := v.(type) {
	case string:
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
	case []string:
		out = append(out, v...)
	case []any:
		for _, x := range v {
			if t, ok := x.(string); ok && t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// soakTime is update-pair's soak: the row's, or with none (the CLI's `/system/ha update-pair` names no
// row of the singleton) the committed soak-time. It used to fall to the default, 900 s, whatever was
// set: OS test 47 set 20 s and its soak ran on for minutes (A-1710).
func (s *Subsystem) soakTime(row *schema.EffRow) time.Duration {
	if row != nil {
		return time.Duration(row.Get("soak-time").Int()) * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.soakSet {
		return s.soak
	}
	return 900 * time.Second
}

// InPair says whether this box is one of a pair with HA on, and whether its peer answers on the sync
// link now. An install on a box of a pair that can reach its peer needs ack=pair (A-1403).
func (s *Subsystem) InPair() (inPair, peerReachable bool) {
	if s.Role() == "" {
		return false, false
	}
	return true, s.peer().Reachable
}
