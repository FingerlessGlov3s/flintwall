package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// applied is what an unbound took, recorded only once it has (A-951): the config and lease records
// it last loaded, and its pid then. The files beside it are what unbound is asked to load, which a
// failed fast_reload leaves different from what it runs, so Actual reads this instead while that
// unbound still runs.
type applied struct {
	PID    int    `json:"pid"`
	Config string `json:"config"`
	Leases string `json:"leases,omitempty"`
}

func appliedFile(dir string) string { return filepath.Join(dir, "applied.json") }

func readApplied(dir string) (applied, bool) {
	var a applied
	b, err := os.ReadFile(appliedFile(dir))
	if err != nil || json.Unmarshal(b, &a) != nil {
		return applied{}, false
	}
	return a, true
}

// takenOr is what an unbound runs: the record, while the unbound that took it runs. Under another
// pid, something else started it and it read the files, and with no record (a box that ran the code
// before the record) the files are all there is, so then it's the files.
func takenOr(dir string, pid int, config, leases string) (string, string) {
	if a, ok := readApplied(dir); ok && pid != 0 && a.PID == pid {
		return a.Config, a.Leases
	}
	return config, leases
}

// pidOf is the pid unbound-control reports for the unbound at p, or 0 when it doesn't answer.
func (s *Subsystem) pidOf(ctx context.Context, p Paths) int {
	out, err := s.o.Exec(ctx, nil, s.o.Control, "-c", p.Config(), "status")
	if err != nil {
		return 0
	}
	if m := pidRE.FindStringSubmatch(string(out)); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// recordTaken records what the unbound at p has just loaded, after a start or a fast_reload it
// answered well: its files as they are now.
func (s *Subsystem) recordTaken(ctx context.Context, p Paths) error {
	a := applied{PID: s.pidOf(ctx, p)}
	b, err := os.ReadFile(p.Config())
	if err != nil {
		return fmt.Errorf("unbound took the config, and it can't be read back to record it: %w", err)
	}
	a.Config = string(b)
	if b, err := os.ReadFile(p.LeaseFile()); err == nil {
		a.Leases = string(b)
	}
	if err := writeApplied(p.Dir, a); err != nil {
		return fmt.Errorf("unbound took the config, and the record of it can't be written: %w", err)
	}
	return nil
}

// keepTaken makes sure a running unbound's record is there before its files change, so a reload it
// refuses leaves the old one to compare with. With none for this pid, the files it read are it.
func (s *Subsystem) keepTaken(ctx context.Context, p Paths) error {
	pid := s.pidOf(ctx, p)
	if pid == 0 {
		return nil
	}
	if a, ok := readApplied(p.Dir); ok && a.PID == pid {
		return nil
	}
	return s.recordTaken(ctx, p)
}

func writeApplied(dir string, a applied) error {
	b, _ := json.Marshal(a)
	tmp := appliedFile(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, appliedFile(dir))
}
