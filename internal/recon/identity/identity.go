// Package identity applies /system/identity: the kernel's hostname and the file that
// restores it at boot.
package identity

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Backend is what this subsystem needs from the OS. The real one uses sethostname on
// Linux. Pure logic is tested with a fake on any OS.
type Backend interface {
	Hostname() (string, error)
	SetHostname(string) error
}

// State is the box's name in both places it lives.
type State struct {
	Hostname string
	File     string
}

// Subsystem applies the box's name.
type Subsystem struct {
	backend Backend
	file    string
}

// New returns the subsystem. file is where the name is kept for the next boot.
func New(backend Backend, file string) *Subsystem {
	return &Subsystem{backend: backend, file: file}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "identity" }

// DependsOn implements recon.Subsystem. Nothing needs to exist first.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	rows := e.Rows(system.Identity.Path)
	name := rows[0].Get("name").Str()
	return State{Hostname: name, File: name}, nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	h, err := s.backend.Hostname()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(s.file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return State{Hostname: h, File: strings.TrimSpace(string(data))}, nil
}

// Plan implements recon.Subsystem. A nil actual plans a full apply.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	if actual == nil {
		return []recon.Op{{Kind: "update", Object: "hostname", Detail: d.Hostname, Impact: schema.Live, Data: d}}
	}
	a := actual.(State)
	if a == d {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "hostname", Detail: a.Hostname + " to " + d.Hostname, Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem. There's no daemon to ask.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem. Both writes are safe to repeat.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		if err := s.backend.SetHostname(d.Hostname); err != nil {
			return err
		}
		if err := store.WriteAtomic(s.file, []byte(d.File+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Verify implements recon.Subsystem. The name isn't must-hold: a wrong one is reported
// as drift, and isn't a reason to undo a commit, or to go to failsafe over.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "hostname", Field: "read", Want: d.Hostname, Got: err.Error()}}
	}
	a := got.(State)
	var out []recon.Drift
	if a.Hostname != d.Hostname {
		out = append(out, recon.Drift{Object: "hostname", Field: "kernel", Want: d.Hostname, Got: a.Hostname})
	}
	if a.File != d.File {
		out = append(out, recon.Drift{Object: "hostname", Field: "file", Want: d.File, Got: a.File})
	}
	return out
}
