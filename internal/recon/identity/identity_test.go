package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

type memBackend struct {
	name string
	err  error
}

func (m *memBackend) Hostname() (string, error) { return m.name, nil }
func (m *memBackend) SetHostname(n string) error {
	if m.err != nil {
		return m.err
	}
	m.name = n
	return nil
}

func effectiveNamed(t *testing.T, name string) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.Identity})
	if err != nil {
		t.Fatal(err)
	}
	c := schema.EmptyConfig()
	if name != "" {
		v, err := reg.Object(system.Identity.Path).Field("name").Type.Normalize(name)
		if err != nil {
			t.Fatal(err)
		}
		b := c.Edit()
		b.Put(system.Identity.Path, schema.NewRow(schema.SingletonID, "").With("name", v))
		c = b.Done()
	}
	return &schema.Effective{Registry: reg, Config: c}
}

func TestDesiredAndPlanArePure(t *testing.T) {
	s := New(&memBackend{name: "old"}, filepath.Join(t.TempDir(), "hostname"))
	d, err := s.Desired(effectiveNamed(t, "fw1"))
	if err != nil {
		t.Fatal(err)
	}
	if ops := s.Plan(d, State{Hostname: "fw1", File: "fw1"}); len(ops) != 0 {
		t.Fatalf("nothing differs, so nothing to do: %+v", ops)
	}
	for _, a := range []State{{Hostname: "old", File: "fw1"}, {Hostname: "fw1", File: "old"}, {Hostname: "", File: ""}} {
		ops := s.Plan(d, a)
		if len(ops) != 1 || ops[0].Impact != schema.Live {
			t.Errorf("%+v: %+v", a, ops)
		}
	}
	if ops := s.Plan(d, nil); len(ops) != 1 {
		t.Errorf("a nil actual plans a full apply: %+v", ops)
	}
}

func TestDefaultName(t *testing.T) {
	s := New(&memBackend{}, filepath.Join(t.TempDir(), "hostname"))
	d, err := s.Desired(effectiveNamed(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if d.(State).Hostname != "flintwall" {
		t.Fatalf("the catalogue's default is flintwall: %+v", d)
	}
}

func TestApplyAndVerifyReadBack(t *testing.T) {
	ctx := context.Background()
	b := &memBackend{name: "old"}
	file := filepath.Join(t.TempDir(), "hostname")
	s := New(b, file)
	d, _ := s.Desired(effectiveNamed(t, "fw1"))
	a, err := s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if drift := s.Verify(ctx, d); len(drift) != 2 {
		t.Fatalf("before applying, both places differ: %+v", drift)
	}
	if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
		t.Fatal(err)
	}
	if b.name != "fw1" {
		t.Errorf("kernel: %q", b.name)
	}
	data, err := os.ReadFile(file)
	if err != nil || strings.TrimSpace(string(data)) != "fw1" {
		t.Errorf("file: %v %q", err, data)
	}
	if drift := s.Verify(ctx, d); len(drift) != 0 {
		t.Fatalf("%+v", drift)
	}
	// Idempotent.
	if err := s.Apply(ctx, s.Plan(d, nil)); err != nil {
		t.Fatal(err)
	}

	// Someone in a shell changes it: reading back shows it, as drift that isn't
	// must-hold, since a wrong name is no reason to undo a commit.
	b.name = "someone-else"
	drift := s.Verify(ctx, d)
	if len(drift) != 1 || drift[0].MustHold || drift[0].Field != "kernel" {
		t.Fatalf("%+v", drift)
	}
}

func TestApplyFailureIsReported(t *testing.T) {
	ctx := context.Background()
	s := New(&memBackend{err: errors.New("operation not permitted")}, filepath.Join(t.TempDir(), "hostname"))
	d, _ := s.Desired(effectiveNamed(t, "fw1"))
	if err := s.Apply(ctx, s.Plan(d, nil)); err == nil {
		t.Fatal("a refused sethostname must fail the apply")
	}
}

var _ recon.Subsystem = (*Subsystem)(nil)
