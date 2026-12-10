package recon

import (
	"context"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// kernelStub is a subsystem over a value standing in for the kernel: Actual reads it, and Verify reads
// it again and compares, as the real ones do. It counts the reads.
type kernelStub struct {
	name   string
	kernel *string
	reads  *int
	ops    []Op
	reader bool // a ReadVerifier
}

func (s *kernelStub) Name() string                             { return s.name }
func (s *kernelStub) DependsOn() []string                      { return nil }
func (s *kernelStub) Desired(*schema.Effective) (State, error) { return "want", nil }
func (s *kernelStub) Actual(context.Context) (State, error) {
	*s.reads++
	return *s.kernel, nil
}
func (s *kernelStub) Plan(State, State) []Op           { return s.ops }
func (s *kernelStub) Check(context.Context, []Op) error { return nil }
func (s *kernelStub) Apply(context.Context, []Op) error { return nil }
func (s *kernelStub) Verify(ctx context.Context, desired State) []Drift {
	got, _ := s.Actual(ctx)
	return s.compare(desired, got)
}
func (s *kernelStub) compare(desired, got State) []Drift {
	if got != desired {
		return []Drift{{Object: s.name, Want: desired.(string), Got: got.(string)}}
	}
	return nil
}

type readStub struct{ *kernelStub }

func (s readStub) VerifyRead(_ context.Context, desired, actual State) []Drift {
	return s.compare(desired, actual)
}

func newKernelStub(name, value string, reader bool) (Subsystem, *string, *int) {
	k, n := value, 0
	ks := &kernelStub{name: name, kernel: &k, reads: &n, reader: reader}
	if reader {
		return readStub{ks}, &k, &n
	}
	return ks, &k, &n
}

// A-4601: a pass that planned nothing verifies a ReadVerifier against its own read, and reads it once;
// the drift in that read is still reported. One that planned something reads everything back after the
// apply, and a subsystem that is not a ReadVerifier is always read again.
func TestVerifyPassUsesThePassReadOnlyWhenNothingWasPlanned(t *testing.T) {
	ctx := context.Background()
	rv, rvKernel, rvReads := newKernelStub("platform", "want", true)
	plain, _, plainReads := newKernelStub("links", "want", false)
	g, err := NewGraph(rv, plain)
	if err != nil {
		t.Fatal(err)
	}
	desired, _ := g.Compile(nil)

	// Clean: one read each for the plan, none more for the ReadVerifier.
	actual, _ := g.ReadActual(ctx)
	p := g.MakePlan(desired, actual)
	if !p.Empty() {
		t.Fatalf("a clean kernel planned %v", p.Ops())
	}
	if d := g.VerifyPass(ctx, desired, actual, p); len(d) != 0 {
		t.Fatalf("drift on a clean kernel: %v", d)
	}
	if *rvReads != 1 || *plainReads != 2 {
		t.Fatalf("reads: ReadVerifier %d (want 1), other %d (want 2)", *rvReads, *plainReads)
	}

	// Drift the plan does not fix (Plan says nothing) is still found, from the pass's read.
	*rvKernel = "changed by hand"
	actual, _ = g.ReadActual(ctx)
	p = g.MakePlan(desired, actual)
	d := g.VerifyPass(ctx, desired, actual, p)
	if len(d) != 1 || d[0].Subsystem != "platform" || d[0].Got != "changed by hand" {
		t.Fatalf("drift in the pass's read not reported: %v", d)
	}

	// Control: with something planned, everything is read back after the apply, the ReadVerifier too.
	*rvReads, *plainReads = 0, 0
	plain.(*kernelStub).ops = []Op{{Kind: "update", Object: "eth0"}}
	actual, _ = g.ReadActual(ctx)
	p = g.MakePlan(desired, actual)
	if p.Empty() {
		t.Fatal("the control planned nothing")
	}
	*rvKernel = "put right by the apply" // what a read made after the apply sees
	d = g.VerifyPass(ctx, desired, actual, p)
	if *rvReads != 2 || *plainReads != 2 {
		t.Fatalf("with a plan: reads ReadVerifier %d, other %d, want 2 and 2", *rvReads, *plainReads)
	}
	if !slices.ContainsFunc(d, func(x Drift) bool { return x.Got == "put right by the apply" }) {
		t.Fatalf("with a plan, verify did not read after the apply: %v", d)
	}

	// No read to use (a caller with none): Verify as before.
	*rvReads = 0
	g.VerifyPass(ctx, desired, nil, Plan{})
	if *rvReads != 1 {
		t.Fatalf("no actual given: the ReadVerifier was read %d times, want 1", *rvReads)
	}
}
