package commit_test

import (
	"context"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// passReader notes, for each read, whether the context said it was a reconcile pass's, and what
// desired state of its own the pass carried.
type passReader struct {
	mu    sync.Mutex
	reads []string // "pass" or "commit", one per Actual and Verify
	seen  []any    // what the pass carried for this subsystem
}

func (*passReader) Name() string                                   { return "pass-reader" }
func (*passReader) DependsOn() []string                            { return nil }
func (*passReader) Desired(*schema.Effective) (recon.State, error) { return "wanted", nil }
func (*passReader) Plan(recon.State, recon.State) []recon.Op       { return nil }
func (*passReader) Check(context.Context, []recon.Op) error        { return nil }
func (*passReader) Apply(context.Context, []recon.Op) error        { return nil }
func (s *passReader) note(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := recon.PassDesired(ctx); ok {
		s.reads = append(s.reads, "pass")
		s.seen = append(s.seen, d["pass-reader"])
		return
	}
	s.reads = append(s.reads, "commit")
	s.seen = append(s.seen, nil)
}
func (s *passReader) Actual(ctx context.Context) (recon.State, error) {
	s.note(ctx)
	return "wanted", nil
}
func (s *passReader) Verify(ctx context.Context, _ recon.State) []recon.Drift {
	s.note(ctx)
	return nil
}

func (s *passReader) take() ([]string, []any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d := s.reads, s.seen
	s.reads, s.seen = nil, nil
	return r, d
}

// A-1360: a reconcile pass marks its reads as a pass's, carrying the desired state it compiled, so a
// subsystem may read only what that needs. A commit's reads carry no mark: a commit plans against a
// desired state no read has seen, so it reads everything. Each is the other's control.
func TestReconcileMarksItsReadsAndACommitDoesNot(t *testing.T) {
	s := &passReader{}
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}})
	actor := box.Session("alice")
	box.Base(actor)
	s.take()
	if _, err := box.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	reads, seen := s.take()
	if len(reads) < 2 {
		t.Fatalf("the pass read %d times, want its read and its Verify", len(reads))
	}
	for i, r := range reads {
		if r != "pass" || seen[i] != "wanted" {
			t.Errorf("read %d of a reconcile pass: %s, carrying %v; want a pass's, carrying what it compiled", i, r, seen[i])
		}
	}
	cand := box.Candidate(actor)
	box.Set(actor, cand, fake.Link.Path, "wan0", testbox.F{"mtu": num(1400)})
	box.MustApply(actor, cand)
	reads, _ = s.take()
	if len(reads) == 0 {
		t.Fatal("the commit never read")
	}
	for i, r := range reads {
		if r != "commit" {
			t.Errorf("read %d of a commit was marked a pass's", i)
		}
	}
}
