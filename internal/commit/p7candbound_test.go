package commit_test

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A user's candidates and a candidate's changes are bounded, with a code. Controls: another
// user is not held by the first one's count, and after one is discarded another can be made.
func TestCandidatesAreBounded(t *testing.T) {
	commit.LowerCandidateBounds(t, 3, 4)
	b := testbox.New(t)
	alice, bob := b.Session("alice"), b.Session("bob")
	var first string
	for i := 0; i < 3; i++ {
		c := b.Candidate(alice)
		if i == 0 {
			first = c
		}
	}
	if _, err := b.Engine.NewCandidate(alice); err == nil || err.(*commit.Error).Problems[0].Code != "E-CANDIDATE-LIMIT" {
		t.Fatalf("the fourth candidate: %v", err)
	}
	b.Candidate(bob) // another user is not held by it
	if err := b.Engine.Discard(alice, first); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.NewCandidate(alice); err != nil {
		t.Errorf("after a discard: %v", err)
	}

	c := b.Candidate(bob)
	for i := 0; i < 4; i++ {
		b.Add(bob, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i)})
	}
	_, _, err := b.Engine.Add(bob, c, fake.Link.Path, testbox.F{"name": "l4"}, commit.Placement{})
	if err == nil {
		t.Error("a fifth changed row was taken")
	}
}
