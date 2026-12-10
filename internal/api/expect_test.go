package api_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// report is the part of a commit report these tests read.
type expectReport struct {
	Status string `json:"status"`
	Latest int    `json:"latest"`
	Digest string `json:"digest"`
}

// POST /rest/commit takes expect-digest and expect-revision, and POST /rest/rollback expect-revision
// (A-5720): a dry run's report carries the candidate's digest, which is the candidate's own; a candidate
// changed since is 409 E-COMMIT-2 and a running revision moved since is 409 E-COMMIT-3, with nothing
// applied; the values as they are now apply. Read from the running revision. IPv6 and IPv4 addresses.
func TestCommitExpect(t *testing.T) {
	b := newBox(t)
	b.baseConfig()

	c := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"address": "2001:db8:5::1/64"}, ch(c)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	look := func() expectReport {
		t.Helper()
		r := b.call("POST", "/rest/commit", map[string]any{"dry-run": true}, ch(c))
		var rep expectReport
		if r.status != 200 || json.Unmarshal(r.body, &rep) != nil || rep.Digest == "" {
			t.Fatalf("dry run: %d %s", r.status, r.body)
		}
		return rep
	}
	looked := look()
	info := b.call("GET", "/rest/candidate/"+c, nil, nil)
	var ci struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(info.body, &ci) != nil || ci.Digest != looked.Digest {
		t.Fatalf("the report's digest must be the candidate's own: %q, candidate %s", looked.Digest, info.body)
	}

	// The candidate changes: 409 E-COMMIT-2, nothing applied.
	if r := b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"address": "192.0.2.5/24"}, ch(c)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rev0, _ := b.Engine.Running()
	r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "expect-digest": looked.Digest, "expect-revision": looked.Latest}, ch(c))
	if r.status != 409 || !strings.Contains(string(r.body), "E-COMMIT-2") {
		t.Fatalf("a changed candidate: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev0 {
		t.Fatalf("it applied: %d -> %d", rev0, rev)
	}

	// The running revision moves: 409 E-COMMIT-3, nothing applied.
	looked = look()
	other := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}, ch(other)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/commit", map[string]any{"message": "other"}, ch(other)); r.status != 200 {
		t.Fatalf("the other commit: %d %s", r.status, r.body)
	}
	rev1, _ := b.Engine.Running()
	r = b.call("POST", "/rest/commit", map[string]any{"message": "t", "expect-digest": looked.Digest, "expect-revision": looked.Latest}, ch(c))
	if r.status != 409 || !strings.Contains(string(r.body), "E-COMMIT-3") {
		t.Fatalf("a moved revision: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev1 {
		t.Fatalf("it applied: %d -> %d", rev1, rev)
	}
	// A value that is not a number is refused by the body's own check.
	if r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "expect-revision": "latest"}, ch(c)); r.status != 400 {
		t.Errorf("expect-revision as a word: %d %s", r.status, r.body)
	}

	// Control: what is there now applies.
	looked = look()
	r = b.call("POST", "/rest/commit", map[string]any{"message": "t", "expect-digest": looked.Digest, "expect-revision": looked.Latest}, ch(c))
	if r.status != 200 {
		t.Fatalf("the values as they are now: %d %s", r.status, r.body)
	}
	rev2, _ := b.Engine.Running()
	if rev2 != rev1+1 {
		t.Fatalf("should apply: %d -> %d", rev1, rev2)
	}

	// Rollback: an old revision is 409 E-COMMIT-3; the running one applies.
	r = b.call("POST", "/rest/rollback", map[string]any{"to": rev0, "expect-revision": rev1}, nil)
	if r.status != 409 || !strings.Contains(string(r.body), "E-COMMIT-3") {
		t.Fatalf("a rollback looked at on an older revision: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev2 {
		t.Fatalf("the rollback applied: %d -> %d", rev2, rev)
	}
	if r := b.call("POST", "/rest/rollback", map[string]any{"to": rev0, "expect-digest": "00"}, nil); r.status != 400 {
		t.Errorf("a rollback takes no expect-digest: %d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/rollback", map[string]any{"to": rev0, "expect-revision": rev2}, nil); r.status != 200 {
		t.Fatalf("a rollback given the running revision: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev2+1 {
		t.Fatalf("the rollback should apply: %d -> %d", rev2, rev)
	}
}
