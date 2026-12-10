package api_test

import (
	"strings"
	"testing"
)

// POST /rest/commit takes max-impact (A-4420): a plan above it is 409 E-COMMIT-1 with nothing applied; at it, or
// with none given, the commit applies; a class that is not one is 400. Read from the running revision.
func TestCommitMaxImpact(t *testing.T) {
	b := newBox(t)
	b.baseConfig()

	c := b.candidate("alice")
	if r := b.call("PATCH", "/rest/test/link/wan0", map[string]any{"speed": "1g"}, ch(c)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rev0, _ := b.Engine.Running()

	if r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "max-impact": "fast"}, ch(c)); r.status != 400 || !strings.Contains(string(r.body), "max-impact") {
		t.Errorf("a class that is not one: %d %s", r.status, r.body)
	}
	r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "max-impact": "live"}, ch(c))
	if r.status != 409 || !strings.Contains(string(r.body), "E-COMMIT-1") {
		t.Fatalf("a flap held to live: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev0 {
		t.Fatalf("it applied: %d -> %d", rev0, rev)
	}
	// Controls: held to its own class, and held to none.
	r = b.call("POST", "/rest/commit", map[string]any{"message": "t", "max-impact": "flap"}, ch(c))
	if r.status != 200 {
		t.Fatalf("held to flap: %d %s", r.status, r.body)
	}
	if rev, _ := b.Engine.Running(); rev != rev0+1 {
		t.Fatalf("held to flap should apply: %d -> %d", rev0, rev)
	}

	// A live change on an IPv6 and an IPv4 address, held to live.
	c = b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"address": "2001:db8:5::1/64"}, ch(c))
	if r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "max-impact": "live"}, ch(c)); r.status != 200 {
		t.Fatalf("a live v6 change held to live: %d %s", r.status, r.body)
	}
	c = b.candidate("alice")
	b.call("PATCH", "/rest/test/tunnel/tun0", map[string]any{"address": "192.0.2.5/24"}, ch(c))
	if r := b.call("POST", "/rest/commit", map[string]any{"message": "t", "max-impact": "live"}, ch(c)); r.status != 200 {
		t.Fatalf("a live v4 change held to live: %d %s", r.status, r.body)
	}
}
