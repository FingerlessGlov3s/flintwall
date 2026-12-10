package mcp_test

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/mcp"
	"flintwall.org/flintwall/internal/schema"
)

// A confirmed commit carries the digest and revision the user was shown, and the engine compares them
// inside the commit (A-5720, MCP-6). Expected results come from what each test does to the candidate,
// not from the MCP code; each refusal has a control that applies.

// olga is the token user's actor, for a hook that edits the token's candidate from inside the engine.
var olga = commit.Actor{User: "olga", Via: "api", Perms: commit.AllPerms()}

// mtuOf is wan0's MTU in the running config, or "" with no wan0.
func (x *box) mtuOf(name string) string {
	_, cfg := x.Engine.Running()
	r, ok := schema.FindRow(x.Engine.Registry().Object("/test/link"), cfg, name)
	if !ok {
		return ""
	}
	return r.Get("mtu").String()
}

func (c *client) pending(id string) string {
	return fmt.Sprint(structured(c.x.t, c.call("fw_candidates", map[string]any{"candidate": id}))["pending"])
}

// The candidate changes after the confirmation is shown and before the retry: the retry's own check
// refuses it, nothing applied, the change still staged. The control is a new confirmation of the
// candidate as it now is, which applies it.
func TestCommitConfirmRefusesAChangeBeforeTheRetry(t *testing.T) {
	for _, src := range sources {
		t.Run(src, func(t *testing.T) {
			x := newBox(t)
			c := x.client("full", src, true)
			id := c.newCandidate()
			if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0", "mtu": 1400}}); isError(r) {
				t.Fatal(text(r))
			}
			args := map[string]any{"candidate": id, "message": "add wan0"}
			before := x.running()
			st, msg := inputRequired(t, c.call("fw_commit", args))
			if !strings.Contains(msg, "1400") {
				t.Errorf("the summary shows the MTU: %q", msg)
			}
			if r := c.call("fw_set", map[string]any{"candidate": id, "path": "/test/link", "selector": "wan0", "fields": map[string]any{"mtu": 1300}}); isError(r) {
				t.Fatal(text(r))
			}
			r := c.call("fw_commit", args, answer(st, "accept", true))
			if !isError(r) || structured(t, r)["outcome"] != "changed" {
				t.Fatalf("a change before the retry must be refused: %v", r)
			}
			if x.running() != before || x.mtuOf("wan0") != "" {
				t.Fatalf("nothing may be applied: running %d (was %d), wan0 mtu %q", x.running(), before, x.mtuOf("wan0"))
			}
			if p := c.pending(id); p != "1" {
				t.Errorf("the change stays staged: pending %s", p)
			}
			// Control: confirmed again, as it now is, it applies with the new MTU.
			st, msg = inputRequired(t, c.call("fw_commit", args))
			if !strings.Contains(msg, "1300") {
				t.Errorf("the new summary shows the new MTU: %q", msg)
			}
			if r := c.call("fw_commit", args, answer(st, "accept", true)); isError(r) || structured(t, r)["status"] != commit.StatusApplied {
				t.Fatalf("the control commit: %v", r)
			}
			if x.running() != before+1 || x.mtuOf("wan0") != "1300" {
				t.Errorf("applied: running %d, wan0 mtu %q", x.running(), x.mtuOf("wan0"))
			}
		})
	}
}

// The window: the retry's check passes, and the candidate changes after it, inside the commit the retry
// makes, before the engine's comparison (an engine hook). Refused, E-COMMIT-2, nothing applied, and the
// hook's change staged. The control is the same flow with the hook making no change, which applies.
// The hook fires on the second commit of the retry: the first is the retry's preview, a dry run.
func TestCommitConfirmHoldsInTheWindow(t *testing.T) {
	for _, src := range sources {
		for _, control := range []bool{false, true} {
			name := src
			if control {
				name += "-control"
			}
			t.Run(name, func(t *testing.T) {
				x := newBox(t)
				c := x.client("full", src, true)
				id := c.newCandidate()
				if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0", "mtu": 1400}}); isError(r) {
					t.Fatal(text(r))
				}
				args := map[string]any{"candidate": id, "message": "add wan0"}
				before := x.running()
				st, _ := inputRequired(t, c.call("fw_commit", args))

				var hits atomic.Int32
				var hookErr error
				hookRan := false
				hook := func(point string) {
					if point != "commit:expect:before" || hits.Add(1) != 2 {
						return
					}
					hookRan = true
					if !control {
						_, _, hookErr = x.Engine.Set(olga, id, "/test/link", "wan0", map[string]any{"mtu": 1300}, false)
					}
				}
				x.probe.Store(&hook)
				r := c.call("fw_commit", args, answer(st, "accept", true))
				x.probe.Store(nil)
				if !hookRan || hookErr != nil {
					t.Fatalf("the hook must run inside the retry's commit: ran %v, %v (hits %d)", hookRan, hookErr, hits.Load())
				}
				if control {
					if isError(r) || structured(t, r)["status"] != commit.StatusApplied || x.running() != before+1 || x.mtuOf("wan0") != "1400" {
						t.Fatalf("the control commit applies what was shown: %v (mtu %q)", r, x.mtuOf("wan0"))
					}
					return
				}
				if !isError(r) || firstCode(t, r) != "E-COMMIT-2" {
					t.Fatalf("a change inside the commit must be refused with E-COMMIT-2: %v", r)
				}
				if x.running() != before || x.mtuOf("wan0") != "" {
					t.Fatalf("nothing may be applied: running %d (was %d), wan0 mtu %q", x.running(), before, x.mtuOf("wan0"))
				}
				if p := c.pending(id); p != "1" {
					t.Errorf("the candidate is kept: pending %s", p)
				}
				got := c.call("fw_get", map[string]any{"candidate": id, "path": "/test/link", "selector": "wan0"})
				if fmt.Sprint(structured(t, got)["mtu"]) != "1300" {
					t.Errorf("the hook's change is what is staged: %v", got)
				}
			})
		}
	}
}

// The window between the retry's check and the act, by the MCP layer's own hook: a commit lands there.
// A rollback, and a commit, are then refused by the engine, E-COMMIT-3, as each carries the revision the
// user confirmed; nothing more is applied. The controls are the same with the hook landing nothing, which
// apply. (A commit cannot land inside the engine's own call: it needs the lock that call holds.)
func TestConfirmHoldsAgainstACommitInTheWindow(t *testing.T) {
	for _, src := range sources {
		for _, tool := range []string{"fw_rollback", "fw_commit"} {
			for _, control := range []bool{false, true} {
				name := src + "/" + tool
				if control {
					name += "-control"
				}
				t.Run(name, func(t *testing.T) {
					x := newBox(t)
					c0 := x.Candidate(x.root)
					x.Add(x.root, c0, "/test/link", map[string]any{"name": "old0"})
					x.MustApply(x.root, c0)
					start := x.running()
					c := x.client("full", src, true)
					args := map[string]any{"to": start - 1, "message": "undo old0"}
					if tool == "fw_commit" {
						id := c.newCandidate()
						if r := c.call("fw_add", map[string]any{"candidate": id, "path": "/test/link", "fields": map[string]any{"name": "wan0", "mtu": 1400}}); isError(r) {
							t.Fatal(text(r))
						}
						args = map[string]any{"candidate": id, "message": "add wan0"}
					}
					st, _ := inputRequired(t, c.call(tool, args))
					ran := false
					mcp.SetBeforeRun(func() {
						ran = true
						if control {
							return
						}
						c1 := x.Candidate(x.root)
						x.Add(x.root, c1, "/test/link", map[string]any{"name": "new0"})
						x.MustApply(x.root, c1)
					})
					defer mcp.SetBeforeRun(nil)
					r := c.call(tool, args, answer(st, "accept", true))
					mcp.SetBeforeRun(nil)
					if !ran {
						t.Fatal("the hook did not run")
					}
					if control {
						if isError(r) || x.running() != start+1 {
							t.Fatalf("the control: %v (running %d, want %d)", r, x.running(), start+1)
						}
						return
					}
					landed := start + 1
					if !isError(r) || firstCode(t, r) != "E-COMMIT-3" {
						t.Fatalf("a commit landing in the window must refuse the act with E-COMMIT-3: %v", r)
					}
					if x.running() != landed {
						t.Fatalf("nothing more may be applied: running %d, want %d", x.running(), landed)
					}
					if tool == "fw_commit" && x.mtuOf("wan0") != "" {
						t.Errorf("wan0 may not be running")
					}
					if _, cfg := x.Engine.Running(); len(cfg.Rows("/test/link")) != 2 {
						t.Errorf("old0 and new0 must still be running, and nothing else: %v", cfg.Rows("/test/link"))
					}
				})
			}
		}
	}
}
