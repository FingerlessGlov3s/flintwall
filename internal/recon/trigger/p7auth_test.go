package trigger_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A-3484: the author of a trigger's enable, disable or kill-connections action needs what a
// direct write needs on the target. A user whose group allows write on /system/trigger only is
// refused at commit; the same user's log or webhook action, a user who may write the target, and an
// unrelated later commit by the limited user over a row an administrator made, are not (the controls).
func TestTriggerActionsNeedWriteOnTheirTarget(t *testing.T) {
	b, _, _, _ := setup(t)
	limited := func(paths ...string) commit.Actor {
		a := commit.Actor{User: "tina", Via: "api", Perms: commit.AllPerms()}
		a.Allow = func(path, verb string) bool {
			for _, p := range paths {
				if path == p || strings.HasPrefix(path, p+"/") {
					return true
				}
			}
			return false
		}
		return a
	}
	n := 0
	try := func(a commit.Actor, act map[string]any) (*commit.Report, error) {
		c := b.Candidate(a)
		n++
		name := fmt.Sprintf("t%d-%s", n, act["type"])
		tid, _, err := b.Engine.Add(a, c, system.TriggerPath, map[string]any{"name": name, "boot-grace": "0s"}, commit.Placement{})
		if err != nil {
			t.Fatalf("add trigger: %v", err)
		}
		b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
		act["trigger"] = tid
		b.Add(a, c, system.TriggerActionPath, act)
		return b.Engine.Commit(context.Background(), commit.Request{Actor: a, Candidate: c, Message: "test"})
	}
	refused := func(rep *commit.Report, err error) bool {
		if err != nil {
			return strings.Contains(err.Error(), "E-PERM") || strings.Contains(err.Error(), "may not write")
		}
		if rep.Status == commit.StatusApplied {
			return false
		}
		for _, p := range rep.Problems {
			if p.Code == "E-PERM" && p.Rule == "trigger-action" {
				return true
			}
		}
		return false
	}
	hold := func(typ string) map[string]any {
		return F{"when": "while-active", "type": typ, "object": fake.Tunnel.Path + "/tun0"}
	}
	tina := limited(system.TriggerPath)
	for _, typ := range []string{"enable", "disable"} {
		if rep, err := try(tina, hold(typ)); !refused(rep, err) {
			t.Errorf("%s of a row the author may not write: %v %+v", typ, err, rep)
		}
	}
	for _, m := range []string{"src-address=192.0.2.10", "src-address=2001:db8::10"} {
		if rep, err := try(tina, F{"when": "on-activate", "type": "kill-connections", "connection-match": []any{m}}); !refused(rep, err) {
			t.Errorf("kill-connections %s by a user with no write on the connections: %v %+v", m, err, rep)
		}
	}
	// Positive controls.
	if rep, err := try(tina, F{"when": "on-activate", "type": "log"}); err != nil || rep.Status != commit.StatusApplied {
		t.Errorf("a log action by the limited user: %v %+v", err, rep)
	}
	both := limited(system.TriggerPath, fake.Tunnel.Path, "/firewall/connection")
	if rep, err := try(both, hold("disable")); err != nil || rep.Status != commit.StatusApplied {
		t.Errorf("a hold by a user who may write the target: %v %+v", err, rep)
	}
	if rep, err := try(both, F{"when": "on-activate", "type": "kill-connections", "connection-match": []any{"src-address=2001:db8::10"}}); err != nil || rep.Status != commit.StatusApplied {
		t.Errorf("a kill by a user who may write the connections: %v %+v", err, rep)
	}
	// The hold made by `both` stays; a commit by tina that changes only the trigger's comment is not
	// blamed for it. (Its timing is another matter since A-3935: TestTriggerTimingIsHeldToTheTarget.)
	c := b.Candidate(tina)
	b.Set(tina, c, system.TriggerPath, "t6-disable", F{"comment": "checked"})
	if rep := b.Commit(tina, c); rep.Status != commit.StatusApplied {
		t.Errorf("an unrelated change by the limited user over an existing hold: %v", rep.Problems)
	}
}

// A-3935: whoever changes when a hold or kill acts needs what the action's author needs. An
// administrator makes a trigger "prepared", disabled, with a condition false now, a disable action on the tunnel
// and a kill action (IPv4 and IPv6 matches). tina, who may write /system/trigger only, is refused at commit:
// the action moved to a trigger of her own whose condition is true now, prepared enabled, its match changed,
// its activate-after changed, a condition added, a condition changed, a condition removed; and fire on the kill.
// Controls: tina changing the trigger's comment, tina's own trigger with a log action, and every one of the
// refused changes by a user who may write the tunnel and the connections.
func TestTriggerTimingIsHeldToTheTarget(t *testing.T) {
	limited := func(paths ...string) commit.Actor {
		a := commit.Actor{User: "tina", Via: "api", Perms: commit.AllPerms()}
		a.Allow = func(path, verb string) bool {
			for _, p := range paths {
				if path == p || strings.HasPrefix(path, p+"/") {
					return true
				}
			}
			return false
		}
		return a
	}
	tina := limited(system.TriggerPath)
	both := limited(system.TriggerPath, fake.Tunnel.Path, "/firewall/connection")
	type bed struct {
		b                            *testbox.Box
		prep, cond, hold, kill, mine string
	}
	// Each case has its own box: a control by a user who may changes what the next case would see.
	newBed := func(t *testing.T, m string) *bed {
		b, _, _, _ := setup(t)
		admin := b.Session("alice")
		c := b.Candidate(admin)
		x := &bed{b: b}
		x.prep = b.Add(admin, c, system.TriggerPath, F{"name": "prepared", "disabled": true, "boot-grace": "0s"})
		x.cond = b.Add(admin, c, system.TriggerConditionPath, F{"trigger": x.prep, "object": "/test/link/lte0", "field": "running", "state": "no"})
		x.hold = b.Add(admin, c, system.TriggerActionPath, F{"trigger": x.prep, "when": "while-active", "type": "disable", "object": fake.Tunnel.Path + "/tun0"})
		x.kill = b.Add(admin, c, system.TriggerActionPath, F{"trigger": x.prep, "when": "on-activate", "type": "kill-connections", "connection-match": []any{m}})
		x.mine = b.Add(admin, c, system.TriggerPath, F{"name": "mine", "boot-grace": "0s"})
		b.Add(admin, c, system.TriggerConditionPath, F{"trigger": x.mine, "object": "/test/link/lte0", "field": "running", "state": "yes"})
		b.MustApply(admin, c)
		return x
	}
	try := func(t *testing.T, x *bed, a commit.Actor, edit func(x *bed, a commit.Actor, c string)) *commit.Report {
		c := x.b.Candidate(a)
		defer x.b.Engine.Discard(a, c)
		edit(x, a, c)
		return x.b.Commit(a, c)
	}
	refused := func(rep *commit.Report) bool {
		for _, p := range rep.Problems {
			if p.Code == "E-PERM" && p.Rule == "trigger-action" {
				return rep.Status != commit.StatusApplied
			}
		}
		return false
	}
	cases := map[string]func(x *bed, a commit.Actor, c string){
		"the hold moved to her own trigger": func(x *bed, a commit.Actor, c string) {
			x.b.Set(a, c, system.TriggerActionPath, x.hold, F{"trigger": x.mine})
		},
		"the kill moved to her own trigger": func(x *bed, a commit.Actor, c string) {
			x.b.Set(a, c, system.TriggerActionPath, x.kill, F{"trigger": x.mine})
		},
		"prepared enabled": func(x *bed, a commit.Actor, c string) {
			x.b.Set(a, c, system.TriggerPath, x.prep, F{"disabled": false})
		},
		"its match": func(x *bed, a commit.Actor, c string) { x.b.Set(a, c, system.TriggerPath, x.prep, F{"match": "all"}) },
		"its activate-after": func(x *bed, a commit.Actor, c string) {
			x.b.Set(a, c, system.TriggerPath, x.prep, F{"activate-after": "5s"})
		},
		"a condition added": func(x *bed, a commit.Actor, c string) {
			x.b.Add(a, c, system.TriggerConditionPath, F{"trigger": x.prep, "object": "/test/link/lte0", "field": "running", "state": "yes"})
		},
		"a condition changed": func(x *bed, a commit.Actor, c string) {
			x.b.Set(a, c, system.TriggerConditionPath, x.cond, F{"state": "yes"})
		},
		"a condition removed": func(x *bed, a commit.Actor, c string) {
			if _, err := x.b.Engine.Remove(a, c, system.TriggerConditionPath, x.cond); err != nil {
				t.Fatal(err)
			}
		},
	}
	for _, m := range []string{"src-address=192.0.2.10", "src-address=2001:db8::10"} {
		for what, edit := range cases {
			t.Run(m+"/"+what, func(t *testing.T) {
				x := newBed(t, m)
				if rep := try(t, x, tina, edit); !refused(rep) {
					t.Errorf("tina: %s: %s %v, want E-PERM", what, rep.Status, rep.Problems)
				}
				if rep := try(t, x, both, edit); rep.Status != commit.StatusApplied {
					t.Errorf("control: a user who may write the targets: %s: %s %v", what, rep.Status, rep.Problems)
				}
			})
		}
		t.Run(m+"/controls and fire", func(t *testing.T) {
			x := newBed(t, m)
			if rep := try(t, x, tina, func(x *bed, a commit.Actor, c string) {
				x.b.Set(a, c, system.TriggerPath, x.prep, F{"comment": "seen"})
			}); rep.Status != commit.StatusApplied {
				t.Errorf("control: tina changing the comment: %s %v", rep.Status, rep.Problems)
			}
			if rep := try(t, x, tina, func(x *bed, a commit.Actor, c string) {
				x.b.Add(a, c, system.TriggerActionPath, F{"trigger": x.mine, "when": "on-activate", "type": "log"})
			}); rep.Status != commit.StatusApplied {
				t.Errorf("control: tina's own log action: %s %v", rep.Status, rep.Problems)
			}
			fire := func(a commit.Actor) error {
				_, err := x.b.Engine.RunAction(context.Background(), a, system.TriggerPath, "prepared", "fire", map[string]any{"action": x.kill})
				return err
			}
			if err := fire(tina); err == nil || !strings.Contains(err.Error(), "may not write") {
				t.Errorf("tina firing the kill: %v, want E-PERM", err)
			}
			if err := fire(both); err != nil && strings.Contains(err.Error(), "may not write") {
				t.Errorf("control: firing the kill by a user who may: %v", err)
			}
		})
	}
}

// A trigger's test shows a condition's reading only to a caller who may read the object it watches. A
// reader of /system/trigger alone sees "withheld"; a reader of the link too sees the link's running value.
// Whether the condition is true is the trigger's own, shown to both.
func TestTriggerTestWithholdsAReadingTheCallerMayNotRead(t *testing.T) {
	b, _, _, _ := setup(t)
	admin := b.Session("alice")
	c := b.Candidate(admin)
	tid := b.Add(admin, c, system.TriggerPath, F{"name": "watch", "boot-grace": "0s"})
	b.Add(admin, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "yes"})
	b.Add(admin, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "log"})
	b.MustApply(admin, c)
	reader := func(prefixes ...string) commit.Actor {
		a := commit.Actor{User: "rita", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
		a.Allow = func(path, verb string) bool {
			for _, p := range prefixes {
				if verb == "read" && (path == p || strings.HasPrefix(path, p+"/")) {
					return true
				}
			}
			return false
		}
		return a
	}
	reading := func(a commit.Actor) string {
		out, err := b.Engine.RunAction(context.Background(), a, system.TriggerPath, "watch", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		conds, _ := out["conditions"].([]map[string]any)
		if len(conds) != 1 {
			t.Fatalf("conditions: %v", out)
		}
		return fmt.Sprint(conds[0]["reading"])
	}
	if got := reading(reader(system.TriggerPath)); got != "withheld" {
		t.Errorf("a reader of the trigger alone: reading %q, want withheld", got)
	}
	if got := reading(reader(system.TriggerPath, "/test")); got == "withheld" || got == "" {
		t.Errorf("control: a reader of the link too: reading %q", got)
	}
}
