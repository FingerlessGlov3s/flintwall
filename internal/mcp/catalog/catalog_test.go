package catalog

import (
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/mcp/proto"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// internalID is the repo's pattern for ids no user may see (decision, review, test and question ids).
var internalID = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])((?:[ADNS]-[0-9]+|R[0-9]{2}-[0-9]+|T-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]+|[A-Z]{2,}(?:-[A-Z]+)*-[0-9]+))\b`)

func userIDs(s string) []string {
	var out []string
	for _, m := range internalID.FindAllStringSubmatch(s, -1) {
		if !strings.HasPrefix(m[1], "E-") && !strings.HasPrefix(m[1], "W-") {
			out = append(out, m[1])
		}
	}
	return out
}

func registry(t *testing.T) *schema.Registry {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// Every tool is a valid definition with a title, a description and hints, and its hints agree with
// what it does: a tool that asks to confirm is never read-only, a read-only tool is idempotent, and
// the hints never claim less than the tool can do.
func TestToolDefinitions(t *testing.T) {
	reg := registry(t)
	specs := Tools(reg)
	seen := map[string]bool{}
	for i, s := range specs {
		tl := s.Tool
		if err := proto.ValidateTool(tl); err != nil {
			t.Errorf("%s: %v", tl.Name, err)
		}
		if seen[tl.Name] {
			t.Errorf("%s: twice", tl.Name)
		}
		seen[tl.Name] = true
		if i > 0 && specs[i-1].Tool.Name >= tl.Name {
			t.Errorf("not in name order at %s", tl.Name)
		}
		if tl.Title == "" || len(tl.Description) < 40 || tl.Annotations == nil || tl.Annotations.ReadOnlyHint == nil || tl.Annotations.IdempotentHint == nil {
			t.Errorf("%s: needs a title, a description and hints", tl.Name)
			continue
		}
		ro := *tl.Annotations.ReadOnlyHint
		if ro && s.Confirm != ConfirmNever {
			t.Errorf("%s: read-only and asks to confirm", tl.Name)
		}
		if ro && !*tl.Annotations.IdempotentHint {
			t.Errorf("%s: read-only but not idempotent", tl.Name)
		}
		if !ro && tl.Annotations.DestructiveHint == nil {
			t.Errorf("%s: writes, with no destructive hint", tl.Name)
		}
		if s.Confirm != ConfirmNever && !*tl.Annotations.DestructiveHint {
			t.Errorf("%s: asks to confirm, so it is destructive", tl.Name)
		}
		if ro && s.Perm != PermRead && s.Perm != PermWrite && s.Perm != PermCommit {
			t.Errorf("%s: read-only tool needs %s", tl.Name, s.Perm)
		}
		if len(s.Routes) == 0 {
			t.Errorf("%s: names no REST route", tl.Name)
		}
		for _, text := range []string{tl.Title, tl.Description, string(tl.InputSchema)} {
			if ids := userIDs(text); len(ids) > 0 {
				t.Errorf("%s: internal ids in user text: %v", tl.Name, ids)
			}
		}
	}
	// The write tools that apply something, and only those, ask.
	want := map[string]string{"fw_commit": ConfirmUnlessDryRun, "fw_rollback": ConfirmUnlessDryRun, "fw_delete": ConfirmAlways, "fw_action": ConfirmByAction, "fw_safe_mode": ConfirmChanging}
	for _, s := range specs {
		if s.Confirm != want[s.Tool.Name] {
			t.Errorf("%s: confirm %q, want %q", s.Tool.Name, s.Confirm, want[s.Tool.Name])
		}
	}
	for _, text := range []string{Instructions, Reference(reg)} {
		if ids := userIDs(text); len(ids) > 0 {
			t.Errorf("internal ids in user text: %v", ids)
		}
	}
	for _, p := range Prompts {
		args := map[string]string{}
		for _, a := range p.Arguments {
			args[a.Name] = "x"
		}
		txt, ok := PromptText(p.Name, args)
		if !ok || !strings.Contains(txt, "fw_") || len(userIDs(txt)) > 0 {
			t.Errorf("prompt %s: %q", p.Name, txt)
		}
		if len(p.Arguments) > 0 {
			if _, ok := PromptText(p.Name, map[string]string{}); ok {
				t.Errorf("prompt %s: filled in with its required arguments missing", p.Name)
			}
		}
	}
}

// fw_action's hints come from the registry's actions: it is destructive because some action is, and
// not read-only because some action is not. An action's own hints follow its impact.
func TestActionHintsFollowTheRegistry(t *testing.T) {
	reg := registry(t)
	st := Actions(reg)
	if st.Disrupt == 0 || st.Destroy == 0 || st.ReadOnly == 0 || st.ReadOnly == st.Actions {
		t.Fatalf("the product's registry should have every kind of action: %+v", st)
	}
	var act Spec
	for _, s := range Tools(reg) {
		if s.Tool.Name == "fw_action" {
			act = s
		}
	}
	if *act.Tool.Annotations.ReadOnlyHint || !*act.Tool.Annotations.DestructiveHint {
		t.Errorf("fw_action hints: %+v", act.Tool.Annotations)
	}
	for _, c := range []struct {
		a                  schema.ActionMeta
		ro, destr, confirm bool
	}{
		{schema.ActionMeta{ReadOnly: true}, true, false, false},
		{schema.ActionMeta{}, false, false, false},
		{schema.ActionMeta{Impact: schema.ImpactDisrupts}, false, true, true},
		{schema.ActionMeta{Impact: schema.ImpactDestroys}, false, true, true},
	} {
		h := ActionHints(c.a)
		if *h.ReadOnlyHint != c.ro || (h.DestructiveHint != nil && *h.DestructiveHint) != c.destr || ActionNeedsConfirm(c.a) != c.confirm {
			t.Errorf("%+v: hints %+v confirm %v", c.a, h, ActionNeedsConfirm(c.a))
		}
	}
}
