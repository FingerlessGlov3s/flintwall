package repotest

import (
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A client asks before an action that disturbs or destroys (Action.Impact), so an action whose name says it does
// has to declare it. The words are the ones a name uses for ending, emptying or replacing something.
var impactWords = []string{"reset", "stop", "clear", "renew", "rotate", "attach", "fire", "kill", "wipe", "purge", "flush", "revoke", "restart", "detach", "replace"}

// noImpact are the actions with such a word in the name that disturb and destroy nothing, each with why.
var noImpact = map[string]string{
	"/ip/dhcp-client renew":   "asks the server for the same lease and the address is kept while it agrees; it is the window's primary button (A-5380)",
	"/ipv6/dhcp-client renew": "asks the server for the same lease and the prefix is kept while it agrees; it is the window's primary button (A-5380)",
}

func impactProblems(objs []*schema.Object, skip map[string]string) []string {
	var out []string
	for _, o := range objs {
		for _, a := range o.Actions {
			key := o.Path + " " + a.Name
			named := false
			for _, w := range strings.FieldsFunc(a.Name, func(r rune) bool { return r == '-' }) {
				for _, iw := range impactWords {
					named = named || w == iw
				}
			}
			_, listed := skip[key]
			switch {
			case named && a.Impact == "" && !listed:
				out = append(out, key+": the name says it ends, empties or replaces something and it declares no Impact")
			case listed && (!named || a.Impact != ""):
				out = append(out, key+": listed as needing no Impact, and it is not named like one or declares one")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestActionsNamedLikeADisturbanceDeclareIt(t *testing.T) {
	for _, p := range impactProblems(all.Objects(), noImpact) {
		t.Error(p)
	}
	// Attaching a disk partitions it, which the name does not say: it declares destroys, and some object has it.
	seen := false
	for _, o := range all.Objects() {
		for _, a := range o.Actions {
			seen = seen || a.Name == "attach"
			if a.Name == "attach" && a.Impact != schema.ImpactDestroys {
				t.Errorf("%s attach partitions a disk and declares %q, not destroys", o.Path, a.Impact)
			}
		}
	}
	if !seen {
		t.Error("no attach action: the check has nothing to look at")
	}
}

// The control: a name like that with no Impact is found, one with it is not, and a stale listing is found.
func TestActionImpactCheckCanFail(t *testing.T) {
	objs := []*schema.Object{{Path: "/x", Actions: []schema.Action{
		{Name: "reset-counters"}, {Name: "stop", Impact: schema.ImpactDisrupts}, {Name: "show"}, {Name: "clear-quiet"},
	}}}
	got := strings.Join(impactProblems(objs, map[string]string{"/x show": "stale", "/x clear-quiet": "nothing is lost"}), "\n")
	for _, want := range []string{"/x reset-counters: the name", "/x show: listed"} {
		if !strings.Contains(got, want) {
			t.Errorf("not reported: %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "/x stop") || strings.Contains(got, "/x clear-quiet") {
		t.Errorf("reported what is fine:\n%s", got)
	}
}
