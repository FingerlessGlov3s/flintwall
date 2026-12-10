//go:build linux

package nettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// watchNft records every nftables event in a namespace, with `nft monitor`, in the order the kernel
// sent them. Waiting for its first event proves it is running.
func watchNft(t testing.TB, n *NS) (stop func() []string) {
	t.Helper()
	// nft buffers its output when it is not a terminal, so it is run unbuffered.
	if _, err := exec.LookPath("stdbuf"); err != nil {
		prereq(t, "stdbuf is needed to read nft monitor as it happens")
	}
	file := filepath.Join(t.TempDir(), "nft-monitor.txt")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", n.Name, "stdbuf", "-o0", "nft", "monitor")
	cmd.Stdout = f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// An event of our own, made until it is seen: one made before the monitor has subscribed is missed.
	eventually(t, 5*time.Second, "nft monitor to be listening", func() bool {
		n.Try("nft", "delete", "table", "inet", "monitor_probe")
		n.Try("nft", "add", "table", "inet", "monitor_probe")
		time.Sleep(100 * time.Millisecond)
		data, _ := os.ReadFile(file)
		return strings.Contains(string(data), "monitor_probe")
	})
	n.Try("nft", "delete", "table", "inet", "monitor_probe")
	time.Sleep(200 * time.Millisecond)
	return func() []string {
		time.Sleep(300 * time.Millisecond)
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		data, _ := os.ReadFile(file)
		var out []string
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.Contains(l, "monitor_probe") {
				out = append(out, l)
			}
		}
		return out
	}
}

// ruleEvent is a rule written to the flintwall table. setsDone is the end of the daemon's own
// transaction on the sets: the kernel ends each transaction with a "new generation" line naming the
// process that made it, and the daemon is the only one that fills an alias's set. The elements nft
// monitor prints for a flush of an interval set are not always there, so the transaction's end is the
// event that is read.
var (
	ruleEvent = regexp.MustCompile(`^(add|delete) rule inet flintwall `)
	setsDone  = regexp.MustCompile(`^# new generation \d+ by process \d+ \(flintwalld\)`)
)

// lastIndex and firstIndex find a line in the events, or -1.
func lastIndex(events []string, re *regexp.Regexp) int {
	for i := len(events) - 1; i >= 0; i-- {
		if re.MatchString(events[i]) {
			return i
		}
	}
	return -1
}

func firstIndex(events []string, re *regexp.Regexp) int {
	for i, e := range events {
		if re.MatchString(e) {
			return i
		}
	}
	return -1
}

// orderViolation says what is wrong with the order of a commit's events when a set is emptied and
// the rules change in it: the set's transaction must come after the last rule is written (A-94).
// Empty when the order is right.
func orderViolation(events []string) string {
	rule, empty := lastIndex(events, ruleEvent), firstIndex(events, setsDone)
	switch {
	case rule < 0:
		return "no rule event: the commit changed no rule, so the order can't be told"
	case empty < 0:
		return "no transaction by the daemon on the sets: nothing was emptied"
	case empty < rule:
		return "the sets were changed (event " + strconv.Itoa(empty) + ") before the last rule was written (event " + strconv.Itoa(rule) + ")"
	}
	return ""
}

// T-FWORD-1: a commit that changes a rule and empties the alias the old rule used, watched
// with nft monitor, empties the set after the rules, on each family. It runs twice: with the daemon's
// record of the set's contents (an ordinary difference that only deletes), and after a restart, when
// the contents are unknown and the plan is a flush with nothing to add (the case this test is about).
// The control for the watching is the order itself, checked against a deliberately reversed pair of
// transactions made by hand, which the same check has to call wrong; and the end state is read back:
// the set is empty and the client, who was blocked, now passes (the positive control for the drop).
func TestSetEmptiedAfterTheRules(t *testing.T) {
	for _, v := range []struct {
		name         string
		restart, big bool
	}{{"a difference", false, false}, {"after a restart", true, false}, {"a large set after a restart", true, true}} {
		restart, big := v.restart, v.big
		t.Run(v.name, func(t *testing.T) {
			l := newAliasLab(t)
			x := l.b.Begin()
			// The large one is a nested alias of four, each of 3,000 ranges, so each family's set holds
			// over 6,000, past what the daemon reads back on every pass, and the delete is a large one.
			parts := []string{"blk"}
			if big {
				parts = []string{"p4a", "p4b", "p6a", "p6b"}
				x.Add("/firewall/alias-list", obj{"name": "p4a", "type": "network", "entries": append(bigFeed(fams[0], 0, 3000), l.lan.addr4+"/32")})
				x.Add("/firewall/alias-list", obj{"name": "p4b", "type": "network", "entries": bigFeed(fams[0], 3000, 3000)})
				x.Add("/firewall/alias-list", obj{"name": "p6a", "type": "network", "entries": append(bigFeed(fams[1], 0, 3000), l.lan.addr6+"/128")})
				x.Add("/firewall/alias-list", obj{"name": "p6b", "type": "network", "entries": bigFeed(fams[1], 3000, 3000)})
				x.Add("/firewall/alias-list", obj{"name": "blk", "type": "nested", "members": parts})
			} else {
				x.Add("/firewall/alias-list", obj{"name": "blk", "type": "host", "entries": []string{l.lan.addr4, l.lan.addr6}})
			}
			drop := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "blk", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "action": "drop", "name": "block"})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "pass"})
			x.apply()
			// Before: the alias decides. The client is blocked on 443 on both families, and the control
			// port 80 on the same path is open, so a block is the drop and not the path.
			for _, f := range fams {
				l.checkAccept(t, f, "before: the alias's drop holds", false)
				if got := nftSet(t, l.b.NS, "l_blk_v"+f.pick("4", "6")); !strings.Contains(got, l.lan.addr(f)) {
					t.Fatalf("%s: the set doesn't hold the client before the commit, so emptying it proves nothing:\n%s", f.name, got)
				}
			}
			if restart {
				l.b.Stop()
				l.b.Start()
				eventually(t, 30*time.Second, "the daemon's back", func() bool { return l.b.revisions() > 0 })
			}
			stop := watchNft(t, l.b.NS)
			y := l.b.Begin()
			// The alias loses its data and the rule that uses it changes, in one commit. The rule keeps the
			// alias, so its set stays and is emptied, and it must be emptied after the rule is replaced.
			for _, name := range parts {
				if big || name == "blk" {
					y.Set("/firewall/alias-list", name, obj{"entries": nil})
				}
			}
			y.Set("/firewall/rule", drop, obj{"dst-port": []string{"443", "8443"}})
			rep := y.apply()
			// The plan says which kind of change each set had, so the case under test is the case run: a
			// difference that only deletes ("-N +0"). The other way to empty a set, a flush to nothing
			// ("load 0"), is what a set of unknown contents plans, and the daemon knows every set's contents
			// except after a failed apply or the failsafe, which this test cannot cause live: that case is
			// pinned by TestUnknownEmptyAliasPlansLate in internal/recon/fw, with the same break check.
			for _, fam := range []string{"4", "6"} {
				found := ""
				for _, p := range rep.Plan {
					if p.Object == "set l_blk_v"+fam {
						found = p.Detail
					}
				}
				if !strings.HasPrefix(found, "-") || !strings.HasSuffix(found, " +0") {
					t.Errorf("IPv%s: the plan for the set is %q, not a difference that only deletes", fam, found)
				}
			}
			events := stop()
			t.Logf("%d nft events in the commit", len(events))
			for _, e := range events {
				t.Log("  " + e)
			}
			if why := orderViolation(events); why != "" {
				t.Error(why)
			}
			// After: the set is empty in the kernel, read back, and with nothing in it the drop matches
			// nobody, so the client who was blocked is let in (the positive control for the drop above).
			for _, f := range fams {
				if got := nftSet(t, l.b.NS, "l_blk_v"+f.pick("4", "6")); got == "" || strings.Contains(got, l.lan.addr(f)) {
					t.Errorf("%s: the set should exist and not hold the client after the commit: %s", f.name, got)
				}
				l.checkAccept(t, f, "after: the emptied alias no longer drops", true)
			}
		})
	}
}

// The check itself has to be able to fail: a reversed pair of events is called wrong, and the right
// order is called right (positive control), with no kernel in it.
func TestSetOrderCheckCanFail(t *testing.T) {
	done := "# new generation 12 by process 99 (flintwalld)"
	rules := []string{"delete rule inet flintwall fw_forward handle 4", "add rule inet flintwall fw_forward counter", "# new generation 11 by process 98 (nft)"}
	right := append(append([]string{}, rules...), done)
	wrong := append([]string{done}, rules...)
	if why := orderViolation(right); why != "" {
		t.Errorf("the right order was called wrong: %s", why)
	}
	if orderViolation(wrong) == "" {
		t.Error("the sets changed before the rules was not called wrong")
	}
	if orderViolation(rules) == "" || orderViolation([]string{done}) == "" {
		t.Error("a missing event was not called out")
	}
}
