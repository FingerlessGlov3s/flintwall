//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// replicaAudits is how many entries of the audit log are a replicated tree going into a candidate.
func replicaAudits(b *Box) int {
	n := 0
	ents, _ := b.Get("/rest/audit?limit=100000")["entries"].([]any)
	for _, e := range ents {
		if m, ok := e.(obj); ok && fmt.Sprint(m["event"]) == "config.replica" {
			n++
		}
	}
	return n
}

// On real daemons of a pair built with -tags schematest, once with the sync link on
// IPv4 and once on IPv6: the older box (schema 1) is the config primary and the newer (schema 2) the
// secondary, as a pair is while its standby has been updated first.
//
//	Both read config-in-sync true while the versions differ (the two hash differently), before and after
//	a commit on the primary; the secondary has the commit; the primary does not send its tree again; and
//	the secondary makes no candidate and no audit entry for a tree it already holds.
//
// Controls: the audit entries of the commit itself are counted (a real change is audited); and the
// reverse pair, the newer box the primary, reads false on both, as it is: the older box cannot take it.
func TestR8HAMixedSchemaReadsInSync(t *testing.T) {
	for _, fam := range []struct {
		name  string
		sync6 bool
	}{{"ipv4", false}, {"ipv6", true}} {
		t.Run(fam.name, func(t *testing.T) { r8MixedInSync(t, fam.sync6) })
	}
}

func r8MixedInSync(t *testing.T, sync6 bool) {
	bin := requireLab(t)
	st := filepath.Join(bin, "flintwalld-schematest")
	if _, err := os.Stat(st); err != nil {
		prereq(t, "no flintwalld-schematest in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it with -tags schematest")
	}
	p := newSchemaPair(t, bin, st, "1", "2", sync6) // A the older primary, B the newer secondary
	inSync := func(b *Box) string {
		s, _ := b.Status("/system/ha/status", "")["config-in-sync"].(string)
		return s
	}
	both := func() bool { return inSync(p.a) == "true" && inSync(p.b) == "true" }
	eventually(t, 60*time.Second, "both read config-in-sync true on two schema versions", both)
	before := replicaAudits(p.b)
	x := p.a.Begin()
	x.Add("/firewall/zone", obj{"name": "MIXED", "interfaces": []string{"dmz0"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the commit on A: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 60*time.Second, "B has the commit and both read in sync", func() bool {
		for _, r := range p.b.Rows("/rest/firewall/zone") {
			if r["name"] == "MIXED" {
				return both()
			}
		}
		return false
	})
	settled := replicaAudits(p.b)
	if settled <= before {
		t.Errorf("control: a real change is not in the audit log (%d, then %d)", before, settled)
	}
	// Four resend intervals with nothing changed: nothing more is made.
	time.Sleep(45 * time.Second)
	if after := replicaAudits(p.b); after != settled {
		t.Errorf("the secondary audited %d more replicated trees over 45 s with nothing changed", after-settled)
	}
	if !both() {
		t.Errorf("the pair stopped reading in sync: A %s, B %s", inSync(p.a), inSync(p.b))
	}
	if s, _ := p.b.Status("/system/ha/status", "")["sync-blocked"].(string); s != "" {
		t.Errorf("sync-blocked on B: %s", s)
	}
	if s, _ := p.a.Status("/system/ha/status", "")["sync-blocked"].(string); s != "" {
		t.Errorf("sync-blocked on A: %s", s)
	}
}

// The reverse pair on its own (the newer box the primary): truthfully not in sync on both boxes, as the
// older secondary cannot take its tree (E-HA-52). The control is the pair above, which reads true.
func TestR8HAReverseMixedSchemaReadsNotInSync(t *testing.T) {
	for _, fam := range []struct {
		name  string
		sync6 bool
	}{{"ipv4", false}, {"ipv6", true}} {
		t.Run(fam.name, func(t *testing.T) { r8ReverseNotInSync(t, fam.sync6) })
	}
}

func r8ReverseNotInSync(t *testing.T, sync6 bool) {
	bin := requireLab(t)
	st := filepath.Join(bin, "flintwalld-schematest")
	if _, err := os.Stat(st); err != nil {
		prereq(t, "no flintwalld-schematest in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it with -tags schematest")
	}
	inSync := func(b *Box) string {
		s, _ := b.Status("/system/ha/status", "")["config-in-sync"].(string)
		return s
	}
	// The reverse: the newer box the primary is truthfully not in sync, on both.
	q := newSchemaPair(t, bin, st, "2", "1", sync6)
	y := q.a.Begin()
	y.Add("/firewall/zone", obj{"name": "NEWER", "interfaces": []string{"dmz0"}})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("the commit on the newer primary: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 30*time.Second, "the older secondary is blocked", func() bool {
		s, _ := q.b.Status("/system/ha/status", "")["sync-blocked"].(string)
		return strings.Contains(s, "E-HA-52")
	})
	if inSync(q.a) == "true" || inSync(q.b) == "true" {
		t.Errorf("a pair whose secondary cannot take the primary's tree reads in sync: A %s, B %s", inSync(q.a), inSync(q.b))
	}
}
