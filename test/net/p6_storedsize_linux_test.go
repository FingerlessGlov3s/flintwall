package nettest

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// A-3163: a config of more than a million JSON values, committed through the real daemon, is
// read back by the next start. Before the fix the commit applied and the core then ended at "opening the
// stores" with no API. 262 alias lists of 4,000 entries, both families, make about 1.05 million values.
// The control is the box's first start, before any commit, on no config at all (it must come up, or the
// restart proves nothing), and the guard that the stored file is over the limit; the count of the stored
// values is read from the commit's own file, not taken from the test's arithmetic. It counts every JSON
// token of the largest file under the commit log, keys and brackets included, so it reads higher than the
// decoder's count of values; the config is 4.8% over the limit by the test's own arithmetic, so the guard
// is looser than its message reads.
func TestStoredConfigOverTheBodyValueLimitStartsAgain(t *testing.T) {
	b := newFWBox(t, "storedsize") // the alias lists are a firewall object
	b.Start()
	const lists, perList = 262, 4000
	for start := 0; start < lists; start += 20 {
		x := b.Begin()
		for i := start; i < start+20 && i < lists; i++ {
			entries := make([]string, perList)
			for j := range entries {
				if j%2 == 0 {
					entries[j] = fmt.Sprintf("198.18.%d.%d", (i*perList+j)/2/250%250, (i*perList+j)/2%250+1)
				} else {
					entries[j] = fmt.Sprintf("2001:db8:%x:%x::1", i, j)
				}
			}
			x.Add("/firewall/alias-list", obj{"name": fmt.Sprintf("l%03d", i), "type": "host", "entries": entries})
		}
		x.Commit()
	}
	if n := storedValues(t, b); n <= schema.MaxDecodeValues {
		t.Fatalf("the stored config holds %d values, not over the %d the body limit allows: the test proves nothing", n, schema.MaxDecodeValues)
	} else {
		t.Logf("the running config holds %d JSON values", n)
	}
	before := len(b.Rows("/rest/firewall/alias-list"))
	b.Kill()
	b.Start() // the daemon must come up and answer
	if got := len(b.Rows("/rest/firewall/alias-list")); got != before || got == 0 {
		t.Errorf("after the restart %d alias lists, before it %d", got, before)
	}
	if b.revisions() < 2 {
		t.Error("history lost its revisions")
	}
}

// A-3208: a commit that would take the stored config over MaxStoredConfigBytes is refused
// with E-CONFIG-SIZE on a real daemon, and the box that refused it still holds what it had: the last
// applied commit's lists read back, a small commit applies after rows are removed (the control), and the
// daemon killed and started again comes up with them. Then the small start (TEST-COST-SHAPE-1 (4)): a box
// started once more on a small committed config comes up with it.
func TestStoredConfigOverTheStoredBoundIsRefused(t *testing.T) {
	b := newFWBox(t, "storedbound")
	b.Start()
	const perList = 4000
	mk := func(i int) obj {
		entries := make([]string, perList)
		for j := range entries {
			if j%2 == 0 {
				entries[j] = fmt.Sprintf("198.18.%d.%d", (i*perList+j)/2/250%250, (i*perList+j)/2%250+1)
			} else {
				entries[j] = fmt.Sprintf("2001:db8:%x:%x::1", i, j)
			}
		}
		return obj{"name": fmt.Sprintf("l%04d", i), "type": "host", "entries": entries}
	}
	applied, refusedAt := 0, -1
	var refusal *Report
	for start := 0; start < 1500 && refusedAt < 0; start += 20 {
		x := b.Begin()
		for i := start; i < start+20; i++ {
			x.Add("/firewall/alias-list", mk(i))
		}
		r := x.commitAcked()
		if r.Status == "applied" || r.Status == "no-change" {
			applied = start + 20
			continue
		}
		refusedAt, refusal = start, r
	}
	if refusedAt < 0 {
		t.Fatalf("1,500 lists of %d entries were all accepted: the stored-size bound did not stop them", perList)
	}
	found := false
	for _, p := range refusal.Problems {
		if p.Code == "E-CONFIG-SIZE" {
			found = true
			t.Logf("refused after %d lists: %s", applied, p.Message)
		}
	}
	if !found {
		t.Fatalf("a commit over the bound said %s, not E-CONFIG-SIZE: %s", refusal.Status, refusal.raw)
	}
	if got := len(b.Rows("/rest/firewall/alias-list")); got != applied {
		t.Errorf("after the refusal the box lists %d alias lists, the applied commits made %d", got, applied)
	}
	// Control: take twenty lists away and a small commit applies, and the box starts again with them.
	x := b.Begin()
	for i := applied - 20; i < applied; i++ {
		x.Del("/firewall/alias-list", fmt.Sprintf("l%04d", i))
	}
	x.Add("/firewall/alias-list", obj{"name": "small", "type": "host", "entries": []string{"192.0.2.1", "2001:db8::1"}})
	x.Commit()
	want := len(b.Rows("/rest/firewall/alias-list"))
	b.Kill()
	b.Start()
	if got := len(b.Rows("/rest/firewall/alias-list")); got != want || want != applied-20+1 {
		t.Errorf("after the restart %d alias lists, before it %d (expected %d)", got, want, applied-20+1)
	}
}

// TEST-COST-SHAPE-1 (4): the box started once more on a small committed config comes up and lists it.
func TestSmallCommittedConfigStartsAgain(t *testing.T) {
	b := newFWBox(t, "smallstart")
	b.Start()
	b.One("/firewall/alias-list", obj{"name": "small", "type": "host", "entries": []string{"192.0.2.1", "2001:db8::1"}})
	b.Kill()
	b.Start()
	rows := b.Rows("/rest/firewall/alias-list")
	if len(rows) != 1 || rows[0]["name"] != "small" {
		t.Errorf("after the restart the lists are %v", rows)
	}
}

// storedValues counts the JSON tokens (values, keys and brackets) of the largest stored snapshot under the box's commit log.
func storedValues(t *testing.T, b *Box) int {
	t.Helper()
	var best string
	var size int64
	filepath.Walk(filepath.Join(b.dir, "root", "config", "commits"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && info.Size() > size {
			best, size = p, info.Size()
		}
		return nil
	})
	f, err := os.Open(best)
	if err != nil {
		t.Fatalf("no commit file: %v", err)
	}
	defer f.Close()
	// The record file holds the snapshot as a JSON string or object; count every token of the document.
	dec := json.NewDecoder(f)
	n := 0
	for {
		if _, err := dec.Token(); err != nil {
			if err != io.EOF {
				t.Fatalf("reading %s: %v", best, err)
			}
			return n
		}
		n++
	}
}

// A-3208, the standby: 262 alias lists of 4,000 entries (over a million JSON values, over
// the old value limit) committed on the active box of a pair are read by the standby's own replica
// decoder, which now has no value count. The standby lists all 262, the pair's peer state stays up, and the
// standby's core started again reads the same config from its disk. The control is the first batch, which
// is under the old limit and replicates as before.
func TestAStandbyReadsAReplicatedConfigOverTheOldValueLimit(t *testing.T) {
	p := newHAPair(t, nil)
	eventually(t, 30*time.Second, "A takeover-ready and both see each other", func() bool {
		st := p.a.Status("/system/ha/status", "")
		return strings.HasPrefix(fmt.Sprint(st["takeover-ready"]), "true") && st["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up"
	})
	const lists, perList = 262, 4000
	count := func(b *Box) int { return len(b.Rows("/rest/firewall/alias-list")) }
	for start := 0; start < lists; start += 20 {
		x := p.a.Begin()
		for i := start; i < start+20 && i < lists; i++ {
			entries := make([]string, perList)
			for j := range entries {
				if j%2 == 0 {
					entries[j] = fmt.Sprintf("198.18.%d.%d", (i*perList+j)/2/250%250, (i*perList+j)/2%250+1)
				} else {
					entries[j] = fmt.Sprintf("2001:db8:%x:%x::1", i, j)
				}
			}
			x.Add("/firewall/alias-list", obj{"name": fmt.Sprintf("l%03d", i), "type": "host", "entries": entries})
		}
		x.Commit()
		if start == 0 {
			eventually(t, 60*time.Second, "the first batch (under the old limit) on the standby", func() bool { return count(p.b) == 20 })
		}
	}
	if n := storedValues(t, p.a); n <= schema.MaxDecodeValues {
		t.Fatalf("the active's stored config holds %d values, not over the %d: the test proves nothing", n, schema.MaxDecodeValues)
	}
	eventually(t, 180*time.Second, "all 262 lists on the standby", func() bool { return count(p.b) == lists })
	if st := p.b.Status("/system/ha/status", ""); st["peer-state"] != "up" {
		t.Errorf("the standby's view of the pair after the large config: %v", st)
	}
	p.b.Stop()
	p.b.Start()
	eventually(t, 120*time.Second, "all 262 lists on the standby after its core started again", func() bool { return count(p.b) == lists })
}
