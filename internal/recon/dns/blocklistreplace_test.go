package dns

import (
	"testing"
	"time"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// T-MCP-17, A-5751 (MCP-25): a blocklist's failure alarm is by its name, so one commit that removes a blocklist and adds
// one of the same name gave both feeds one alarm. Every pass took it away for the removed feed, until Settle,
// which took it away again: the new feed's failure was hidden. The policy: an alarm stays while the feed that
// raised it stands, and goes with that feed. Controls: the new feed's alarm goes when it fetches well, and the
// removed feed's own alarm goes with it when no row of its name is left.
func TestABlocklistReplacedInOneCommitKeepsTheNewFeedsAlarm(t *testing.T) {
	w := newFeedWorld(t)
	const key = "dns-blocklist-failed:ads"
	alarmed := func() bool {
		for _, a := range w.s.blocklistAlerts() {
			if a.Kind == key {
				return true
			}
		}
		return false
	}
	waitFeed := func(id, what string, ok func(m *feedMeta) bool) {
		t.Helper()
		for i := 0; i < 500; i++ {
			w.s.bl.mu.Lock()
			m := w.s.bl.feeds[id]
			done := m != nil && !m.busy && ok(m)
			w.s.bl.mu.Unlock()
			if done {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	w.run(w.cfg)
	w.wait("the first fetch", func(m *feedMeta) bool { return m.HaveData })

	// The row removed and one of its name added, at a url that fails.
	failing := cfg(t, map[string][]map[string]any{dnss.BlocklistPath: {{"name": "ads", "url": w.bad.URL, "format": "domains", "allow-http": true}}})
	newID := failing.Rows(dnss.BlocklistPath)[0].ID
	if newID == w.id {
		t.Fatal("control: the new row has the old row's id")
	}
	w.run(failing)
	waitFeed(newID, "the new feed's failing fetch", func(m *feedMeta) bool { return m.LastError != "" })
	if !alarmed() {
		t.Fatal("the new feed's failure raised no alarm")
	}
	// The next pass, and the commit made final: the alarm is the new feed's, and stays.
	w.run(failing)
	if !alarmed() {
		t.Error("a pass took away the new feed's alarm for the removed feed of its name")
	}
	w.settle()
	if !alarmed() {
		t.Error("settling the removed feed took away the new feed's alarm")
	}

	// Control: the new feed fetching well clears it.
	good := w.cfg.Edit()
	good.Delete(dnss.BlocklistPath, w.id)
	r, _ := failing.Row(dnss.BlocklistPath, newID)
	v, _ := dnss.Blocklist.Field("url").Type.Normalize(w.good.URL)
	good.Put(dnss.BlocklistPath, r.With("url", v))
	w.s.bl.mu.Lock()
	w.s.bl.feeds[newID].NextFetch = time.Time{}
	w.s.bl.mu.Unlock()
	fixed := good.Done()
	w.run(fixed)
	waitFeed(newID, "the new feed's good fetch", func(m *feedMeta) bool { return m.LastError == "" && m.HaveData })
	if alarmed() {
		t.Error("control: the alarm stays after the new feed fetched well")
	}

	// Control: a feed's own alarm goes with its row when no row of its name is left.
	w.run(failing)
	w.s.bl.mu.Lock()
	w.s.bl.feeds[newID].NextFetch = time.Time{}
	w.s.bl.mu.Unlock()
	w.run(failing)
	waitFeed(newID, "the failing fetch again", func(m *feedMeta) bool { return m.LastError != "" })
	if !alarmed() {
		t.Fatal("control: no alarm for the failing feed")
	}
	empty := failing.Edit()
	empty.Delete(dnss.BlocklistPath, newID)
	w.run(empty.Done())
	if alarmed() {
		t.Error("control: the removed feed's alarm stays with no row of its name")
	}
}
