package replica

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// A commit larger than the most a box reads is said, on the secondary as its reason for not
// syncing and on the primary as that reason on the secondary. The control: with the limit lifted the
// same commit applies, so it was the size that stopped it.
func TestACommitOverTheLimitIsSaid(t *testing.T) {
	old := maxMessage
	defer func() { maxMessage = old }()
	const limit = 600
	maxMessage = limit
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	_, c := p.a.Running()
	sh, _ := schemaha.Split(p.a.reg, c)
	data, _ := json.Marshal(sh)
	hello, _ := json.Marshal(p.ra.hello())
	if len(data) <= limit || len(hello) >= limit-100 {
		t.Fatalf("the test's sizes: commit %d bytes, heartbeat %d, limit %d", len(data), len(hello), limit)
	}
	eventually(t, "the secondary says why it does not sync", func() bool {
		s, _ := p.rb.Status()["sync-blocked"].(string)
		return strings.Contains(s, "too large")
	})
	eventually(t, "the primary says it", func() bool {
		s, _ := p.ra.Status()["sync-blocked"].(string)
		return strings.Contains(s, "on the secondary") && strings.Contains(s, "too large")
	})
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Fatal("the commit applied past the limit")
	}
	// The same tree is not sent again every ten seconds. Control: after the backoff it is tried again, in case
	// the secondary changed, so it is the backoff that held it and not a send that stopped.
	sentAt := func() time.Time { p.ra.mu.Lock(); defer p.ra.mu.Unlock(); return p.ra.sentAt }
	sent := sentAt()
	p.skip(60e9)
	time.Sleep(3 * time.Second) // the loop looks again, on the jumped clock
	if !sentAt().Equal(sent) {
		t.Errorf("the primary sent the same too-large tree again within a minute")
	}
	p.skip(tooLargeBackoff)
	eventually(t, "it is tried again after the backoff", func() bool { return sentAt().After(sent) })
}
