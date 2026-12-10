package replica

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeEnrol is a box's TOTP enrolments as the replicator sees them: a version and a value for each user,
// and the newer version wins, as the engine's merge does.
type fakeEnrol struct {
	mu     sync.Mutex
	m      map[string]fakeRec
	merges int
	syncs  int // EnrolmentSync calls: it reads every secret, so a settled pair does not make them
	fail   error
}

type fakeRec struct {
	Ver int    `json:"ver"`
	Val string `json:"val"`
}

func (f *fakeEnrol) hashLocked() string {
	var ks []string
	for u, r := range f.m {
		ks = append(ks, u+"="+r.Val+"@"+string(rune('0'+r.Ver)))
	}
	sort.Strings(ks)
	return strings.Join(ks, ";")
}

func (f *fakeEnrol) EnrolmentHash() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return "h:" + f.hashLocked(), nil
}

func (f *fakeEnrol) EnrolmentSync() ([]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs++
	d, err := json.Marshal(f.m)
	return d, "h:" + f.hashLocked(), err
}

func (f *fakeEnrol) MergeEnrolments(_ context.Context, data []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.merges++
	if f.fail != nil {
		return 0, f.fail
	}
	var in map[string]fakeRec
	if err := json.Unmarshal(data, &in); err != nil {
		return 0, err
	}
	n := 0
	for u, r := range in {
		if cur, ok := f.m[u]; !ok || r.Ver > cur.Ver {
			f.m[u] = r
			n++
		}
	}
	return n, nil
}

func (f *fakeEnrol) put(u string, ver int, val string) {
	f.mu.Lock()
	f.m[u] = fakeRec{ver, val}
	f.mu.Unlock()
}

func (f *fakeEnrol) get(u string) fakeRec { f.mu.Lock(); defer f.mu.Unlock(); return f.m[u] }

func (f *fakeEnrol) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.merges }

func (f *fakeEnrol) syncCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.syncs }

// SECUSER-12: the enrolments travel over the pair's channel in both directions, whichever box has the
// newer one, and the boxes settle: after they agree nothing more is sent. The controls: an enrolment
// already on both is not sent again, and a merge that fails is said in totp-sync, and mends.
func TestEnrolmentsTravelBothWays(t *testing.T) {
	for _, lo := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(lo, func(t *testing.T) {
			testLoopback = lo
			defer func() { testLoopback = "127.0.0.1:0" }()
			enrolmentsTravel(t)
		})
	}
}

func enrolmentsTravel(t *testing.T) {
	ea, eb := &fakeEnrol{m: map[string]fakeRec{}}, &fakeEnrol{m: map[string]fakeRec{}}
	pairEnrol = [2]Enrolments{ea, eb}
	defer func() { pairEnrol = [2]Enrolments{} }()
	p := newPair(t, good, goodA)
	eventually(t, "each hears the other", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	// Made on the primary: reaches the secondary.
	ea.put("alice", 1, "secret-1")
	eventually(t, "B has alice's enrolment", func() bool { return eb.get("alice").Val == "secret-1" })
	// Made on the secondary, which takes the login when it is the active box: reaches the primary.
	eb.put("bob", 1, "secret-b")
	eventually(t, "A has bob's enrolment", func() bool { return ea.get("bob").Val == "secret-b" })
	// A newer version of alice's on B wins over A's older one.
	eb.put("alice", 2, "secret-2")
	eventually(t, "A has alice's newer enrolment", func() bool { return ea.get("alice").Val == "secret-2" })
	// Settled: no more merges while nothing changes (the control for a loop between the boxes).
	time.Sleep(2 * time.Second)
	before, syncsBefore := ea.count()+eb.count(), ea.syncCount()+eb.syncCount()
	time.Sleep(4 * time.Second)
	if after := ea.count() + eb.count(); after != before {
		t.Errorf("%d merges while nothing changed", after-before)
	}
	// The set, with every secret decrypted, is built only when the peer's hash differs.
	if after := ea.syncCount() + eb.syncCount(); after != syncsBefore {
		t.Errorf("%d enrolment sets built while nothing changed", after-syncsBefore)
	}
	if st := p.ra.Status()["totp-sync"]; st != "ok" {
		t.Errorf("totp-sync on A: %v", st)
	}
	// A merge that fails is said, and the next that works clears it.
	eb.mu.Lock()
	eb.fail = context.DeadlineExceeded
	eb.mu.Unlock()
	ea.put("carol", 1, "secret-c")
	eventually(t, "B says its merge failed", func() bool { return strings.Contains(p.rb.Status()["totp-sync"].(string), "didn't merge") })
	eb.mu.Lock()
	eb.fail = nil
	eb.mu.Unlock()
	p.skip(15 * time.Second) // the same pair of hashes is sent again after ten seconds
	eventually(t, "B has carol's enrolment", func() bool { return eb.get("carol").Val == "secret-c" })
	eventually(t, "B's status is ok again", func() bool { return p.rb.Status()["totp-sync"] == "ok" })
}
