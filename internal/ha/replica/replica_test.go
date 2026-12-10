package replica

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// box is one side: its config, which a fake engine holds, and what applying does.
type box struct {
	mu   sync.Mutex
	reg  *schema.Registry
	rev  int
	cfg  *schema.Config
	fail error
	// migrate, when set, rewrites the config after Apply, as reading a tree from another schema version
	// does: the box then holds the same tree in another form, and so another hash (A-4091).
	migrate func(*schema.Config) *schema.Config
	// hold, when set, makes Apply wait for it (after saying so on entered), to test what happens while a
	// commit applies.
	hold    chan struct{}
	entered chan struct{}
	got     []string
	sec     map[string][]byte
	// ids are this box's identity numbers, and adopted what it took from the peer.
	ids     map[schema.PoolName]map[string]uint32
	adopted map[schema.PoolName]map[string]uint32
}

func (b *box) AllocatedIDs() map[schema.PoolName]map[string]uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ids
}
func (b *box) AdoptIDs(_ context.Context, ids map[schema.PoolName]map[string]uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(ids) > 0 {
		b.adopted = ids
	}
	return nil
}

func (b *box) Running() (int, *schema.Config) { b.mu.Lock(); defer b.mu.Unlock(); return b.rev, b.cfg }
func (b *box) Settled() bool                  { return true }
func (b *box) Apply(_ context.Context, shared *schema.Config, author, msg string) error {
	if b.hold != nil {
		b.entered <- struct{}{}
		<-b.hold
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		return b.fail
	}
	_, ov := schemaha.Split(b.reg, b.cfg)
	b.cfg = schemaha.Merge(b.reg, shared, ov)
	if b.migrate != nil {
		b.cfg = b.migrate(b.cfg)
	}
	b.rev++
	b.got = append(b.got, msg)
	return nil
}
func (b *box) Get(ref string) ([]byte, error) { return []byte("v-" + ref), nil }
func (b *box) PutAt(ref string, v []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sec[ref] = v
	return nil
}
func (b *box) set(t *testing.T, rows hatest.Rows) {
	_, c := rows.Config(t)
	b.mu.Lock()
	b.cfg, b.rev = c, b.rev+1
	b.mu.Unlock()
}

// net is an in-process network: each listen address gets a real loopback socket.
type fakeNet struct {
	mu sync.Mutex
	at map[string]string
}

// testLoopback is where the fake network's sockets are: the IPv4 loopback, or [::1] for a test of the IPv6
// path.
var testLoopback = "127.0.0.1:0"

func (n *fakeNet) listen(addr string) (net.Listener, error) {
	l, err := net.Listen("tcp", testLoopback)
	if err == nil {
		n.mu.Lock()
		n.at[addr] = l.Addr().String()
		n.mu.Unlock()
	}
	return l, err
}

func (n *fakeNet) dial(ctx context.Context, addr string) (net.Conn, error) {
	n.mu.Lock()
	real, ok := n.at[addr]
	n.mu.Unlock()
	if !ok {
		return nil, errors.New("nobody listens")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", real)
}

type pair struct {
	a, b   *box
	ra, rb *Replicator
	ia, ib *Identity
	// jump is how far ahead of the real time both replicators' Now stands. Time still passes in
	// real time, so staleness and heartbeats behave as before; a test that would wait out an
	// interval of the replicator's own clock moves it with skip instead.
	jump atomic.Int64
}

func (p *pair) now() time.Time { return time.Now().Add(time.Duration(p.jump.Load())) }

// skip moves both replicators' clock ahead by d.
func (p *pair) skip(d time.Duration) { p.jump.Add(int64(d)) }

func rowsA(pinB string) hatest.Rows {
	return hatest.Pair().Set("/system/ha", hatest.M{"peer-certificate": pinB})
}

func rowsB(pinA string) hatest.Rows {
	return hatest.Pair().
		Set("/system/ha", hatest.M{"config-role": "secondary", "peer-certificate": pinA}).
		Set("/system/ha/sync", hatest.M{"local-address": "198.51.100.2", "peer-address": "198.51.100.1"}).
		Set(hatest.LAN4, hatest.M{"priority": 90})
}

// pairSchema is the schema version each box of the next pair reads (0 is the build's): the primary's,
// then the secondary's.
var pairSchema [2]int

// pairUpdater is each box's PeerUpdater for the next pair: the primary's, then the secondary's.
var pairUpdater [2]PeerUpdater

// pairEnrol is each box's Enrolments for the next pair, nil for none.
var pairEnrol [2]Enrolments

func newPair(t *testing.T, pinA, pinB func(a, b *Identity) string) *pair {
	t.Helper()
	return newPairRIDs(t, pinA, pinB, nil, nil)
}

// newPairRIDs is newPair with each box's active-only BGP peers' router ids read from ridsA and ridsB
// for each heartbeat.
func newPairRIDs(t *testing.T, pinA, pinB func(a, b *Identity) string, ridsA, ridsB func() map[string]string) *pair {
	t.Helper()
	now := time.Now()
	ka, kb := testKeys(t), testKeys(t)
	ia, err := LoadIdentity(t.TempDir(), now, ka)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := LoadIdentity(t.TempDir(), now, kb)
	reg, _ := hatest.Pair().Config(t)
	p := &pair{a: &box{reg: reg, sec: map[string][]byte{}}, b: &box{reg: reg, sec: map[string][]byte{}}, ia: ia, ib: ib}
	p.a.set(t, rowsA(pinA(ia, ib)))
	p.b.set(t, rowsB(pinB(ia, ib)))
	n := &fakeNet{at: map[string]string{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	schemas := pairSchema
	updaters := pairUpdater
	pairEnrol := pairEnrol
	mk := func(b *box, id *Identity, keys KeyStore, r string, rids func() map[string]string) *Replicator {
		sch, upd, enr := schemas[0], updaters[0], pairEnrol[0]
		if r == "standby" {
			sch, upd, enr = schemas[1], updaters[1], pairEnrol[1]
		}
		return New(Options{Dir: t.TempDir(), Registry: reg, Schema: sch, Updater: upd, Identity: id, Keys: keys, Source: b, Applier: b, Secrets: b, Enrolments: enr, Log: log, Now: p.now,
			Local: func() Local {
				l := Local{Role: r, Priority: 100, Checks: map[string]role.CheckState{"isp": role.Up}, Running: "1.0.0", UpdateState: "idle"}
				if r == "standby" {
					l.Running = "1.1.0"
				}
				if rids != nil {
					l.RouterIDs = rids()
				}
				return l
			},
			Listen: n.listen, Dial: n.dial})
	}
	p.ra, p.rb = mk(p.a, ia, ka, "active", ridsA), mk(p.b, ib, kb, "standby", ridsB)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.ra.Run(ctx)
	go p.rb.Run(ctx)
	return p
}

func good(a, b *Identity) string  { return b.Fingerprint }
func goodA(a, b *Identity) string { return a.Fingerprint }

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("%s: never happened", what)
}

func sharedOf(b *box) string {
	_, c := b.Running()
	return schemaha.SharedHash(b.reg, c)
}

// A commit on the primary replicates; the secondary's node settings stay its own; each box sees
// the other's heartbeat.
func TestReplicates(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "each hears the other", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	if pr := p.rb.Peer(); pr.Role != "active" || pr.Checks["isp"] != role.Up {
		t.Errorf("B's view of A: %+v", pr)
	}
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "B has A's shared tree", func() bool { return sharedOf(p.a) == sharedOf(p.b) })
	_, c := p.b.Running()
	e := &schema.Effective{Registry: p.b.reg, Config: c}
	if r, _ := e.Row(schemaha.VRRPPath, hatest.LAN4); r.Get("priority").Int() != 90 {
		t.Error("B's priority, a node setting, was replaced")
	}
	if r, _ := e.Row(schemaha.VRRPPath, hatest.WAN4); r.Get("virtual-router-id").Int() != 42 {
		t.Error("the shared change didn't arrive")
	}
	if g := e.Rows(schemaha.Path)[0]; g.Get("config-role").Str() != "secondary" {
		t.Error("B's config-role was replaced")
	}
	eventually(t, "A sees B in sync", func() bool { return p.ra.Status()["config-in-sync"] == "true" })
	eventually(t, "no lag in sync", func() bool { return p.ra.Status()["replication-lag"] == "0 commits" })
	// Each box reads the other's certificate from the handshake: A has B's end, and B A's.
	for _, c := range []struct {
		r    *Replicator
		peer *Identity
	}{{p.ra, p.ib}, {p.rb, p.ia}} {
		if got, want := c.r.Status()["peer-certificate-expiry"], c.peer.NotAfter.UTC().Format(time.RFC3339); got != want {
			t.Errorf("peer-certificate-expiry %v, want %s", got, want)
		}
	}
	// A node commit on A, a revision with nothing to send: still in sync, still no lag.
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}).Set(hatest.LAN4, hatest.M{"priority": 160}))
	time.Sleep(1500 * time.Millisecond)
	if st := p.ra.Status(); st["config-in-sync"] != "true" || st["replication-lag"] != "0 commits" {
		t.Errorf("after a node commit on the primary: in sync %v, lag %v", st["config-in-sync"], st["replication-lag"])
	}
}

// The control for the pin: a box pinning the wrong certificate never connects.
func TestWrongPinRefused(t *testing.T) {
	p := newPair(t, good, func(a, b *Identity) string { return b.Fingerprint }) // B pins itself, not A
	time.Sleep(2500 * time.Millisecond)
	if p.rb.Peer().Reachable {
		t.Error("B heard A through a pin that isn't A's")
	}
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	time.Sleep(2 * time.Second)
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Error("config crossed a refused channel")
	}
}

// A secondary that can't apply is sync-blocked with the reason, and the primary says so; once it
// can, the next attempt goes through.
func TestBlockedThenRecovers(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	p.b.mu.Lock()
	p.b.fail = errors.New("E-HA-1: a test refusal")
	p.b.mu.Unlock()
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "the primary says the secondary is blocked", func() bool {
		s, _ := p.ra.Status()["sync-blocked"].(string)
		return s != ""
	})
	p.b.mu.Lock()
	p.b.fail = nil
	p.b.mu.Unlock()
	// The primary doesn't send the same tree again for 10 s of its own clock, so the secondary
	// stays behind although it can now apply. Move that clock to 2 s short of the interval, give
	// the heartbeats time to show nothing is sent (the control: a refusal that holds), then move it
	// past the interval.
	p.ra.mu.Lock()
	sent := p.ra.sentAt
	p.ra.mu.Unlock()
	p.skip(8*time.Second - p.now().Sub(sent))
	time.Sleep(1500 * time.Millisecond)
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Fatal("the secondary got the tree again before the primary's interval was up")
	}
	p.skip(2 * time.Second)
	// Real time passes too, but far less than the 10 s that is being skipped.
	for deadline := time.Now().Add(6 * time.Second); sharedOf(p.a) != sharedOf(p.b); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it didn't apply once the primary's interval was up")
		}
	}
}

// A promoted secondary has the higher epoch, and the old primary stops pushing and says diverged.
func TestPromotionStopsTheOldPrimary(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	p.rb.Promote()
	eventually(t, "A sees B's epoch", func() bool {
		p.ra.mu.Lock()
		defer p.ra.mu.Unlock()
		return p.ra.peer.Epoch == 1
	})
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "A says diverged", func() bool { s, _ := p.ra.Status()["diverged"].(string); return s != "" })
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Error("the old primary pushed past a promotion")
	}
	// A's shared config, which B doesn't have, is kept for export, once.
	time.Sleep(1500 * time.Millisecond)
	files, _ := filepath.Glob(filepath.Join(p.ra.o.Dir, "diverged", "*.json"))
	if len(files) != 1 {
		t.Fatalf("kept %d files: %v", len(files), files)
	}
	if s, _ := p.ra.Status()["diverged"].(string); !strings.Contains(s, files[0]) {
		t.Errorf("diverged doesn't say where it's kept: %s", s)
	}
	data, _ := os.ReadFile(files[0])
	var kept struct {
		Shared json.RawMessage `json:"shared"`
	}
	json.Unmarshal(data, &kept)
	shared, _, err := schema.DecodeConfig(p.a.reg, kept.Shared)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range shared.Rows(schemaha.VRRPPath) {
		found = found || r.ID == hatest.WAN4 && r.Get("virtual-router-id").Int() == 42
	}
	if !found {
		t.Error("the kept config isn't A's diverged one")
	}
}

// Two primaries: nothing replicates, and the status says why.
func TestTwoPrimaries(t *testing.T) {
	p := newPair(t, good, goodA)
	p.b.set(t, rowsB(p.ia.Fingerprint).Set("/system/ha", hatest.M{"config-role": "primary"}))
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "A says two primaries", func() bool { s, _ := p.ra.Status()["sync-blocked"].(string); return s != "" })
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Error("replicated between two primaries")
	}
}

// With config-sync=no the pair's channel still runs, nothing replicates, and config-in-sync isn't
// compared. With conntrack-sync=yes a firewall config that differs between the boxes is E-HA-47; the
// same rules, or conntrack-sync=no, are the controls.
func TestRulesetCheckWithoutConfigSync(t *testing.T) {
	p := newPair(t, good, goodA)
	off := hatest.M{"config-sync": false}
	dmz := hatest.Row{Path: "/firewall/zone", Fields: hatest.M{"name": "DMZ"}}
	p.a.set(t, rowsA(p.ib.Fingerprint).Set("/system/ha/sync", off))
	p.b.set(t, rowsB(p.ia.Fingerprint).Set("/system/ha/sync", off).With(dmz))
	mismatch := func(r *Replicator) string { m, _ := r.Status()["instance-mismatch"].(string); return m }
	eventually(t, "E-HA-47 on A", func() bool { return strings.Contains(mismatch(p.ra), "E-HA-47") })
	eventually(t, "E-HA-47 on B", func() bool { return strings.Contains(mismatch(p.rb), "E-HA-47") })
	if v := p.ra.Status()["config-in-sync"]; v != "not compared: config-sync=no" {
		t.Errorf("config-in-sync with config-sync=no: %v", v)
	}
	p.b.mu.Lock()
	got := len(p.b.got)
	p.b.mu.Unlock()
	if got != 0 {
		t.Errorf("the shared tree replicated with config-sync=no: %d commits", got)
	}
	// The same rules.
	p.a.set(t, rowsA(p.ib.Fingerprint).Set("/system/ha/sync", off).With(dmz))
	eventually(t, "E-HA-47 cleared", func() bool { return !strings.Contains(mismatch(p.ra), "E-HA-47") })
	// Different rules, conntrack-sync=no.
	p.a.set(t, rowsA(p.ib.Fingerprint).Set("/system/ha/sync", hatest.M{"config-sync": false, "conntrack-sync": false}))
	time.Sleep(2500 * time.Millisecond)
	if strings.Contains(mismatch(p.ra), "E-HA-47") {
		t.Error("E-HA-47 with conntrack-sync=no")
	}
}

// renew-pair-certificate: A's new certificate is pinned by B over the pinned connection before A
// uses it, the pair stays connected through the switch, B's status asks for the commit of the new
// pin, and once B's config names it the rotated pin is dropped. B never had to trust anything A's
// old certificate didn't announce.
func TestRenewPairCertificate(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	old := p.ra.Fingerprint()
	fp, err := p.ra.RenewCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if fp == old || p.ra.Fingerprint() != old {
		t.Fatalf("the new certificate was used before the peer pinned it")
	}
	eventually(t, "A moves to its new certificate", func() bool { return p.ra.Fingerprint() == fp })
	// Longer than a heartbeat's 3 s, so what B hears now came over a connection A made with its new
	// certificate.
	time.Sleep(4 * time.Second)
	if !p.rb.Peer().Reachable {
		t.Fatal("B doesn't hear A on its new certificate")
	}
	if s := p.rb.PinRotated(); !strings.Contains(s, fp) {
		t.Fatalf("B doesn't ask for the new pin: %q", s)
	}
	if s := p.ra.PinRotated(); s != "" {
		t.Errorf("A's pin of B didn't change: %q", s)
	}
	p.b.set(t, rowsB(fp))
	if s := p.rb.PinRotated(); s != "" {
		t.Errorf("the rotated pin outlived the commit: %q", s)
	}
	eventually(t, "still connected on the committed pin", func() bool { return p.rb.Peer().Reachable && p.ra.Peer().Reachable })
}

// The primary's identity numbers travel with its tree, for the shared tree's rows only, so a synced
// connection's marks mean the same on the secondary: on the lab they didn't, and the secondary's
// rules dropped a synced flow's replies. A node row's number stays on its box: the control.
func TestIDsTravel(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	const addrRow = "01J00000000000000000000002" // the third of hatest.Pair's rows, an /ip/address
	p.a.mu.Lock()
	p.a.ids = map[schema.PoolName]map[string]uint32{schema.PoolZone: {hatest.WAN4: 5, addrRow: 7}}
	p.a.mu.Unlock()
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "B has A's numbers", func() bool {
		p.b.mu.Lock()
		defer p.b.mu.Unlock()
		return p.b.adopted[schema.PoolZone][hatest.WAN4] == 5
	})
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	if _, ok := p.b.adopted[schema.PoolZone][addrRow]; ok {
		t.Errorf("a node row's number travelled: %v", p.b.adopted)
	}
}

// E-HA-52 (A-1398, A-1404): a secondary that reads an older schema than the primary's refuses the
// config before decoding it, for its cause; replication stops, both boxes say so, resync-config is
// refused with the same reason, and nothing was applied. The same pair with equal schemas replicates:
// the control.
func TestNewerSchemaIsRefusedWithItsCause(t *testing.T) {
	pairSchema = [2]int{2, 1}
	p := newPair(t, good, goodA)
	pairSchema = [2]int{}
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	before := sharedOf(p.b)
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "the secondary is blocked with E-HA-52", func() bool {
		s, _ := p.rb.Status()["sync-blocked"].(string)
		return strings.HasPrefix(s, "E-HA-52")
	})
	s, _ := p.rb.Status()["sync-blocked"].(string)
	if !strings.Contains(s, "schema 2") || !strings.Contains(s, "reads 1") || !strings.Contains(s, "update this box, or revert the primary") {
		t.Errorf("the reason: %q", s)
	}
	eventually(t, "the primary says so too", func() bool {
		s, _ := p.ra.Status()["sync-blocked"].(string)
		return strings.Contains(s, "E-HA-52")
	})
	if sharedOf(p.b) != before || len(p.b.got) != 0 {
		t.Error("a config from a newer schema was applied")
	}
	// resync-config is refused with the same reason while it holds, and changes nothing.
	p.rb.mu.Lock()
	epoch := p.rb.st.Epoch
	p.rb.mu.Unlock()
	err := p.rb.Resync()
	if err == nil || !strings.Contains(err.Error(), "E-HA-52") {
		t.Fatalf("resync-config: %v", err)
	}
	p.rb.mu.Lock()
	if p.rb.blocked == "" || p.rb.st.Epoch != epoch {
		t.Error("a refused resync changed the replicator")
	}
	p.rb.mu.Unlock()

	// Control: both boxes at one schema replicate, and resync-config is accepted.
	q := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return q.ra.Peer().Reachable && q.rb.Peer().Reachable })
	q.a.set(t, rowsA(q.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "the equal-schema secondary has the tree", func() bool { return sharedOf(q.a) == sharedOf(q.b) })
	if err := q.rb.Resync(); err != nil {
		t.Errorf("resync-config with equal schemas: %v", err)
	}
}

// The other order: a newer secondary takes an older primary's config. The message's schema is not
// above its own, so nothing refuses it.
func TestNewerSecondaryTakesAnOlderTree(t *testing.T) {
	pairSchema = [2]int{1, 2}
	p := newPair(t, good, goodA)
	pairSchema = [2]int{}
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	eventually(t, "the newer secondary has the tree", func() bool { return sharedOf(p.a) == sharedOf(p.b) })
	if s, _ := p.rb.Status()["sync-blocked"].(string); s != "" {
		t.Errorf("blocked: %q", s)
	}
	if s := p.rb.Status()["peer-schema-version"]; s != "1" {
		t.Errorf("peer-schema-version %v", s)
	}
}

// A rotated pin is trusted only while the configured pin is the one it rotated from. B
// holds A's renewed pin; the pin B has configured changes to another box's, and then is removed
// (unpair): A's renewed certificate stops being accepted. The control is the accept before the
// change, and a heartbeat that announces a new rotation under the new pin.
func TestRotatedPinEndsWithThePinItRotatedFrom(t *testing.T) {
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	fp, err := p.ra.RenewCertificate()
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "B pins the new certificate", func() bool { return strings.Contains(p.rb.PinRotated(), fp) })
	if err := p.rb.accept(fp); err != nil {
		t.Fatalf("control: the rotated pin is refused while the pin it rotated from is configured: %v", err)
	}
	// Another box is paired: the configured pin is now neither the old one nor the rotated one.
	other := p.ib.Fingerprint
	p.b.set(t, rowsB(other))
	if err := p.rb.accept(fp); err == nil {
		t.Error("the rotated pin is still accepted after the configured pin changed to another box's")
	}
	if s := p.rb.PinRotated(); s != "" {
		t.Errorf("PinRotated still asks for a pin of a box that is no longer the peer: %q", s)
	}
	if _, err := os.Stat(p.rb.peerNextPath()); err == nil {
		t.Error("the rotated pin's file is still on disk")
	}
	// Unpaired.
	p.rb.mu.Lock()
	p.rb.peerNext, p.rb.peerNextFrom = fp, p.ia.Fingerprint
	p.rb.mu.Unlock()
	p.b.set(t, hatest.Pair().Set("/system/ha", hatest.M{"config-role": "secondary"}).
		Set("/system/ha/sync", hatest.M{"local-address": "198.51.100.2", "peer-address": "198.51.100.1"}).
		Set(hatest.LAN4, hatest.M{"priority": 90}))
	if err := p.rb.accept(fp); err == nil {
		t.Error("the rotated pin is accepted with no pin configured")
	}
}

// migratedAs makes a box's applied tree another form of the same tree, as another schema version's
// reading is: the virtual router id of the WAN row is written as 77, which moves its hash (A-4091).
func migratedAs(reg *schema.Registry) func(*schema.Config) *schema.Config {
	return func(c *schema.Config) *schema.Config {
		v, err := reg.Object(schemaha.VRRPPath).Field("virtual-router-id").Type.Normalize(int64(77))
		if err != nil {
			panic(err)
		}
		b := c.Edit()
		for _, r := range c.Rows(schemaha.VRRPPath) {
			if r.ID == hatest.WAN4 {
				b.Put(schemaha.VRRPPath, r.With("virtual-router-id", v))
			}
		}
		return b.Done()
	}
}

// A-4091: two boxes whose reading of one tree hashes differently (another schema version)
// still read config-in-sync true on both, while the secondary has applied the primary's current tree as
// sent, and the primary sends it once. The controls: the hashes really differ; a tree the primary then
// changes reads false on the primary until the secondary has applied it, and true after; a secondary
// that did not apply (its apply fails) never reads true.
func TestConfigInSyncAcrossSchemaVersions(t *testing.T) {
	p := newPair(t, good, goodA)
	p.b.migrate = migratedAs(p.b.reg)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	p.b.mu.Lock()
	p.b.fail = errors.New("held for the control")
	p.b.mu.Unlock()
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}))
	time.Sleep(1500 * time.Millisecond)
	if st := p.ra.Status(); st["config-in-sync"] != "false" {
		t.Fatalf("a secondary that applied nothing reads in sync on the primary: %v", st["config-in-sync"])
	}
	p.b.mu.Lock()
	p.b.fail = nil
	p.b.mu.Unlock()
	eventually(t, "the secondary applied", func() bool { p.b.mu.Lock(); defer p.b.mu.Unlock(); return len(p.b.got) > 0 })
	if sharedOf(p.a) == sharedOf(p.b) {
		t.Fatal("the control does not hold: the two forms hash the same")
	}
	eventually(t, "the primary reads in sync", func() bool { return p.ra.Status()["config-in-sync"] == "true" })
	eventually(t, "the secondary reads in sync", func() bool { return p.rb.Status()["config-in-sync"] == "true" })
	if got := p.ra.Status()["replication-lag"]; got != "0 commits" {
		t.Errorf("lag %v", got)
	}
	if got := p.ra.PeerReady(); got != "" {
		t.Errorf("PeerReady on a synced pair of two versions: %q", got)
	}
	p.ra.mu.Lock()
	p.ra.sentAt = time.Time{}
	p.ra.mu.Unlock()
	if _, due := p.ra.commitDue(); due {
		t.Error("the primary sends its tree again to a secondary that has it")
	}
	// A real change: false until applied, then true again.
	n := len(p.b.got)
	p.a.set(t, rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 43}))
	if st := p.ra.Status(); st["config-in-sync"] != "false" {
		t.Errorf("a change the secondary has not applied reads in sync: %v", st["config-in-sync"])
	}
	eventually(t, "applied again", func() bool { p.b.mu.Lock(); defer p.b.mu.Unlock(); return len(p.b.got) > n })
	eventually(t, "in sync again", func() bool { return p.ra.Status()["config-in-sync"] == "true" })
}
