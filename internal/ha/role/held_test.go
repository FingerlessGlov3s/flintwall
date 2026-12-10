package role

import (
	"testing"
	"time"
)

func countEvents(m *Machine, ev string) int {
	n := 0
	for _, r := range m.Log {
		if r.Event == ev {
			n++
		}
	}
	return n
}

// While hold-down holds back a check-driven failover, the held failover is recorded once, and the
// history keeps what came before it. Controls: the failover is still held the whole time,
// it happens when hold-down ends, and a second hold-down records again.
func TestHeldFailoverIsRecordedOnce(t *testing.T) {
	m := New(cfg())
	both(m, "master", t0)
	m.PeerView(healthyPeer("standby"), t0)
	m.Checks(map[string]CheckState{"isp": Down}, t0) // the first failover
	m.Checks(map[string]CheckState{"isp": Up}, t0.Add(10*time.Second))
	both(m, "backup", t0.Add(10*time.Second))
	p := healthyPeer("active")
	p.LastCheckFailover = t0.Add(20 * time.Second)
	m.PeerView(p, t0.Add(20*time.Second))
	both(m, "master", t0.Add(21*time.Second))
	m.PeerView(healthyPeer("standby"), t0.Add(22*time.Second))
	m.peer.LastCheckFailover = t0.Add(20 * time.Second)
	down := map[string]CheckState{"isp": Down}
	// Four evaluations a second, as the poll makes them, for 100 seconds.
	for i := 0; i < 400; i++ {
		at := t0.Add(30*time.Second + time.Duration(i)*250*time.Millisecond)
		m.Checks(down, at)
		m.Tick(at)
		if m.Track() != 0 {
			t.Fatalf("the failover was not held at %s", at)
		}
	}
	if n := countEvents(m, "check-fault-held"); n != 1 {
		t.Errorf("%d held records", n)
	}
	if countEvents(m, "check-fault") != 1 {
		t.Error("the history lost the first failover")
	}
	if m.Tick(t0.Add(321 * time.Second)); m.Track() != 4 {
		t.Fatal("after hold-down the check should fault")
	}
	// Control: a check that comes back and goes down again inside hold-down is recorded again.
	m2 := New(cfg())
	both(m2, "master", t0)
	m2.PeerView(healthyPeer("standby"), t0)
	m2.Checks(down, t0)
	m2.Checks(map[string]CheckState{"isp": Up}, t0.Add(10*time.Second))
	for i := 0; i < 2; i++ {
		at := t0.Add(time.Duration(30+i*10) * time.Second)
		m2.Checks(down, at)
		m2.Tick(at)
		m2.Checks(map[string]CheckState{"isp": Up}, at.Add(time.Second))
	}
	if n := countEvents(m2, "check-fault-held"); n != 2 {
		t.Errorf("two separate holds made %d records", n)
	}
}
