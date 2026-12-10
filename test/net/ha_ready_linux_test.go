//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// TestHAPlannedFailoverWaitsForAReadyPeer: a planned failover without force is refused while
// the peer says it is not ready to take over (its state copy has only just started), and the refusal
// names why; once the peer is ready the same call, still without force, hands the role over. The
// refusal is the check, the later success its positive control. If the peer is ready by the first
// call the refusal can't be seen and the run says so.
func TestHAPlannedFailoverWaitsForAReadyPeer(t *testing.T) {
	p := newHAPair(t, nil)
	eventually(t, 30*time.Second, "A is active and each sees the other", func() bool {
		return p.a.Status("/system/ha/status", "")["peer-state"] == "up" && p.b.Status("/system/ha/status", "")["peer-state"] == "up" &&
			p.role(p.a) == "active"
	})
	sawRefusal := false
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		code, data := p.a.do("POST", "/rest/system/ha/action/failover", "", obj{})
		if code == 200 {
			break
		}
		body := string(data)
		if !strings.Contains(body, "not ready") && !strings.Contains(body, "not the same") && !strings.Contains(body, "takeover") {
			t.Fatalf("a refusal that names no reason: %d %s", code, body)
		}
		if !strings.Contains(body, "force") {
			t.Errorf("the refusal doesn't say force goes through: %s", body)
		}
		sawRefusal = true
		if st := p.role(p.a); st != "active" {
			t.Fatalf("a refused failover moved A to %v", st)
		}
		time.Sleep(2 * time.Second)
	}
	p.waitRoles(t, "fault", "active")
	if !sawRefusal {
		t.Logf("the peer was ready at the first call: the refusal was not seen")
	}
	p.a.do("POST", "/rest/system/ha/action/clear-failover", "", obj{})
}

// plannedFailover is a failover without force, as an operator makes it: the peer may say it is not
// ready for a few seconds after a copy of the config or a start (A-3018), so it is asked again until
// it is, and a refusal that lasts is the test's failure.
func plannedFailover(t *testing.T, b *Box) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		code, data := b.do("POST", "/rest/system/ha/action/failover", "", obj{})
		if code == 200 {
			return
		}
		if !strings.Contains(string(data), "not ready") && !strings.Contains(string(data), "not the same") || time.Now().After(deadline) {
			t.Fatalf("POST /rest/system/ha/action/failover: %d %s", code, data)
		}
		time.Sleep(time.Second)
	}
}
