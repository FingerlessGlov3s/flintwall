//go:build linux

package nettest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A container removed under safe mode is held, with its root clone and its volume, until safe mode is left;
// leaving it destroys them, and a revert (the operator's discard here) brings the container back with the
// file in its volume. Real core, manager, crun and ZFS: each check reads the pool's own listing and the file
// inside the container. Run on a net VM:
//
//	sh test/lab/run-net-tests.sh -test.run 'TestContainerSafeMode' -test.v  (NET_ONLY=1 FW_CT_REG=/root/reg FW_CT_CRUN=/root/ctlab/crun)
//
// Nothing here is traffic, so nothing here is per address family.

// smSession opens a session and holds safe mode with it, with a heartbeat for as long as stop is zero, and
// returns a function that makes a call as that session.
func smSession(t *testing.T, l *ctLab) (call func(method, path string, body any) (int, []byte), stop *atomic.Bool) {
	t.Helper()
	b := l.b
	var sid string
	call = func(method, path string, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			d, _ := json.Marshal(body)
			rd = bytes.NewReader(d)
		}
		req, err := http.NewRequest(method, "http://box"+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if sid != "" {
			req.Header.Set("X-Flintwall-Session", sid)
		}
		resp, err := b.client.Do(req)
		if err != nil {
			return 0, []byte(err.Error())
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}
	code, data := call("POST", "/rest/session", obj{})
	if code != 201 {
		t.Fatalf("session: %d %s", code, data)
	}
	var s struct{ ID string }
	json.Unmarshal(data, &s)
	sid = s.ID
	// The box's own calls (the commits of the test) are made as that session too: safe mode is held by it, and a
	// commit from another session is refused while it is held.
	base := b.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	b.client.Transport = smSessionTransport{base: base, id: sid}
	t.Cleanup(func() { b.client.Transport = base })
	if code, data := call("POST", "/rest/safe-mode", obj{"action": "on", "timeout": "1h"}); code != 200 {
		t.Fatalf("safe mode on: %d %s", code, data)
	}
	stop = &atomic.Bool{}
	go func() {
		for !stop.Load() {
			call("POST", "/rest/safe-mode/heartbeat", obj{})
			time.Sleep(time.Second)
		}
	}()
	t.Cleanup(func() { stop.Store(true) })
	return call, stop
}

// smRemoveT2 removes the second container and its volume in one commit, as the other removal tests do.
func smRemoveT2(t *testing.T, l *ctLab, ids, vols map[string]string) {
	t.Helper()
	x := l.b.Begin()
	x.Del("/container/mount", vols["t2"])
	x.Del("/container", ids["t2"])
	r := x.commitBody(nil, "")
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		r = x.commitBody(ack, "")
	}
	if r.Status != "applied" {
		t.Fatalf("removal under safe mode: %s %s", r.Status, r.raw)
	}
}

// smHeld says the removed container has stopped and still has its root and volume, after a wait well past the
// manager's own retry of a removal.
func smHeld(t *testing.T, ids, vols map[string]string, when string) {
	t.Helper()
	eventually(t, 60*time.Second, "the removed container has stopped", func() bool { return len(shimPIDs(ids["t2"])) == 0 })
	time.Sleep(15 * time.Second)
	p := p6Datasets()
	if !strings.Contains(p, ids["t2"]+"/root") || !strings.Contains(p, "/vol/"+vols["t2"]) {
		t.Fatalf("%s: destroyed while safe mode was held:\n%s", when, p)
	}
	if !strings.Contains(p, ids["t1"]+"/root") {
		t.Fatalf("%s: the other container lost its root:\n%s", when, p)
	}
}

// Leaving safe mode keeps what the commits made: the removal is final and the datasets go. The other
// container, never removed, is the control that the pool listing is read at all.
func TestContainerSafeModeLeftDestroysTheRemoved(t *testing.T) {
	l := newCTLab(t)
	ids, vols := p6TwoWithVolumes(t, l, nil)
	call, _ := smSession(t, l)
	smRemoveT2(t, l, ids, vols)
	smHeld(t, ids, vols, "under safe mode")
	if code, data := call("POST", "/rest/safe-mode", obj{"action": "off"}); code != 200 {
		t.Fatalf("leaving safe mode: %d %s", code, data)
	}
	eventually(t, 120*time.Second, "the removed container's datasets are gone after safe mode was left", func() bool {
		p := p6Datasets()
		return !strings.Contains(p, ids["t2"]+"/root") && !strings.Contains(p, "/vol/"+vols["t2"])
	})
	if !strings.Contains(p6Datasets(), ids["t1"]+"/root") {
		t.Errorf("control: the other container lost its root:\n%s", p6Datasets())
	}
	if out, err := l.exec(ids["t1"], "cat", "/data/f"); err != nil || strings.TrimSpace(out) != "vol-t1" {
		t.Errorf("control: the other container's volume: %v %q", err, out)
	}
}

// A revert gives the data back: the container is running again with the file it wrote in its volume and in
// its root, and nothing was destroyed on the way.
func TestContainerSafeModeRevertedGivesTheDataBack(t *testing.T) {
	l := newCTLab(t)
	ids, vols := p6TwoWithVolumes(t, l, nil)
	call, _ := smSession(t, l)
	smRemoveT2(t, l, ids, vols)
	smHeld(t, ids, vols, "under safe mode")
	if code, data := call("POST", "/rest/safe-mode", obj{"action": "discard"}); code != 200 {
		t.Fatalf("discarding safe mode: %d %s", code, data)
	}
	eventually(t, 120*time.Second, "the reverted container is running again", func() bool {
		return len(l.b.Rows("/rest/container")) == 2 && fmt.Sprint(l.cstatus(ids["t2"])["state"]) == "running"
	})
	if out, err := l.exec(ids["t2"], "cat", "/data/f"); err != nil || strings.TrimSpace(out) != "vol-t2" {
		t.Errorf("the volume after the revert: %v %q", err, out)
	}
	if out, err := l.exec(ids["t2"], "cat", "/rootfile"); err != nil || strings.TrimSpace(out) != "root-t2" {
		t.Errorf("the root after the revert: %v %q", err, out)
	}
	p6Intact(t, ids, vols, "after the revert")
}

// smSessionTransport adds the session header to every request.
type smSessionTransport struct {
	base http.RoundTripper
	id   string
}

func (s smSessionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Flintwall-Session", s.id)
	return s.base.RoundTrip(r)
}
